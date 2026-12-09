using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Runtime.Serialization;
using System.Runtime.InteropServices;
using System.ComponentModel;
using System.Runtime.Serialization.Json;
using System.Security.Cryptography;
using RouteMyHide.Core;

namespace RouteMyHide.Windows
{
    // WAL is authoritative whenever present. Legacy JSON is a migration/checkpoint,
    // not a second source of ownership. All writers hold the application mutex.
    internal sealed class OwnedRouteJournal
    {
        [DataContract] private sealed class Frame
        {
            [DataMember] public bool Snapshot;
            [DataMember] public List<OwnedRoute> Added;
            [DataMember] public List<OwnedRoute> Removed;
        }
        private static readonly object Gate=new object();
        private static readonly DataContractJsonSerializer FrameSerializer=new DataContractJsonSerializer(typeof(Frame));
        private static readonly byte[] Magic={83,73,68,69,89,83,15,1};
        private const int MaxFrame=1024*1024;
        private const long CompactAt=4L*1024*1024;
        private readonly string path,wal;
        private Dictionary<string,OwnedRoute> durable;
        private long validLength,observedLength;
        private bool hasWal;
        internal bool Faulted {get;private set;}
        internal int Flushes {get;private set;}
        internal OwnedRouteJournal(string path){this.path=path;wal=path+".wal";}
        internal static string RecordKey(OwnedRoute record)
        {
            return record.Luid+"|"+Convert.ToBase64String(record.ParsedAddress.GetAddressBytes())+"|"+Convert.ToBase64String(record.ParsedGateway.GetAddressBytes());
        }
        private static void Validate(IEnumerable<OwnedRoute> records)
        {
            var keys=new HashSet<string>(StringComparer.Ordinal);
            foreach(var record in records)
            {
                IPAddress address,gateway;
                if(record==null||record.Protocol!=NativeRoutes.RouteProtocol||record.Metric!=NativeRoutes.RouteMetric||record.Luid==0||!IPAddress.TryParse(record.Address,out address)||!IPAddress.TryParse(record.Gateway,out gateway)||!Discovery.PublicAddress(address)||gateway.AddressFamily!=address.AddressFamily||!keys.Add(RecordKey(record)))
                    throw new IOException("Invalid or duplicate owned-route journal record.");
            }
        }
        private static void CheckFrame(Dictionary<string,OwnedRoute> current,Frame frame,bool first)
        {
            if(frame==null||frame.Added==null||frame.Removed==null||frame.Snapshot!=first||(first&&frame.Removed.Count!=0))throw new IOException("Invalid owned-route WAL transaction.");
            Validate(frame.Added);Validate(frame.Removed);
            var removed=new HashSet<string>(frame.Removed.Select(RecordKey),StringComparer.Ordinal);
            foreach(var key in removed)if(!current.ContainsKey(key))throw new IOException("WAL removal has no unique prior intent.");
            foreach(var record in frame.Added)if(current.ContainsKey(RecordKey(record))&&!removed.Contains(RecordKey(record)))throw new IOException("Duplicate WAL creation intent.");
            if(current.Count-frame.Removed.Count+frame.Added.Count>512)throw new IOException("Owned route journal exceeds the route limit.");
        }
        private static void Apply(Dictionary<string,OwnedRoute> current,Frame frame)
        {
            foreach(var record in frame.Removed)current.Remove(RecordKey(record));
            foreach(var record in frame.Added)current.Add(RecordKey(record),record);
        }
        private static FileStream OpenReadIfPresent(string file)
        {
            try{return new FileStream(file,FileMode.Open,FileAccess.Read,FileShare.ReadWrite);}
            catch(FileNotFoundException){return null;}catch(DirectoryNotFoundException){return null;}
        }
        private static byte[] Hash(byte[] bytes){using(var sha=SHA256.Create())return sha.ComputeHash(bytes);}
        private static byte[] Encode(Frame frame)
        {
            using(var buffer=new MemoryStream())
            {
                FrameSerializer.WriteObject(buffer,frame);
                var bytes=buffer.ToArray();if(bytes.Length>MaxFrame)throw new IOException("Owned route WAL frame too large.");
                return bytes;
            }
        }
        private static void WriteFrame(Stream stream,Frame frame)
        {
            var bytes=Encode(frame);var length=BitConverter.GetBytes(bytes.Length);var inverse=BitConverter.GetBytes(~bytes.Length);var checksum=Hash(bytes);
            stream.Write(length,0,length.Length);stream.Write(inverse,0,inverse.Length);stream.Write(bytes,0,bytes.Length);stream.Write(checksum,0,checksum.Length);
        }
        internal List<OwnedRoute> Load()
        {
            lock(Gate)
            {
                Faulted=true;validLength=observedLength=0;hasWal=false;
                var result=new Dictionary<string,OwnedRoute>(StringComparer.Ordinal);
                using(var stream=OpenReadIfPresent(wal))
                {
                    if(stream==null)
                    {
                        List<OwnedRoute> legacyRecords;
                        using(var legacy=OpenReadIfPresent(path))legacyRecords=legacy==null?new List<OwnedRoute>():(List<OwnedRoute>)new DataContractJsonSerializer(typeof(List<OwnedRoute>)).ReadObject(legacy);
                        if(legacyRecords==null)throw new IOException("Null legacy route journal.");
                        var frame=new Frame{Snapshot=true,Added=legacyRecords,Removed=new List<OwnedRoute>()};
                        CheckFrame(result,frame,true);Apply(result,frame);
                    }
                    else
                    {
                        hasWal=true;observedLength=stream.Length;
                        using(var reader=new BinaryReader(stream))
                        {
                            if(!reader.ReadBytes(Magic.Length).SequenceEqual(Magic))throw new IOException("Unknown or damaged owned-route WAL header.");
                            bool first=true;
                            while(stream.Position<stream.Length)
                            {
                                if(stream.Length-stream.Position<8)break; // torn last header
                                int length=reader.ReadInt32(),inverse=reader.ReadInt32();
                                if(inverse!=~length||length<1||length>MaxFrame)throw new IOException("Damaged owned-route WAL length.");
                                if(stream.Length-stream.Position<(long)length+32)break; // incomplete final frame cannot authorize a native mutation
                                var bytes=reader.ReadBytes(length);var checksum=reader.ReadBytes(32);
                                if(!Hash(bytes).SequenceEqual(checksum))throw new IOException("Owned-route WAL checksum mismatch; automatic recovery blocked.");
                                Frame frame;using(var buffer=new MemoryStream(bytes))frame=(Frame)FrameSerializer.ReadObject(buffer);
                                CheckFrame(result,frame,first);Apply(result,frame);first=false;validLength=stream.Position;
                            }
                            if(first)throw new IOException("Owned-route WAL has no complete initial snapshot.");
                        }
                    }
                }
                durable=result;Faulted=false;return result.Values.ToList();
            }
        }
        internal static List<OwnedRoute> Read(string path){return new OwnedRouteJournal(path).Load();}
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true,ExactSpelling=true)]
        [return:MarshalAs(UnmanagedType.Bool)]
        private static extern bool MoveFileExW(string source,string destination,uint flags);
        private static void Publish(string temporary,string destination,bool replace)
        {
            // Same directory, no cross-volume copy fallback. Request write-through publication.
            if(!MoveFileExW(temporary,destination,8u|(replace?1u:0u)))
                throw new IOException("Could not publish owned-route journal: "+destination,new Win32Exception(Marshal.GetLastWin32Error()));
        }
        private void PublishSnapshot(List<OwnedRoute> records)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path)));
            string temporary=wal+".tmp";long length;
            using(var stream=new FileStream(temporary,FileMode.Create,FileAccess.Write,FileShare.None))
            {
                stream.Write(Magic,0,Magic.Length);WriteFrame(stream,new Frame{Snapshot=true,Added=records,Removed=new List<OwnedRoute>()});
                stream.Flush(true);Flushes++;length=stream.Length;
            }
            Publish(temporary,wal,hasWal);
            hasWal=true;validLength=observedLength=length;
        }
        // Flush is mandatory for each new creation intent. Removals can be committed
        // together AFTER native deletion, since the prior intent is already durable.
        internal void Commit(IEnumerable<OwnedRoute> added,IEnumerable<OwnedRoute> removed)
        {
            lock(Gate)
            {
                if(Faulted||durable==null)throw new IOException("Route journal requires recovery before further mutations.");
                var frame=new Frame{Added=added.ToList(),Removed=removed.ToList()};
                if(frame.Added.Count==0&&frame.Removed.Count==0)return;
                Faulted=true;
                CheckFrame(durable,frame,false);
                if(!hasWal||validLength>=CompactAt)
                {
                    if(hasWal&&new FileInfo(wal).Length!=observedLength)throw new IOException("Owned-route WAL changed externally.");
                    var next=new Dictionary<string,OwnedRoute>(durable,StringComparer.Ordinal);Apply(next,frame);
                    PublishSnapshot(next.Values.ToList());
                }
                else
                {
                    using(var stream=new FileStream(wal,FileMode.Open,FileAccess.Write,FileShare.Read))
                    {
                        if(stream.Length!=observedLength)throw new IOException("Owned-route WAL changed externally.");
                        if(stream.Length!=validLength)stream.SetLength(validLength); // discard only previously validated incomplete tail
                        stream.Position=validLength;WriteFrame(stream,frame);stream.Flush(true);Flushes++;validLength=observedLength=stream.Position;
                    }
                }
                Apply(durable,frame);Faulted=false;
            }
        }
        internal void FinishEmpty()
        {
            lock(Gate)
            {
                if(Faulted||durable==null||durable.Count!=0)throw new IOException("Cannot finalize nonempty or uncertain route journal.");
                if(!hasWal)return; // unchanged empty legacy file, or no prior journal
                Faulted=true;
                // First publish empty legacy checkpoint; only then remove the empty WAL.
                // Crash before removal: the WAL still wins and is also empty.
                string temporary=path+".tmp";
                using(var stream=new FileStream(temporary,FileMode.Create,FileAccess.Write,FileShare.None))
                {stream.WriteByte((byte)'[');stream.WriteByte((byte)']');stream.Flush(true);Flushes++;}
                Publish(temporary,path,true);File.Delete(wal);
                hasWal=false;validLength=observedLength=0;Faulted=false;
            }
        }
    }
}
