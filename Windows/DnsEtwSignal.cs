using System;
using System.ComponentModel;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;
using System.Linq;
using System.Xml;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Threading;

namespace RouteMyHide.Windows
{
    // Real-time ETW only. No event log settings, ETL file, or routing decisions.
    // Bounded in-memory payload comparison; payloads are never written to disk.
    // Windows SDK: evntrace.h, evntcons.h, evntprov.h. Session is protected by the app's global mutex.
    internal sealed class DnsEtwSignal : IDisposable
    {
        private const string SessionName="RouteMyHide.DNS.RC6.5e9fbb12";
        private static readonly Guid SessionGuid=new Guid("5e9fbb12-2797-4e1f-b319-315da4e86e06");
        private static readonly Guid Provider=new Guid("1c95126e-7eea-49a9-a3fe-a378b03ddb4d");
        private const ulong InvalidHandle=ulong.MaxValue;
        private ulong session,consumer=InvalidHandle;
        private Thread thread;
        private IntPtr namePointer;
        private readonly EventCallback callback;
        private readonly BufferCallback bufferCallback;
        private readonly Action<string> log;
        private readonly ushort eventId;
        private readonly bool countOnly;
        private readonly HashSet<byte> diagnosticNameVersions=new HashSet<byte>();
        private int probeNameEvents;
        private readonly object namesGate=new object();
        private readonly HashSet<string> pendingNames=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private bool NameMode {get{return eventId==3020&&!countOnly;}}
        internal bool AddressNamesReady {get{return NameMode&&layouts.Count!=0&&Volatile.Read(ref running)!=0&&Volatile.Read(ref loss)==0;}}
        internal HashSet<string> DrainNames()
        {
            lock(namesGate){var result=new HashSet<string>(pendingNames,StringComparer.OrdinalIgnoreCase);pendingNames.Clear();return result;}
        }
        internal static string DecodeLeadingName(byte[] payload,int length)
        {
            if(payload==null||length<4||length>payload.Length)return null;
            int end=0;while(end+1<length&&end<=2048&&(payload[end]!=0||payload[end+1]!=0))end+=2;
            if(end==0||end>2048||end+1>=length)return null;
            string name=System.Text.Encoding.Unicode.GetString(payload,0,end).TrimEnd('.');
            return name.Length>0&&name.Length<=1024&&!name.Any(character=>Char.IsControl(character)||Char.IsSurrogate(character))?name:null;
        }
        internal int ProbeNameEvents {get{return Volatile.Read(ref probeNameEvents);}}
        private int generation, running, stopping, loss, rawEvents, duplicateEvents, unknownEvents;
        private readonly DnsAnswerChanges changes=new DnsAnswerChanges();
        private readonly byte[] scratchPayload=new byte[8192];
        private readonly Dictionary<byte,int> layouts=new Dictionary<byte,int>();
        private readonly object pidGate=new object();
        private readonly Dictionary<int,int> pidCounts=new Dictionary<int,int>();
        internal int RawEvents {get{return Volatile.Read(ref rawEvents);}}
        internal int DuplicateEvents {get{return Volatile.Read(ref duplicateEvents);}}
        internal int UnknownEvents {get{return Volatile.Read(ref unknownEvents);}}
        internal bool HasLoss {get{return Volatile.Read(ref loss)!=0;}}
        internal Dictionary<int,int> PidSnapshot(){lock(pidGate)return new Dictionary<int,int>(pidCounts);}
        internal string Statistics()
        {
            KeyValuePair<int,int>[] top;
            lock(pidGate)top=pidCounts.OrderByDescending(item=>item.Value).Take(8).ToArray();
            return "raw="+RawEvents+" change="+Generation+" duplicate="+DuplicateEvents+" unknown="+UnknownEvents+" top PID/count="+String.Join(",",top.Select(item=>item.Key+":"+item.Value));
        }
        // Read the installed provider template once. Do not assume the field layout
        // of a different Windows version; without a known layout use RC5 polling.
        private void LoadLayouts()
        {
            try
            {
                using(var metadata=new ProviderMetadata("Microsoft-Windows-DNS-Client"))
                foreach(var evt in metadata.Events)
                {
                    if(evt.Id!=eventId||String.IsNullOrEmpty(evt.Template))continue;
                    if(countOnly)log("ETW template id="+evt.Id+" version="+evt.Version+" "+evt.Template);
                    var xml=new XmlDocument{XmlResolver=null};xml.LoadXml(evt.Template);
                    var data=xml.SelectNodes("//*[local-name()='data']");
                    if(data==null||data.Count<(countOnly?2:5))continue;
                    var first=data[0] as XmlElement;var second=data[1] as XmlElement;
                    if(first==null||second==null||first.GetAttribute("name")!="QueryName"||!first.GetAttribute("inType").EndsWith(":UnicodeString",StringComparison.Ordinal))continue;
                    if(countOnly)diagnosticNameVersions.Add(evt.Version);
                    if(second.GetAttribute("name")!="QueryType")continue;
                    string kind=second.GetAttribute("inType");
                    int width=kind.EndsWith(":UInt16",StringComparison.Ordinal)?2:kind.EndsWith(":UInt32",StringComparison.Ordinal)?4:0;
                    if(width>0)layouts[evt.Version]=width;
                }
            }
            catch(Exception error){log("DNS ETW template unavailable: "+error.GetBaseException().Message);}
            log("DNS ETW recognized "+eventId+" versions: "+String.Join(",",layouts.Keys)+"; empty = RC5 polling fallback");
        }
        private long lastEvent;
        private static readonly int LostOffset=(int)Marshal.OffsetOf(typeof(Logfile),"Header")+(int)Marshal.OffsetOf(typeof(LogHeader),"EventsLost");
        private static readonly int BuffersLostOffset=(int)Marshal.OffsetOf(typeof(Logfile),"Header")+(int)Marshal.OffsetOf(typeof(LogHeader),"BuffersLost");
        internal DnsEtwSignal(Action<string> logger,ushort eventId=3008,bool countOnly=false){log=logger;this.eventId=eventId;this.countOnly=countOnly;callback=OnEvent;bufferCallback=OnBuffer;}
        internal int Generation {get{return Volatile.Read(ref generation);}}
        internal bool Healthy
        {
            get {long last=Interlocked.Read(ref lastEvent);return NameMode?AddressNamesReady:layouts.Count!=0&&Volatile.Read(ref running)!=0&&Volatile.Read(ref loss)==0&&last!=0&&(Stopwatch.GetTimestamp()-last)/(double)Stopwatch.Frequency<=45;}
        }
        internal string State {get{return Volatile.Read(ref loss)!=0?"loss/fallback":Volatile.Read(ref running)==0?"offline/fallback":Healthy?"live":"unverified/fallback";}}
        [StructLayout(LayoutKind.Sequential)] private struct Wnode {public uint BufferSize,ProviderId; public ulong HistoricalContext; public long TimeStamp;public Guid Guid;public uint ClientContext,Flags;}
        [StructLayout(LayoutKind.Sequential)] private struct Properties
        {
            public Wnode Wnode; public uint BufferSize,MinimumBuffers,MaximumBuffers,MaximumFileSize,LogFileMode,FlushTimer,EnableFlags;public int AgeLimit;
            public uint NumberOfBuffers,FreeBuffers,EventsLost,BuffersWritten,LogBuffersLost,RealTimeBuffersLost;public IntPtr LoggerThreadId;public uint LogFileNameOffset,LoggerNameOffset;
        }
        // Unions are represented by their full-width largest member. These fields are not decoded.
        [StructLayout(LayoutKind.Sequential)] private struct TraceHeader {public ushort Size,Flags;public uint Version,ThreadId,ProcessId;public long TimeStamp;public Guid Guid;public ulong Time;}
        [StructLayout(LayoutKind.Sequential)] private struct TraceEvent {public TraceHeader Header;public uint InstanceId,ParentInstanceId;public Guid ParentGuid;public IntPtr MofData;public uint MofLength,Context;}
        [StructLayout(LayoutKind.Sequential,Size=172)] private struct TimeZone {public int Bias;}
        [StructLayout(LayoutKind.Sequential)] private struct LogHeader
        {
            public uint BufferSize,Version,ProviderVersion,NumberOfProcessors;public long EndTime;public uint TimerResolution,MaximumFileSize,LogFileMode,BuffersWritten;
            public uint StartBuffers,PointerSize,EventsLost,CpuSpeed;public IntPtr LoggerName,LogFileName;public TimeZone Zone;
            public long BootTime,PerfFreq,StartTime;public uint ReservedFlags,BuffersLost;
        }
        [StructLayout(LayoutKind.Sequential)] private struct Logfile
        {
            public IntPtr LogFileName,LoggerName;public long CurrentTime;public uint BuffersRead,Mode;public TraceEvent CurrentEvent;public LogHeader Header;
            public IntPtr BufferCallback;public uint BufferSize,Filled,EventsLost;public IntPtr EventCallback;public uint IsKernelTrace;public IntPtr Context;
        }
        [StructLayout(LayoutKind.Sequential)] private struct FilterDescriptor {public ulong Ptr;public uint Size,Type;}
        [StructLayout(LayoutKind.Sequential)] private struct EnableParameters {public uint Version,EnableProperty,ControlFlags;public Guid SourceId;public IntPtr EnableFilterDesc;public uint FilterDescCount;}
        [UnmanagedFunctionPointer(CallingConvention.Winapi)] private delegate void EventCallback(IntPtr record);
        [UnmanagedFunctionPointer(CallingConvention.Winapi)] private delegate uint BufferCallback(IntPtr logfile);
        [DllImport("advapi32.dll",CharSet=CharSet.Unicode,ExactSpelling=true)] private static extern uint StartTraceW(out ulong handle,string name,IntPtr properties);
        [DllImport("advapi32.dll",CharSet=CharSet.Unicode,ExactSpelling=true)] private static extern uint ControlTraceW(ulong handle,string name,IntPtr properties,uint control);
        [DllImport("advapi32.dll",ExactSpelling=true)] private static extern uint EnableTraceEx2(ulong handle,ref Guid provider,uint control,byte level,ulong any,ulong all,uint timeout,ref EnableParameters parameters);
        [DllImport("advapi32.dll",ExactSpelling=true,SetLastError=true)] private static extern ulong OpenTraceW(ref Logfile logfile);
        [DllImport("advapi32.dll",ExactSpelling=true)] private static extern uint ProcessTrace([In] ulong[] handles,uint count,IntPtr start,IntPtr end);
        [DllImport("advapi32.dll",ExactSpelling=true)] private static extern uint CloseTrace(ulong handle);
        private static IntPtr AllocateProperties()
        {
            int size=Marshal.SizeOf(typeof(Properties));int bytes=size+2048;
            IntPtr memory=Marshal.AllocHGlobal(bytes);
            Marshal.Copy(new byte[bytes],0,memory,bytes);
            var value=new Properties{Wnode=new Wnode{BufferSize=(uint)bytes,Guid=SessionGuid,ClientContext=1,Flags=0x20000},BufferSize=16,MinimumBuffers=4,MaximumBuffers=64,LogFileMode=0x100|0x10000000,FlushTimer=1,LoggerNameOffset=(uint)size};
            // EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_NO_PER_PROCESSOR_BUFFERING.
            Marshal.StructureToPtr(value,memory,false);return memory;
        }
        private static void Check(uint status,string operation){if(status!=0)throw new Win32Exception((int)status,operation+": Windows "+status);}
        internal static void RecoverOrphan(Action<string> logger)
        {
            IntPtr memory=AllocateProperties();
            try
            {
                uint status=ControlTraceW(0,SessionName,memory,0);
                if(status==4201||status==2)return;
                if(status!=0){logger("DNS ETW orphan query: Windows "+status);return;}
                var value=(Properties)Marshal.PtrToStructure(memory,typeof(Properties));
                if(value.Wnode.Guid!=SessionGuid){logger("DNS ETW name occupied by different session; not stopping it");return;}
                status=ControlTraceW(0,SessionName,memory,1);logger("DNS ETW orphan cleanup: Windows "+status);
            }
            finally{Marshal.FreeHGlobal(memory);}
        }
        internal void Start()
        {
            if(session!=0||thread!=null)throw new InvalidOperationException("ETW observer already started");
            LoadLayouts();
            if(NameMode&&layouts.Count==0)throw new InvalidOperationException("ETW 3020 QueryName template unavailable");
            IntPtr properties=AllocateProperties();
            try
            {
                ulong handle;Check(StartTraceW(out handle,SessionName,properties),"StartTraceW");session=handle;
                namePointer=Marshal.StringToHGlobalUni(SessionName);
                var logfile=new Logfile{LoggerName=namePointer,Mode=0x10000100,EventCallback=Marshal.GetFunctionPointerForDelegate(callback),BufferCallback=Marshal.GetFunctionPointerForDelegate(bufferCallback)};
                consumer=OpenTraceW(ref logfile);
                if(consumer==InvalidHandle || (IntPtr.Size==4&&consumer==uint.MaxValue)) {consumer=InvalidHandle;throw new Win32Exception(Marshal.GetLastWin32Error(),"OpenTraceW");}
                var provider=Provider;
                // EVENT_FILTER_EVENT_ID: FilterIn=TRUE, Reserved=0, Count=1, Events[0]=3008.
                IntPtr filter=Marshal.AllocHGlobal(6),descriptor=IntPtr.Zero;
                try
                {
                    Marshal.WriteByte(filter,0,1);Marshal.WriteByte(filter,1,0);Marshal.WriteInt16(filter,2,1);Marshal.WriteInt16(filter,4,unchecked((short)eventId));
                    descriptor=Marshal.AllocHGlobal(Marshal.SizeOf(typeof(FilterDescriptor)));
                    Marshal.StructureToPtr(new FilterDescriptor{Ptr=IntPtr.Size==4?unchecked((uint)filter.ToInt32()):unchecked((ulong)filter.ToInt64()),Size=6,Type=0x80000200},descriptor,false);
                    var parameters=new EnableParameters{Version=2,EnableFilterDesc=descriptor,FilterDescCount=1};
                    uint status=EnableTraceEx2(session,ref provider,1,5,0,0,3000,ref parameters);
                    if(status!=0){if(countOnly||NameMode)Check(status,"EnableTraceEx2 event filter");log("DNS ETW event filter unavailable: "+status+"; filtering in callback");parameters.EnableFilterDesc=IntPtr.Zero;parameters.FilterDescCount=0;Check(EnableTraceEx2(session,ref provider,1,5,0,0,3000,ref parameters),"EnableTraceEx2");}
                }
                finally{if(descriptor!=IntPtr.Zero)Marshal.FreeHGlobal(descriptor);Marshal.FreeHGlobal(filter);}
                Volatile.Write(ref running,1);
                thread=new Thread(Consume){IsBackground=true,Name="RouteMyHide DNS ETW"};thread.Start();
                log("DNS ETW started; event="+eventId);
            }
            catch{Dispose();throw;}
            finally{Marshal.FreeHGlobal(properties);}
        }
        private void Consume()
        {
            try {ProcessTrace(new[]{consumer},1,IntPtr.Zero,IntPtr.Zero);}
            catch(Exception){Interlocked.Exchange(ref loss,1);}
            finally{Volatile.Write(ref running,0);Interlocked.Increment(ref generation);}
        }
        private void OnEvent(IntPtr record)
        {
            // EVENT_RECORD starts with EVENT_HEADER. ProviderId offset 24, descriptor Id offset 40.
            if(record==IntPtr.Zero||Volatile.Read(ref stopping)!=0||Volatile.Read(ref loss)!=0)return;
            try
            {
                if((ushort)Marshal.ReadInt16(record,40)!=eventId)return;
                if((Guid)Marshal.PtrToStructure(IntPtr.Add(record,24),typeof(Guid))!=Provider)return;
                long stamp=Stopwatch.GetTimestamp();
                Interlocked.Exchange(ref lastEvent,stamp);Interlocked.Increment(ref rawEvents);
                int pid=Marshal.ReadInt32(record,12);
                lock(pidGate)
                {
                    int count;
                    if(pidCounts.TryGetValue(pid,out count))pidCounts[pid]=count+1;
                    else if(pidCounts.Count<512)pidCounts.Add(pid,1);
                }
                if(countOnly)
                {
                    // Identify only the controlled public probe, never record other domains.
                    if(diagnosticNameVersions.Contains(Marshal.ReadByte(record,42))&&(Marshal.ReadInt16(record,4)&0x010c)==0)
                    {
                        int bytes=(ushort)Marshal.ReadInt16(record,86);
                        IntPtr pointer=Marshal.ReadIntPtr(record,88+IntPtr.Size);
                        if(pointer!=IntPtr.Zero&&bytes>=24)
                        {
                            // Read only a bounded NUL-terminated leading field.
                            int end=0;while(end+1<bytes&&end<64&&Marshal.ReadInt16(pointer,end)!=0)end+=2;
                            if(end>0&&end<64&&end+1<bytes)
                            {
                                string host=Marshal.PtrToStringUni(pointer,end/2).TrimEnd('.');
                                if(String.Equals(host,"example.com",StringComparison.OrdinalIgnoreCase)||String.Equals(host,"example.org",StringComparison.OrdinalIgnoreCase))Interlocked.Increment(ref probeNameEvents);
                            }
                        }
                    }
                    return;
                }
                int width;
                byte version=Marshal.ReadByte(record,42);
                if(layouts.Count==0){Interlocked.Increment(ref unknownEvents);return;}
                // EVENT_RECORD: 80-byte header, 4-byte buffer context, two USHORTs,
                // then ExtendedData pointer followed by UserData pointer.
                int length=(ushort)Marshal.ReadInt16(record,86);
                IntPtr payloadPointer=Marshal.ReadIntPtr(record,88+IntPtr.Size);
                if(!layouts.TryGetValue(version,out width)||length<=0||length>scratchPayload.Length||payloadPointer==IntPtr.Zero||(Marshal.ReadInt16(record,4)&0x010c)!=0)
                {Interlocked.Increment(ref unknownEvents);if(NameMode)Interlocked.Exchange(ref loss,1);Interlocked.Increment(ref generation);return;}
                Marshal.Copy(payloadPointer,scratchPayload,0,length);
                if(NameMode)
                {
                    string name=DecodeLeadingName(scratchPayload,length);
                    if(name==null){Interlocked.Increment(ref unknownEvents);Interlocked.Exchange(ref loss,1);Interlocked.Increment(ref generation);return;}
                    lock(namesGate)
                    {
                        if(pendingNames.Count>=2048&&!pendingNames.Contains(name)){Interlocked.Exchange(ref loss,1);Interlocked.Increment(ref generation);return;}
                        if(pendingNames.Add(name))Interlocked.Increment(ref generation);else Interlocked.Increment(ref duplicateEvents);
                    }
                    return;
                }
                if(changes.IsChange(version,scratchPayload,length,width,stamp))Interlocked.Increment(ref generation);
                else Interlocked.Increment(ref duplicateEvents);
            }
            catch(Exception){if(Interlocked.Exchange(ref loss,1)==0)Interlocked.Increment(ref generation);}
        }
        private uint OnBuffer(IntPtr logfile)
        {
            try
            {
                if(logfile!=IntPtr.Zero&&(Marshal.ReadInt32(logfile,LostOffset)!=0||Marshal.ReadInt32(logfile,BuffersLostOffset)!=0))
                    if(Interlocked.Exchange(ref loss,1)==0)Interlocked.Increment(ref generation);
            }
            catch(Exception){if(Interlocked.Exchange(ref loss,1)==0)Interlocked.Increment(ref generation);}
            return Volatile.Read(ref stopping)==0?1u:0u;
        }
        internal void CheckLoss()
        {
            if(session==0||Volatile.Read(ref running)==0||Volatile.Read(ref loss)!=0)return;
            IntPtr memory=AllocateProperties();
            try
            {
                uint status=ControlTraceW(session,null,memory,0);
                var value=(Properties)Marshal.PtrToStructure(memory,typeof(Properties));
                if(status!=0||value.EventsLost!=0||value.RealTimeBuffersLost!=0||value.LogBuffersLost!=0)
                    if(Interlocked.Exchange(ref loss,1)==0){Interlocked.Increment(ref generation);log("DNS ETW loss/query error; RC5 fallback | Windows "+status);}
            }
            finally{Marshal.FreeHGlobal(memory);}
        }
        public void Dispose()
        {
            if(Interlocked.Exchange(ref stopping,1)!=0)return;
            Volatile.Write(ref running,0);
            if(session!=0)
            {
                IntPtr memory=AllocateProperties();
                try{uint status=ControlTraceW(session,null,memory,1);if(status!=0&&status!=4201)log("DNS ETW stop: Windows "+status);}
                finally{Marshal.FreeHGlobal(memory);session=0;}
            }
            if(consumer!=InvalidHandle){uint status=CloseTrace(consumer);if(status!=0&&status!=7007&&status!=6)log("DNS ETW CloseTrace: Windows "+status);}
            // Keep callback delegates and name alive until ProcessTrace returns.
            if(thread!=null&&thread.IsAlive&&!thread.Join(5000)){log("DNS ETW consumer did not exit; callbacks retained until process exits");return;}
            consumer=InvalidHandle;thread=null;
            if(namePointer!=IntPtr.Zero){Marshal.FreeHGlobal(namePointer);namePointer=IntPtr.Zero;}
            GC.KeepAlive(callback);GC.KeepAlive(bufferCallback);
        }
    }
}
