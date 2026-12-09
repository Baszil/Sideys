using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Linq;
using System.Management;
using System.Net;
using System.Runtime.InteropServices;

namespace RouteMyHide.Windows
{
    // Both readers project the same WMI class into the same validated A/AAAA rows.
    // No DNS settings, cache contents or route table are modified here.
    internal sealed class DnsCacheRecord
    {
        internal string Entry, Name;
        internal IPAddress Address;
        internal uint TtlSeconds;
        private string key;
        internal string Key { get { return key??(key=Entry + "|" + Name + "|" + Address); } }
    }
    internal sealed class DnsCacheReader
    {
        private const string Query = "SELECT Entry,Name,Type,Data,Status FROM MSFT_DNSClientCache";
        private const string Namespace = @"root\StandardCimv2";
        private bool verified, fallback, directVerified, directRejected;
        private bool incrementalRejected;
        private readonly IncrementalDnsSnapshot incremental=new IncrementalDnsSnapshot();
        internal bool CanIncrement {get{return !incrementalRejected&&!directRejected;}}
        internal string IncrementalStatistics {get{return incremental.Statistics;}}
        internal void ResetIncremental(){incremental.Reset();}
        internal void RejectIncremental(Action<string> log,string reason)
        {
            if(!incrementalRejected)log("DNS INCREMENTAL fallback: "+reason+" | "+incremental.Statistics);
            incrementalRejected=true;incremental.Reset();
        }
        internal List<DnsCacheRecord> ReadIncremental(DateTime now,DnsEtwSignal observer,Action<string> log)
        {
            if(!CanIncrement||observer==null||!observer.AddressNamesReady)
                throw new InvalidOperationException("ETW 3020 unavailable");
            // Reuse the RC10 WMI parity gate and five-minute audit. A fresh audit invalidates the incremental state.
            if(!directVerified||DateTime.UtcNow>=directAudit)
            {
                incremental.Reset();
                var reference=Read(log,true);
                if(!directVerified)return reference;
                if(incremental.Ready)
                {
                    if(!observer.AddressNamesReady)throw new InvalidOperationException("ETW 3020 lost during verification");
                    // Preserve queued events: the next incremental update drains them.
                    return reference;
                }
            }
            var result=incremental.Update(now,observer.DrainNames(),DnsApiCacheReader.ReadIndex,DnsApiCacheReader.ReadNames,DnsApiCacheReader.ReadIndexed,log);
            if(!observer.AddressNamesReady)throw new InvalidOperationException("ETW 3020 lost during update");
            if(result.Count==0)throw new InvalidOperationException("Incremental snapshot empty; full reader required");
            return result;
        }
        private DateTime directAudit=DateTime.MinValue;
        private int parityRetries;
        private DateTime nextParityCheck=DateTime.MinValue;
        internal string Mode { get { return directVerified ? (incremental.Ready&&!incrementalRejected?"dnsapi incremental":"dnsapi direct") : fallback ? "managed" : verified ? "native WMI" : "not verified"; } }
        private static DnsCacheRecord Make(object type, object status, object data, object entry, object name)
        {
            IPAddress address;
            int recordType = Convert.ToInt32(type, CultureInfo.InvariantCulture);
            if ((recordType != 1 && recordType != 28) || Convert.ToUInt32(status, CultureInfo.InvariantCulture) != 0 || !IPAddress.TryParse(Convert.ToString(data, CultureInfo.InvariantCulture), out address) || !Discovery.PublicAddress(address)) return null;
            return new DnsCacheRecord { Address=address, Entry=Convert.ToString(entry, CultureInfo.InvariantCulture).TrimEnd('.'), Name=Convert.ToString(name, CultureInfo.InvariantCulture).TrimEnd('.') };
        }
        internal static List<DnsCacheRecord> ReadManaged(bool legacy)
        {
            var result = new List<DnsCacheRecord>();
            var options = new EnumerationOptions { ReturnImmediately=true, Timeout=TimeSpan.FromSeconds(4) };
            if (!legacy) { options.Rewindable=false; options.BlockSize=64; }
            using (var search = new ManagementObjectSearcher(new ManagementScope(Namespace), new ObjectQuery(Query), options))
            using (var records = search.Get())
                foreach (ManagementObject record in records)
                using (record)
                {
                    var type=record["Type"]; int kind=Convert.ToInt32(type);
                    if (kind!=1 && kind!=28) continue;
                    var status=record["Status"]; if (Convert.ToUInt32(status)!=0) continue;
                    var data=record["Data"]; IPAddress address;
                    if (!IPAddress.TryParse(Convert.ToString(data),out address)||!Discovery.PublicAddress(address)) continue;
                    var row=Make(type,status,data,record["Entry"],record["Name"]); if(row!=null)result.Add(row);
                }
            return result;
        }
        // Validate against the intersection and union of two bracketing managed snapshots.
        // A live cache is not atomic; ambiguous differences trigger the conservative fallback.
        internal static bool Equivalent(List<DnsCacheRecord> before,List<DnsCacheRecord> candidate,List<DnsCacheRecord> after,out string detail)
        {
            var first=new HashSet<string>(before.Select(row=>row.Key),StringComparer.OrdinalIgnoreCase);
            var last=new HashSet<string>(after.Select(row=>row.Key),StringComparer.OrdinalIgnoreCase);
            var current=new HashSet<string>(candidate.Select(row=>row.Key),StringComparer.OrdinalIgnoreCase);
            var stable=new HashSet<string>(first,StringComparer.OrdinalIgnoreCase); stable.IntersectWith(last);
            var possible=new HashSet<string>(first,StringComparer.OrdinalIgnoreCase); possible.UnionWith(last);
            int missing=stable.Count(key=>!current.Contains(key)), extra=current.Count(key=>!possible.Contains(key));
            detail="before="+first.Count+" native="+current.Count+" after="+last.Count+" stable="+stable.Count+" missing="+missing+" extra="+extra;
            return missing==0 && extra==0 && (stable.Count>0 || possible.Count==0);
        }
        // Only adopt a nonempty, equivalent snapshot. Wall time is diagnostic;
        // the complete CPU benchmark measures actual process and system costs.
        // Revalidate occasionally to catch ABI/coverage differences as the cache changes.
        internal List<DnsCacheRecord> Read(Action<string> log,bool bootstrap=false)
        {
            if(!directRejected)
            {
                try
                {
                    if(directVerified&&DateTime.UtcNow<directAudit)
                    {
                        var snapshot=DnsApiCacheReader.Read();
                        if(snapshot.Count==0)throw new InvalidOperationException("Previously verified DNSAPI returned no public address rows; recheck with WMI.");
                        return snapshot;
                    }
                    if(!directVerified)
                    {
                        // Mode selection already brackets a full DNSAPI snapshot with two
                        // independent WMI reads. Repeating the same gate here was redundant.
                        // Preflight still collects detailed diagnostics and five comparisons.
                        List<DnsCacheRecord> reference,candidateRows;Dictionary<string,DnsIndexEntry> candidateIndex;
                        var started=DateTime.UtcNow;
                        if(!DnsApiCacheReader.SelectMode(log,out reference,false,bootstrap,out candidateIndex,out candidateRows))throw new InvalidOperationException("No complete DNSAPI mode; WMI remains active.");
                        if(bootstrap)log("DNS verified bootstrap "+(incremental.TryInitializeVerified(started,candidateIndex,candidateRows,reference)?"reused":"full repeat required"));
                        directVerified=true;directAudit=DateTime.UtcNow.AddMinutes(5);
                        log("DNS READER dnsapi direct verified; mode="+DnsApiCacheReader.SelectedMode+"; WMI audit in 5 minutes (selection parity reused)");
                        return reference;
                    }
                    var startedAudit=DateTime.UtcNow;
                    var watch=Stopwatch.StartNew();
                    var before=ReadNative(); double beforeMs=watch.Elapsed.TotalMilliseconds;
                    var auditIndex=bootstrap?new Dictionary<string,DnsIndexEntry>(StringComparer.OrdinalIgnoreCase):null;
                    watch.Restart(); var candidate=bootstrap?DnsApiCacheReader.ReadIndexed(auditIndex):DnsApiCacheReader.Read(); double candidateMs=watch.Elapsed.TotalMilliseconds;
                    watch.Restart(); var after=ReadNative(); double afterMs=watch.Elapsed.TotalMilliseconds;
                    string detail;
                    bool equivalent=Equivalent(before,candidate,after,out detail)&&before.Count>0&&after.Count>0&&candidate.Count>0;
                    bool faster=candidateMs<(beforeMs+afterMs)/2;
                    log("DNSAPI parity="+equivalent+" faster="+faster+" direct_ms="+candidateMs.ToString("F2",CultureInfo.InvariantCulture)+" wmi_ms="+((beforeMs+afterMs)/2).ToString("F2",CultureInfo.InvariantCulture)+" | "+detail);
                    if(equivalent)
                    {
                        directVerified=true; directAudit=DateTime.UtcNow.AddMinutes(5);
                        log("DNS READER dnsapi direct verified; mode="+DnsApiCacheReader.SelectedMode+"; WMI audit in 5 minutes");
                        if(bootstrap)log("DNS verified bootstrap "+(incremental.TryInitializeVerified(startedAudit,auditIndex,candidate,after)?"reused":"full repeat required"));
                        // Return the newest reference snapshot at the verification boundary.
                        return after;
                    }
                    directVerified=false;directRejected=true;
                    log("DNS READER dnsapi rejected; reverting to RC5 native WMI validation");
                }
                catch(Exception error)
                {
                    directVerified=false;directRejected=true;
                    log("DNS READER dnsapi unavailable; WMI fallback: "+error.GetBaseException().Message);
                }
            }
            return ReadWmi(log);
        }
        private List<DnsCacheRecord> ReadWmi(Action<string> log)
        {
            if (fallback || (!verified && DateTime.UtcNow<nextParityCheck)) return ReadManaged(false);
            try
            {
                if (!verified)
                {
                    var before=ReadManaged(true); var candidate=ReadNative(); var after=ReadManaged(true);
                    string detail;
                    if (!Equivalent(before,candidate,after,out detail))
                    {
                        parityRetries++;
                        fallback=parityRetries>=3;
                        nextParityCheck=DateTime.UtcNow.AddSeconds(30);
                        log("DNS READER fallback: snapshot parity not confirmed | "+detail+" | attempt="+parityRetries+" | retry="+(!fallback)); return after;
                    }
                    verified=true; log("DNS READER native WMI verified | "+detail); return after;
                }
                return ReadNative();
            }
            catch (Exception error)
            {
                fallback=true; log("DNS READER fallback: "+error.GetBaseException().Message); return ReadManaged(false);
            }
        }

        // Windows SDK COM ABI (wbemcli.h): IWbemLocator::ConnectServer slot 3,
        // IWbemServices::ExecQuery slot 20, IEnumWbemClassObject::Next slot 4,
        // IWbemClassObject::Get slot 4. All include the three IUnknown slots.
        // Raw COM avoids per-property System.Management wrappers. Every returned
        // interface pointer, BSTR/VARIANT and successful COM init is released.
        [DllImport("ole32.dll")] private static extern int CoInitializeEx(IntPtr reserved,uint mode);
        [DllImport("ole32.dll")] private static extern void CoUninitialize();
        [DllImport("ole32.dll")] private static extern int CoCreateInstance(ref Guid clsid,IntPtr outer,uint context,ref Guid iid,out IntPtr result);
        [DllImport("ole32.dll")] private static extern int CoSetProxyBlanket(IntPtr proxy,uint authn,uint authz,IntPtr principal,uint level,uint impersonation,IntPtr identity,uint capabilities);
        [DllImport("oleaut32.dll")] private static extern int VariantClear(IntPtr variant);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        private delegate int Connect(IntPtr self,[MarshalAs(UnmanagedType.BStr)] string resource,IntPtr user,IntPtr password,IntPtr locale,int flags,IntPtr authority,IntPtr context,out IntPtr services);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        private delegate int Exec(IntPtr self,[MarshalAs(UnmanagedType.BStr)] string language,[MarshalAs(UnmanagedType.BStr)] string query,int flags,IntPtr context,out IntPtr enumerator);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        private delegate int Next(IntPtr self,int timeout,uint count,IntPtr objects,out uint returned);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        private delegate int Get(IntPtr self,[MarshalAs(UnmanagedType.LPWStr)] string property,int flags,IntPtr variant,IntPtr type,IntPtr flavor);
        private static T Method<T>(IntPtr self,int slot) where T:class
        {
            if(self==IntPtr.Zero) throw new InvalidOperationException("WMI returned a null COM interface.");
            IntPtr table=Marshal.ReadIntPtr(self);
            return (T)(object)Marshal.GetDelegateForFunctionPointer(Marshal.ReadIntPtr(table,slot*IntPtr.Size),typeof(T));
        }
        private static void Check(int hr,string action)
        { if(hr<0) throw new COMException(action+" HRESULT=0x"+unchecked((uint)hr).ToString("X8"),hr); }
        private static object Property(IntPtr item,Get get,IntPtr variant,string name)
        {
            // VARIANT is 16 bytes on x86, 24 on x64; zeroing makes it VT_EMPTY.
            for(int offset=0;offset<(IntPtr.Size==8?24:16);offset+=8) Marshal.WriteInt64(variant,offset,0);
            try { Check(get(item,name,0,variant,IntPtr.Zero,IntPtr.Zero),"IWbemClassObject.Get("+name+")"); return Marshal.GetObjectForNativeVariant(variant); }
            finally { VariantClear(variant); }
        }
        internal static List<DnsCacheRecord> ReadNative()
        {
            int init=CoInitializeEx(IntPtr.Zero,0); // MTA; STA is allowed if already initialized.
            if(init!=unchecked((int)0x80010106))Check(init,"CoInitializeEx");
            bool uninit=init>=0;
            IntPtr locator=IntPtr.Zero,services=IntPtr.Zero,enumerator=IntPtr.Zero,buffer=IntPtr.Zero,variant=IntPtr.Zero;
            const int batch=64;
            var result=new List<DnsCacheRecord>();
            try
            {
                var clsid=new Guid("4590F811-1D3A-11D0-891F-00AA004B2E24");
                var iid=new Guid("DC12A687-737F-11CF-884D-00AA004B2E24");
                Check(CoCreateInstance(ref clsid,IntPtr.Zero,1,ref iid,out locator),"CoCreateInstance(WbemLocator)");
                Check(Method<Connect>(locator,3)(locator,Namespace,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,0x80,IntPtr.Zero,IntPtr.Zero,out services),"IWbemLocator.ConnectServer");
                Check(CoSetProxyBlanket(services,10,0,IntPtr.Zero,3,3,IntPtr.Zero,0),"CoSetProxyBlanket");
                Check(Method<Exec>(services,20)(services,"WQL",Query,0x30,IntPtr.Zero,out enumerator),"IWbemServices.ExecQuery");
                var next=Method<Next>(enumerator,4);
                buffer=Marshal.AllocHGlobal(batch*IntPtr.Size); variant=Marshal.AllocHGlobal(IntPtr.Size==8?24:16);
                var getMethods=new Dictionary<IntPtr,Get>();
                var deadline=Stopwatch.StartNew();
                for(;;)
                {
                    for(int i=0;i<batch;i++)Marshal.WriteIntPtr(buffer,i*IntPtr.Size,IntPtr.Zero);
                    uint returned=0;
                    int remaining=4000-(int)deadline.ElapsedMilliseconds;
                    if(remaining<=0)throw new TimeoutException("Native DNS cache enumeration timed out.");
                    int status=next(enumerator,remaining,batch,buffer,out returned);
                    try
                    {
                        Check(status,"IEnumWbemClassObject.Next");
                        if(returned>batch)throw new InvalidOperationException("WMI returned invalid row count.");
                        for(int i=0;i<(int)returned;i++)
                        {
                            IntPtr item=Marshal.ReadIntPtr(buffer,i*IntPtr.Size);
                            if(item==IntPtr.Zero)throw new InvalidOperationException("WMI returned null row.");
                            IntPtr vtable=Marshal.ReadIntPtr(item); Get get;
                            if(!getMethods.TryGetValue(vtable,out get))getMethods.Add(vtable,get=Method<Get>(item,4));
                            var type=Property(item,get,variant,"Type"); int kind=Convert.ToInt32(type,CultureInfo.InvariantCulture);
                            if(kind!=1&&kind!=28)continue;
                            var state=Property(item,get,variant,"Status"); if(Convert.ToUInt32(state,CultureInfo.InvariantCulture)!=0)continue;
                            var data=Property(item,get,variant,"Data"); IPAddress address;
                            if(!IPAddress.TryParse(Convert.ToString(data,CultureInfo.InvariantCulture),out address)||!Discovery.PublicAddress(address))continue;
                            var row=Make(type,state,data,Property(item,get,variant,"Entry"),Property(item,get,variant,"Name"));
                            if(row!=null)result.Add(row);
                        }
                    }
                    finally { for(int i=0;i<batch;i++){IntPtr item=Marshal.ReadIntPtr(buffer,i*IntPtr.Size);if(item!=IntPtr.Zero)Marshal.Release(item);} }
                    if(status==1)break; // WBEM_S_FALSE: end of enumeration, possibly partial last batch.
                    if(status!=0&&status!=0x40004)throw new COMException("Unexpected WMI enumeration status: "+status,status);
                    if(returned==0&&status==0)throw new InvalidOperationException("WMI enumeration made no progress.");
                }
                return result;
            }
            finally
            {
                if(variant!=IntPtr.Zero)Marshal.FreeHGlobal(variant);
                if(buffer!=IntPtr.Zero)Marshal.FreeHGlobal(buffer);
                if(enumerator!=IntPtr.Zero)Marshal.Release(enumerator);
                if(services!=IntPtr.Zero)Marshal.Release(services);
                if(locator!=IntPtr.Zero)Marshal.Release(locator);
                if(uninit)CoUninitialize();
            }
        }
    }
}
