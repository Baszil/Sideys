using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Threading.Tasks;
using System.Threading;
using RouteMyHide.Core;

namespace RouteMyHide.Windows
{
    internal sealed class AddressObservation
    {
        public IPAddress Address;
        public HashSet<string> Hosts=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        public HashSet<string> OtherHosts=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    }
    // Route verification and DNS cache scans have separate cadences. Only a quiet
    // cache can skip a scan; never refresh retention timestamps from a stale snapshot.
    internal sealed class DnsScanCadence
    {
        private HashSet<string> previous;
        private DateTime lastRead=DateTime.MinValue;
        private int unchanged;
        internal bool ShouldRead(DateTime now,bool force,bool eventHealthy=false,bool eventPending=false)
        {
            if(force||previous==null||now<lastRead||eventPending)return true;
            // Only a live ETW stream may replace the active periodic scans. An
            // unverified, interrupted or lossy stream falls straight back to RC5.
            if(eventHealthy)return now-lastRead>=TimeSpan.FromSeconds(4);
            return unchanged<2||now-lastRead>=TimeSpan.FromSeconds(4);
        }
        internal void Completed(DateTime now,IEnumerable<DnsCacheRecord> rows)
        {
            var keys=new HashSet<string>(rows.Select(row=>row.Key),StringComparer.OrdinalIgnoreCase);
            unchanged=previous!=null&&previous.SetEquals(keys)?Math.Min(2,unchanged+1):0;
            previous=keys;lastRead=now;
        }
        internal void Reset(){previous=null;unchanged=0;lastRead=DateTime.MinValue;}
    }
    // Only the initial parity gate delays our own network lookups. The batch
    // is released in the same cycle, including on a failed or rejected read.
    internal sealed class SeedLaunchBatch : IDisposable
    {
        private readonly Action<string> start;
        private readonly List<string> deferred;
        internal SeedLaunchBatch(bool defer,Action<string> startLookup)
        {start=startLookup;if(defer)deferred=new List<string>();}
        internal void Request(string host)
        {if(deferred==null)start(host);else deferred.Add(host);}
        public void Dispose()
        {if(deferred!=null){foreach(var host in deferred)start(host);deferred.Clear();}}
    }
    internal sealed class Discovery
    {
        internal static bool PublicAddress(IPAddress address)
        {
            if(IPAddress.IsLoopback(address)) return false;
            byte[] bytes=address.GetAddressBytes();
            if(address.AddressFamily==AddressFamily.InterNetwork)
                return !(bytes[0]==0||bytes[0]==10||bytes[0]==127||bytes[0]>=224||(bytes[0]==169&&bytes[1]==254)||(bytes[0]==172&&bytes[1]>=16&&bytes[1]<=31)||(bytes[0]==192&&bytes[1]==168)||(bytes[0]==100&&bytes[1]>=64&&bytes[1]<=127));
            return address.AddressFamily==AddressFamily.InterNetworkV6 && !address.IsIPv4MappedToIPv6 && !address.IsIPv6LinkLocal && !address.IsIPv6Multicast && (bytes[0]&0xe0)==0x20;
        }
        private static AddressObservation Entry(Dictionary<IPAddress,AddressObservation> result,IPAddress address)
        { AddressObservation observation; if(!result.TryGetValue(address,out observation)) result.Add(address,observation=new AddressObservation{Address=address}); return observation; }
        private sealed class SeedLookup
        {
            public Task<IPAddress[]> Pending;
            public DateTime NextAttempt;
        }
        private sealed class RecentAddress
        {
            public string Host;
            public IPAddress Address;
            public DateTime Until;
        }
        private readonly Dictionary<string,SeedLookup> seeds=new Dictionary<string,SeedLookup>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string,RecentAddress> recent=new Dictionary<string,RecentAddress>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string,RecentAddress> otherRecent=new Dictionary<string,RecentAddress>(StringComparer.OrdinalIgnoreCase);
        private DateTime nextCacheError=DateTime.MinValue;
        private readonly DnsCacheReader cacheReader=new DnsCacheReader();
        private readonly DnsScanCadence scanCadence=new DnsScanCadence();
        private string rulesSignature;
        private string matchSignature;
        private HashSet<string> cachedExact;
        private string[] cachedSuffixes;
        private readonly Dictionary<string,bool> matchCache=new Dictionary<string,bool>(StringComparer.OrdinalIgnoreCase);
        private DnsEtwSignal signal;
        private int acknowledgedGeneration;
        private bool startAttempted;
        private Action<string> eventLogger;
        private string eventState;
        private DateTime nextLossCheck=DateTime.MinValue, nextStatistics=DateTime.MinValue;
        internal bool EventPending
        {
            get {var observer=Volatile.Read(ref signal);return observer!=null&&observer.Generation!=Volatile.Read(ref acknowledgedGeneration);}
        }
        internal string EventMode {get {var observer=Volatile.Read(ref signal);return observer==null?"polling":observer.State;}}
        internal int EventCount {get {var observer=Volatile.Read(ref signal);return observer==null?0:observer.RawEvents;}}
        internal int EventChanges {get {var observer=Volatile.Read(ref signal);return observer==null?0:observer.Generation;}}
        internal int EventDuplicates {get {var observer=Volatile.Read(ref signal);return observer==null?0:observer.DuplicateEvents;}}
        internal int EventUnknown {get {var observer=Volatile.Read(ref signal);return observer==null?0:observer.UnknownEvents;}}
        internal string EventStatistics {get {var observer=Volatile.Read(ref signal);return (observer==null?"none":observer.Statistics())+" | "+cacheReader.IncrementalStatistics;}}
        internal void StopEvents()
        {
            var observer=Interlocked.Exchange(ref signal,null);
            if(observer!=null)try{observer.Dispose();}catch(Exception error){if(eventLogger!=null)eventLogger("DNS ETW cleanup error: "+error.GetBaseException().Message);}
            startAttempted=false;eventState=null;nextLossCheck=DateTime.MinValue;nextStatistics=DateTime.MinValue;Volatile.Write(ref acknowledgedGeneration,0);
        }
        private void EnsureEvents(Action<string> log)
        {
            if(startAttempted)return;
            startAttempted=true;eventLogger=log;
            DnsEtwSignal observer=null;
            try{observer=new DnsEtwSignal(log,3020);observer.Start();Volatile.Write(ref signal,observer);}
            catch(Exception error){if(observer!=null)try{observer.Dispose();}catch(Exception cleanup){log("DNS ETW cleanup: "+cleanup.Message);}cacheReader.RejectIncremental(log,error.GetBaseException().Message);log("DNS ETW unavailable; RC10 polling: "+error.GetBaseException().Message);}
        }
        internal int CacheReads {get;private set;}
        internal int CacheSkips {get;private set;}
        internal string CacheMode {get{return cacheReader.Mode;}}
        private static void Remember(Dictionary<string,RecentAddress> store,string host,IPAddress address,DateTime until)
        {
            if(String.IsNullOrWhiteSpace(host)) return;
            string key=host+"|"+address;
            RecentAddress previous;
            if(!store.TryGetValue(key,out previous)) store[key]=new RecentAddress{Host=host,Address=address,Until=until};
            else if(previous.Until<until) previous.Until=until;
        }
        private static void Prune(Dictionary<string,RecentAddress> store,DateTime now,Func<string,bool> keep)
        { foreach(var key in store.Where(item=>item.Value.Until<=now||!keep(item.Value.Host)).Select(item=>item.Key).ToArray()) store.Remove(key); }
        internal void Reset()
        {
            // Faulted lookup tasks are observed by continuations registered at creation.
            seeds.Clear(); recent.Clear(); otherRecent.Clear(); scanCadence.Reset(); cacheReader.ResetIncremental(); rulesSignature=null;matchSignature=null;matchCache.Clear();
        }
        internal void InvalidateScan(){scanCadence.Reset();cacheReader.ResetIncremental();}
        private void StartSeedLookup(string host,int seedInterval,Action<string> log)
        {
            var lookup=seeds[host];
            try
            {
                lookup.Pending=Dns.GetHostAddressesAsync(host);
                lookup.Pending.ContinueWith(task=>{var ignored=task.Exception;},TaskContinuationOptions.OnlyOnFaulted);
            }
            catch(Exception error){lookup.NextAttempt=DateTime.UtcNow.AddSeconds(seedInterval);log("DNS "+host+": "+error.Message);}
        }
        internal Dictionary<IPAddress,AddressObservation> Collect(RuleCatalog catalog,int seedInterval,Action<string> log,bool allowQuiet=true,bool useEvents=false)
        {
            var groups=catalog.Groups.Where(group=>group.Enabled).ToList();
            var result=new Dictionary<IPAddress,AddressObservation>();
            var domains=groups.SelectMany(group=>group.Domains).Distinct().ToList();
            string signature=String.Join("|",domains.OrderBy(domain=>domain,StringComparer.OrdinalIgnoreCase));
            if(matchSignature!=signature)
            {
                cachedSuffixes=domains.Select(domain=>"."+domain).ToArray();
                cachedExact=new HashSet<string>(domains,StringComparer.OrdinalIgnoreCase);
                matchSignature=signature;matchCache.Clear();
            }
            Func<string,bool> matches=host=>{
                if(String.IsNullOrEmpty(host))return false;
                bool match; if(matchCache.TryGetValue(host,out match))return match;
                string normalized=host.TrimEnd('.');
                match=cachedExact.Contains(normalized)||cachedSuffixes.Any(suffix=>normalized.EndsWith(suffix,StringComparison.OrdinalIgnoreCase));
                if(matchCache.Count>=8192)matchCache.Clear();matchCache[host]=match; return match;
            };
            if(groups.Count==0) { StopEvents(); Reset(); return result; }
            // The ordinary UI owns the real-time 3020 session. Isolated legacy route tests use the original reader.
            if(useEvents&&cacheReader.CanIncrement)EnsureEvents(log);
            else if(signal!=null)StopEvents();
            var now=DateTime.UtcNow;
            bool newSeedAddress=false;
            var seedNames=new HashSet<string>(groups.SelectMany(group=>group.Domains.Concat(group.Hosts)).Distinct().Take(256),StringComparer.OrdinalIgnoreCase);
            foreach(var key in seeds.Keys.Where(key=>!seedNames.Contains(key)).ToArray()) seeds.Remove(key);
            bool deferSeeds=useEvents&&cacheReader.InitialVerificationPending;
            using(var launchBatch=new SeedLaunchBatch(deferSeeds,host=>StartSeedLookup(host,seedInterval,log)))
            {
                if(deferSeeds)log("DNS INITIAL: own seed lookups follow initial parity read in the same cycle");
                foreach(var host in seedNames)
                {
                    SeedLookup lookup;
                    if(!seeds.TryGetValue(host,out lookup)) seeds.Add(host,lookup=new SeedLookup());
                    if(lookup.Pending!=null&&lookup.Pending.IsCompleted)
                    {
                        if(lookup.Pending.Status==TaskStatus.RanToCompletion)
                            foreach(var address in lookup.Pending.Result.Where(PublicAddress))
                            {
                                RecentAddress prior;
                                if(!recent.TryGetValue(host+"|"+address,out prior)||prior.Until<=now)newSeedAddress=true;
                                Remember(recent,host,address,now.AddSeconds(Math.Max(60,seedInterval*2)));
                            }
                        lookup.Pending=null; lookup.NextAttempt=now.AddSeconds(seedInterval);
                    }
                    if(lookup.Pending==null&&now>=lookup.NextAttempt)
                    {
                        launchBatch.Request(host);
                    }
                }
                // Read only; DNS configuration and cache remain unchanged.
                try
                {
                    var observer=signal;
                    if(observer!=null&&now>=nextLossCheck){observer.CheckLoss();nextLossCheck=now.AddSeconds(4);}
                    if(observer!=null&&now>=nextStatistics){log("DNS ETW STATS "+observer.Statistics());nextStatistics=now.AddSeconds(15);}
                    string state=EventMode;
                    bool modeChanged=eventState!=state;
                    if(modeChanged){log("DNS MODE "+state);eventState=state;}
                    int generation=observer==null?0:observer.Generation;
                    bool pending=observer!=null&&generation!=Volatile.Read(ref acknowledgedGeneration);
                    bool force=!allowQuiet||rulesSignature!=signature||modeChanged||newSeedAddress;
                    bool incrementalActive=useEvents&&cacheReader.CanIncrement&&observer!=null&&observer.AddressNamesReady;
                    if(useEvents&&observer!=null&&!observer.AddressNamesReady){cacheReader.RejectIncremental(log,"ETW stream lost or unavailable");StopEvents();scanCadence.Reset();force=true;}
                    if(incrementalActive||scanCadence.ShouldRead(now,force,false,pending))
                    {
                    List<DnsCacheRecord> records;
                    if(incrementalActive)
                    {
                        try{records=cacheReader.ReadIncremental(now,observer,log);}
                        catch(Exception failure)
                        {
                            cacheReader.RejectIncremental(log,failure.GetBaseException().Message);StopEvents();scanCadence.Reset();
                            records=cacheReader.Read(log);
                        }
                    }
                    else records=cacheReader.Read(log);
                    CacheReads++;
                    if(cacheReader.Mode!="dnsapi incremental")scanCadence.Completed(now,records);
                    rulesSignature=signature;
                    foreach(var record in records)
                    {
                        IPAddress address=record.Address;
                        string entry=record.Entry, name=record.Name;
                        // Preserve recently observed endpoints briefly when the cache expires,
                        // so browser connection reuse does not immediately lose its route.
                        if(matches(entry)) Remember(recent,entry,address,now.AddSeconds(60));
                        else if(!String.IsNullOrWhiteSpace(entry)) { Remember(otherRecent,entry,address,now.AddSeconds(60)); if(matches(name)) Remember(recent,name,address,now.AddSeconds(60)); }
                        else if(matches(name)) Remember(recent,name,address,now.AddSeconds(60));
                    }
                    // A notification arriving while WMI is reading remains pending.
                    Volatile.Write(ref acknowledgedGeneration,generation);
                    }
                    else CacheSkips++;
                }
                catch(Exception error) { scanCadence.Reset(); if(now>=nextCacheError) { log("DNS-кеш недоступен: "+error.GetBaseException().Message); nextCacheError=now.AddSeconds(30); } }
            } // release initial seed requests after the cache read, also on fallback
            Prune(recent,now,matches);
            Prune(otherRecent,now,host=>!matches(host));
            foreach(var item in recent.Values) Entry(result,item.Address).Hosts.Add(item.Host);
            foreach(var item in otherRecent.Values) { AddressObservation observation; if(result.TryGetValue(item.Address,out observation)) observation.OtherHosts.Add(item.Host); }
            foreach(var group in groups) foreach(var value in group.Addresses)
            {
                var address=IPAddress.Parse(value);
                if(PublicAddress(address)) Entry(result,address).Hosts.Add("IP: "+group.Name); else log("Пропущен непубличный IP: "+value);
            }
            return result.Where(item=>item.Value.Hosts.Count>0).ToDictionary(item=>item.Key,item=>item.Value);
        }
    }
}
