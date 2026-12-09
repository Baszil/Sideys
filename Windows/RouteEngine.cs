using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using RouteMyHide.Core;

namespace RouteMyHide.Windows
{
    [DataContract] internal sealed class OwnedRoute
    {
        [DataMember] public string Address {get;private set;}
        [DataMember] public string Gateway {get;private set;}
        [DataMember] public ulong Luid {get;private set;}
        [DataMember] public uint Metric {get;private set;}
        [DataMember] public uint Protocol {get;private set;}
        internal OwnedRoute(string address,string gateway,ulong luid,uint metric,uint protocol)
        {Address=address;Gateway=gateway;Luid=luid;Metric=metric;Protocol=protocol;}
        private IPAddress parsedAddress,parsedGateway;
        internal IPAddress ParsedAddress {get{return parsedAddress??(parsedAddress=IPAddress.Parse(Address));}}
        internal IPAddress ParsedGateway {get{return parsedGateway??(parsedGateway=IPAddress.Parse(Gateway));}}
        internal bool Key(NativeRoutes.RouteRow route)
        {
            return route.InterfaceLuid==Luid&&NativeRoutes.HostRoute(route,ParsedAddress)&&route.NextHop.Address().GetAddressBytes().SequenceEqual(ParsedGateway.GetAddressBytes());
        }
        internal bool Owns(NativeRoutes.RouteRow route) { return Key(route)&&route.Metric==Metric&&route.Protocol==Protocol; }
    }
    internal sealed class RouteDisplay
    {
        public string Address {get;set;}
        public string Hosts {get;set;}
        public string State {get;set;}
        public string Interface {get;set;}
        public string Source {get;set;}
        public string[] SharedHosts {get;set;}
        public string[] MatchedHosts {get;set;}
        public bool DirectSelected {get;set;}
    }
    // A snapshot index, not a cache across cycles. Only exact host routes are indexed.
    internal sealed class HostRouteIndex
    {
        private readonly Dictionary<IPAddress,List<NativeRoutes.RouteRow>> rows=new Dictionary<IPAddress,List<NativeRoutes.RouteRow>>();
        internal HostRouteIndex(IEnumerable<NativeRoutes.RouteRow> table) { foreach(var row in table) Add(row); }
        internal void Add(NativeRoutes.RouteRow row)
        {
            ushort family=row.Destination.Address.Family;
            if(!((family==2&&row.Destination.Length==32)||(family==23&&row.Destination.Length==128))) return;
            var address=row.Destination.Address.Address(); List<NativeRoutes.RouteRow> list;
            if(!rows.TryGetValue(address,out list)) rows.Add(address,list=new List<NativeRoutes.RouteRow>());
            list.Add(row);
        }
        // The only table mutation before this call is removal. Rebuild whenever
        // the list shrank; forgetting ownership without deleting a row is not a mutation.
        internal HostRouteIndex AfterRemovals(List<NativeRoutes.RouteRow> table,int previousCount)
        {return table.Count==previousCount?this:new HostRouteIndex(table);}
        internal bool HasHost(IPAddress address) { return rows.ContainsKey(address); }
        internal bool HasOwned(IPAddress address,OwnedRoute record)
        { List<NativeRoutes.RouteRow> list; return rows.TryGetValue(address,out list)&&list.Any(record.Owns); }
    }
    internal sealed class RouteEngine
    {
        private readonly string ledgerPath;
        private readonly OwnedRouteJournal journal;
        private readonly List<OwnedRoute> pendingRemovals=new List<OwnedRoute>();
        private readonly List<OwnedRoute> unexecutedIntents=new List<OwnedRoute>();
        internal bool JournalFaulted {get{return journal.Faulted;}}
        private readonly Action<string> log;
        private List<OwnedRoute> owned;
        private readonly Discovery discovery=new Discovery();
        private readonly HashSet<string> reportedHosts=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private DateTime nextSummary=DateTime.MinValue;
        private double cumulativeDnsCpu,cumulativeRouteCpu,cumulativeTopologyCpu,cumulativeAdapterCpu,cumulativeCycleCpu;
        private int measuredCycles;
        private string lastAdapterSignature, lastDefaultSignature;
        internal string EffectiveAdapter {get;private set;}
        internal string EffectiveAdapterId {get;private set;}
        internal bool WaitingForAdapter {get;private set;}
        internal List<RouteDisplay> RefreshNetwork(RuleCatalog catalog,string primaryId,string fallbackId,bool allowShared,int seedInterval,bool resumed,bool allowQuiet=true,bool useEvents=false)
        {
            long startCpu=ThreadCpuClock.ReadTicks();
            var phaseWatch=System.Diagnostics.Stopwatch.StartNew();
            long phaseCpu=ThreadCpuClock.ReadTicks();
            string defaultSignature=NetworkRecovery.RouteSignature(NativeRoutes.Table());
            LastTopologyMilliseconds=phaseWatch.ElapsedMilliseconds;
            LastTopologyCpuMilliseconds=ThreadCpuClock.ElapsedMilliseconds(phaseCpu);
            phaseWatch.Restart(); phaseCpu=ThreadCpuClock.ReadTicks();
            bool cacheHit;
            var choices=AdapterChoice.FindCached(resumed||defaultSignature!=lastDefaultSignature,out cacheHit);
            var adapter=NetworkRecovery.Select(choices,primaryId,fallbackId);
            string adapterSignature=NetworkRecovery.AdapterSignature(adapter);
            LastAdapterCacheHit=cacheHit;
            LastAdapterMilliseconds=phaseWatch.ElapsedMilliseconds;
            LastAdapterCpuMilliseconds=ThreadCpuClock.ElapsedMilliseconds(phaseCpu);
            if(adapterSignature!=lastAdapterSignature||defaultSignature!=lastDefaultSignature||resumed)
            {
                log("NETWORK topology changed | adapter="+(adapter==null?"unavailable":adapter.Display)+" | default routes changed="+(defaultSignature!=lastDefaultSignature)+" | resume="+resumed);
                if(adapterSignature!=lastAdapterSignature||resumed) discovery.Reset();
                else discovery.InvalidateScan();
                lastAdapterSignature=adapterSignature; lastDefaultSignature=defaultSignature;
            }
            EffectiveAdapter=adapter==null?null:adapter.Display;
            EffectiveAdapterId=adapter==null?null:adapter.Id;
            WaitingForAdapter=adapter==null;
            if(adapter==null)
            {
                Stop(); LastDiscoveryMilliseconds=LastRouteMilliseconds=0; LastDiscoveryCpuMilliseconds=LastRouteCpuMilliseconds=-1; LastCycleCpuMilliseconds=ThreadCpuClock.ElapsedMilliseconds(startCpu);
                return new List<RouteDisplay>();
            }
            var result=Refresh(catalog,adapter,allowShared,seedInterval,allowQuiet,useEvents);
            LastCycleCpuMilliseconds=ThreadCpuClock.ElapsedMilliseconds(startCpu);
            measuredCycles++;cumulativeDnsCpu+=Math.Max(0,LastDiscoveryCpuMilliseconds);cumulativeRouteCpu+=Math.Max(0,LastRouteCpuMilliseconds);
            cumulativeTopologyCpu+=Math.Max(0,LastTopologyCpuMilliseconds);cumulativeAdapterCpu+=Math.Max(0,LastAdapterCpuMilliseconds);cumulativeCycleCpu+=Math.Max(0,LastCycleCpuMilliseconds);
            if(measuredCycles==1||measuredCycles%10==0)log("CPU PHASE TOTALS | cycles="+measuredCycles+" DNS="+cumulativeDnsCpu.ToString("F2",System.Globalization.CultureInfo.InvariantCulture)+" route="+cumulativeRouteCpu.ToString("F2",System.Globalization.CultureInfo.InvariantCulture)+" topology="+cumulativeTopologyCpu.ToString("F2",System.Globalization.CultureInfo.InvariantCulture)+" adapter="+cumulativeAdapterCpu.ToString("F2",System.Globalization.CultureInfo.InvariantCulture)+" cycle="+cumulativeCycleCpu.ToString("F2",System.Globalization.CultureInfo.InvariantCulture)+" ms");
            return result;
        }
        internal bool DnsEventPending {get{return discovery.EventPending;}}
        internal string DnsEventMode {get{return discovery.EventMode;}}
        internal int DnsEventCount {get{return discovery.EventCount;}}
        internal int DnsEventChanges {get{return discovery.EventChanges;}}
        internal int DnsEventDuplicates {get{return discovery.EventDuplicates;}}
        internal int DnsEventUnknown {get{return discovery.EventUnknown;}}
        internal string DnsEventStatistics {get{return discovery.EventStatistics;}}
        internal int DnsCacheReads {get{return discovery.CacheReads;}}
        internal int DnsCacheSkips {get{return discovery.CacheSkips;}}
        internal string DnsCacheMode {get{return discovery.CacheMode;}}
        public bool LastAdapterCacheHit {get;private set;}
        public long LastAdapterMilliseconds {get;private set;}
        public double LastAdapterCpuMilliseconds {get;private set;}
        public long LastTopologyMilliseconds {get;private set;}
        public double LastTopologyCpuMilliseconds {get;private set;}
        public long LastDiscoveryMilliseconds {get;private set;}
        public long LastRouteMilliseconds {get;private set;}
        public double LastDiscoveryCpuMilliseconds {get;private set;}
        public double LastRouteCpuMilliseconds {get;private set;}
        public double LastCycleCpuMilliseconds {get;private set;}
        private readonly Dictionary<string,string> reportedProblems=new Dictionary<string,string>();
        public RouteEngine(string folder,Action<string> logger)
        {
            ledgerPath=Path.Combine(folder,"owned-routes.json"); journal=new OwnedRouteJournal(ledgerPath); log=logger;
            owned=journal.Load();
        }
        private void Forget(OwnedRoute record) { owned.Remove(record);pendingRemovals.Add(record); }
        private void FlushRemovals()
        {
            if(pendingRemovals.Count==0)return;
            journal.Commit(new OwnedRoute[0],pendingRemovals);pendingRemovals.Clear();
        }
        private void RequireJournal()
        {
            if(journal.Faulted)throw new IOException("Route journal write failed; stop and recover before continuing.");
        }
        private bool Remove(OwnedRoute record,List<NativeRoutes.RouteRow> table)
        {
            var matching=table.Where(record.Key).ToList();
            if(matching.Count==0) { Forget(record); return true; }
            var route=matching.FirstOrDefault(record.Owns);
            if(route.InterfaceLuid==0) { log("KEEP чужой/изменённый маршрут "+record.Address); Forget(record); return true; }
            // Re-read immediately before deletion; never delete by destination alone.
            NativeRoutes.RouteRow fresh;
            if(!NativeRoutes.TryGetExact(route,record.Owns,out fresh)) { Forget(record); return true; }
            uint code=NativeRoutes.Remove(fresh);
            if(code!=0 && code!=1168 && code!=2) { log("ERROR DELETE "+record.Address+" Windows="+code); return false; }
            table.RemoveAll(record.Owns); Forget(record); log("DELETE "+record.Address+" via "+record.Gateway); return true;
        }
        public void Stop()
        {
            discovery.StopEvents(); discovery.Reset(); reportedHosts.Clear(); reportedProblems.Clear(); nextSummary=DateTime.MinValue;
            if(journal.Faulted)
            {
                // A failed flush may have published a complete frame. Reload disk first;
                // do not delete any route we KNOW was never created or already removed.
                var knownGone=new HashSet<string>(pendingRemovals.Concat(unexecutedIntents).Select(OwnedRouteJournal.RecordKey),StringComparer.Ordinal);
                owned=journal.Load();pendingRemovals.Clear();
                foreach(var record in owned.Where(item=>knownGone.Contains(OwnedRouteJournal.RecordKey(item))).ToArray())Forget(record);
                FlushRemovals();unexecutedIntents.Clear();
            }
            if(owned.Count!=0)
            {
                var table=NativeRoutes.Table();
                try{foreach(var record in owned.ToArray()) Remove(record,table);}
                finally{FlushRemovals();}
            }
            else FlushRemovals();
            if(owned.Count!=0) throw new IOException("Не удалось удалить "+owned.Count+" собственных маршрутов. Журнал сохранён; повтори восстановление.");
            journal.FinishEmpty();
        }
        private string Add(IPAddress address,IPAddress gateway,uint index,ulong luid,List<NativeRoutes.RouteRow> table)
        {
            var route=NativeRoutes.CreateRow(address,gateway,index,luid);
            var record=new OwnedRoute(address.ToString(),gateway.ToString(),luid,route.Metric,route.Protocol);
            // Intent is durable before modification. Existing routes are never adopted.
            if(NativeRoutes.ExactExists(route,record.Key)) return "Чужой маршрут";
            RequireJournal();
            try{journal.Commit(new[]{record},new OwnedRoute[0]);}
            catch{if(journal.Faulted)unexecutedIntents.Add(record);throw;}
            owned.Add(record);
            uint code=NativeRoutes.Add(route);
            if(code!=0) { Forget(record);FlushRemovals(); log("ERROR ADD "+address+" Windows="+code); return "Ошибка добавления: "+code; }
            table.Add(route); log("ADD "+address+" via "+gateway+" if="+index); return "Создан Sideys";
        }
        public List<RouteDisplay> Refresh(RuleCatalog catalog,string adapterId,bool allowShared,int seedInterval)
        {
            var adapter=AdapterChoice.Find().FirstOrDefault(choice=>choice.Id==adapterId);
            if(adapter==null) { Stop(); throw new InvalidOperationException("Выбранный адаптер недоступен. Собственные маршруты удалены; ожидание подключения."); }
            return Refresh(catalog,adapter,allowShared,seedInterval);
        }
        private List<RouteDisplay> Refresh(RuleCatalog catalog,AdapterChoice adapter,bool allowShared,int seedInterval,bool allowQuiet=true,bool useEvents=false)
        {
            RequireJournal();
            var watch=System.Diagnostics.Stopwatch.StartNew();
            long cpuStart=ThreadCpuClock.ReadTicks();
            var observations=discovery.Collect(catalog,seedInterval,log,allowQuiet,useEvents);
            LastDiscoveryMilliseconds=watch.ElapsedMilliseconds;
            LastDiscoveryCpuMilliseconds=ThreadCpuClock.ElapsedMilliseconds(cpuStart);
            long routeCpuStart=ThreadCpuClock.ReadTicks();
            var observedHosts=new HashSet<string>(observations.Values.SelectMany(observation=>observation.Hosts),StringComparer.OrdinalIgnoreCase);
            foreach(var host in observedHosts.Where(host=>!reportedHosts.Contains(host)).OrderBy(host=>host)) log("DNS FOUND "+host);
            reportedHosts.Clear(); reportedHosts.UnionWith(observedHosts);
            var table=NativeRoutes.Table();
            int initialTableCount=table.Count;
            var initialIndex=new HostRouteIndex(table);
            var wanted=new Dictionary<string,ulong>();
            var adapterLuids=new Dictionary<uint,ulong>();
            foreach(var observation in observations.Values)
            {
                var gateway=adapter.Gateway(observation.Address); uint index=adapter.Index(observation.Address);
                if(gateway!=null&&index!=0&&(allowShared||observation.OtherHosts.Count==0))
                {
                    ulong luid; if(!adapterLuids.TryGetValue(index,out luid)) adapterLuids.Add(index,luid=NativeRoutes.Luid(index));
                    wanted[observation.Address.ToString()]=luid;
                }
            }
            try
            {
                foreach(var record in owned.ToArray())
                {
                    ulong desiredLuid; var gateway=adapter.Gateway(record.ParsedAddress);
                    if(!wanted.TryGetValue(record.Address,out desiredLuid)||desiredLuid!=record.Luid||gateway==null||gateway.ToString()!=record.Gateway) { if(!Remove(record,table)) throw new IOException("Не удалось убрать прежний маршрут: "+record.Address); }
                    else if(!initialIndex.HasOwned(record.ParsedAddress,record)) { log("Маршрут исчез или изменён: "+record.Address); Forget(record); }
                }
            }
            finally{FlushRemovals();}
            var hostIndex=initialIndex.AfterRemovals(table,initialTableCount);
            var ownedByAddress=owned.ToLookup(record=>record.Address,StringComparer.Ordinal);
            var results=new List<RouteDisplay>();
            // Compute each display key and sorted host list once, not once for
            // ordering and twice again for the display. Preserve the same comparer.
            foreach(var item in observations.Values.Select(value=>new{Observation=value,Address=value.Address.ToString(),Hosts=value.Hosts.OrderBy(host=>host).ToArray()}).OrderBy(value=>value.Hosts[0]).ThenBy(value=>value.Address))
            {
                var observation=item.Observation;
                var address=observation.Address; uint index=adapter.Index(address); var gateway=adapter.Gateway(address);
                var display=new RouteDisplay { Address=item.Address,Hosts=String.Join(", ",item.Hosts),State="", SharedHosts=observation.OtherHosts.OrderBy(host=>host).ToArray(), MatchedHosts=item.Hosts };
                results.Add(display);
                try
                {
                    NativeRoutes.RouteRow best; string source;
                    bool hasBest=NativeRoutes.Best(address,out best,out source);
                    if(gateway==null||index==0) display.State="Нет прямого шлюза для семейства IP";
                    else if(observation.OtherHosts.Count>0&&!allowShared) display.State="Общий IP, пропущен: "+String.Join(", ",observation.OtherHosts.OrderBy(host=>host));
                    else if(ownedByAddress[display.Address].Any(record=>hostIndex.HasOwned(address,record))) display.State="Собственный маршрут";
                    else if(hasBest&&best.InterfaceIndex==index) display.State="Уже напрямую (маршрут Windows)";
                    else if(hostIndex.HasHost(address)) display.State="Чужой точный маршрут, не изменён";
                    else if(owned.Count>=512) display.State="Лимит 512 собственных маршрутов";
                    else
                    {
                        int before=table.Count;
                        display.State=Add(address,gateway,index,adapterLuids[index],table);
                        if(table.Count>before) hostIndex.Add(table[table.Count-1]);
                        // A mutation attempt may change the result, including a concurrent route addition.
                        hasBest=NativeRoutes.Best(address,out best,out source);
                    }
                    display.Interface=hasBest?"if="+best.InterfaceIndex+" / "+best.NextHop.Address():"Нет маршрута";
                    display.Source=source;
                    display.DirectSelected=hasBest&&index!=0&&best.InterfaceIndex==index;
                    if(hasBest&&index!=0&&best.InterfaceIndex!=index&&(display.State=="Собственный маршрут"||display.State=="Создан Sideys")) display.State+="; НЕ ВЫБРАН Windows";
                }
                catch(Exception error) { display.State="Ошибка: "+error.GetBaseException().Message; log("ERROR "+address+": "+error.GetBaseException().Message); }
            }
            RequireJournal();
            var currentProblems=new Dictionary<string,string>();
            foreach(var display in results.Where(row=>row.State!="Собственный маршрут"&&row.State!="Создан Sideys"&&row.State!="Уже напрямую (маршрут Windows)"))
            {
                string detail=display.Hosts+" | "+display.State+" | "+display.Interface;
                string previous;
                currentProblems[display.Address]=detail;
                if(!reportedProblems.TryGetValue(display.Address,out previous)||previous!=detail) log("ROUTE CHECK "+display.Address+" | "+detail);
            }
            reportedProblems.Clear(); foreach(var item in currentProblems) reportedProblems.Add(item.Key,item.Value);
            LastRouteCpuMilliseconds=ThreadCpuClock.ElapsedMilliseconds(routeCpuStart);
            LastRouteMilliseconds=Math.Max(0,watch.ElapsedMilliseconds-LastDiscoveryMilliseconds);
            if(DateTime.UtcNow>=nextSummary) { log("REFRESH: "+results.Count+" адресов, "+owned.Count+" собственных маршрутов; "+watch.ElapsedMilliseconds+" ms; DNS CPU ms="+LastDiscoveryCpuMilliseconds.ToString("F2",System.Globalization.CultureInfo.InvariantCulture)+"; route CPU ms="+LastRouteCpuMilliseconds.ToString("F2",System.Globalization.CultureInfo.InvariantCulture)+"; journalFlushes="+journal.Flushes+"; adapterCache "+AdapterChoice.CacheStatistics+"; "+adapter.Display); nextSummary=DateTime.UtcNow.AddSeconds(30); }
            return results;
        }
    }
}
