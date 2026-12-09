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
        internal bool Key(NativeRoutes.RouteRow route)
        {
            return route.InterfaceLuid==Luid&&NativeRoutes.HostRoute(route,IPAddress.Parse(Address))&&route.NextHop.Address().GetAddressBytes().SequenceEqual(IPAddress.Parse(Gateway).GetAddressBytes());
        }
        internal bool Owns(NativeRoutes.RouteRow route) { return Key(route)&&route.Metric==Metric&&route.Protocol==Protocol; }
    }
    // Same JSON array format as all previous releases. Each immutable ownership
    // record is serialized once; every mutation still publishes a complete atomic,
    // flushed snapshot BEFORE CreateIpForwardEntry2. No batch of uncreated intents.
    internal sealed class OwnedRouteJournal
    {
        private readonly string path;
        private readonly DataContractJsonSerializer serializer=new DataContractJsonSerializer(typeof(OwnedRoute));
        private Dictionary<OwnedRoute,byte[]> encoded=new Dictionary<OwnedRoute,byte[]>();
        internal int SerializedRecords {get;private set;}
        internal OwnedRouteJournal(string path){this.path=path;}
        internal void Save(List<OwnedRoute> records)
        {
            var next=new Dictionary<OwnedRoute,byte[]>();
            // Build the complete image before touching the prior journal.
            using(var image=new MemoryStream())
            {
                image.WriteByte((byte)'[');
                bool first=true;
                foreach(var record in records)
                {
                    byte[] bytes;
                    if(!encoded.TryGetValue(record,out bytes))
                    {
                        using(var single=new MemoryStream()){serializer.WriteObject(single,record);bytes=single.ToArray();}
                        SerializedRecords++;
                    }
                    next.Add(record,bytes);
                    if(!first)image.WriteByte((byte)',');first=false;
                    image.Write(bytes,0,bytes.Length);
                }
                image.WriteByte((byte)']');
                Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path)));
                string temporary=path+".tmp";
                using(var stream=new FileStream(temporary,FileMode.Create,FileAccess.Write,FileShare.None))
                {stream.Write(image.GetBuffer(),0,checked((int)image.Length));stream.Flush(true);}
                if(File.Exists(path))File.Replace(temporary,path,null);else File.Move(temporary,path);
            }
            encoded=next;
        }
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
        internal bool HasHost(IPAddress address) { return rows.ContainsKey(address); }
        internal bool HasOwned(IPAddress address,OwnedRoute record)
        { List<NativeRoutes.RouteRow> list; return rows.TryGetValue(address,out list)&&list.Any(record.Owns); }
    }
    internal sealed class RouteEngine
    {
        private readonly string ledgerPath;
        private readonly OwnedRouteJournal journal;
        private readonly Action<string> log;
        private List<OwnedRoute> owned;
        private readonly Discovery discovery=new Discovery();
        private readonly HashSet<string> reportedHosts=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private DateTime nextSummary=DateTime.MinValue;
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
            owned=File.Exists(ledgerPath)?JsonFile.Load<List<OwnedRoute>>(ledgerPath):new List<OwnedRoute>();
            if(owned==null||owned.Any(record=>record==null||record.Protocol!=NativeRoutes.RouteProtocol||record.Metric!=NativeRoutes.RouteMetric||!Discovery.PublicAddress(IPAddress.Parse(record.Address))||record.Luid==0||IPAddress.Parse(record.Gateway).AddressFamily!=IPAddress.Parse(record.Address).AddressFamily)) throw new IOException("Некорректный журнал собственных маршрутов. Автоматическое удаление заблокировано: "+ledgerPath);
        }
        private void Save() { journal.Save(owned); }
        private void Forget(OwnedRoute record) { owned.Remove(record); try { Save(); } catch { owned.Add(record); throw; } }
        private bool Remove(OwnedRoute record,List<NativeRoutes.RouteRow> table)
        {
            var matching=table.Where(record.Key).ToList();
            if(matching.Count==0) { Forget(record); return true; }
            var route=matching.FirstOrDefault(record.Owns);
            if(route.InterfaceLuid==0) { log("KEEP чужой/изменённый маршрут "+record.Address); Forget(record); return true; }
            // Re-read immediately before deletion; never delete by destination alone.
            var fresh=NativeRoutes.Table().FirstOrDefault(record.Owns);
            if(fresh.InterfaceLuid==0) { Forget(record); return true; }
            uint code=NativeRoutes.Remove(fresh);
            if(code!=0 && code!=1168 && code!=2) { log("ERROR DELETE "+record.Address+" Windows="+code); return false; }
            table.RemoveAll(record.Owns); Forget(record); log("DELETE "+record.Address+" via "+record.Gateway); return true;
        }
        public void Stop()
        {
            discovery.StopEvents(); discovery.Reset(); reportedHosts.Clear(); reportedProblems.Clear(); nextSummary=DateTime.MinValue;
            if(owned.Count==0) return;
            var table=NativeRoutes.Table();
            foreach(var record in owned.ToArray()) Remove(record,table);
            if(owned.Count!=0) throw new IOException("Не удалось удалить "+owned.Count+" собственных маршрутов. Журнал сохранён; повтори восстановление.");
        }
        private string Add(IPAddress address,IPAddress gateway,uint index,ulong luid,List<NativeRoutes.RouteRow> table)
        {
            var route=NativeRoutes.CreateRow(address,gateway,index,luid);
            var record=new OwnedRoute(address.ToString(),gateway.ToString(),luid,route.Metric,route.Protocol);
            // Intent is durable before modification. Existing routes are never adopted.
            if(NativeRoutes.ExactExists(route,record.Key)) return "Чужой маршрут";
            owned.Add(record); try { Save(); } catch { owned.Remove(record); throw; }
            uint code=NativeRoutes.Add(route);
            if(code!=0) { Forget(record); log("ERROR ADD "+address+" Windows="+code); return "Ошибка добавления: "+code; }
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
            foreach(var record in owned.ToArray())
            {
                ulong desiredLuid; var gateway=adapter.Gateway(IPAddress.Parse(record.Address));
                if(!wanted.TryGetValue(record.Address,out desiredLuid)||desiredLuid!=record.Luid||gateway==null||gateway.ToString()!=record.Gateway) { if(!Remove(record,table)) throw new IOException("Не удалось убрать прежний маршрут: "+record.Address); }
                else if(!initialIndex.HasOwned(IPAddress.Parse(record.Address),record)) { log("Маршрут исчез или изменён: "+record.Address); Forget(record); }
            }
            var hostIndex=new HostRouteIndex(table);
            var ownedByAddress=owned.ToLookup(record=>record.Address,StringComparer.Ordinal);
            var results=new List<RouteDisplay>();
            foreach(var observation in observations.Values.OrderBy(value=>value.Hosts.OrderBy(host=>host).First()).ThenBy(value=>value.Address.ToString()))
            {
                var address=observation.Address; uint index=adapter.Index(address); var gateway=adapter.Gateway(address);
                var display=new RouteDisplay { Address=address.ToString(),Hosts=String.Join(", ",observation.Hosts.OrderBy(host=>host)),State="", SharedHosts=observation.OtherHosts.OrderBy(host=>host).ToArray(), MatchedHosts=observation.Hosts.OrderBy(host=>host).ToArray() };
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
            if(DateTime.UtcNow>=nextSummary) { log("REFRESH: "+results.Count+" адресов, "+owned.Count+" собственных маршрутов; "+watch.ElapsedMilliseconds+" ms; DNS CPU ms="+LastDiscoveryCpuMilliseconds.ToString("F2",System.Globalization.CultureInfo.InvariantCulture)+"; route CPU ms="+LastRouteCpuMilliseconds.ToString("F2",System.Globalization.CultureInfo.InvariantCulture)+"; "+adapter.Display); nextSummary=DateTime.UtcNow.AddSeconds(30); }
            return results;
        }
    }
}
