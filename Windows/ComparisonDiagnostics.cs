using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using RouteMyHide.Core;

namespace RouteMyHide.Windows
{
    // Read-only network observations. Never disables a VPN, firewall or proxy.
    internal sealed class ComparisonDiagnostics
    {
        private sealed class Endpoint
        {
            internal string Group, Host;
            internal IPAddress Address;
            internal bool BaselineDirect, BaselineSuccess;
        }
        private readonly string folder;
        private readonly Action<string> log;
        private readonly List<Endpoint> endpoints=new List<Endpoint>();
        private sealed class ControlEndpoint
        {
            public string Host, BaselineSource, BaselineActual;
            public IPAddress Address;
            public uint BaselineInterface;
            public bool BaselineHasRoute, BaselineSuccess;
        }
        private readonly List<ControlEndpoint> controls=new List<ControlEndpoint>();
        private readonly Dictionary<string,DateTime> pending=new Dictionary<string,DateTime>();
        private readonly List<double> transitions=new List<double>();
        private readonly Dictionary<string,string> conflicts=new Dictionary<string,string>();
        private readonly List<long> cycles=new List<long>();
        internal ComparisonDiagnostics(string reportFolder,Action<string> logger)
        {
            folder=reportFolder;log=logger;
            Append("tcp-comparison.tsv","phase\tgroup\thost\taddress\tinterface\tselected_source\tactual_source\tphysical_selected\tphysical_confirmed\ttcp_ms\tresult");
            Append("route-timing.tsv","utc\tcycle_ms\tdiscovery_ms\troutes_ms\taddresses\tdirect\tshared_conflicts\tpending");
            Append("route-cpu.tsv","utc\tdiscovery_thread_cpu_ms\troutes_thread_cpu_ms\tcycle_thread_cpu_ms\tadapter_thread_cpu_ms\ttopology_thread_cpu_ms\tadapter_wall_ms\ttopology_wall_ms\tadapter_cache_hit");
            Append("route-conflicts.tsv","utc\taddress\tmatched_hosts\tshared_hosts\tstate");
            Append("route-transitions.tsv","utc\taddress\tobserved_wait_ms");
        }
        private static string Cell(object value){return Convert.ToString(value,CultureInfo.InvariantCulture).Replace('\t',' ').Replace('\r',' ').Replace('\n',' ');}
        private void Append(string name,params object[] values)
        {File.AppendAllText(Path.Combine(folder,name),String.Join("\t",values.Select(Cell))+Environment.NewLine,new UTF8Encoding(true));}
        internal void NetworkSnapshot(string phase,AdapterChoice adapter)
        {
            var lines=new List<string>{"Phase: "+phase,"UTC: "+DateTime.UtcNow.ToString("o"),"Selected adapter: "+adapter.Display};
            foreach(var network in NetworkInterface.GetAllNetworkInterfaces())
            {
                try
                {
                    var properties=network.GetIPProperties();
                    string ipv4="-",ipv6="-";
                    try {if(network.Supports(NetworkInterfaceComponent.IPv4)){var value=properties.GetIPv4Properties();if(value!=null)ipv4=value.Index.ToString();}}
                    catch(NetworkInformationException error){ipv4="unavailable ("+error.ErrorCode+")";}
                    try {if(network.Supports(NetworkInterfaceComponent.IPv6)){var value=properties.GetIPv6Properties();if(value!=null)ipv6=value.Index.ToString();}}
                    catch(NetworkInformationException error){ipv6="unavailable ("+error.ErrorCode+")";}
                    lines.Add(network.Name+" | "+network.Description+" | "+network.NetworkInterfaceType+" | "+network.OperationalStatus+" | if4="+ipv4+" | if6="+ipv6+" | addresses="+String.Join(", ",properties.UnicastAddresses.Select(item=>item.Address.ToString()))+" | gateways="+String.Join(", ",properties.GatewayAddresses.Select(item=>item.Address.ToString())));
                }
                catch(Exception error){lines.Add(network.Name+": "+error.GetBaseException().Message);}
            }
            lines.Add("Default / split-default routes (not a VPN product identification):");
            foreach(var row in NativeRoutes.Table().Where(item=>item.Destination.Length<=1))
                lines.Add(row.Destination.Address.Address()+"/"+row.Destination.Length+" | if="+row.InterfaceIndex+" | next="+row.NextHop.Address()+" | metric="+row.Metric);
            File.WriteAllLines(Path.Combine(folder,"network-"+phase+".txt"),lines,new UTF8Encoding(true));
        }
        internal void Prepare(RuleCatalog catalog,AdapterChoice adapter)
        {
            foreach(var group in catalog.Groups.Where(item=>item.Enabled&&item.Hosts.Count>0).Take(12))
            {
                string host=group.Hosts[0];
                try
                {
                    var lookup=Dns.GetHostAddressesAsync(host);
                    if(!lookup.Wait(4000))throw new TimeoutException("DNS > 4 s");
                    var address=lookup.Result.FirstOrDefault(item=>Discovery.PublicAddress(item)&&adapter.Gateway(item)!=null&&adapter.Index(item)!=0);
                    if(address==null)throw new IOException("No public IP with a physical gateway");
                    endpoints.Add(new Endpoint{Group=group.Name,Host=host,Address=address});
                }
                catch(Exception error){log("[ПРОПУСК] Comparison "+host+": "+error.GetBaseException().Message);}
            }
        }
        internal void Probe(string phase,AdapterChoice adapter)
        {
            foreach(var endpoint in endpoints)
            {
                NativeRoutes.RouteRow route; string selected;
                bool hasRoute=NativeRoutes.Best(endpoint.Address,out route,out selected);
                bool physical=hasRoute&&adapter.Index(endpoint.Address)!=0&&route.InterfaceIndex==adapter.Index(endpoint.Address);
                string actual="",result="OK";bool success=false;var clock=Stopwatch.StartNew();
                try
                {
                    using(var socket=new Socket(endpoint.Address.AddressFamily,SocketType.Stream,ProtocolType.Tcp))
                    {
                        var operation=socket.BeginConnect(new IPEndPoint(endpoint.Address,443),null,null);
                        using(var completed=operation.AsyncWaitHandle){if(!completed.WaitOne(4000))throw new TimeoutException("TCP > 4 s");socket.EndConnect(operation);}
                        actual=((IPEndPoint)socket.LocalEndPoint).Address.ToString();success=true;
                    }
                }
                catch(Exception error){result=error.GetBaseException().Message;}
                clock.Stop();bool confirmed=success&&physical&&actual==selected;
                Append("tcp-comparison.tsv",phase,endpoint.Group,endpoint.Host,endpoint.Address,hasRoute?route.InterfaceIndex.ToString():"-",selected,actual,physical,confirmed,clock.ElapsedMilliseconds,result);
                if(phase=="baseline"){endpoint.BaselineDirect=physical;endpoint.BaselineSuccess=success;log("[INFO] TCP baseline "+endpoint.Host+" | "+endpoint.Address+" | if="+(hasRoute?route.InterfaceIndex.ToString():"-")+" | "+result);}
                else if(confirmed)log("[OK] TCP direct "+endpoint.Host+" | "+endpoint.Address+" | "+(endpoint.BaselineDirect?"baseline already direct":"physical route selected")+" | "+clock.ElapsedMilliseconds+" ms");
                else if(physical&&!success&&endpoint.BaselineSuccess)log("[ВНИМАНИЕ] TCP "+endpoint.Host+": baseline succeeded, physical route selected but connect failed; possible VPN filter, firewall, server or network issue (not proven Kill Switch).");
                else log("[ВНИМАНИЕ] TCP direct not confirmed: "+endpoint.Host+" | "+result);
            }
        }
        internal void PrepareControls(RuleCatalog catalog)
        {
            Append("control-routes.tsv","phase\thost\taddress\tinterface\tselected_source\tactual_source\ttcp_ok\tphysical_selected\tcomparison\tresult");
            foreach(var host in new[]{"example.com","example.org"})
            {
                if(catalog.Groups.Any(group=>group.Enabled&&group.Domains.Any(domain=>RuleCatalog.Matches(host,domain)))){log("[ПРОПУСК] Control host is in exclusions: "+host);continue;}
                try
                {
                    var lookup=Dns.GetHostAddressesAsync(host);
                    if(!lookup.Wait(4000))throw new TimeoutException("DNS > 4 s");
                    var address=lookup.Result.FirstOrDefault(item=>item.AddressFamily==AddressFamily.InterNetwork&&Discovery.PublicAddress(item)&&!catalog.Groups.Any(group=>group.Enabled&&group.Addresses.Contains(item.ToString())));
                    if(address==null)throw new IOException("No eligible public IPv4 address");
                    controls.Add(new ControlEndpoint{Host=host,Address=address});
                }
                catch(Exception error){log("[ПРОПУСК] Control "+host+": "+error.GetBaseException().Message);}
            }
        }
        internal void ProbeControls(string phase,AdapterChoice adapter)
        {
            foreach(var control in controls)
            {
                NativeRoutes.RouteRow route;string source;
                bool hasRoute=NativeRoutes.Best(control.Address,out route,out source);
                uint index=hasRoute?route.InterfaceIndex:0;
                string actual="",result="OK";bool success=false;
                try
                {
                    using(var socket=new Socket(control.Address.AddressFamily,SocketType.Stream,ProtocolType.Tcp))
                    {
                        var operation=socket.BeginConnect(new IPEndPoint(control.Address,443),null,null);
                        using(var completed=operation.AsyncWaitHandle){if(!completed.WaitOne(4000))throw new TimeoutException("TCP > 4 s");socket.EndConnect(operation);}
                        actual=((IPEndPoint)socket.LocalEndPoint).Address.ToString();success=true;
                    }
                }
                catch(Exception error){result=error.GetBaseException().Message;}
                string comparison="baseline";
                if(phase=="baseline")
                {
                    control.BaselineInterface=index;control.BaselineSource=source;control.BaselineActual=actual;control.BaselineHasRoute=hasRoute;control.BaselineSuccess=success;
                    log("[INFO] Control baseline "+control.Host+" | if="+index+" | "+result);
                }
                else
                {
                    if(!hasRoute||!control.BaselineHasRoute||!success||!control.BaselineSuccess){comparison="unconfirmed";log("[ВНИМАНИЕ] Control connection unconfirmed: "+control.Host+" | "+result);}
                    else if(index!=control.BaselineInterface||source!=control.BaselineSource||actual!=control.BaselineActual){comparison="changed";log("[ВНИМАНИЕ] Control route/source changed: "+control.Host+" | external network changes or shared address possible; inspect snapshot");}
                    else if(index==adapter.Index(control.Address)){comparison="already-physical";log("[ПРОПУСК] Control already physical in baseline: "+control.Host+"; VPN retention not proven");}
                    else {comparison="unchanged-nonphysical";log("[OK] Control retained baseline nonphysical interface and socket source: "+control.Host);}
                }
                Append("control-routes.tsv",phase,control.Host,control.Address,index,source,actual,success,hasRoute&&index==adapter.Index(control.Address),comparison,result);
            }
        }
        internal List<RouteDisplay> Refresh(RouteEngine engine,RuleCatalog catalog,string adapterId,bool allowShared,int seedInterval,bool allowQuiet=true)
        {
            var clock=Stopwatch.StartNew();var rows=engine.RefreshNetwork(catalog,adapterId,null,allowShared,seedInterval,false,allowQuiet,true);clock.Stop();
            if(engine.WaitingForAdapter)throw new IOException("Comparison adapter disappeared; comparison aborted rather than mixing networks.");
            var now=DateTime.UtcNow;var timestamp=now.ToString("o");cycles.Add(clock.ElapsedMilliseconds);
            Append("route-cpu.tsv",timestamp,engine.LastDiscoveryCpuMilliseconds,engine.LastRouteCpuMilliseconds,engine.LastCycleCpuMilliseconds,engine.LastAdapterCpuMilliseconds,engine.LastTopologyCpuMilliseconds,engine.LastAdapterMilliseconds,engine.LastTopologyMilliseconds,engine.LastAdapterCacheHit);
            var seen=new HashSet<string>(rows.Select(item=>item.Address));
            foreach(var address in pending.Keys.Where(item=>!seen.Contains(item)).ToArray())pending.Remove(address);
            foreach(var row in rows)
            {
                DateTime first;
                if(!row.DirectSelected){if(!pending.ContainsKey(row.Address))pending.Add(row.Address,now);}
                else if(pending.TryGetValue(row.Address,out first)){double elapsed=(now-first).TotalMilliseconds;transitions.Add(elapsed);Append("route-transitions.tsv",timestamp,row.Address,elapsed);pending.Remove(row.Address);}
                if(row.SharedHosts!=null&&row.SharedHosts.Length>0)
                {
                    string signature=row.Hosts+"|"+String.Join(", ",row.SharedHosts)+"|"+row.State;
                    string prior;
                    if(!conflicts.TryGetValue(row.Address,out prior)||prior!=signature){conflicts[row.Address]=signature;Append("route-conflicts.tsv",timestamp,row.Address,row.Hosts,String.Join(", ",row.SharedHosts),row.State);}
                }
            }
            Append("route-timing.tsv",timestamp,clock.ElapsedMilliseconds,engine.LastDiscoveryMilliseconds,engine.LastRouteMilliseconds,rows.Count,rows.Count(item=>item.DirectSelected),rows.Count(item=>item.SharedHosts!=null&&item.SharedHosts.Length>0),pending.Count);
            return rows;
        }
        internal void Summary()
        {
            log("[INFO] Timing: cycles="+cycles.Count+", median cycle ms="+(cycles.Count==0?"n/a":Median(cycles.Select(value=>(double)value)).ToString("F1",CultureInfo.InvariantCulture))+", observed transitions="+transitions.Count+", median observed wait ms="+(transitions.Count==0?"n/a":Median(transitions).ToString("F1",CultureInfo.InvariantCulture))+", remaining pending="+pending.Count+", distinct shared IPs="+conflicts.Count+". Sampled observation intervals, not exact DNS-to-route latency.");
        }
        internal static double Median(IEnumerable<double> values)
        {var sorted=values.OrderBy(value=>value).ToArray();int mid=sorted.Length/2;return sorted.Length%2==0?(sorted[mid-1]+sorted[mid])/2:sorted[mid];}
    }
}
