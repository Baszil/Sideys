using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace RouteMyHide.Windows
{
    // A short-lived shared snapshot of physical adapter metadata. It is not a
    // route cache; route ownership and best-route checks still run every cycle.
    internal sealed class AdapterSnapshotCache
    {
        private readonly object gate=new object();
        private readonly Func<List<AdapterChoice>> read;
        private readonly Func<long> clock;
        private readonly long maxAge;
        private List<AdapterChoice> snapshot;
        private long captured;
        private int hits,reads,forced,expired,invalidated;
        internal string Statistics {get{lock(gate)return "hits="+hits+" reads="+reads+" forced="+forced+" expired="+expired+" invalidated="+invalidated;}}
        internal AdapterSnapshotCache(Func<List<AdapterChoice>> read,Func<long> clock,long maxAge)
        { this.read=read; this.clock=clock; this.maxAge=maxAge; }
        internal void Invalidate() { lock(gate) {snapshot=null;invalidated++;} }
        internal List<AdapterChoice> Get(bool force,out bool hit,long? maxAgeOverride=null)
        {
            lock(gate)
            {
                long now=clock();
                hit=!force&&snapshot!=null&&now>=captured&&now-captured<(maxAgeOverride??maxAge);
                if(hit)hits++;
                if(!hit)
                {
                    reads++;if(force)forced++;else if(snapshot!=null)expired++;
                    snapshot=null; // Never fall back to stale data after a failed read.
                    var fresh=read();
                    if(fresh==null)throw new InvalidOperationException("Adapter snapshot unavailable.");
                    snapshot=new List<AdapterChoice>(fresh);
                    captured=clock();
                }
                return new List<AdapterChoice>(snapshot);
            }
        }
    }
    internal sealed class AdapterChoice
    {
        public string Id, Name, AddressSignature;
        public uint IPv4Index, IPv6Index;
        public IPAddress IPv4Gateway, IPv6Gateway;
        public string Display { get { return Name+" | "+(IPv4Gateway==null?"IPv4 —":IPv4Gateway.ToString())+" | "+(IPv6Gateway==null?"IPv6 —":IPv6Gateway.ToString()); } }
        public uint Index(IPAddress address) { return address.AddressFamily==AddressFamily.InterNetwork ? IPv4Index : IPv6Index; }
        public IPAddress Gateway(IPAddress address) { return address.AddressFamily==AddressFamily.InterNetwork ? IPv4Gateway : IPv6Gateway; }
        private static readonly AdapterSnapshotCache cache=new AdapterSnapshotCache(
            Find,System.Diagnostics.Stopwatch.GetTimestamp,5L*System.Diagnostics.Stopwatch.Frequency);
        private static int nativeNotifications;
        internal static void SetNativeNotifications(bool enabled){System.Threading.Volatile.Write(ref nativeNotifications,enabled?1:0);cache.Invalidate();}
        internal static void InvalidateSnapshot() {cache.Invalidate();}
        internal static List<AdapterChoice> FindCached(bool force,out bool hit) {return cache.Get(force,out hit,System.Threading.Volatile.Read(ref nativeNotifications)!=0?15L*System.Diagnostics.Stopwatch.Frequency:5L*System.Diagnostics.Stopwatch.Frequency);}
        internal static string CacheStatistics {get{return cache.Statistics;}}
        public static List<AdapterChoice> Find()
        {
            var choices=new List<AdapterChoice>();
            foreach(var network in NetworkInterface.GetAllNetworkInterfaces())
            {
                if(network.OperationalStatus!=OperationalStatus.Up || network.NetworkInterfaceType==NetworkInterfaceType.Loopback || network.NetworkInterfaceType==NetworkInterfaceType.Tunnel || network.NetworkInterfaceType==NetworkInterfaceType.Ppp) continue;
                try
                {
                    var properties=network.GetIPProperties();
                    var choice=new AdapterChoice {Id=network.Id,Name=network.Name,AddressSignature=String.Join(",",properties.UnicastAddresses.Select(item=>item.Address.ToString()).OrderBy(value=>value,StringComparer.Ordinal))};
                    var gateways=properties.GatewayAddresses.Select(gateway=>gateway.Address).ToList();
                    choice.IPv4Gateway=gateways.FirstOrDefault(address=>address.AddressFamily==AddressFamily.InterNetwork&&!address.Equals(IPAddress.Any));
                    choice.IPv6Gateway=gateways.FirstOrDefault(address=>address.AddressFamily==AddressFamily.InterNetworkV6&&!address.Equals(IPAddress.IPv6Any));
                    if(choice.IPv4Gateway!=null) choice.IPv4Index=(uint)properties.GetIPv4Properties().Index;
                    if(choice.IPv6Gateway!=null) { choice.IPv6Index=(uint)properties.GetIPv6Properties().Index; if(choice.IPv6Gateway.IsIPv6LinkLocal&&choice.IPv6Gateway.ScopeId==0) choice.IPv6Gateway=new IPAddress(choice.IPv6Gateway.GetAddressBytes(),choice.IPv6Index); }
                    if(choice.IPv4Index!=0||choice.IPv6Index!=0) choices.Add(choice);
                }
                catch(NetworkInformationException) { }
            }
            return choices.OrderBy(choice=>choice.Name).ToList();
        }
    }
    internal static class NativeRoutes
    {
        // Windows SDK: SOCKADDR_INET is a 28-byte union, aligned to 4 bytes.
        [StructLayout(LayoutKind.Explicit,Size=28)] internal struct SocketAddress
        {
            [FieldOffset(0)] public ushort Family;
            [FieldOffset(4)] public uint IPv4;
            [FieldOffset(8)] public uint IPv6Part1;
            [FieldOffset(12)] public uint IPv6Part2;
            [FieldOffset(16)] public uint IPv6Part3;
            [FieldOffset(20)] public uint IPv6Part4;
            [FieldOffset(24)] public uint Scope;
            public static SocketAddress From(IPAddress address)
            {
                var bytes=address.GetAddressBytes();
                if(address.AddressFamily==AddressFamily.InterNetwork) return new SocketAddress {Family=2,IPv4=BitConverter.ToUInt32(bytes,0)};
                return new SocketAddress {Family=23,IPv6Part1=BitConverter.ToUInt32(bytes,0),IPv6Part2=BitConverter.ToUInt32(bytes,4),IPv6Part3=BitConverter.ToUInt32(bytes,8),IPv6Part4=BitConverter.ToUInt32(bytes,12),Scope=(uint)address.ScopeId};
            }
            public IPAddress Address()
            {
                if(Family==2) return new IPAddress(BitConverter.GetBytes(IPv4));
                if(Family!=23) throw new InvalidOperationException("Неизвестное семейство адресов: "+Family);
                var bytes=BitConverter.GetBytes(IPv6Part1).Concat(BitConverter.GetBytes(IPv6Part2)).Concat(BitConverter.GetBytes(IPv6Part3)).Concat(BitConverter.GetBytes(IPv6Part4)).ToArray();
                return new IPAddress(bytes,Scope);
            }
        }
        [StructLayout(LayoutKind.Explicit,Size=32)] internal struct AddressPrefix
        { [FieldOffset(0)] public SocketAddress Address; [FieldOffset(28)] public byte Length; }
        [StructLayout(LayoutKind.Explicit,Size=104)] internal struct RouteRow
        {
            [FieldOffset(0)] public ulong InterfaceLuid;
            [FieldOffset(8)] public uint InterfaceIndex;
            [FieldOffset(12)] public AddressPrefix Destination;
            [FieldOffset(44)] public SocketAddress NextHop;
            [FieldOffset(72)] public byte SitePrefixLength;
            [FieldOffset(76)] public uint ValidLifetime;
            [FieldOffset(80)] public uint PreferredLifetime;
            [FieldOffset(84)] public uint Metric;
            [FieldOffset(88)] public uint Protocol;
            [FieldOffset(92)] public byte Loopback;
            [FieldOffset(93)] public byte AutoconfigureAddress;
            [FieldOffset(94)] public byte Publish;
            [FieldOffset(95)] public byte Immortal;
            [FieldOffset(96)] public uint Age;
            [FieldOffset(100)] public uint Origin;
        }
        [DllImport("iphlpapi.dll")] private static extern void InitializeIpForwardEntry(out RouteRow route);
        [DllImport("iphlpapi.dll")] private static extern uint CreateIpForwardEntry2(ref RouteRow route);
        [DllImport("iphlpapi.dll")] private static extern uint DeleteIpForwardEntry2(ref RouteRow route);
        [DllImport("iphlpapi.dll")] private static extern uint GetIpForwardEntry2(ref RouteRow route);
        [DllImport("iphlpapi.dll")] private static extern uint GetIpForwardTable2(ushort family,out IntPtr table);
        [DllImport("iphlpapi.dll")] private static extern void FreeMibTable(IntPtr table);
        [DllImport("iphlpapi.dll")] private static extern uint ConvertInterfaceIndexToLuid(uint index,out ulong luid);
        [DllImport("iphlpapi.dll")] private static extern uint GetBestInterfaceEx(ref SocketAddress destination,out uint index);
        [DllImport("iphlpapi.dll")] private static extern uint GetBestRoute2(IntPtr luid,uint index,IntPtr source,ref SocketAddress destination,uint options,out RouteRow route,out SocketAddress bestSource);
        internal const uint RouteProtocol=3;
        internal const uint RouteMetric=7;
        internal static ulong Luid(uint index) { ulong luid; Check(ConvertInterfaceIndexToLuid(index,out luid),"ConvertInterfaceIndexToLuid"); return luid; }
        internal static void Check(uint code,string action) { if(code!=0) throw new Win32Exception((int)code,action+": "+new Win32Exception((int)code).Message+" ("+code+")"); }
        internal static List<RouteRow> Table()
        {
            IntPtr pointer; Check(GetIpForwardTable2(0,out pointer),"GetIpForwardTable2");
            try
            {
                int count=Marshal.ReadInt32(pointer);
                if(count<0||count>1000000) throw new InvalidOperationException("Некорректная таблица маршрутов.");
                var result=new List<RouteRow>(count);
                for(int index=0;index<count;index++) result.Add((RouteRow)Marshal.PtrToStructure(IntPtr.Add(pointer,8+index*104),typeof(RouteRow)));
                return result;
            }
            finally { FreeMibTable(pointer); }
        }
        internal static RouteRow CreateRow(IPAddress address,IPAddress gateway,uint index,ulong luid)
        {
            RouteRow route; InitializeIpForwardEntry(out route);
            route.InterfaceIndex=index; route.InterfaceLuid=luid;
            route.Destination=new AddressPrefix {Address=SocketAddress.From(address),Length=(byte)(address.AddressFamily==AddressFamily.InterNetwork?32:128)};
            route.NextHop=SocketAddress.From(gateway); route.SitePrefixLength=0;
            route.Metric=RouteMetric; route.Protocol=RouteProtocol; route.Loopback=0; route.AutoconfigureAddress=0; route.Publish=0; route.Immortal=1;
            return route;
        }
        // The exact native lookup uses destination prefix, next hop and interface LUID.
        // Fall back to the full-table check on unexpected native errors.
        internal static bool TryGetExact(RouteRow route,Func<RouteRow,bool> matches,out RouteRow found)
        {
            var requested=route;
            uint code=GetIpForwardEntry2(ref route);
            if(code==0&&matches(route)){found=route;return true;}
            // IPv6 scope compatibility and unexpected API errors retain the full-table guard.
            if(requested.Destination.Address.Family==2&&code==1168){found=new RouteRow();return false;}
            found=Table().FirstOrDefault(matches);return found.InterfaceLuid!=0;
        }
        internal static bool ExactExists(RouteRow route,Func<RouteRow,bool> matches)
        {RouteRow found;return TryGetExact(route,matches,out found);}
        internal static uint Add(RouteRow row) { return CreateIpForwardEntry2(ref row); }
        internal static uint Remove(RouteRow row) { return DeleteIpForwardEntry2(ref row); }
        internal static bool Best(IPAddress address,out RouteRow row,out string source)
        { var destination=SocketAddress.From(address); SocketAddress selected; uint index; uint code=GetBestInterfaceEx(ref destination,out index); if(code!=0) { row=new RouteRow(); source="ошибка "+code; return false; } code=GetBestRoute2(IntPtr.Zero,index,IntPtr.Zero,ref destination,0,out row,out selected); source=code==0?selected.Address().ToString():"ошибка "+code; return code==0; }
        internal static bool HostRoute(RouteRow row,IPAddress address)
        { return row.Destination.Address.Family==(address.AddressFamily==AddressFamily.InterNetwork?2:23)&&row.Destination.Length==(address.AddressFamily==AddressFamily.InterNetwork?32:128)&&row.Destination.Address.Address().Equals(address); }
    }
}
