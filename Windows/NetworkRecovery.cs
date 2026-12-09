using System;
using System.Collections.Generic;
using System.Linq;

namespace RouteMyHide.Windows
{
    // Selection is deliberately limited to explicitly approved adapter IDs.
    internal static class NetworkRecovery
    {
        internal static AdapterChoice Select(IEnumerable<AdapterChoice> choices,string primaryId,string fallbackId)
        {
            var available=choices.Where(choice=>choice!=null&&(choice.IPv4Gateway!=null&&choice.IPv4Index!=0||choice.IPv6Gateway!=null&&choice.IPv6Index!=0)).ToList();
            var primary=String.IsNullOrEmpty(primaryId)?null:available.FirstOrDefault(choice=>String.Equals(choice.Id,primaryId,StringComparison.OrdinalIgnoreCase));
            if(primary!=null) return primary;
            return String.IsNullOrEmpty(fallbackId)?null:available.FirstOrDefault(choice=>String.Equals(choice.Id,fallbackId,StringComparison.OrdinalIgnoreCase));
        }
        internal static string AdapterSignature(AdapterChoice choice)
        {
            return choice==null?"unavailable":choice.Id+"|"+choice.IPv4Index+"|"+choice.IPv4Gateway+"|"+choice.IPv6Index+"|"+choice.IPv6Gateway+"|"+choice.AddressSignature;
        }
        internal static string RouteSignature(IEnumerable<NativeRoutes.RouteRow> routes)
        {
            return String.Join(";",routes.Where(route=>route.Destination.Length<=1).Select(route=>route.Destination.Address.Address()+"/"+route.Destination.Length+"|"+route.InterfaceLuid+"|"+route.InterfaceIndex+"|"+route.NextHop.Address()+"|"+route.Metric).Distinct().OrderBy(value=>value,StringComparer.Ordinal));
        }
    }
}
