using System.Linq;

namespace RouteMyHide.Core
{
    public static class CatalogUpdates
    {
        public static bool Apply041(RuleCatalog catalog,RuleCatalog defaults)
        {
            bool changed=false;
            foreach(var name in new[]{"AliExpress","Яндекс"})
            {
                var group=catalog.Groups.FirstOrDefault(item=>item.Name==name);
                var source=defaults.Groups.First(item=>item.Name==name);
                if(group==null) continue;
                // Do not recreate deleted groups, change enabled flags, or restore deleted old rules.
                if(name=="Яндекс"&&group.Domains.Contains("yandex.ru"))
                    foreach(var domain in new[]{"go.yandex","ya.cc"}) if(!group.Domains.Contains(domain)) {group.Domains.Add(domain); changed=true;}
                var additions=name=="AliExpress"?new[]{"login.aliexpress.ru","acs.aliexpress.ru","wapi.aliexpress.ru","st.aliexpress.ru","api.aliexpress.ru","m.aliexpress.ru","ae01.alicdn.aliexpress.ru"}:new[]{"go.yandex","taxi.yandex.ru","taxi.yandex.com","eda.yandex.ru","ya.cc"};
                foreach(var host in additions)
                    if(source.Hosts.Contains(host)&&group.Domains.Any(domain=>RuleCatalog.Matches(host,domain))&&!group.Hosts.Contains(host)) {group.Hosts.Add(host); changed=true;}
            }
            return changed;
        }
        public static bool Apply081(RuleCatalog catalog)
        {
            var group=catalog.Groups.FirstOrDefault(item=>item.Name=="AliExpress");
            if(group==null||!group.Domains.Contains("aliexpress.ru")) return false;
            bool changed=false;
            if(!group.Domains.Contains("aestatic.net")){group.Domains.Add("aestatic.net");changed=true;}
            if(!group.Hosts.Contains("st.aestatic.net")){group.Hosts.Add("st.aestatic.net");changed=true;}
            return changed;
        }
    }
}
