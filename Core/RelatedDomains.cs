using System;
using System.Collections.Generic;
using System.Linq;

namespace RouteMyHide.Core
{
    public sealed class RelatedEvidence
    {
        public string Address { get; set; }
        public string[] MatchedHosts { get; set; }
        public string[] SharedHosts { get; set; }
    }
    public sealed class RelatedCandidate
    {
        public string Host { get; set; }
        public string GroupName { get; set; }
        public string Addresses { get; set; }
        public string KnownHosts { get; set; }
        public string OtherGroups { get; set; }
        public string Key { get { return GroupName + "\n" + Host; } }
    }
    public static class RelatedDomains
    {
        private static string ValidHost(string value)
        {
            try { return RuleCatalog.NormalizeHost(value); }
            catch (ArgumentException) { return null; }
            catch (FormatException) { return null; }
        }
        private static bool Covers(RuleGroup group,string host)
        { return group.Domains.Any(domain => RuleCatalog.Matches(host,domain)); }
        public static List<RelatedCandidate> Find(RuleCatalog catalog,IEnumerable<RelatedEvidence> evidence)
        {
            var active=catalog.Groups.Where(group=>group.Enabled).ToList();
            var matches=new List<RelatedCandidate>();
            foreach(var item in evidence)
            {
                var known=(item.MatchedHosts??new string[0]).Select(ValidHost).Where(host=>host!=null).Distinct().ToArray();
                foreach(var candidate in (item.SharedHosts??new string[0]).Select(ValidHost).Where(host=>host!=null).Distinct())
                {
                    if(active.Any(group=>Covers(group,candidate))) continue;
                    foreach(var group in active)
                    {
                        var anchors=known.Where(host=>Covers(group,host)).ToArray();
                        if(anchors.Length==0) continue;
                        matches.Add(new RelatedCandidate{Host=candidate,GroupName=group.Name,Addresses=item.Address,KnownHosts=String.Join(", ",anchors),OtherGroups=String.Join(", ",catalog.Groups.Where(other=>other!=group&&Covers(other,candidate)).Select(other=>other.Name+(other.Enabled?"":" (выкл.)")))});
                    }
                }
            }
            return matches.GroupBy(item=>item.Key,StringComparer.OrdinalIgnoreCase).Select(group=>new RelatedCandidate{Host=group.First().Host,GroupName=group.First().GroupName,Addresses=Join(group.Select(item=>item.Addresses)),KnownHosts=Join(group.Select(item=>item.KnownHosts)),OtherGroups=group.First().OtherGroups}).OrderBy(item=>item.GroupName).ThenBy(item=>item.Host).ToList();
        }
        private static string Join(IEnumerable<string> values)
        {return String.Join(", ",values.SelectMany(value=>(value??"").Split(new[]{','},StringSplitOptions.RemoveEmptyEntries)).Select(value=>value.Trim()).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(value=>value));}
        public static bool AddHost(RuleGroup group,string value)
        {
            string host=RuleCatalog.NormalizeHost(value); bool changed=false;
            if(!Covers(group,host)){group.Domains.Add(host);changed=true;}
            if(!group.Hosts.Contains(host,StringComparer.OrdinalIgnoreCase)){group.Hosts.Add(host);changed=true;}
            return changed;
        }
    }
}
