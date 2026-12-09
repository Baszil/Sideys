using System;
using System.Collections.Generic;
using System.Linq;

namespace RouteMyHide.Windows
{
    // All indexed names, not just bypass rules. No partial view is committed if a lookup fails.
    // Only the engine worker owns this state; ETW names are transferred in a bounded queue.
    internal sealed class IncrementalDnsSnapshot
    {
        private const uint AuditSeconds=12;
        private static readonly StringComparer Comparer=StringComparer.OrdinalIgnoreCase;
        private Dictionary<string,DnsIndexEntry> index;
        private Dictionary<string,List<DnsCacheRecord>> rows;
        private Dictionary<string,DateTime> expiry;
        private DateTime lastFull;
        private readonly Dictionary<string,HashSet<string>> pendingAudit=new Dictionary<string,HashSet<string>>(Comparer);
        private DateTime pendingDeadline;
        internal int Corrections {get;private set;}
        internal int FullReads {get;private set;}
        internal int TargetedReads {get;private set;}
        internal int TargetedNames {get;private set;}
        internal int IndexReads {get;private set;}
        internal int Audits {get;private set;}
        internal int AuditTargeted {get;private set;}
        internal int AuditTargetedNames {get;private set;}
        internal int Quiet {get;private set;}
        internal int AliasLinked {get;private set;}
        internal int AliasConservative {get;private set;}
        internal bool Ready {get{return index!=null;}}
        internal string Statistics {get{return "index="+IndexReads+" full="+FullReads+" targeted="+TargetedReads+" names="+TargetedNames+" audits="+Audits+" auditTargeted="+AuditTargeted+" auditNames="+AuditTargetedNames+" quiet="+Quiet+" corrections="+Corrections+" pending="+pendingAudit.Count+" aliasLinked="+AliasLinked+" aliasConservative="+AliasConservative;}}
        internal void Reset(){index=null;rows=null;expiry=null;lastFull=DateTime.MinValue;pendingAudit.Clear();pendingDeadline=DateTime.MinValue;}
        private static Dictionary<string,List<DnsCacheRecord>> Group(IEnumerable<DnsCacheRecord> source)
        {return source.GroupBy(row=>row.Entry,Comparer).ToDictionary(group=>group.Key,group=>group.ToList(),Comparer);}
        private static DateTime Expiry(DateTime now,List<DnsCacheRecord> records)
        {
            // Negative records have no TTL in this projection: ETW/index and the periodic audit cover them.
            uint ttl=records.Select(row=>row.TtlSeconds).DefaultIfEmpty(AuditSeconds).Min();
            return ttl>=AuditSeconds?DateTime.MaxValue:now.AddSeconds(Math.Max(1u,ttl));
        }
        private static List<DnsCacheRecord> Flatten(Dictionary<string,List<DnsCacheRecord>> source)
        {return source.Values.SelectMany(value=>value).ToList();}
        private static HashSet<string> Keys(IEnumerable<DnsCacheRecord> source)
        {return new HashSet<string>(source.Select(row=>row.Key),Comparer);}
        private void Full(DateTime now,Func<Dictionary<string,DnsIndexEntry>,List<DnsCacheRecord>> readFull,Action<string> log,bool audit,HashSet<string> events,Func<Dictionary<string,DnsIndexEntry>> readIndex,Func<Dictionary<string,DnsIndexEntry>,HashSet<string>,List<DnsCacheRecord>> readNames)
        {
            var nextIndex=new Dictionary<string,DnsIndexEntry>(Comparer);
            var fresh=readFull(nextIndex);FullReads++;
            if(audit)
            {
                Audits++;
                // Compare a stable intersection/union if the cache changed during the audit.
                var candidate=Flatten(rows);
                if(!Keys(candidate).SetEquals(Keys(fresh)))
                {
                    Dictionary<string,DnsIndexEntry> secondIndex;
                    List<DnsCacheRecord> second;
                    var freshKeys=Keys(fresh);var candidateKeys=Keys(candidate);
                    // A missing address always requires the original independent full repeat.
                    // For extra-only differences the first full read already covers every
                    // candidate address that remains valid. Recheck only discrepant entries,
                    // provided the entire index/query plan has remained stable.
                    var extraNames=new HashSet<string>(candidate.Where(row=>!freshKeys.Contains(row.Key)).Select(row=>row.Entry),Comparer);
                    bool targeted=false;
                    if(freshKeys.IsSubsetOf(candidateKeys)&&extraNames.Count>0)
                    {
                        var checkIndex=readIndex();IndexReads++;
                        if(checkIndex.Count==nextIndex.Count&&checkIndex.All(pair=>nextIndex.ContainsKey(pair.Key)&&nextIndex[pair.Key].Signature==pair.Value.Signature))
                        {
                            var lookup=new HashSet<string>(extraNames.Where(nextIndex.ContainsKey),Comparer);
                            var checkedRows=readNames(nextIndex,lookup);
                            if(checkedRows.All(row=>lookup.Contains(row.Entry)&&candidateKeys.Contains(row.Key)))
                            {
                                secondIndex=nextIndex;
                                second=fresh.Where(row=>!extraNames.Contains(row.Entry)).Concat(checkedRows).ToList();
                                AuditTargeted++;AuditTargetedNames+=lookup.Count;
                                targeted=true;
                            }
                            else {secondIndex=null;second=null;}
                        }
                        else {secondIndex=null;second=null;}
                    }
                    else {secondIndex=null;second=null;}
                    if(!targeted)
                    {
                        secondIndex=new Dictionary<string,DnsIndexEntry>(Comparer);
                        second=readFull(secondIndex);FullReads++;
                    }
                    string detail;
                    if(!DnsCacheReader.Equivalent(fresh,candidate,second,out detail))
                    {
                        // Always publish the fresh full snapshot immediately. ETW is buffered,
                        // so allow a short grace only to classify concurrent changes, not to retain stale addresses.
                        Corrections++;
                        var actual=candidateKeys;var stable=Keys(fresh);stable.IntersectWith(Keys(second));
                        var possible=Keys(fresh);possible.UnionWith(Keys(second));
                        var differences=second.Where(row=>stable.Contains(row.Key)&&!actual.Contains(row.Key))
                            .Concat(candidate.Where(row=>!possible.Contains(row.Key)));
                        foreach(var group in differences.GroupBy(row=>row.Entry,Comparer))
                        {
                            DnsIndexEntry prior,updated;
                            if(!index.TryGetValue(group.Key,out prior)||!secondIndex.TryGetValue(group.Key,out updated)||prior.Signature!=updated.Signature)continue;
                            var related=new HashSet<string>(group.Select(row=>row.Name),Comparer);related.Add(group.Key);
                            if(related.Overlaps(events))continue;
                            HashSet<string> previous;
                            if(pendingAudit.TryGetValue(group.Key,out previous))previous.UnionWith(related);
                            else pendingAudit.Add(group.Key,related);
                        }
                        if(pendingAudit.Count!=0&&pendingDeadline==DateTime.MinValue)pendingDeadline=now.AddSeconds(3);
                        log("DNS INCREMENTAL audit corrected snapshot | confirmation="+(targeted?"targeted":"full")+" | "+detail+" | pending explanation="+pendingAudit.Count);
                    }
                    fresh=second;nextIndex=secondIndex;
                }
                log("DNS INCREMENTAL audit completed | "+Statistics);
            }
            var nextRows=Group(fresh);
            var nextExpiry=new Dictionary<string,DateTime>(Comparer);
            foreach(var name in nextIndex.Keys)
            {
                List<DnsCacheRecord> records;
                if(!nextRows.TryGetValue(name,out records))records=new List<DnsCacheRecord>();
                nextExpiry[name]=Expiry(now,records);
            }
            index=nextIndex;rows=nextRows;expiry=nextExpiry;lastFull=now;
        }
        internal List<DnsCacheRecord> Update(DateTime now,HashSet<string> events,
            Func<Dictionary<string,DnsIndexEntry>> readIndex,Func<Dictionary<string,DnsIndexEntry>,HashSet<string>,List<DnsCacheRecord>> readNames,
            Func<Dictionary<string,DnsIndexEntry>,List<DnsCacheRecord>> readFull,Action<string> log)
        {
            if(!Ready||now<lastFull){Full(now,readFull,log,false,events,readIndex,readNames);return Flatten(rows);}
            var current=readIndex();IndexReads++;
            if(pendingAudit.Count!=0)
            {
                foreach(var pending in pendingAudit.ToArray())
                {
                    DnsIndexEntry previous,updated;
                    if(pending.Value.Overlaps(events)||!index.TryGetValue(pending.Key,out previous)||!current.TryGetValue(pending.Key,out updated)||previous.Signature!=updated.Signature)pendingAudit.Remove(pending.Key);
                }
                if(pendingAudit.Count==0)pendingDeadline=DateTime.MinValue;
                else if(now>=pendingDeadline)throw new InvalidOperationException("Incremental DNS audit mismatch: "+pendingAudit.Count+" stable name(s) without corresponding event/index change");
            }
            var dirty=new HashSet<string>(events,Comparer);
            foreach(var pair in current)
            {
                DnsIndexEntry previous;DateTime due;
                if(!index.TryGetValue(pair.Key,out previous)||previous.Signature!=pair.Value.Signature||!expiry.TryGetValue(pair.Key,out due)||now>=due)dirty.Add(pair.Key);
            }
            foreach(var name in index.Keys)if(!current.ContainsKey(name))dirty.Add(name);
            // Copy only metadata from the last successful lookup; keep the fresh query plan.
            foreach(var pair in current)
            {
                DnsIndexEntry previous;
                if(index.TryGetValue(pair.Key,out previous)&&previous.Signature==pair.Value.Signature)
                {
                    pair.Value.Dependencies=previous.Dependencies;
                    pair.Value.ChainObserved=previous.ChainObserved;
                }
            }
            // Explicit full chains permit selective invalidation. Incomplete/negative/DNAME
            // aliases still follow RC12. Expand transitively, including removed names.
            if(dirty.Count!=0)
            {
                var aliases=new HashSet<string>(current.Where(pair=>pair.Value.Alias||pair.Value.ChainObserved).Select(pair=>pair.Key),Comparer);
                foreach(var pair in rows)if(pair.Value.Any(row=>!Comparer.Equals(row.Entry,row.Name)))aliases.Add(pair.Key);
                bool added;
                do
                {
                    added=false;
                    foreach(string alias in aliases)
                    {
                        DnsIndexEntry entry;
                        if(dirty.Contains(alias)||!current.TryGetValue(alias,out entry))continue;
                        if(entry.Dependencies==null){if(dirty.Add(alias)){AliasConservative++;added=true;}}
                        else if(entry.Dependencies.Overlaps(dirty)){if(dirty.Add(alias)){AliasLinked++;added=true;}}
                    }
                }while(added);
            }
            var lookup=new HashSet<string>(dirty.Where(current.ContainsKey),Comparer);
            if(dirty.Count!=0)
            {
                var replacement=Group(readNames(current,lookup));
                if(lookup.Count!=0){TargetedReads++;TargetedNames+=lookup.Count;}
                var nextRows=new Dictionary<string,List<DnsCacheRecord>>(rows,Comparer);
                var nextExpiry=new Dictionary<string,DateTime>(expiry,Comparer);
                foreach(var name in dirty)
                {
                    nextRows.Remove(name);nextExpiry.Remove(name);
                    if(!current.ContainsKey(name))continue;
                    List<DnsCacheRecord> records;
                    if(!replacement.TryGetValue(name,out records))records=new List<DnsCacheRecord>();
                    if(records.Count!=0)nextRows[name]=records;
                    nextExpiry[name]=Expiry(now,records);
                }
                rows=nextRows;expiry=nextExpiry;
            }
            else Quiet++;
            index=current;
            // A full read is an independent guard against changes invisible to the index/ETW.
            if(now-lastFull>=TimeSpan.FromSeconds(AuditSeconds))Full(now,readFull,log,true,events,readIndex,readNames);
            return Flatten(rows);
        }
    }
}
