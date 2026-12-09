using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net;
using System.Linq;
using System.Runtime.InteropServices;

namespace RouteMyHide.Windows
{
    // Undocumented cache index, documented cache-only record lookup. No wire queries,
    // flushes, configuration changes or filtering by the user's domain rules here.
    // The Windows ABI is verified by live WMI parity before this reader is selected.
    internal sealed class DnsIndexEntry
    {
        internal string Signature;
        internal bool Alias;
        internal bool Dname;
        internal IReadOnlyList<DnsQueryKey> Queries;
        // Null means the chain is not proven. It must remain conservatively invalidated.
        internal HashSet<string> Dependencies;
        internal bool ChainObserved;
    }
    internal sealed class DnsQueryKey
    {
        internal readonly string Name;
        internal readonly ushort Type;
        internal DnsQueryKey(string name,ushort type){Name=name;Type=type;}
    }
    internal static class DnsApiCacheReader
    {
        [StructLayout(LayoutKind.Sequential)]
        private struct CacheEntry
        {
            internal IntPtr Next, Name;
            internal ushort Type1, Type2, Type3;
        }
        [StructLayout(LayoutKind.Sequential)]
        private struct RecordHeader
        {
            internal IntPtr Next, Name;
            internal ushort Type, DataLength;
            internal uint Flags, Ttl, Reserved;
        }
        private static readonly bool ValidLayout=LayoutValid();
        private const uint CacheOnlyFlags=0x10 | 0x40 | 0x1000 | 0x8000;
        private static readonly string[] ModeNames={"RC9 original", "index+ADDRS / no FQDN flag", "index+ADDRS / FQDN flag", "all host names / A+AAAA+ADDRS", "all host names / A+AAAA / documented flags", "all host names / A+AAAA+ADDRS / no hosts exclusion", "all host names / A+AAAA / no hosts exclusion"};
        private static int selectedMode=-1;
        private static int planHits,planMisses;
        internal static string PlanStatistics {get{return "planHits="+System.Threading.Volatile.Read(ref planHits)+" planMisses="+System.Threading.Volatile.Read(ref planMisses);}}
        internal static string SelectedMode { get { return selectedMode<0?"unverified":ModeNames[selectedMode]; } }
        private static uint FlagsFor(int mode)
        {
            if(mode==0||mode==2)return CacheOnlyFlags;
            if(mode==4)return 0x10u|0x40u|0x1000u;
            if(mode==5||mode==6)return 0x10u|0x8000u;
            return 0x10u|0x40u|0x8000u;
        }
        private static bool HostCandidate(string name)
        {
            return Uri.CheckHostName(name.TrimEnd('.'))==UriHostNameType.Dns;
        }
        [DllImport("dnsapi.dll", ExactSpelling=true, SetLastError=true)]
        [return:MarshalAs(UnmanagedType.Bool)]
        private static extern bool DnsGetCacheDataTable(out IntPtr table);
        [DllImport("dnsapi.dll", ExactSpelling=true, CharSet=CharSet.Unicode)]
        private static extern int DnsQuery_W(string name,ushort type,uint options,IntPtr servers,out IntPtr records,IntPtr reserved);
        [DllImport("dnsapi.dll", ExactSpelling=true)]
        private static extern void DnsFree(IntPtr pointer,int freeType);
        private static void AddQuery(List<DnsQueryKey> queries,HashSet<string> keys,string name,ushort type)
        {
            // The route engine consumes only A/AAAA records. CNAME and DNAME may
            // have address chains cached under the alias; explicitly look up both families.
            if(type==5||type==39)
            {
                AddQuery(queries,keys,name,1);
                AddQuery(queries,keys,name,28);
                return;
            }
            if(type!=1&&type!=28&&type!=248)return;
            if(keys.Add(name+"|"+type))queries.Add(new DnsQueryKey(name,type));
        }
        private static void AddNodeQueries(int mode,string name,ushort first,ushort second,ushort third,List<DnsQueryKey> queries,HashSet<string> keys)
        {
            AddNodeType(mode,name,first,queries,keys);AddNodeType(mode,name,second,queries,keys);AddNodeType(mode,name,third,queries,keys);
            if(mode>=3&&HostCandidate(name))
            {
                AddQuery(queries,keys,name,1);AddQuery(queries,keys,name,28);
                if(mode!=4&&mode!=6)AddQuery(queries,keys,name,248);
            }
        }
        private static void AddNodeType(int mode,string name,ushort type,List<DnsQueryKey> queries,HashSet<string> keys)
        {
            if(type==248){if(mode==0)return;AddQuery(queries,keys,name,1);AddQuery(queries,keys,name,28);if(mode==4||mode==6)return;}
            AddQuery(queries,keys,name,type);
        }
        // Pure query-plan cache. Never caches DNS answers, TTL, alias dependencies or
        // presence of a name. Each index scan still enumerates every native node.
        internal struct IndexNode
        {
            internal string Name;internal ushort First,Second,Third;
            internal bool Same(IndexNode other){return String.Equals(Name,other.Name,StringComparison.Ordinal)&&First==other.First&&Second==other.Second&&Third==other.Third;}
        }
        private sealed class Plan
        {
            internal int Mode;internal List<IndexNode> Nodes;internal string Signature;internal bool Alias,Dname;internal IReadOnlyList<DnsQueryKey> Queries;
            internal bool Matches(int mode,List<IndexNode> nodes)
            {
                if(Mode!=mode||Nodes.Count!=nodes.Count)return false;
                for(int i=0;i<nodes.Count;i++)if(!Nodes[i].Same(nodes[i]))return false;
                return true;
            }
        }
        internal static Dictionary<string,DnsIndexEntry> ReferenceIndexPlans(int mode,IEnumerable<IndexNode> nodes)
        {
            var queries=new List<DnsQueryKey>();var keys=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var kinds=new Dictionary<string,HashSet<ushort>>(StringComparer.OrdinalIgnoreCase);
            foreach(var node in nodes)
            {
                string name=node.Name.TrimEnd('.');HashSet<ushort> types;
                if(!kinds.TryGetValue(name,out types))kinds.Add(name,types=new HashSet<ushort>());
                types.Add(node.First);types.Add(node.Second);types.Add(node.Third);
                AddNodeQueries(mode,node.Name,node.First,node.Second,node.Third,queries,keys);
            }
            var result=new Dictionary<string,DnsIndexEntry>(StringComparer.OrdinalIgnoreCase);
            foreach(var group in queries.GroupBy(query=>query.Name.TrimEnd('.'),StringComparer.OrdinalIgnoreCase))
            {
                var types=kinds[group.Key];
                result.Add(group.Key,new DnsIndexEntry{Signature=String.Join(",",types.OrderBy(type=>type))+"|"+String.Join(",",group.Select(query=>query.Type).Distinct().OrderBy(type=>type)),Alias=types.Contains(5)||types.Contains(39),Dname=types.Contains(39),Queries=group.ToList().AsReadOnly()});
            }
            return result;
        }
        private static Dictionary<string,Plan> previousPlans=new Dictionary<string,Plan>(StringComparer.OrdinalIgnoreCase);
        internal static Dictionary<string,DnsIndexEntry> BuildIndexPlans(int mode,IEnumerable<IndexNode> nodes,out int reused)
        {
            var grouped=new Dictionary<string,List<IndexNode>>(StringComparer.OrdinalIgnoreCase);
            foreach(var node in nodes)
            {
                string normalized=node.Name.TrimEnd('.');List<IndexNode> list;
                if(!grouped.TryGetValue(normalized,out list))grouped.Add(normalized,list=new List<IndexNode>());
                list.Add(node);
            }
            var previous=System.Threading.Volatile.Read(ref previousPlans);
            var next=new Dictionary<string,Plan>(grouped.Count,StringComparer.OrdinalIgnoreCase);
            var result=new Dictionary<string,DnsIndexEntry>(grouped.Count,StringComparer.OrdinalIgnoreCase);reused=0;
            foreach(var pair in grouped)
            {
                Plan plan;
                if(previous.TryGetValue(pair.Key,out plan)&&plan.Matches(mode,pair.Value)){if(plan.Queries.Count!=0)reused++;}
                else
                {
                    var kinds=new HashSet<ushort>();var queries=new List<DnsQueryKey>();var keys=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    foreach(var node in pair.Value)
                    {
                        kinds.Add(node.First);kinds.Add(node.Second);kinds.Add(node.Third);
                        AddNodeQueries(mode,node.Name,node.First,node.Second,node.Third,queries,keys);
                    }
                    plan=new Plan{Mode=mode,Nodes=pair.Value,Signature=String.Join(",",kinds.OrderBy(kind=>kind))+"|"+String.Join(",",queries.Select(query=>query.Type).Distinct().OrderBy(kind=>kind)),Alias=kinds.Contains(5)||kinds.Contains(39),Dname=kinds.Contains(39),Queries=queries.AsReadOnly()};
                }
                next.Add(pair.Key,plan);
                if(plan.Queries.Count!=0)result.Add(pair.Key,new DnsIndexEntry{Signature=plan.Signature,Alias=plan.Alias,Dname=plan.Dname,Queries=plan.Queries});
            }
            System.Threading.Volatile.Write(ref previousPlans,next);
            return result;
        }
        internal static bool LayoutValid()
        {
            return Marshal.OffsetOf(typeof(CacheEntry),"Name").ToInt32()==IntPtr.Size
                && Marshal.OffsetOf(typeof(CacheEntry),"Type1").ToInt32()==2*IntPtr.Size
                && Marshal.OffsetOf(typeof(CacheEntry),"Type3").ToInt32()==2*IntPtr.Size+4
                && Marshal.SizeOf(typeof(RecordHeader))==2*IntPtr.Size+16
                && Marshal.OffsetOf(typeof(RecordHeader),"Flags").ToInt32()==2*IntPtr.Size+4;
        }
        internal static List<DnsCacheRecord> Read()
        {
            if(selectedMode<0)throw new InvalidOperationException("DNSAPI mode not verified.");
            return ReadMode(selectedMode,null);
        }
        // Every candidate is evaluated independently against bracketing WMI snapshots.
        // No union with WMI, no relaxed parity, no live route changes during selection.
        internal static bool SelectMode(Action<string> log)
        {
            List<DnsCacheRecord> reference;
            return SelectMode(log,out reference,true);
        }
        internal static bool SelectMode(Action<string> log,out List<DnsCacheRecord> verifiedReference,bool detailed)
        {
            Dictionary<string,DnsIndexEntry> unusedIndex;List<DnsCacheRecord> unusedRows;
            return SelectMode(log,out verifiedReference,detailed,false,out unusedIndex,out unusedRows);
        }
        internal static bool SelectMode(Action<string> log,out List<DnsCacheRecord> verifiedReference,bool detailed,bool capture,out Dictionary<string,DnsIndexEntry> verifiedIndex,out List<DnsCacheRecord> verifiedRows)
        {
            verifiedReference=null;verifiedIndex=null;verifiedRows=null;selectedMode=-1;
            var culture=System.Globalization.CultureInfo.InvariantCulture;
            // Mode 5 matched all 142 reference rows on the target PC. Try its
            // A/AAAA-only variant first (ADDRS returned 9701 repeatedly).
            // Never select either variant without a fresh full parity check.
            foreach(int mode in new[]{6,5,4,3,2,1,0})
            {
                var diagnostics=new List<string>();
                try
                {
                    var watch=Stopwatch.StartNew();var before=DnsCacheReader.ReadNative();double beforeMs=watch.Elapsed.TotalMilliseconds;
                    double diagnosticMs=0;
                    if(detailed)
                    {
                        var referenceNames=new HashSet<string>(before.Select(record=>record.Entry),StringComparer.OrdinalIgnoreCase);
                        watch.Restart();ReadMode(mode,diagnostics,referenceNames);diagnosticMs=watch.Elapsed.TotalMilliseconds;
                    }
                    // Time a normal snapshot without diagnostic collection.
                    var plans=capture?new Dictionary<string,DnsIndexEntry>(StringComparer.OrdinalIgnoreCase):null;
                    watch.Restart();var candidate=ReadMode(mode,null,null,false,null,plans);double directMs=watch.Elapsed.TotalMilliseconds;
                    watch.Restart();var after=DnsCacheReader.ReadNative();double afterMs=watch.Elapsed.TotalMilliseconds;
                    string detail;
                    bool parity=DnsCacheReader.Equivalent(before,candidate,after,out detail)&&before.Count>0&&candidate.Count>0&&after.Count>0;
                    bool faster=directMs<(beforeMs+afterMs)/2;
                    log("    MODE "+mode+" "+ModeNames[mode]+" flags=0x"+FlagsFor(mode).ToString("X")+" parity="+parity+" faster="+faster+" direct_ms="+directMs.ToString("F3",culture)+" WMI_ms="+((beforeMs+afterMs)/2).ToString("F3",culture)+" diagnostic_ms="+diagnosticMs.ToString("F3",culture)+" | "+detail);
                    foreach(string line in diagnostics)log("      "+line);
                    if(parity){selectedMode=mode;verifiedReference=after;verifiedIndex=plans;verifiedRows=capture?candidate:null;log("    SELECTED DNSAPI mode="+mode+" "+SelectedMode+"; parity verified, wall time informational only");return true;}
                    var actual=new HashSet<string>(candidate.Select(record=>record.Key),StringComparer.OrdinalIgnoreCase);
                    var stable=new HashSet<string>(before.Select(record=>record.Key),StringComparer.OrdinalIgnoreCase);
                    stable.IntersectWith(after.Select(record=>record.Key));
                    foreach(string missing in stable.Except(actual,StringComparer.OrdinalIgnoreCase).Take(20))log("      missing: "+missing);
                }
                catch(Exception error){log("    MODE "+mode+" "+ModeNames[mode]+" rejected: "+error.GetBaseException().Message);foreach(string line in diagnostics)log("      "+line);}
            }
            return false;
        }
        // Only used by the controlled ETW experiment; two public example names, no DNS configuration changes.
        internal static int ProfileNetworkQuery(string name,ushort type)
        {
            IntPtr records=IntPtr.Zero;
            try{return DnsQuery_W(name,type,0x8u|0x1000u,IntPtr.Zero,out records,IntPtr.Zero);}
            finally{if(records!=IntPtr.Zero)DnsFree(records,1);}
        }
        internal static List<DnsCacheRecord> ProfileRead(bool indexOnly,HashSet<string> names=null)
        {
            if(selectedMode<0)throw new InvalidOperationException("DNSAPI not verified");
            return ReadMode(selectedMode,null,null,indexOnly,names);
        }
        internal static Dictionary<string,DnsIndexEntry> ReadIndex()
        {
            var index=new Dictionary<string,DnsIndexEntry>(StringComparer.OrdinalIgnoreCase);
            if(selectedMode<0)throw new InvalidOperationException("DNSAPI not verified");
            ReadMode(selectedMode,null,null,true,null,index);
            return index;
        }
        internal static List<DnsCacheRecord> ReadIndexed(Dictionary<string,DnsIndexEntry> index)
        {
            if(selectedMode<0)throw new InvalidOperationException("DNSAPI not verified");
            return ReadMode(selectedMode,null,null,false,null,index);
        }
        internal static List<DnsCacheRecord> ReadNames(Dictionary<string,DnsIndexEntry> index,HashSet<string> names)
        {
            if(selectedMode<0)throw new InvalidOperationException("DNSAPI not verified");
            return names.Count==0?new List<DnsCacheRecord>():ReadMode(selectedMode,null,null,false,names,null,index);
        }
        // An explicit, unambiguous chain must connect the requested name to every
        // returned address owner. Missing/negative chains, DNAME, loops or conflicting
        // links are not inferred from IP equality: they use RC12 conservative invalidation.
        internal sealed class AliasChain
        {
            private static readonly StringComparer Comparer=StringComparer.OrdinalIgnoreCase;
            private readonly string name;
            private readonly Dictionary<string,string> edges=new Dictionary<string,string>(Comparer);
            private readonly HashSet<string> owners=new HashSet<string>(Comparer);
            internal bool Uncertain;
            internal bool HasAlias {get{return edges.Count!=0||owners.Any(owner=>!Comparer.Equals(owner,name))||Uncertain;}}
            internal AliasChain(string entry){name=entry;}
            internal void Add(string owner,string target)
            {
                if(String.IsNullOrWhiteSpace(owner)||String.IsNullOrWhiteSpace(target)){Uncertain=true;return;}
                owner=owner.TrimEnd('.');target=target.TrimEnd('.');
                string previous;
                if(edges.TryGetValue(owner,out previous)&&!Comparer.Equals(previous,target))Uncertain=true;
                else edges[owner]=target;
            }
            internal void AddOwner(string owner){if(String.IsNullOrWhiteSpace(owner))Uncertain=true;else owners.Add(owner.TrimEnd('.'));}
            internal HashSet<string> Resolve(bool alias,bool dname)
            {
                if(!alias||dname||Uncertain||owners.Count==0)return null;
                var path=new HashSet<string>(Comparer);string cursor=name,next;
                while(true)
                {
                    if(!path.Add(cursor))return null;
                    if(!edges.TryGetValue(cursor,out next))break;
                    cursor=next;
                }
                if(path.Count<2||edges.Count!=path.Count-1||!owners.All(owner=>Comparer.Equals(owner,cursor)))return null;
                return path;
            }
        }
        private static List<DnsCacheRecord> ReadMode(int mode,List<string> diagnostics,HashSet<string> referenceNames=null,bool indexOnly=false,HashSet<string> onlyNames=null,Dictionary<string,DnsIndexEntry> capturedIndex=null,Dictionary<string,DnsIndexEntry> reuseIndex=null)
        {
            if(!ValidLayout)throw new InvalidOperationException("Unsupported DNS record ABI layout.");
            IntPtr table=IntPtr.Zero;
            var queries=new List<DnsQueryKey>();
            var keys=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var visited=new HashSet<IntPtr>();
            var deadline=Stopwatch.StartNew();
            var planNodes=indexOnly&&capturedIndex!=null&&diagnostics==null?new List<IndexNode>():null;
            var rawTypes=capturedIndex==null||planNodes!=null?null:new Dictionary<string,HashSet<ushort>>(StringComparer.OrdinalIgnoreCase);
            var indexNames=diagnostics==null?null:new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var typeCounts=diagnostics==null?null:new Dictionary<ushort,int>();
            var statusCounts=diagnostics==null?null:new Dictionary<int,int>();
            int invalidNames=0;
            bool complete=false;
            if(reuseIndex!=null)
            {
                foreach(var name in onlyNames)
                {
                    DnsIndexEntry entry;
                    if(!reuseIndex.TryGetValue(name,out entry)||entry.Queries==null)throw new InvalidOperationException("Missing DNS query plan: "+name);
                    queries.AddRange(entry.Queries);
                }
                complete=true;
            }
            else try
            {
                if(!DnsGetCacheDataTable(out table))throw new InvalidOperationException("DnsGetCacheDataTable failed: "+Marshal.GetLastWin32Error());
                IntPtr node=table;
                while(node!=IntPtr.Zero)
                {
                    if(!visited.Add(node))throw new InvalidOperationException("DNS cache index cycle.");
                    var entry=(CacheEntry)Marshal.PtrToStructure(node,typeof(CacheEntry));
                    string name=Marshal.PtrToStringUni(entry.Name);
                    if(String.IsNullOrWhiteSpace(name)||name.Length>1024)throw new InvalidOperationException("Invalid DNS cache index name.");
                    if(planNodes!=null){planNodes.Add(new IndexNode{Name=name,First=entry.Type1,Second=entry.Type2,Third=entry.Type3});node=entry.Next;continue;}
                    if(indexNames!=null)indexNames.Add(name.TrimEnd('.'));
                    if(rawTypes!=null)
                    {
                        string normalized=name.TrimEnd('.');
                        HashSet<ushort> kinds;
                        if(!rawTypes.TryGetValue(normalized,out kinds))rawTypes.Add(normalized,kinds=new HashSet<ushort>());
                        kinds.Add(entry.Type1);kinds.Add(entry.Type2);kinds.Add(entry.Type3);
                    }
                    if(diagnostics!=null)foreach(ushort type in new[]{entry.Type1,entry.Type2,entry.Type3}){int count;typeCounts.TryGetValue(type,out count);typeCounts[type]=count+1;}
                    AddNodeQueries(mode,name,entry.Type1,entry.Type2,entry.Type3,queries,keys);
                    node=entry.Next;
                }
                // The native API may truncate large caches at its platform limit.
                if(visited.Count>=15000)throw new InvalidOperationException("DNS cache index reached possible truncation limit.");
                if(diagnostics!=null)diagnostics.Add("index_nodes="+visited.Count+" query_keys="+queries.Count+" index_types="+String.Join(",",typeCounts.OrderBy(pair=>pair.Key).Select(pair=>pair.Key+":"+pair.Value)));
                if(referenceNames!=null&&indexNames!=null)
                {
                    var absent=referenceNames.Except(indexNames,StringComparer.OrdinalIgnoreCase).ToList();
                    diagnostics.Add("reference_entry_names="+referenceNames.Count+" missing_from_index="+absent.Count);
                    foreach(string name in absent.Take(20))diagnostics.Add("index_missing: "+name);
                }
                complete=true;
            }
            finally
            {
                // Index nodes and their names are flat DNS allocations, NOT DNS_RECORDs.
                // Free the original head too, and never free the same node twice.
                visited.Clear();
                while(table!=IntPtr.Zero&&visited.Add(table))
                {
                    IntPtr current=table;
                    var entry=(CacheEntry)Marshal.PtrToStructure(current,typeof(CacheEntry));
                    table=entry.Next;
                    if(entry.Name!=IntPtr.Zero)DnsFree(entry.Name,0);
                    DnsFree(current,0);
                }
            }
            if(!complete)throw new InvalidOperationException("Incomplete DNS cache index.");
            var result=new List<DnsCacheRecord>();
            if(planNodes!=null)
            {
                int reused;var plans=BuildIndexPlans(mode,planNodes,out reused);
                capturedIndex.Clear();foreach(var pair in plans)capturedIndex.Add(pair.Key,pair.Value);
                System.Threading.Interlocked.Add(ref planHits,reused);System.Threading.Interlocked.Add(ref planMisses,plans.Count-reused);
                return result;
            }
            if(capturedIndex!=null)
            {
                capturedIndex.Clear();
                foreach(var group in queries.GroupBy(query=>query.Name.TrimEnd('.'),StringComparer.OrdinalIgnoreCase))
                {
                    var kinds=rawTypes[group.Key];
                    capturedIndex.Add(group.Key,new DnsIndexEntry{Signature=String.Join(",",kinds.OrderBy(kind=>kind))+"|"+String.Join(",",group.Select(query=>query.Type).Distinct().OrderBy(kind=>kind)),Alias=kinds.Contains(5)||kinds.Contains(39),Dname=kinds.Contains(39),Queries=group.ToList().AsReadOnly()});
                }
            }
            if(indexOnly)return result;
            var rowKeys=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var metadata=reuseIndex??capturedIndex;
            var chains=new Dictionary<string,AliasChain>(StringComparer.OrdinalIgnoreCase);
            int dataOffset=Marshal.SizeOf(typeof(RecordHeader));
            int diagnosticErrors=0;
            foreach(var query in queries)
            {
                if(onlyNames!=null&&!onlyNames.Contains(query.Name.TrimEnd('.')))continue;
                if(deadline.ElapsedMilliseconds>4000)throw new TimeoutException("Direct DNS cache snapshot exceeded 4 s.");
                AliasChain chain=null;
                if(metadata!=null)
                {
                    string entryName=query.Name.TrimEnd('.');
                    if(!chains.TryGetValue(entryName,out chain))chains.Add(entryName,chain=new AliasChain(entryName));
                }
                IntPtr records=IntPtr.Zero;
                try
                {
                    int status=DnsQuery_W(query.Name,query.Type,FlagsFor(mode),IntPtr.Zero,out records,IntPtr.Zero);
                    if(diagnostics!=null)
                    {
                        int count;statusCounts.TryGetValue(status,out count);statusCounts[status]=count+1;
                        if(status!=0&&diagnosticErrors++<30)diagnostics.Add("query_status_detail="+status+" type="+query.Type+" name="+query.Name.Replace("\r","\\r").Replace("\n","\\n"));
                    }
                    // Negative cache / entry expired between index and record lookup.
                    if(status==9501||status==9701||status==9003)continue;
                    // ADDRS is not accepted by all builds. For broadened probes, treat
                    // unsupported combined-type lookup as absent, not a successful row.
                    // Separate A/AAAA queries and full parity are still mandatory.
                    if(mode!=0&&query.Type==248&&(status==123||status==87||status==50||status==9551)){invalidNames++;continue;}
                    if(mode>=3&&status==123&&!HostCandidate(query.Name)){invalidNames++;continue;}
                    if(status!=0)throw new InvalidOperationException("Cache-only DnsQuery_W status="+status+" type="+query.Type+" name="+query.Name.Replace("\r","\\r").Replace("\n","\\n")+" length="+query.Name.Length);
                    visited.Clear();
                    for(IntPtr node=records;node!=IntPtr.Zero;)
                    {
                        if(!visited.Add(node)||visited.Count>15000)throw new InvalidOperationException("Invalid DNS record chain.");
                        var header=(RecordHeader)Marshal.PtrToStructure(node,typeof(RecordHeader));
                        if(chain!=null)
                        {
                            if(header.Type==39)chain.Uncertain=true;
                            if(header.Type==5)
                            {
                                string ownerName=Marshal.PtrToStringUni(header.Name);
                                // DNS_RECORDW.Data.CNAME is DNS_PTR_DATAW (a PWSTR).
                                // On uncertain data do not optimize this chain.
                                if(header.DataLength<IntPtr.Size)chain.Uncertain=true;
                                else
                                {
                                    IntPtr targetPointer=Marshal.ReadIntPtr(node,dataOffset);
                                    string targetName=targetPointer==IntPtr.Zero?null:Marshal.PtrToStringUni(targetPointer);
                                    chain.Add(ownerName,targetName);
                                }
                            }
                            if(header.Type==1||header.Type==28)chain.AddOwner(Marshal.PtrToStringUni(header.Name));
                        }
                        int size=header.Type==1?4:header.Type==28?16:0;
                        if(size!=0)
                        {
                            if(header.DataLength<size)throw new InvalidOperationException("Truncated DNS address record.");
                            var bytes=new byte[size]; Marshal.Copy(IntPtr.Add(node,dataOffset),bytes,0,size);
                            var address=new IPAddress(bytes);
                            if(Discovery.PublicAddress(address))
                            {
                                string owner=Marshal.PtrToStringUni(header.Name);
                                if(String.IsNullOrWhiteSpace(owner))throw new InvalidOperationException("DNS address has no owner.");
                                var row=new DnsCacheRecord{Entry=query.Name.TrimEnd('.'),Name=owner.TrimEnd('.'),Address=address,TtlSeconds=header.Ttl};
                                if(rowKeys.Add(row.Key))result.Add(row);
                            }
                        }
                        node=header.Next;
                    }
                }
                finally {if(records!=IntPtr.Zero)DnsFree(records,1);}
            }
            if(metadata!=null)
            {
                foreach(var pair in chains)
                {
                    var entry=metadata[pair.Key];
                    entry.ChainObserved=pair.Value.HasAlias;
                    entry.Dependencies=pair.Value.Resolve(entry.Alias||entry.ChainObserved,entry.Dname);
                }
            }
            if(diagnostics!=null)diagnostics.Add("query_status="+String.Join(",",statusCounts.OrderBy(pair=>pair.Key).Select(pair=>pair.Key+":"+pair.Value))+" unsupported_or_invalid="+invalidNames+" public_rows="+result.Count);
            return result;
        }
    }
}
