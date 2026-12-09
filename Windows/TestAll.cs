using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Security.Principal;
using System.Text;
using System.Threading;
using RouteMyHide.Core;
using RouteMyHideApp;

namespace RouteMyHide.Windows
{
    internal static class TestAll
    {
        private static readonly string DataFolder=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"RouteMyHide");
        private static readonly string Executable=System.Reflection.Assembly.GetExecutingAssembly().Location;
        private static readonly IPAddress CrashAddress=IPAddress.Parse("198.51.100.173");
        private static string Ledger {get{return Path.Combine(DataFolder,"owned-routes.json");}}
        private static bool EmptyLedger(){return OwnedRouteJournal.Read(Ledger).Count==0;}
        private static void Need(bool value,string message){if(!value)throw new InvalidOperationException(message);}
        private static string Quote(string value){return "\""+value+"\"";}
        private sealed class InlineProgress : IProgress<string>
        {
            private readonly Action<string> write;
            internal InlineProgress(Action<string> action){write=action;}
            public void Report(string line){write(line);}
        }
        private sealed class Report : IDisposable
        {
            private readonly StreamWriter file;
            internal int Failures, Warnings, Passes, Skips;
            internal Report(string path){file=new StreamWriter(path,false,new UTF8Encoding(true));file.AutoFlush=true;}
            internal void Write(string line){file.WriteLine(line);if(line.StartsWith("[ОШИБКА]"))Failures++;else if(line.StartsWith("[OK]"))Passes++;else if(line.StartsWith("[ПРОПУСК]"))Skips++;else if(line.StartsWith("[ВНИМАНИЕ]"))Warnings++;}
            internal bool Step(string name,Action action){try{action();Write("[OK] "+name);return true;}catch(Exception error){Write("[ОШИБКА] "+name+": "+error.GetBaseException().Message);return false;}}
            public void Dispose(){file.Dispose();}
        }
        private static void TestDnsEvents(Report report)
        {
            try
            {
                if(!DnsEventObserver.ChannelEnabled()){report.Write("[ПРОПУСК] Live DNS events: Windows DNS Client log disabled; TestAll does not change it.");return;}
                using(var observer=new DnsEventObserver())
                {
                    observer.Start();
                    var lookup=System.Threading.Tasks.Task.Run(()=>{try{Dns.GetHostAddresses("example.com");}catch(System.Net.Sockets.SocketException){}});
                    lookup.Wait(4000);
                    var deadline=DateTime.UtcNow.AddSeconds(4);bool received=false;int lost;string warning;
                    do
                    {
                        var events=observer.Drain(3000,out lost,out warning);
                        if(!String.IsNullOrEmpty(warning))throw new InvalidOperationException(warning);
                        if(events.Any(row=>String.Equals(row.Host,"example.com",StringComparison.OrdinalIgnoreCase))){received=true;break;}
                        Thread.Sleep(100);
                    }while(DateTime.UtcNow<deadline);
                    if(received)report.Write("[OK] Live DNS event subscription: example.com observed");
                    else report.Write("[ПРОПУСК] Live DNS subscription opened, but no matching DNS event arrived (cache/provider may suppress it).");
                }
            }
            catch(Exception error){report.Write("[ОШИБКА] Live DNS event subscription: "+error.GetBaseException().Message);}
        }
        private static void TestEtwSignal(Report report)
        {
            try
            {
                DnsEtwSignal.RecoverOrphan(report.Write);
                using(var observer=new DnsEtwSignal(report.Write))
                {
                    observer.Start();
                    var lookup=System.Threading.Tasks.Task.Run(()=>{try{Dns.GetHostAddresses("example.com");}catch(System.Net.Sockets.SocketException){}});
                    lookup.Wait(5000);
                    var deadline=DateTime.UtcNow.AddSeconds(6);
                    while(!observer.Healthy&&DateTime.UtcNow<deadline)Thread.Sleep(100);
                    observer.CheckLoss();
                    if(observer.Healthy)report.Write("[OK] Live real-time DNS ETW: completion events received; generation="+observer.Generation);
                    else report.Write("[ПРОПУСК] Live DNS ETW not verified; RC5 polling remains active: "+observer.State);
                }
            }
            catch(Exception error){report.Write("[ПРОПУСК] Real-time ETW unavailable; RC5 polling remains active: "+error.GetBaseException().Message);}
        }
        private static void TestIncrementalModel()
        {
            var cache=new IncrementalDnsSnapshot();
            var names=new Dictionary<string,DnsIndexEntry>(StringComparer.OrdinalIgnoreCase);
            var data=new List<DnsCacheRecord>();
            var now=new DateTime(2026,1,1,0,0,0,DateTimeKind.Utc);
            Func<string,string,string,DnsCacheRecord> row=(entry,owner,address)=>new DnsCacheRecord{Entry=entry,Name=owner,Address=IPAddress.Parse(address),TtlSeconds=120};
            names.Add("alias.example",new DnsIndexEntry{Signature="5",Alias=true});
            names.Add("target.example",new DnsIndexEntry{Signature="1"});
            names.Add("other.example",new DnsIndexEntry{Signature="1"});
            data.Add(row("alias.example","target.example","8.8.8.8"));
            data.Add(row("target.example","target.example","8.8.8.8"));
            data.Add(row("other.example","other.example","1.1.1.1"));
            Func<Dictionary<string,DnsIndexEntry>> indexRead=()=>new Dictionary<string,DnsIndexEntry>(names,StringComparer.OrdinalIgnoreCase);
            Func<Dictionary<string,DnsIndexEntry>,HashSet<string>,List<DnsCacheRecord>> targetRead=(queryIndex,dirty)=>data.Where(item=>dirty.Contains(item.Entry)).ToList();
            Func<Dictionary<string,DnsIndexEntry>,List<DnsCacheRecord>> fullRead=destination=>{foreach(var pair in names)destination.Add(pair.Key,pair.Value);return data.ToList();};
            Func<int,string[],List<DnsCacheRecord>> update=(seconds,dirty)=>cache.Update(now.AddSeconds(seconds),new HashSet<string>(dirty,StringComparer.OrdinalIgnoreCase),indexRead,targetRead,fullRead,ignored=>{});
            Need(update(0,new string[0]).Count==3&&cache.FullReads==1,"Initial snapshot lost rows");
            Need(update(1,new string[0]).Count==3&&cache.TargetedReads==0&&cache.Quiet==1,"Quiet snapshot performed address query");
            data[0]=row("alias.example","target.example","1.1.1.1");
            data[1]=row("target.example","target.example","1.1.1.1");
            var changed=update(2,new[]{"target.example"});
            Need(changed.Count==3&&changed.All(item=>item.Address.Equals(IPAddress.Parse("1.1.1.1"))),"Alias change or shared IP lost");
            names.Add("v6.example",new DnsIndexEntry{Signature="28"});
            data.Add(row("v6.example","v6.example","2001:4860:4860::8888"));
            Need(update(3,new string[0]).Count==4,"Index-only insertion / IPv6 lost");
            names.Remove("other.example");data.RemoveAll(item=>item.Entry=="other.example");
            Need(update(4,new string[0]).Count==3,"Removed name retained in snapshot");
            data.RemoveAll(item=>item.Entry=="v6.example");
            Need(update(5,new[]{"v6.example"}).Count==2,"Negative response retained old address");
            data.Add(row("v6.example","v6.example","2001:4860:4860::8844"));
            Need(update(6,new[]{"v6.example"}).Count==3,"Negative-to-positive transition missed");
            Need(update(21,new string[0]).Count==3&&cache.Audits==1,"Full audit did not execute");
            data[0]=row("alias.example","target.example","9.9.9.9");
            bool rejected=false;
            Need(update(42,new string[0]).Any(item=>item.Address.Equals(IPAddress.Parse("9.9.9.9")))&&cache.Corrections==1,"Independent audit did not repair stale address immediately");
            try{update(46,new string[0]);}catch(InvalidOperationException failure){rejected=failure.Message.StartsWith("Incremental DNS audit mismatch",StringComparison.Ordinal);}
            Need(rejected,"Stable invisible address change was not rejected by audit");
            // Verify that an unrelated alias is not refreshed and that intermediate
            // CNAME changes propagate to the dependent alias; uncertain chains stay safe.
            var linked=new DnsApiCacheReader.AliasChain("one.example");
            linked.Add("one.example","middle.example");linked.Add("middle.example","end.example");linked.AddOwner("end.example");
            var deps=linked.Resolve(true,false);
            Need(deps!=null&&deps.SetEquals(new[]{"one.example","middle.example","end.example"}),"Complete CNAME path not retained");
            var ambiguous=new DnsApiCacheReader.AliasChain("one.example");
            ambiguous.Add("one.example","middle.example");ambiguous.Add("one.example","other.example");ambiguous.AddOwner("middle.example");
            Need(ambiguous.Resolve(true,false)==null&&linked.Resolve(true,true)==null,"Ambiguous/DNAME chain incorrectly optimized");
            var selective=new IncrementalDnsSnapshot();
            var plan=new Dictionary<string,DnsIndexEntry>(StringComparer.OrdinalIgnoreCase){
                {"one.example",new DnsIndexEntry{Signature="5",Alias=true,Dependencies=deps}},
                {"unrelated.example",new DnsIndexEntry{Signature="5",Alias=true,Dependencies=new HashSet<string>(new[]{"unrelated.example","else.example"},StringComparer.OrdinalIgnoreCase)}},
                {"unknown.example",new DnsIndexEntry{Signature="5",Alias=true}},
                {"middle.example",new DnsIndexEntry{Signature="5",Alias=true,Dependencies=new HashSet<string>(new[]{"middle.example","end.example"},StringComparer.OrdinalIgnoreCase)}}};
            Func<Dictionary<string,DnsIndexEntry>> planRead=()=>plan.ToDictionary(pair=>pair.Key,pair=>new DnsIndexEntry{Signature=pair.Value.Signature,Alias=pair.Value.Alias},StringComparer.OrdinalIgnoreCase);
            Func<Dictionary<string,DnsIndexEntry>,List<DnsCacheRecord>> planFull=destination=>{foreach(var pair in plan)destination.Add(pair.Key,pair.Value);return new List<DnsCacheRecord>();};
            HashSet<string> lookedUp=null;
            Func<Dictionary<string,DnsIndexEntry>,HashSet<string>,List<DnsCacheRecord>> planTarget=(queryIndex,dirty)=>{lookedUp=dirty;return new List<DnsCacheRecord>();};
            selective.Update(now,new HashSet<string>(StringComparer.OrdinalIgnoreCase),planRead,planTarget,planFull,ignored=>{});
            selective.Update(now.AddSeconds(1),new HashSet<string>(new[]{"middle.example"},StringComparer.OrdinalIgnoreCase),planRead,planTarget,planFull,ignored=>{});
            Need(lookedUp!=null&&lookedUp.SetEquals(new[]{"one.example","middle.example","unknown.example"}),"Selective CNAME invalidation/unknown fallback failed");
            // Extra-only audit: full baseline + first full audit, then one
            // targeted confirmation. A genuinely missing address uses two full reads.
            var auditCache=new IncrementalDnsSnapshot();
            var auditRows=new List<DnsCacheRecord>{row("target.example","target.example","8.8.8.8"),row("target.example","target.example","1.1.1.1"),row("other.example","other.example","9.9.9.9")};
            Func<Dictionary<string,DnsIndexEntry>> auditIndex=()=>new Dictionary<string,DnsIndexEntry>(StringComparer.OrdinalIgnoreCase){{"target.example",new DnsIndexEntry{Signature="1"}},{"other.example",new DnsIndexEntry{Signature="1"}}};
            Func<Dictionary<string,DnsIndexEntry>,List<DnsCacheRecord>> auditFull=destination=>{foreach(var pair in auditIndex())destination.Add(pair.Key,pair.Value);return auditRows.ToList();};
            HashSet<string> confirmedNames=null;
            Func<Dictionary<string,DnsIndexEntry>,HashSet<string>,List<DnsCacheRecord>> auditTarget=(queryIndex,dirty)=>{confirmedNames=new HashSet<string>(dirty,StringComparer.OrdinalIgnoreCase);return auditRows.Where(item=>dirty.Contains(item.Entry)).ToList();};
            Func<int,List<DnsCacheRecord>> runAudit=seconds=>auditCache.Update(now.AddSeconds(seconds),new HashSet<string>(StringComparer.OrdinalIgnoreCase),auditIndex,auditTarget,auditFull,ignored=>{});
            Need(runAudit(0).Count==3,"Audit baseline incomplete");
            auditRows.RemoveAt(0);
            Need(runAudit(12).Count==2&&auditCache.FullReads==2&&auditCache.AuditTargeted==1&&confirmedNames.SetEquals(new[]{"target.example"}),"Extra-only audit not confirmed by targeted read");
            // The unexplained stable discrepancy must still be rejected after grace.
            bool extraRejected=false;try{runAudit(16);}catch(InvalidOperationException failure){extraRejected=failure.Message.StartsWith("Incremental DNS audit mismatch",StringComparison.Ordinal);}
            Need(extraRejected,"Extra-only audit weakened fallback");
            auditCache.Reset();runAudit(20);
            auditRows.Add(row("other.example","other.example","8.8.4.4"));
            int fullBefore=auditCache.FullReads;
            Need(runAudit(32).Count==3&&auditCache.FullReads==fullBefore+2,"Missing address did not require independent full repeat");
            var bytes=Encoding.Unicode.GetBytes("Example.COM.\0rest");
            Need(DnsEtwSignal.DecodeLeadingName(bytes,bytes.Length)=="Example.COM","3020 leading name decode");
            Need(DnsEtwSignal.DecodeLeadingName(new byte[]{65,0,66,0},4)==null,"Unterminated event accepted");
        }
        private static void TestIncrementalLive(Report report)
        {
            DnsEtwSignal.RecoverOrphan(report.Write);
            using(var observer=new DnsEtwSignal(report.Write,3020))
            {
                observer.Start();Need(observer.AddressNamesReady,"3020 name mode not available");
                var cache=new IncrementalDnsSnapshot();
                cache.Update(DateTime.UtcNow,observer.DrainNames(),DnsApiCacheReader.ReadIndex,DnsApiCacheReader.ReadNames,DnsApiCacheReader.ReadIndexed,report.Write);
                // The exact control workload used by RC11; no cache flush or DNS reconfiguration.
                foreach(string host in new[]{"example.com","example.org"})
                    foreach(ushort type in new ushort[]{1,28})
                        report.Write("    RC15 control DNS "+host+" type="+type+" status="+DnsApiCacheReader.ProfileNetworkQuery(host,type));
                var dirty=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                var deadline=DateTime.UtcNow.AddSeconds(6);
                do{Thread.Sleep(200);dirty.UnionWith(observer.DrainNames());}while(DateTime.UtcNow<deadline&&(!dirty.Contains("example.com")||!dirty.Contains("example.org")));
                observer.CheckLoss();Need(observer.AddressNamesReady,"3020 loss during live test");
                Need(dirty.Contains("example.com")&&dirty.Contains("example.org"),"3020 control names not delivered");
                // Allow the real-time buffer and DNS cache publication to settle, then bracket the incremental update.
                Thread.Sleep(1200);dirty.UnionWith(observer.DrainNames());
                var before=DnsApiCacheReader.Read();
                var candidate=cache.Update(DateTime.UtcNow,dirty,DnsApiCacheReader.ReadIndex,DnsApiCacheReader.ReadNames,DnsApiCacheReader.ReadIndexed,report.Write);
                var after=DnsApiCacheReader.Read();
                string detail;
                bool equivalent=DnsCacheReader.Equivalent(before,candidate,after,out detail);
                report.Write("    INCREMENTAL parity="+equivalent+" | "+detail+" | "+cache.Statistics+" | "+observer.Statistics());
                Need(equivalent&&candidate.Count>0&&cache.TargetedReads>0,"Incremental live parity not confirmed");
                observer.CheckLoss();Need(observer.AddressNamesReady,"3020 loss during verification");
            }
        }
        private static void TestRuntimeLog(string reportFolder)
        {

                        string testFolder=Path.Combine(reportFolder,"runtime-log-test-"+Guid.NewGuid().ToString("N"));Directory.CreateDirectory(testFolder);
                        DateTime date=new DateTime(2026,1,20);
                        string stale=Path.Combine(testFolder,"RouteMyHide-2026-01-01.log.1"), protectedFile=Path.Combine(testFolder,"owned-routes.json"), unrelated=Path.Combine(testFolder,"RouteMyHide-2026-01-01.log.custom");
                        File.WriteAllText(stale,"old");File.WriteAllText(protectedFile,"keep");File.WriteAllText(unrelated,"keep");
                        var logger=new RuntimeLog(testFolder,128,14);
                        for(int i=0;i<20;i++)logger.Append(date,new string('x',60)+i);
                        var logs=Directory.GetFiles(testFolder,"RouteMyHide-2026-01-20.log*");
                        Need(logs.Length==3&&logs.All(path=>new FileInfo(path).Length<=128),"Rotation failed");
                        Need(!File.Exists(stale)&&File.ReadAllText(protectedFile)=="keep"&&File.ReadAllText(unrelated)=="keep","Retention removed protected file or retained stale log");
        }
        private static void TestJournalModel(string reportFolder)
        {
            string folder=Path.Combine(reportFolder,"journal-test-"+Guid.NewGuid().ToString("N"));Directory.CreateDirectory(folder);
            string path=Path.Combine(folder,"owned-routes.json"),wal=path+".wal";
            var first=new OwnedRoute("192.0.2.173","192.0.2.1",9,NativeRoutes.RouteMetric,NativeRoutes.RouteProtocol);
            var second=new OwnedRoute("2001:db8::173","fe80::1%9",9,NativeRoutes.RouteMetric,NativeRoutes.RouteProtocol);
            var third=new OwnedRoute("198.51.100.173","192.0.2.1",9,NativeRoutes.RouteMetric,NativeRoutes.RouteProtocol);
            var fourth=new OwnedRoute("203.0.113.173","192.0.2.1",9,NativeRoutes.RouteMetric,NativeRoutes.RouteProtocol);
            var empty=new OwnedRoute[0];
            JsonFile.Save(path,new List<OwnedRoute>{first});
            string legacy=File.ReadAllText(path);
            var writer=new OwnedRouteJournal(path);Need(writer.Load().Single().Address==first.Address,"Legacy migration lost record.");
            // Fail before first publication: old JSON must remain authoritative.
            Directory.CreateDirectory(wal+".tmp");bool blocked=false;
            try{writer.Commit(new[]{second},empty);}catch(IOException){blocked=true;}catch(UnauthorizedAccessException){blocked=true;}
            Need(blocked&&writer.Faulted&&!File.Exists(wal)&&File.ReadAllText(path)==legacy,"Failed initial WAL publication damaged legacy state.");
            Directory.Delete(wal+".tmp");writer.Load();
            writer.Commit(new[]{second},empty);
            Need(OwnedRouteJournal.Read(path).Count==2&&File.ReadAllText(path)==legacy,"Migration lost IPv4/IPv6 ownership or overwrote checkpoint.");
            byte[] baseline=File.ReadAllBytes(wal);
            writer.Commit(new[]{third},empty);
            byte[] appended=File.ReadAllBytes(wal);
            Need(appended.Length>baseline.Length&&appended.Take(baseline.Length).SequenceEqual(baseline),"Append rewrote prior WAL data.");
            // Simulate process death DURING the new intent write, before any native creation.
            File.WriteAllBytes(wal,appended.Take(appended.Length-5).ToArray());
            var recovered=new OwnedRouteJournal(path);var records=recovered.Load();
            Need(records.Count==2&&!records.Any(item=>item.Address==third.Address),"Torn tail authorized an incomplete intent.");
            recovered.Commit(new[]{third},empty);
            Need(OwnedRouteJournal.Read(path).Count==3,"Tail recovery did not preserve subsequent intent.");
            // Complete corrupt frame must block, not silently revert to legacy ownership.
            string damaged=Path.Combine(folder,"corrupt.json");var bytes=File.ReadAllBytes(wal);bytes[bytes.Length-1]^=1;File.WriteAllBytes(damaged+".wal",bytes);
            blocked=false;try{OwnedRouteJournal.Read(damaged);}catch(IOException){blocked=true;}
            Need(blocked,"Checksum corruption was ignored.");
            // A locked journal mimics unavailable storage. No later mutation may proceed until recovery.
            using(var exclusive=new FileStream(wal,FileMode.Open,FileAccess.ReadWrite,FileShare.None))
            {
                blocked=false;try{recovered.Commit(new[]{fourth},empty);}catch(IOException){blocked=true;}
                Need(blocked&&recovered.Faulted,"Append failure was not latched.");
            }
            blocked=false;try{recovered.Commit(new[]{fourth},empty);}catch(IOException){blocked=true;}
            Need(blocked,"Mutation was allowed after uncertain storage failure.");
            records=recovered.Load();Need(records.Count==3,"Failed append lost committed records.");
            recovered.Commit(new[]{fourth},empty);records=recovered.Load();Need(records.Count==4,"Recovery after storage failure failed.");
            // The same durable intents survive until native deletion has completed.
            // Simulated termination before removal commit replays the prior ownership.
            Need(OwnedRouteJournal.Read(path).Count==4,"Pre-delete intents not durable.");
            int before=recovered.Flushes;recovered.Commit(empty,records);
            Need(recovered.Flushes==before+1&&OwnedRouteJournal.Read(path).Count==0,"Batch deletion did not use one durable frame.");
            // Death between deletion commit and checkpoint is harmless; empty WAL wins.
            var cleanup=new OwnedRouteJournal(path);Need(cleanup.Load().Count==0,"Empty WAL resurrected legacy route.");
            cleanup.FinishEmpty();Need(!File.Exists(wal)&&JsonFile.Load<List<OwnedRoute>>(path).Count==0,"Legacy empty checkpoint not restored.");
            cleanup.Load();cleanup.FinishEmpty();Need(OwnedRouteJournal.Read(path).Count==0,"Repeated recovery not idempotent.");
            // Existing foreign route with different metric or protocol is never owned.
            var route=new NativeRoutes.RouteRow{InterfaceLuid=first.Luid,Destination=new NativeRoutes.AddressPrefix{Address=NativeRoutes.SocketAddress.From(first.ParsedAddress),Length=32},NextHop=NativeRoutes.SocketAddress.From(first.ParsedGateway),Metric=first.Metric+1,Protocol=first.Protocol};
            Need(first.Key(route)&&!first.Owns(route),"Foreign metric accepted.");route.Metric=first.Metric;route.Protocol=first.Protocol+1;
            Need(!first.Owns(route),"Foreign protocol accepted.");
        }
        private static void TestRc15Audit()
        {
            var now=new DateTime(2026,1,1,0,0,0,DateTimeKind.Utc);
            var comparer=StringComparer.OrdinalIgnoreCase;
            var events=new HashSet<string>(comparer);
            Func<string,string,DnsCacheRecord> row=(entry,address)=>new DnsCacheRecord{Entry=entry,Name=entry,Address=IPAddress.Parse(address),TtlSeconds=120};
            var data=new List<DnsCacheRecord>{row("target.example","8.8.8.8"),row("target.example","1.1.1.1"),row("other.example","9.9.9.9")};
            string otherSignature="1";bool changeIndex=false,transient=false,failConfirmation=false;
            Func<Dictionary<string,DnsIndexEntry>> indexRead=()=>new Dictionary<string,DnsIndexEntry>(comparer){{"target.example",new DnsIndexEntry{Signature="1"}},{"other.example",new DnsIndexEntry{Signature=otherSignature}}};
            Func<Dictionary<string,DnsIndexEntry>,List<DnsCacheRecord>> fullRead=destination=>{
                foreach(var pair in indexRead())destination.Add(pair.Key,pair.Value);
                var result=data.ToList();
                if(changeIndex){otherSignature="1,28";changeIndex=false;}
                if(transient){result.Add(row("target.example","8.8.4.4"));transient=false;}
                return result;};
            HashSet<string> confirmed=null;
            Func<Dictionary<string,DnsIndexEntry>,HashSet<string>,List<DnsCacheRecord>> namesRead=(plan,names)=>{
                confirmed=new HashSet<string>(names,comparer);
                if(failConfirmation){failConfirmation=false;throw new InvalidOperationException("synthetic incomplete confirmation");}
                return data.Where(item=>names.Contains(item.Entry)).ToList();};
            var snapshot=new IncrementalDnsSnapshot();
            Func<int,List<DnsCacheRecord>> update=seconds=>snapshot.Update(now.AddSeconds(seconds),events,indexRead,namesRead,fullRead,ignored=>{});
            Need(update(0).Count==3,"Initial audit model lost rows.");
            data.RemoveAt(0);changeIndex=true;
            Need(update(12).Count==2&&snapshot.FullReads==2&&snapshot.AuditTargeted==1&&confirmed.SetEquals(new[]{"target.example","other.example"}),"Unrelated index change was not independently confirmed.");
            snapshot.Reset();update(20);int before=snapshot.FullReads;int targeted=snapshot.AuditTargeted;transient=true;
            Need(update(32).Count==2&&snapshot.FullReads==before+1&&snapshot.AuditTargeted==targeted+1,"Transient fresh-only address required unnecessary full repeat.");
            snapshot.Reset();update(40);before=snapshot.FullReads;data.Add(row("other.example","2001:4860:4860::8888"));
            Need(update(52).Count==3&&snapshot.FullReads==before+2,"Stable new IPv6 address did not force independent full confirmation.");
            snapshot.Reset();update(60);before=snapshot.FullReads;data.RemoveAt(data.Count-1);failConfirmation=true;
            Need(update(72).Count==2&&snapshot.FullReads==before+2,"Incomplete targeted read did not fall back to full repeat.");
        }
        private static void TestRc16Bootstrap()
        {
            var now=new DateTime(2026,1,1,0,0,0,DateTimeKind.Utc);
            var snapshot=new IncrementalDnsSnapshot();
            var index=new Dictionary<string,DnsIndexEntry>(StringComparer.OrdinalIgnoreCase){{"alias.example",new DnsIndexEntry{Signature="5",Alias=true,Dependencies=new HashSet<string>(new[]{"alias.example","target.example"},StringComparer.OrdinalIgnoreCase)}},{"target.example",new DnsIndexEntry{Signature="1"}}};
            var first=new DnsCacheRecord{Entry="alias.example",Name="target.example",Address=IPAddress.Parse("8.8.8.8"),TtlSeconds=1};
            var other=new DnsCacheRecord{Entry="target.example",Name="target.example",Address=IPAddress.Parse("2001:4860:4860::8888"),TtlSeconds=60};
            var rows=new List<DnsCacheRecord>{first,other};
            Need(!snapshot.TryInitializeVerified(now,index,rows,new List<DnsCacheRecord>{first})&&!snapshot.Ready,"Nonexact WMI bootstrap accepted");
            var incomplete=new Dictionary<string,DnsIndexEntry>(StringComparer.OrdinalIgnoreCase){{"alias.example",index["alias.example"]}};
            Need(!snapshot.TryInitializeVerified(now,incomplete,rows,rows)&&!snapshot.Ready,"Missing index plan accepted");
            Need(!snapshot.TryInitializeVerified(now,index,new List<DnsCacheRecord>(),new List<DnsCacheRecord>()),"Empty bootstrap accepted");
            Need(snapshot.TryInitializeVerified(now,index,rows,rows)&&snapshot.Ready&&snapshot.VerifiedBootstraps==1&&snapshot.FullReads==1,"Exact verified bootstrap failed");
            int full=0;HashSet<string> queried=null;
            Func<Dictionary<string,DnsIndexEntry>> readIndex=()=>index.ToDictionary(pair=>pair.Key,pair=>new DnsIndexEntry{Signature=pair.Value.Signature,Alias=pair.Value.Alias},StringComparer.OrdinalIgnoreCase);
            Func<Dictionary<string,DnsIndexEntry>,HashSet<string>,List<DnsCacheRecord>> readNames=(current,names)=>{queried=names;return rows.Where(row=>names.Contains(row.Entry)).ToList();};
            Func<Dictionary<string,DnsIndexEntry>,List<DnsCacheRecord>> readFull=destination=>{full++;foreach(var pair in readIndex())destination.Add(pair.Key,pair.Value);return rows.ToList();};
            var events=new HashSet<string>(StringComparer.OrdinalIgnoreCase){"target.example"};
            Need(snapshot.Update(now.AddSeconds(1),events,readIndex,readNames,readFull,ignored=>{}).Count==2&&full==0&&queried.SetEquals(index.Keys),"ETW event, TTL or CNAME lost after bootstrap");
            snapshot.Update(now.AddSeconds(12),new HashSet<string>(StringComparer.OrdinalIgnoreCase),readIndex,readNames,readFull,ignored=>{});
            Need(full==1&&snapshot.Audits==1,"Bootstrap postponed independent full audit");
            snapshot.Reset();Need(!snapshot.Ready,"Bootstrap state survived reset");
        }
        private static void TestRc16Plans()
        {
            var nodes=new List<DnsApiCacheReader.IndexNode>{
                new DnsApiCacheReader.IndexNode{Name="a.example",First=1,Second=28,Third=0},
                new DnsApiCacheReader.IndexNode{Name="a.example.",First=5,Second=0,Third=0},
                new DnsApiCacheReader.IndexNode{Name="A.EXAMPLE",First=248,Second=65000,Third=0},
                new DnsApiCacheReader.IndexNode{Name="alias.example",First=39,Second=5,Third=0},
                new DnsApiCacheReader.IndexNode{Name="negative.example",First=0,Second=0,Third=0},
                new DnsApiCacheReader.IndexNode{Name="_service.example",First=16,Second=33,Third=0},
                new DnsApiCacheReader.IndexNode{Name="ipv6.example",First=28,Second=0,Third=0}};
            Action<int,List<DnsApiCacheReader.IndexNode>,bool> verify=(mode,input,expectReuse)=>{
                int hits;var actual=DnsApiCacheReader.BuildIndexPlans(mode,input,out hits);var expected=DnsApiCacheReader.ReferenceIndexPlans(mode,input);
                Need(actual.Count==expected.Count,"Index plan name count differs");
                foreach(var pair in expected)
                {
                    DnsIndexEntry entry;Need(actual.TryGetValue(pair.Key,out entry),"Missing plan "+pair.Key);
                    Need(entry.Signature==pair.Value.Signature&&entry.Alias==pair.Value.Alias&&entry.Dname==pair.Value.Dname,"Plan metadata differs: "+pair.Key);
                    Need(entry.Queries.Select(query=>query.Name+"|"+query.Type).SequenceEqual(pair.Value.Queries.Select(query=>query.Name+"|"+query.Type)),"Query list differs: "+pair.Key);
                    Need(entry.Dependencies==null&&!entry.ChainObserved,"Stale alias metadata reused");
                    entry.ChainObserved=true;entry.Dependencies=new HashSet<string>{"stale.example"};
                }
                if(expectReuse)Need(hits==actual.Count&&hits>0,"Unchanged plans not reused");
            };
            for(int mode=0;mode<7;mode++){verify(mode,nodes,false);verify(mode,nodes,true);}
            var changed=nodes.ToList();changed.RemoveAt(0);changed.RemoveAt(changed.Count-1);changed.Add(new DnsApiCacheReader.IndexNode{Name="new.example",First=28,Second=39,Third=0});
            verify(6,changed,false);verify(6,changed,true);
            changed.Reverse();verify(6,changed,false);verify(6,new List<DnsApiCacheReader.IndexNode>(),false);
        }
        private static void TestRc17SeedOrder()
        {
            var trace=new List<string>();
            using(var batch=new SeedLaunchBatch(true,host=>trace.Add(host)))
            {
                batch.Request("a.example");batch.Request("b.example");
                Need(trace.Count==0,"Initial seeds started inside parity gate");trace.Add("parity");
            }
            Need(trace.SequenceEqual(new[]{"parity","a.example","b.example"}),"Deferred seeds lost or reordered");
            trace.Clear();
            try{using(var batch=new SeedLaunchBatch(true,host=>trace.Add(host))){batch.Request("fallback.example");throw new IOException("simulated reader failure");}}
            catch(IOException){}
            Need(trace.SequenceEqual(new[]{"fallback.example"}),"Failure prevented seed release");
            trace.Clear();using(var batch=new SeedLaunchBatch(false,host=>trace.Add(host))){batch.Request("normal.example");Need(trace.Count==1,"Normal seed was deferred");}
            Need(trace.Count==1,"Normal seed duplicated");
        }
        private static void TestRc17WmiProjection()
        {
            IPAddress address;
            foreach(var invalid in new[]{"bad","127.0.0.1","10.0.0.1","192.168.1.1","100.64.0.1","::1","fe80::1","::ffff:8.8.8.8"})
                Need(!DnsCacheReader.TryPublicAddress(invalid,out address),"Nonpublic address accepted: "+invalid);
            foreach(var valid in new[]{"8.8.8.8","2001:4860:4860::8888"})
            {
                Need(DnsCacheReader.TryPublicAddress(valid,out address),"Public address rejected: "+valid);
                var row=DnsCacheReader.ProjectValidated(address,"alias.example.","target.example.");
                Need(Object.ReferenceEquals(address,row.Address)&&row.Entry=="alias.example"&&row.Name=="target.example"&&row.TtlSeconds==0,"Projection changed WMI semantics");
                Need(row.Key=="alias.example|target.example|"+address,"Projection key changed");
            }
        }
        private static void TestRc17RouteIndex()
        {
            var ip=IPAddress.Parse("192.0.2.173");var gateway=IPAddress.Parse("192.168.50.1");
            var exact=new NativeRoutes.RouteRow{InterfaceLuid=9,Metric=NativeRoutes.RouteMetric,Protocol=NativeRoutes.RouteProtocol,Destination=new NativeRoutes.AddressPrefix{Address=NativeRoutes.SocketAddress.From(ip),Length=32},NextHop=NativeRoutes.SocketAddress.From(gateway)};
            var foreign=exact;foreign.InterfaceLuid=10;foreign.Metric=22;
            var owner=new OwnedRoute(ip.ToString(),gateway.ToString(),9,NativeRoutes.RouteMetric,NativeRoutes.RouteProtocol);
            var table=new List<NativeRoutes.RouteRow>{exact,foreign};var index=new HostRouteIndex(table);int previousCount=table.Count;
            Need(index.HasOwned(ip,owner)&&Object.ReferenceEquals(index,index.AfterRemovals(table,previousCount)),"Unchanged table index not reused");
            table.RemoveAll(owner.Owns);var updated=index.AfterRemovals(table,previousCount);
            Need(!Object.ReferenceEquals(index,updated)&&!updated.HasOwned(ip,owner)&&updated.HasHost(ip),"Removed owner retained or foreign route lost");
            previousCount=table.Count;table.Clear();updated=updated.AfterRemovals(table,previousCount);
            Need(!updated.HasHost(ip),"Deleted host retained");
            table.Add(exact);updated.Add(exact);Need(updated.HasOwned(ip,owner),"New native addition not indexed");
        }
        internal static int RunRc17Targeted(string reportFolder,string callerSid)
        {
            Directory.CreateDirectory(reportFolder);
            using(var report=new Report(Path.Combine(reportFolder,"engine.txt")))
            {
                report.Write(SideysVersion.DisplayName+" | seed ordering, WMI projection, affected bootstrap and host index regression; RC15 WAL and RC16 plan evidence retained.");
                bool canRecover=false;
                try
                {
                    using(var identity=WindowsIdentity.GetCurrent())
                    {
                        Need(identity.User.Value==callerSid,"Elevation used a different Windows account.");
                        Need(new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator),"Administrative token required.");
                    }
                    Need(!SystemProxy.IsLegacyProxyActive(),"Old RouteMyHide proxy remains enabled; restore it first.");
                    canRecover=true;
                    new RouteEngine(DataFolder,report.Write).Stop();Need(EmptyLedger(),"Initial recovery failed.");
                    report.Write("[OK] Initial journal recovery and empty ledger");
                    report.Step("RC17 seed ordering, immediate normal start and release on reader failure",TestRc17SeedOrder);
                    report.Step("RC17 WMI row projection: public IPv4/IPv6, rejected local and invalid, normalized names and identical keys",TestRc17WmiProjection);
                    report.Step("RC16 exact WMI bootstrap regression for changed initial seed ordering",TestRc16Bootstrap);
                    report.Step("RC17 host index reuse, deletion rebuild, foreign retention and addition",TestRc17RouteIndex);
                }
                catch(Exception error){report.Write("[ОШИБКА] RC17 targeted: "+error.GetBaseException().Message);}
                finally
                {
                    if(canRecover)report.Step("Final cleanup: owned routes removed",delegate{new RouteEngine(DataFolder,report.Write).Stop();Need(EmptyLedger()&&!File.Exists(Ledger+".wal"),"Journal not finalized.");});
                }
                report.Write("TOTAL: OK="+report.Passes+" FAIL="+report.Failures+" WARN="+report.Warnings+" SKIP="+report.Skips);
                return report.Failures!=0?1:report.Skips!=0||report.Warnings!=0?2:0;
            }
        }
        internal static int RunDnsPreflight(string reportFolder,string callerSid)
        {
            Directory.CreateDirectory(reportFolder);
            using(var report=new Report(Path.Combine(reportFolder,"dns-preflight.txt")))
            {
                report.Write(SideysVersion.DisplayName+" | read-only DNS reader preflight; no routes or DNS settings changed");
                report.Step("Caller identity and ABI",delegate {
                    using(var identity=WindowsIdentity.GetCurrent()) Need(identity.User.Value==callerSid,"Elevation used a different Windows account.");
                    Need(EmptyLedger(),"Existing route journal is not empty. Recover in the application first.");
                    Need(DnsApiCacheReader.LayoutValid(),"Unexpected pointer/header layout");
                });
                if(report.Failures!=0)return 1;
                var culture=System.Globalization.CultureInfo.InvariantCulture;
                for(int iteration=1;iteration<=5;iteration++)
                {
                    int currentIteration=iteration;
                    if(!report.Step("DNS reader A/B "+currentIteration,delegate {
                        if(currentIteration==1)Need(DnsApiCacheReader.SelectMode(report.Write),"No candidate passed full parity; see MODE diagnostics. No routing benchmark.");
                        var watch=Stopwatch.StartNew();
                        long cpuStart=ThreadCpuClock.ReadTicks();
                        var before=DnsCacheReader.ReadNative();
                        double beforeWall=watch.Elapsed.TotalMilliseconds;
                        double beforeCpu=ThreadCpuClock.ElapsedMilliseconds(cpuStart);
                        watch.Restart();cpuStart=ThreadCpuClock.ReadTicks();
                        var direct=DnsApiCacheReader.Read();
                        double directWall=watch.Elapsed.TotalMilliseconds;
                        double directCpu=ThreadCpuClock.ElapsedMilliseconds(cpuStart);
                        watch.Restart();cpuStart=ThreadCpuClock.ReadTicks();
                        var after=DnsCacheReader.ReadNative();
                        double afterWall=watch.Elapsed.TotalMilliseconds;
                        double afterCpu=ThreadCpuClock.ElapsedMilliseconds(cpuStart);
                        string detail;
                        bool parity=DnsCacheReader.Equivalent(before,direct,after,out detail)&&before.Count>0&&after.Count>0&&direct.Count>0;
                        bool faster=directWall<(beforeWall+afterWall)/2;
                        report.Write("    WMI before/after wall ms="+beforeWall.ToString("F3",culture)+"/"+afterWall.ToString("F3",culture)+" CPU ms="+beforeCpu.ToString("F3",culture)+"/"+afterCpu.ToString("F3",culture));
                        report.Write("    DNSAPI wall ms="+directWall.ToString("F3",culture)+" CPU ms="+directCpu.ToString("F3",culture)+" faster="+faster+" parity="+parity+" | "+detail);
                        if(!parity)
                        {
                            var stable=new HashSet<string>(before.Select(item=>item.Key),StringComparer.OrdinalIgnoreCase);
                            stable.IntersectWith(after.Select(item=>item.Key));
                            var possible=new HashSet<string>(before.Select(item=>item.Key),StringComparer.OrdinalIgnoreCase);
                            possible.UnionWith(after.Select(item=>item.Key));
                            var actual=new HashSet<string>(direct.Select(item=>item.Key),StringComparer.OrdinalIgnoreCase);
                            foreach(string key in stable.Except(actual,StringComparer.OrdinalIgnoreCase).Take(30))report.Write("    missing: "+key);
                            foreach(string key in actual.Except(possible,StringComparer.OrdinalIgnoreCase).Take(30))report.Write("    extra: "+key);
                        }
                        Need(parity,"DNSAPI parity not confirmed; no routing benchmark will be performed.");
                        // Wall time is reported, not used as a correctness gate.
                    }))break;
                }
                if(report.Failures==0)report.Step("Incremental deterministic model: alias, shared IP, IPv6, removal, negative, audit",TestIncrementalModel);
                if(report.Failures==0)report.Step("Incremental live 3020 delivery and full snapshot parity",delegate {TestIncrementalLive(report);});
                report.Write("TOTAL: OK="+report.Passes+" FAIL="+report.Failures+" WARN="+report.Warnings+" SKIP="+report.Skips);
                return report.Failures==0?0:1;
            }
        }
        internal static int RunUiOnly(string reportFolder,string callerSid)
        {
            Directory.CreateDirectory(reportFolder);
            using(var report=new Report(Path.Combine(reportFolder,"ui-recheck.txt")))
            {
                report.Write(SideysVersion.DisplayName+" | isolated UI recheck only");
                report.Step("Caller identity and empty route journal",delegate {
                    using(var identity=WindowsIdentity.GetCurrent()) Need(identity.User.Value==callerSid,"Elevation used a different Windows account.");
                    Need(EmptyLedger(),"Existing route journal is not empty. Recover in the application first.");
                });
                if(report.Failures==0)
                {
                    report.Step("XAML / isolated UI and settings",()=>MainWindow.TestInterface(Path.Combine(reportFolder,"isolated-ui-recheck"),report.Write));
                    report.Step("EXE / tray icon extraction",delegate {
                        using(var icon=System.Drawing.Icon.ExtractAssociatedIcon(Executable)) Need(icon!=null&&icon.Width>0&&icon.Height>0,"Executable icon unavailable");
                    });
                }
                report.Write("TOTAL: OK="+report.Passes+" FAIL="+report.Failures+" WARN="+report.Warnings+" SKIP="+report.Skips);
                return report.Failures==0?0:1;
            }
        }
        internal static int Run(string reportFolder,string callerSid)
        {
            Directory.CreateDirectory(reportFolder);
            using(var report=new Report(Path.Combine(reportFolder,"engine.txt")))
            {
                report.Write(SideysVersion.DisplayName+" | TestAll | "+DateTime.Now.ToString("s"));
                var progress=new InlineProgress(report.Write);
                RouteEngine active=null;
                bool ownsTestLedger=false;
                try
                {
                    using(var identity=WindowsIdentity.GetCurrent()) Need(identity.User.Value==callerSid,"Elevation used a different Windows account.");
                    Need(EmptyLedger(),"Existing route journal is not empty. Recover in the application before TestAll.");
                    Need(!SystemProxy.IsLegacyProxyActive(),"Old RouteMyHide proxy remains enabled. Restore it in Settings.");
                    ownsTestLedger=true;
                    string userRules=Path.Combine(DataFolder,"rules.json"),userSettings=Path.Combine(DataFolder,"windows-settings.json");
                    string defaultRules=Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"catalog.json");
                    string sourceRules=File.Exists(userRules)?userRules:defaultRules;
                    File.Copy(sourceRules,Path.Combine(reportFolder,"rules-original.json"),true);
                    var catalog=RuleCatalog.Load(sourceRules);
                    if(!File.Exists(Path.Combine(DataFolder,"catalog-update-0.4.1.done")))
                        report.Write("[INFO] In-memory catalog migration 0.4.1: "+CatalogUpdates.Apply041(catalog,RuleCatalog.Load(defaultRules)));
                    if(!File.Exists(Path.Combine(DataFolder,"catalog-update-0.8.1.done")))
                        report.Write("[INFO] In-memory catalog migration 0.8.1: "+CatalogUpdates.Apply081(catalog));
                    catalog.Save(Path.Combine(reportFolder,"rules-effective.json"));
                    report.Write("Rules source: "+sourceRules+" | effective snapshot: rules-effective.json");
                    report.Step("Catalog migration preserves flags and custom rules",delegate {
                        var group=new RuleGroup{Name="AliExpress",Enabled=false,Domains=new List<string>{"aliexpress.ru","example.net"},Hosts=new List<string>{"www.aliexpress.ru"}};
                        var custom=new RuleGroup{Name="Custom",Enabled=true,Domains=new List<string>{"example.org"}};
                        var sample=new RuleCatalog{Groups=new List<RuleGroup>{group,custom}};
                        Need(CatalogUpdates.Apply081(sample)&&!CatalogUpdates.Apply081(sample),"Migration not idempotent");
                        sample.Validate();Need(!group.Enabled&&group.Domains.Contains("example.net")&&group.Domains.Contains("aestatic.net")&&group.Hosts.Contains("st.aestatic.net")&&custom.Enabled,"Migration lost user rules");
                        sample.Groups.Remove(group);Need(!CatalogUpdates.Apply081(sample),"Deleted group recreated");
                    });
                    report.Step("Single-instance lock: contention and release",delegate {
                        string name="Local\\RouteMyHide.Test."+Guid.NewGuid().ToString("N");
                        using(var first=InstanceGuard.TryAcquire(name))
                        {
                            Need(first!=null,"Initial lock unavailable");
                            bool blocked=false;Exception workerError=null;
                            var worker=new Thread(delegate(){try{using(var second=InstanceGuard.TryAcquire(name))blocked=second==null;}catch(Exception error){workerError=error;}});
                            worker.IsBackground=true;worker.Start();Need(worker.Join(5000),"Mutex contention test timed out");
                            if(workerError!=null)throw new InvalidOperationException("Mutex contention worker failed",workerError);
                            Need(blocked,"Second thread acquired the same mutex");
                        }
                        using(var next=InstanceGuard.TryAcquire(name))Need(next!=null,"Lock was not released");
                    });
                    report.Step("Single-instance lock: abandoned owner recovery",delegate {
                        string name="Local\\RouteMyHide.AbandonedTest."+Guid.NewGuid().ToString("N");
                        using(var anchor=new Mutex(false,name))
                        {
                            Exception workerError=null;
                            var worker=new Thread(delegate(){try{using(var abandoned=new Mutex(false,name)){if(!abandoned.WaitOne(0))throw new InvalidOperationException("Test mutex unavailable"); /* thread exits without releasing ownership */}}catch(Exception error){workerError=error;}});
                            worker.IsBackground=true;worker.Start();Need(worker.Join(5000),"Abandoned mutex test timed out");
                            if(workerError!=null)throw new InvalidOperationException("Abandoned mutex worker failed",workerError);
                            using(var recovered=InstanceGuard.TryAcquire(name))Need(recovered!=null,"Abandoned owner not recovered");
                        }
                    });
                    report.Step("Adapter snapshot: reuse, expiry, invalidation, force and failed read",delegate {
                        long tick=100;int reads=0;bool fail=false,hit;
                        var cache=new AdapterSnapshotCache(delegate {
                            reads++;
                            if(fail)throw new IOException("Synthetic adapter error");
                            return new List<AdapterChoice>{new AdapterChoice{Id="test-"+reads}};
                        },()=>tick,5);
                        var first=cache.Get(false,out hit);Need(!hit&&reads==1,"First read");
                        first.Clear();tick=104;
                        Need(cache.Get(false,out hit).Count==1&&hit&&reads==1,"Reuse/list isolation");
                        tick=105;Need(cache.Get(false,out hit)[0].Id=="test-2"&&!hit,"Expired snapshot reused");
                        cache.Invalidate();Need(cache.Get(false,out hit)[0].Id=="test-3"&&!hit,"Invalidation ignored");
                        Need(cache.Get(true,out hit)[0].Id=="test-4"&&!hit,"Forced read ignored");
                        fail=true;bool threw=false;
                        try{cache.Get(true,out hit);}catch(IOException){threw=true;}
                        Need(threw,"Read failure hidden");
                        fail=false;Need(cache.Get(false,out hit)[0].Id=="test-6"&&!hit,"Stale snapshot retained");
                    });
                    report.Step("Logon startup policy: configured adapter may be temporarily absent",delegate {
                        Need(StartupPolicy.ShouldArm(true,true,false,"primary",null),"Logon did not arm");
                        Need(StartupPolicy.ShouldArm(true,true,false,null,"fallback"),"Fallback-only logon did not arm");
                        Need(!StartupPolicy.ShouldArm(true,true,true,"primary",null),"Recovery failure ignored");
                        Need(!StartupPolicy.ShouldArm(true,true,false,null,null),"Unapproved network selected");
                        Need(!StartupPolicy.ShouldArm(false,true,false,"primary",null),"Manual start unexpectedly armed");
                        Need(!StartupPolicy.ShouldArm(true,false,false,"primary",null),"Disabled preference ignored");
                    });
                    report.Step("Durable route journal: RC15 WAL model",()=>TestJournalModel(reportFolder));
                    report.Step("Runtime log: bounded rotation, retention and protected files",()=>TestRuntimeLog(reportFolder));
                    report.Step("DNS event XML parser and rule validation",delegate {
                        string xml="<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-DNS-Client'/><EventID>3008</EventID><TimeCreated SystemTime='2026-01-20T12:00:00.123Z'/><Execution ProcessID='4321'/></System><EventData><Data Name='QueryResults'>192.0.2.1;</Data><Data Name='QueryStatus'>0</Data><Data Name='QueryName'>Example.COM.</Data><Data Name='QueryType'>1</Data></EventData></Event>";
                        var row=DnsEventObserver.Parse(xml);
                        Need(row!=null&&row.EventId==3008&&row.ProcessId==4321&&row.QueryType=="A"&&row.Status=="0"&&row.Answers=="192.0.2.1;"&&row.Time.Kind==DateTimeKind.Utc,"DNS response decode");
                        Need(DnsEventObserver.RuleHost(row.Host)=="example.com","DNS name normalization");
                        Need(DnsEventObserver.Parse(xml.Replace("3008","3006")).Status=="—","DNS request status");
                        Need(DnsEventObserver.Parse(xml.Replace("3008","1234"))==null,"Unexpected event accepted");
                        Need(DnsEventObserver.RuleHost("localhost")==null&&DnsEventObserver.RuleHost("1.2.0.192.in-addr.arpa")==null,"Non-domain or reverse name accepted");
                    });
                    TestDnsEvents(report);
                    report.Step("ETW scan cadence, notification and fallback",delegate {
                        var cadence=new DnsScanCadence(); var now=DateTime.UtcNow;var etwCadenceEmptyRecords=new DnsCacheRecord[0];
                        cadence.Completed(now,etwCadenceEmptyRecords);
                        Need(!cadence.ShouldRead(now.AddSeconds(2),false,true,false),"Live quiet stream did not suppress scan");
                        Need(cadence.ShouldRead(now.AddMilliseconds(350),false,true,true),"Event not acted on");
                        Need(cadence.ShouldRead(now.AddSeconds(4),false,true,false),"Safety scan missed");
                        Need(cadence.ShouldRead(now.AddSeconds(2),false,false,false),"Unverified stream did not return to RC5");
                        Need(cadence.ShouldRead(now.AddSeconds(2),true,true,false),"Forced scan missed");
                        cadence.Reset();Need(cadence.ShouldRead(now,false,true,false),"Reset did not force scan");
                    });
                    report.Step("ETW duplicate response filter, change-back and bounds",delegate {
                        var filter=new DnsAnswerChanges();long tick=System.Diagnostics.Stopwatch.Frequency;
                        Func<string,int,string,byte[]> packet=(host,type,answer)=>Encoding.Unicode.GetBytes(host+"\0").Concat(BitConverter.GetBytes((ushort)type)).Concat(Encoding.Unicode.GetBytes(answer+"\0")).ToArray();
                        var firstAnswer=packet("example.com",1,"192.0.2.1");
                        var secondAnswer=packet("example.com",1,"192.0.2.2");
                        Need(filter.IsChange(0,firstAnswer,2,tick),"First answer suppressed");
                        Need(!filter.IsChange(0,firstAnswer,2,tick+1),"Duplicate triggered");
                        Need(filter.IsChange(0,secondAnswer,2,tick+2),"Changed address suppressed");
                        Need(filter.IsChange(0,firstAnswer,2,tick+3),"Change-back suppressed");
                        Need(filter.IsChange(0,packet("other.example",1,"192.0.2.1"),2,tick+4),"Shared IP other host suppressed");
                        Need(filter.IsChange(0,packet("example.com",28,"2001:db8::1"),2,tick+5),"AAAA suppressed");
                        Need(!filter.IsChange(0,firstAnswer,2,tick+6),"AAAA disturbed A identity");
                        Need(filter.IsChange(0,firstAnswer,2,tick*10),"Bounded time recheck missing");
                        Need(filter.IsChange(0,new byte[3],2,tick),"Malformed event suppressed");
                        Need(filter.IsChange(1,firstAnswer,2,tick),"New version suppressed");
                        var scratch=new byte[8192];Buffer.BlockCopy(firstAnswer,0,scratch,0,firstAnswer.Length);
                        Need(filter.IsChange(2,scratch,firstAnswer.Length,2,tick),"Scratch initial answer suppressed");
                        Buffer.BlockCopy(secondAnswer,0,scratch,0,secondAnswer.Length);
                        Need(filter.IsChange(2,scratch,secondAnswer.Length,2,tick+1),"Mutable scratch hid change");
                        Need(!filter.IsChange(2,scratch,secondAnswer.Length,2,tick+2),"Scratch repeat triggered");
                    });
                    TestEtwSignal(report);
                    report.Step("DNS quiet scan cadence and invalidation",delegate {
                        var cadence=new DnsScanCadence(); var now=new DateTime(2026,1,1,0,0,0,DateTimeKind.Utc);
                        var row=new DnsCacheRecord{Entry="example.com",Name="example.com",Address=IPAddress.Parse("192.0.2.1")};
                        var same=new[]{row};
                        Need(cadence.ShouldRead(now,false),"Initial read missing"); cadence.Completed(now,same);
                        Need(cadence.ShouldRead(now.AddSeconds(2),false),"Active read skipped"); cadence.Completed(now.AddSeconds(2),same);
                        cadence.Completed(now.AddSeconds(4),same);
                        Need(!cadence.ShouldRead(now.AddSeconds(6),false),"Quiet read not suppressed");
                        Need(cadence.ShouldRead(now.AddSeconds(6),true),"Rule edit did not force read");
                        Need(cadence.ShouldRead(now.AddSeconds(8),false),"Quiet scan deadline missed");
                        cadence.Completed(now.AddSeconds(8),new DnsCacheRecord[0]);
                        Need(cadence.ShouldRead(now.AddSeconds(10),false),"Change did not restore active cadence");
                        cadence.Reset(); Need(cadence.ShouldRead(now.AddSeconds(10),false),"Network reset did not force scan");
                    });
                    report.Step("DNSAPI managed ABI layout (x86/x64)",delegate {
                        Need(DnsApiCacheReader.LayoutValid(),"Unexpected pointer/header layout");
                    });
                    report.Step("DNS reader equivalence guard",delegate {
                        var one=new DnsCacheRecord {Entry="test.example",Name="test.example",Address=IPAddress.Parse("192.0.2.1")};
                        var two=new DnsCacheRecord {Entry="other.example",Name="other.example",Address=IPAddress.Parse("192.0.2.2")};
                        var stable=new List<DnsCacheRecord>{one}; var changed=new List<DnsCacheRecord>{one,two}; string detail;
                        Need(DnsCacheReader.Equivalent(stable,changed,changed,out detail),"Expected changing snapshot rejected");
                        Need(!DnsCacheReader.Equivalent(stable,new List<DnsCacheRecord>(),changed,out detail),"Missing stable entry accepted");
                        Need(!DnsCacheReader.Equivalent(stable,changed,stable,out detail),"Unexpected entry accepted");
                        var alias=new DnsCacheRecord{Entry="cdn.test.example",Name="canonical.example",Address=one.Address};
                        var otherHost=new DnsCacheRecord{Entry="unrelated.example",Name="canonical.example",Address=one.Address};
                        var shared=new List<DnsCacheRecord>{alias,otherHost};
                        Need(DnsCacheReader.Equivalent(shared,new List<DnsCacheRecord>{otherHost,alias},shared,out detail),"Shared IP and alias parity rejected");
                        Need(!DnsCacheReader.Equivalent(shared,new List<DnsCacheRecord>{alias},shared,out detail),"Shared IP conflict row lost");
                        Need(!DnsCacheReader.Equivalent(shared,new List<DnsCacheRecord>{one,otherHost},shared,out detail),"Alias owner lost");
                    });
                    try
                    {
                        Need(DnsApiCacheReader.SelectMode(report.Write),"No candidate passed full parity in regression process.");
                        var csv=new List<string>{"iteration\treader\trows\twall_ms\tthread_cpu_ms\tparity"};
                        bool allEquivalent=true;
                        var referenceCulture=System.Globalization.CultureInfo.InvariantCulture;
                        for(int attempt=1;attempt<=5;attempt++)
                        {
                            var watch=Stopwatch.StartNew(); long cpu=ThreadCpuClock.ReadTicks();
                            var before=DnsCacheReader.ReadNative(); double wmiCpu=ThreadCpuClock.ElapsedMilliseconds(cpu); double wmiWall=watch.Elapsed.TotalMilliseconds;
                            watch.Restart();cpu=ThreadCpuClock.ReadTicks();
                            var candidate=DnsApiCacheReader.Read();double directCpu=ThreadCpuClock.ElapsedMilliseconds(cpu);double directWall=watch.Elapsed.TotalMilliseconds;
                            watch.Restart();cpu=ThreadCpuClock.ReadTicks();
                            var after=DnsCacheReader.ReadNative();double afterCpu=ThreadCpuClock.ElapsedMilliseconds(cpu);double afterWall=watch.Elapsed.TotalMilliseconds;
                            string detail;
                            bool parity=DnsCacheReader.Equivalent(before,candidate,after,out detail)&&before.Count>0&&after.Count>0&&candidate.Count>0;
                            bool faster=directWall<(wmiWall+afterWall)/2;
                            allEquivalent &= parity;
                            csv.Add(attempt+"\tWMI-before\t"+before.Count+"\t"+wmiWall.ToString("F3",referenceCulture)+"\t"+wmiCpu.ToString("F3",referenceCulture)+"\t"+detail);
                            csv.Add(attempt+"\tDNSAPI\t"+candidate.Count+"\t"+directWall.ToString("F3",referenceCulture)+"\t"+directCpu.ToString("F3",referenceCulture)+"\t"+parity);
                            csv.Add(attempt+"\tWMI-after\t"+after.Count+"\t"+afterWall.ToString("F3",referenceCulture)+"\t"+afterCpu.ToString("F3",referenceCulture)+"\t"+detail);
                            File.WriteAllLines(Path.Combine(reportFolder,"dns-reader.tsv"),csv,new UTF8Encoding(true));
                            report.Write("    DNS reader A/B "+attempt+": WMI wall="+wmiWall.ToString("F2",referenceCulture)+" ms; DNSAPI wall="+directWall.ToString("F2",referenceCulture)+" ms; faster="+faster+"; "+detail);
                        }
                        if(allEquivalent)report.Write("[OK] Direct DNS cache reader: live parity in 5 comparisons");
                        else report.Write("[ВНИМАНИЕ] Direct DNS cache reader: parity inconsistent; ordinary engine validates or falls back without ETW.");
                    }
                    catch(Exception error){report.Write("[ВНИМАНИЕ] Direct DNS cache benchmark unavailable; WMI fallback remains: "+error.GetBaseException().Message);}

                    report.Step("Route snapshot index: exact host and ownership equivalence",delegate {
                        var ipv4=IPAddress.Parse("192.0.2.42");var ipv6=IPAddress.Parse("2001:db8::42");var absent=IPAddress.Parse("192.0.2.43");
                        var gateway=IPAddress.Parse("192.168.50.1");
                        var exact=new NativeRoutes.RouteRow{InterfaceLuid=9,Metric=NativeRoutes.RouteMetric,Protocol=NativeRoutes.RouteProtocol,Destination=new NativeRoutes.AddressPrefix{Address=NativeRoutes.SocketAddress.From(ipv4),Length=32},NextHop=NativeRoutes.SocketAddress.From(gateway)};
                        var subnet=exact;subnet.Destination.Length=24;var foreign=exact;foreign.InterfaceLuid=10;foreign.Metric=22;
                        var six=new NativeRoutes.RouteRow{InterfaceLuid=9,Metric=NativeRoutes.RouteMetric,Protocol=NativeRoutes.RouteProtocol,Destination=new NativeRoutes.AddressPrefix{Address=NativeRoutes.SocketAddress.From(ipv6),Length=128},NextHop=NativeRoutes.SocketAddress.From(IPAddress.Parse("2001:db8::1"))};
                        var owner=new OwnedRoute(ipv4.ToString(),gateway.ToString(),9,NativeRoutes.RouteMetric,NativeRoutes.RouteProtocol);
                        var table=new List<NativeRoutes.RouteRow>{subnet,foreign,six};var index=new HostRouteIndex(table);
                        foreach(var ip in new[]{ipv4,ipv6,absent}) Need(index.HasHost(ip)==table.Any(row=>NativeRoutes.HostRoute(row,ip)),"Exact host mismatch "+ip);
                        Need(index.HasOwned(ipv4,owner)==table.Any(owner.Owns)&&!index.HasOwned(ipv4,owner),"Foreign ownership accepted");
                        table.Add(exact);index.Add(exact);Need(index.HasOwned(ipv4,owner)==table.Any(owner.Owns)&&index.HasOwned(ipv4,owner),"Owned route not found");
                        var fresh=new HostRouteIndex(new[]{subnet});Need(!fresh.HasHost(ipv4),"Subnet matched as host");
                        long tick=ThreadCpuClock.ReadTicks();Need(tick>=0&&ThreadCpuClock.ElapsedMilliseconds(tick)>=0,"Thread CPU clock unavailable");
                    });
                    report.Step("Timing median",delegate {Need(ComparisonDiagnostics.Median(new double[]{3,1,2})==2&&ComparisonDiagnostics.Median(new double[]{1,4})==2.5,"Wrong median");});
                    report.Step("Network recovery: approved adapter selection",delegate {
                        var primary=new AdapterChoice{Id="primary",IPv4Index=9,IPv4Gateway=IPAddress.Parse("192.168.1.1")};
                        var fallback=new AdapterChoice{Id="fallback",IPv4Index=10,IPv4Gateway=IPAddress.Parse("192.168.2.1")};
                        var unknown=new AdapterChoice{Id="unknown",IPv4Index=11,IPv4Gateway=IPAddress.Parse("192.168.3.1")};
                        Need(NetworkRecovery.Select(new[]{primary,fallback,unknown},"primary","fallback")==primary,"Primary priority");
                        Need(NetworkRecovery.Select(new[]{fallback,unknown},"primary","fallback")==fallback,"Approved fallback");
                        Need(NetworkRecovery.Select(new[]{unknown},"primary","fallback")==null,"Unknown adapter selected");
                        Need(NetworkRecovery.Select(new[]{fallback},"primary",null)==null,"Unapproved fallback selected");
                        string signature=NetworkRecovery.AdapterSignature(primary);primary.IPv4Gateway=IPAddress.Parse("192.168.1.2");
                        Need(signature!=NetworkRecovery.AdapterSignature(primary),"Gateway change missed");
                        signature=NetworkRecovery.AdapterSignature(primary);primary.AddressSignature="192.168.1.8";
                        Need(signature!=NetworkRecovery.AdapterSignature(primary),"Local address change missed");
                        var defaultRoute=new NativeRoutes.RouteRow{InterfaceIndex=9,Destination=new NativeRoutes.AddressPrefix{Address=NativeRoutes.SocketAddress.From(IPAddress.Any),Length=0},NextHop=NativeRoutes.SocketAddress.From(primary.IPv4Gateway)};
                        var hostRoute=defaultRoute;hostRoute.Destination=new NativeRoutes.AddressPrefix{Address=NativeRoutes.SocketAddress.From(IPAddress.Parse("192.0.2.1")),Length=32};
                        Need(NetworkRecovery.RouteSignature(new[]{defaultRoute,hostRoute})==NetworkRecovery.RouteSignature(new[]{defaultRoute}),"Host routes must not trigger topology changes");
                        string routeSignature=NetworkRecovery.RouteSignature(new[]{defaultRoute});defaultRoute.InterfaceIndex=12;
                        Need(routeSignature!=NetworkRecovery.RouteSignature(new[]{defaultRoute}),"Default route change missed");
                    });
                    var settings=File.Exists(userSettings)?JsonFile.Load<WindowsSettings>(userSettings):new WindowsSettings();
                    if(settings.Interval<5||settings.Interval>300)settings.Interval=15;
                    if(settings.CacheInterval<1||settings.CacheInterval>15)settings.CacheInterval=2;
                    JsonFile.Save(Path.Combine(reportFolder,"settings-effective.json"),settings);
                    var adapters=AdapterChoice.Find();
                    var adapter=NetworkRecovery.Select(adapters,settings.AdapterId,settings.FallbackAdapterId);
                    // Only explicitly approved adapters may be used.
                    string uiFolder=Path.Combine(reportFolder,"isolated-ui");
                    report.Step("XAML / isolated UI and settings",()=>MainWindow.TestInterface(uiFolder,report.Write));
                    if(adapter==null)throw new InvalidOperationException("Select and save the physical adapter in RouteMyHide first.");
                    report.Write("Adapter: "+adapter.Display);
                    report.Write("=== Passive baseline ===");
                    Diagnostics.Run(catalog,adapter.Id,false,DataFolder,Executable,false,progress,CancellationToken.None);
                    report.Write("=== Reserved IP route lifecycle ===");
                    RouteIntegration.Run(DataFolder,adapter.Id,report.Write,progress,CancellationToken.None);
                    Need(EmptyLedger(),"Integration journal still contains routes.");
                    report.Write("=== Actual process termination / recovery ===");
                    try{CrashRecovery(reportFolder,adapter,report);}catch(Exception error){report.Write("[ОШИБКА] Crash recovery: "+error.GetBaseException().Message);}
                    Need(EmptyLedger(),"Crash test journal still contains routes.");
                    var comparison=new ComparisonDiagnostics(reportFolder,report.Write);
                    comparison.NetworkSnapshot("baseline",adapter);
                    comparison.Prepare(catalog,adapter);
                    comparison.Probe("baseline",adapter);
                    comparison.PrepareControls(catalog);
                    comparison.ProbeControls("baseline",adapter);
                    var browserTargets=catalog.Groups.Where(g=>g.Enabled).SelectMany(g=>g.Hosts.Take(1)).Select(h=>"https://"+h+"/").ToList();
                    foreach(string url in new[]{"https://www.ozon.ru/","https://www.wildberries.ru/","https://aliexpress.ru/","https://aliexpress.ru/wholesale?SearchText=guitar","https://go.yandex/","https://infostart.ru/"})
                        if(catalog.Groups.Any(g=>g.Enabled&&g.Domains.Any(d=>RuleCatalog.Matches(new Uri(url).Host,d))))browserTargets.Insert(0,url);
                    File.WriteAllLines(Path.Combine(reportFolder,"browser-targets.txt"),browserTargets.Distinct().Where(url=>!String.Equals(new Uri(url).Host,"1cv8update.com",StringComparison.OrdinalIgnoreCase)).Take(20),new UTF8Encoding(true));
                    report.Write("=== Browser baseline: bypass OFF; VPN unchanged ===");
                    File.WriteAllText(Path.Combine(reportFolder,"baseline-ready.txt"),"ready");
                    string baselineDone=Path.Combine(reportFolder,"baseline-done.txt");
                    var baselineDeadline=DateTime.UtcNow.AddMinutes(16);
                    while(!File.Exists(baselineDone)&&!File.Exists(Path.Combine(reportFolder,"browser-done.txt"))&&DateTime.UtcNow<baselineDeadline)Thread.Sleep(500);
                    if(!File.Exists(baselineDone)||File.ReadAllText(baselineDone)=="stop"||File.Exists(Path.Combine(reportFolder,"browser-done.txt")))throw new IOException("Baseline browser stage aborted or timed out; no real routes enabled.");
                    report.Write("=== Real enabled groups / DNS convergence ===");
                    active=new RouteEngine(DataFolder,report.Write);
                    int seedInterval=settings.Interval>=5&&settings.Interval<=300?settings.Interval:15;
                    int cacheInterval=settings.CacheInterval>=1&&settings.CacheInterval<=15?settings.CacheInterval:2;
                    var deadline=DateTime.UtcNow.AddSeconds(12);
                    List<RouteDisplay> rows;
                    do {rows=comparison.Refresh(active,catalog,adapter.Id,settings.AllowShared,seedInterval,cacheInterval>1);if(DateTime.UtcNow<deadline)Thread.Sleep(800);}while(DateTime.UtcNow<deadline);
                    report.Write("    addresses discovered: "+rows.Count);
                    report.Write("    Active DNS reader: "+active.DnsCacheMode+" | "+active.DnsEventStatistics);
                    Need(active.DnsCacheMode=="dnsapi incremental","Incremental DNS reader not active; see fallback diagnostics.");
                    foreach(var group in catalog.Groups)
                    {
                        if(!group.Enabled){report.Write("[ПРОПУСК] Disabled group: "+group.Name);continue;}
                        var matched=rows.Where(row=>group.Addresses.Contains(row.Address)||row.Hosts.Split(',').Select(host=>host.Trim()).Any(host=>group.Domains.Any(domain=>RuleCatalog.Matches(host,domain)))).ToList();
                        int direct=matched.Count(row=>{IPAddress address;NativeRoutes.RouteRow best;string source;return IPAddress.TryParse(row.Address,out address)&&adapter.Index(address)!=0&&adapter.Gateway(address)!=null&&NativeRoutes.Best(address,out best,out source)&&best.InterfaceIndex==adapter.Index(address);});
                        if(matched.Count==0)report.Write("[ПРОПУСК] "+group.Name+": no discovered address");
                        else if(direct!=matched.Count)
                        {
                            int unsupported=0;
                            foreach(var row in matched)
                            {
                                IPAddress address;NativeRoutes.RouteRow best;string source;
                                if(!IPAddress.TryParse(row.Address,out address))continue;
                                bool hasBest=NativeRoutes.Best(address,out best,out source);
                                if(hasBest&&adapter.Index(address)!=0&&best.InterfaceIndex==adapter.Index(address)&&adapter.Gateway(address)!=null)continue;
                                if(!hasBest&&(adapter.Gateway(address)==null||adapter.Index(address)==0))unsupported++;
                                report.Write("    "+group.Name+" | "+row.Address+" | "+row.Hosts+" | "+row.State+" | "+row.Interface+" | src="+row.Source);
                            }
                            string detail=group.Name+": direct "+direct+"/"+matched.Count+"; no gateway and no route="+unsupported;
                            if(direct+unsupported==matched.Count&&direct>0) {report.Write("[OK] "+detail);report.Write("[ПРОПУСК] "+group.Name+": unavailable IP family, "+unsupported+" addresses");}
                            else report.Write("[ВНИМАНИЕ] "+detail);
                        }
                        else report.Write("[OK] "+group.Name+": direct "+direct+"/"+matched.Count);
                    }
                    comparison.NetworkSnapshot("direct",adapter);
                    if(File.Exists(Path.Combine(reportFolder,"browser-done.txt")))throw new IOException("Browser test aborted before direct phase.");
                    comparison.Probe("direct",adapter);
                    comparison.ProbeControls("direct",adapter);
                    report.Write("=== HTTPS / live routing ===");
                    Diagnostics.Run(catalog,adapter.Id,true,DataFolder,Executable,true,progress,CancellationToken.None);
                    // Orchestrator launches Chrome as the original non-elevated user, then signals completion.
                    // Keep the normal routing engine refreshing while the browser is loading pages.
                    if(File.Exists(Path.Combine(reportFolder,"browser-done.txt")))throw new IOException("Browser test aborted before direct phase.");
                    File.WriteAllText(Path.Combine(reportFolder,"browser-ready.txt"),"ready");
                    report.Write("=== Browser phase (see browser.txt) ===");
                    deadline=DateTime.UtcNow.AddMinutes(16);
                    while(!File.Exists(Path.Combine(reportFolder,"browser-done.txt"))&&DateTime.UtcNow<deadline)
                    {
                        comparison.Refresh(active,catalog,adapter.Id,settings.AllowShared,seedInterval,cacheInterval>1);
                        var pause=Stopwatch.StartNew();
                        while(pause.ElapsedMilliseconds<cacheInterval*1000&&!File.Exists(Path.Combine(reportFolder,"browser-done.txt")))
                        {Thread.Sleep(100);if(pause.ElapsedMilliseconds>=1000&&active.DnsEventPending)break;}
                    }
                    if(!File.Exists(Path.Combine(reportFolder,"browser-done.txt")))report.Write("[ВНИМАНИЕ] Browser stage timed out.");
                    else if(File.ReadAllText(Path.Combine(reportFolder,"browser-done.txt"))!="done")report.Write("[ВНИМАНИЕ] Browser stage aborted.");
                    else report.Write("[INFO] Browser stage completed; see separate result.");
                    report.Write("=== Post-browser route snapshot ===");
                    rows=comparison.Refresh(active,catalog,adapter.Id,settings.AllowShared,seedInterval,cacheInterval>1);
                    Need(active.DnsCacheMode=="dnsapi incremental","Incremental DNS reader fell back during browser stage.");
                    foreach(var row in rows)report.Write("    "+row.Address+" | "+row.Hosts+" | "+row.State+" | "+row.Interface+" | src="+row.Source);
                    comparison.ProbeControls("post-browser",adapter);
                    comparison.Summary();
                    report.Write("[ПРОПУСК] Actual VPN reconnect (not switched by tests).");
                    report.Write("[ПРОПУСК] Actual Windows logon/reboot; scheduler status only.");
                    report.Write("[ПРОПУСК] UI mouse/keyboard automation, real tray clicks, Firefox and Maxthon authenticated pages.");
                }
                catch(Exception error){report.Write("[ОШИБКА] TestAll: "+error.GetBaseException().Message);}
                finally
                {
                    if(ownsTestLedger)report.Step("Final cleanup: owned routes removed",delegate{if(active!=null)active.Stop();else new RouteEngine(DataFolder,report.Write).Stop();Need(EmptyLedger(),"Journal not empty; use recovery in RouteMyHide.");});
                    report.Write("Bypass left OFF. User rules, settings, VPN and scheduler were not edited.");
                    report.Write("TOTAL: OK="+report.Passes+" FAIL="+report.Failures+" WARN="+report.Warnings+" SKIP="+report.Skips);
                }
                return report.Failures==0?0:1;
            }
        }
        private static void CrashRecovery(string reportFolder,AdapterChoice adapter,Report report)
        {
            NativeRoutes.RouteRow best;string source;uint index=adapter.Index(CrashAddress);
            if(index==0||adapter.Gateway(CrashAddress)==null||NativeRoutes.Table().Any(row=>NativeRoutes.HostRoute(row,CrashAddress))||!NativeRoutes.Best(CrashAddress,out best,out source)||best.InterfaceIndex==index)
            {report.Write("[ПРОПУСК] Crash test: no alternative baseline route or existing exact route.");return;}
            Need(EmptyLedger(),"Journal not empty before child.");
            string token=Guid.NewGuid().ToString("N");
            File.WriteAllText(Path.Combine(reportFolder,"crash-token.txt"),token);
            using(var child=Process.Start(new ProcessStartInfo(Executable,"--test-crash-child "+Quote(reportFolder)+" "+Quote(adapter.Id)+" "+token){UseShellExecute=false}))
            {
                try
                {
                    var watch=Stopwatch.StartNew();
                    while(!child.HasExited&&!File.Exists(Path.Combine(reportFolder,"crash-ready.txt"))&&watch.ElapsedMilliseconds<20000)Thread.Sleep(100);
                    Need(!child.HasExited&&File.Exists(Path.Combine(reportFolder,"crash-ready.txt")),"Test child did not create its reserved route.");
                    var records=OwnedRouteJournal.Read(Ledger);
                    Need(records.Count==1&&records[0].Address==CrashAddress.ToString()&&NativeRoutes.Table().Any(records[0].Owns),"Child route not confirmed.");
                    child.Kill();Need(child.WaitForExit(5000),"Child did not exit.");
                    Need(NativeRoutes.Table().Any(records[0].Owns),"Route did not survive termination; recovery not exercised.");
                    new RouteEngine(DataFolder,report.Write).Stop();
                    Need(EmptyLedger()&&!NativeRoutes.Table().Any(row=>NativeRoutes.HostRoute(row,CrashAddress)),"Crash recovery failed.");
                    report.Write("[OK] Separate child killed, durable route survived and was recovered by new engine.");
                }
                finally
                {
                    if(!child.HasExited){child.Kill();Need(child.WaitForExit(5000),"Test child is still running.");}
                    new RouteEngine(DataFolder,report.Write).Stop();
                    File.Delete(Path.Combine(reportFolder,"crash-token.txt"));
                }
            }
        }
        internal static int CrashChild(string reportFolder,string adapterId,string token)
        {
            // Parent owns the application's mutex. This private mode creates only one reserved route.
            try
            {
                Need(File.ReadAllText(Path.Combine(reportFolder,"crash-token.txt"))==token,"Invalid test token.");
                Need(EmptyLedger(),"Existing journal.");
                Need(!NativeRoutes.Table().Any(row=>NativeRoutes.HostRoute(row,CrashAddress)),"Existing exact route.");
                var catalog=new RuleCatalog{Groups=new List<RuleGroup>{new RuleGroup{Name="Crash test",Enabled=true,Addresses=new List<string>{CrashAddress.ToString()}}}};catalog.Validate();
                var engine=new RouteEngine(DataFolder,line=>File.AppendAllText(Path.Combine(reportFolder,"crash-child.txt"),line+Environment.NewLine));
                try
                {
                    engine.Refresh(catalog,adapterId,false,15);
                    var records=OwnedRouteJournal.Read(Ledger);
                    Need(records.Count==1&&records[0].Address==CrashAddress.ToString()&&NativeRoutes.Table().Any(records[0].Owns),"Reserved route missing.");
                    File.WriteAllText(Path.Combine(reportFolder,"crash-ready.txt"),"ready");
                    Thread.Sleep(30000);
                }
                finally{engine.Stop();}
                return 1;
            }
            catch(Exception error){File.AppendAllText(Path.Combine(reportFolder,"crash-child.txt"),error.ToString());return 1;}
        }
    }
}
