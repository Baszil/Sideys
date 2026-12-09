using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Threading;
using System.Runtime.InteropServices;

namespace RouteMyHide.Windows
{
    // Read-only experiment. Never invokes RouteEngine, changes rules, or sets routes.
    internal static class ProfileRc11
    {
        private static readonly CultureInfo Culture=CultureInfo.InvariantCulture;
        private static string Number(double n){return n.ToString("F3",Culture);}
        private sealed class CpuPoint { internal long Ticks; internal string Name; }
        private static Dictionary<int,CpuPoint> CpuSnapshot()
        {
            var result=new Dictionary<int,CpuPoint>();
            foreach(var process in Process.GetProcesses())
            using(process)
            {
                try
                {
                    string name=process.ProcessName;
                    if(new[]{"Sideys","WmiPrvSE","svchost","System"}.Contains(name,StringComparer.OrdinalIgnoreCase))
                        result[process.Id]=new CpuPoint{Ticks=process.TotalProcessorTime.Ticks,Name=name+"|"+process.StartTime.ToUniversalTime().Ticks};
                }
                catch(System.ComponentModel.Win32Exception){} catch(InvalidOperationException){} catch(NotSupportedException){}
            }
            return result;
        }
        [UnmanagedFunctionPointer(CallingConvention.Winapi)]
        private delegate void NetworkCallback(IntPtr context,IntPtr row,int kind);
        [DllImport("iphlpapi.dll",ExactSpelling=true)]
        private static extern uint NotifyRouteChange2(ushort family,NetworkCallback callback,IntPtr context,[MarshalAs(UnmanagedType.U1)]bool initial,out IntPtr handle);
        [DllImport("iphlpapi.dll",ExactSpelling=true)]
        private static extern uint NotifyIpInterfaceChange(ushort family,NetworkCallback callback,IntPtr context,[MarshalAs(UnmanagedType.U1)]bool initial,out IntPtr handle);
        [DllImport("iphlpapi.dll",ExactSpelling=true)]
        private static extern uint CancelMibChangeNotify2(IntPtr handle);
        // Static delegates stay rooted even if cancellation fails. No work or cancellation in callbacks.
        private static int routeInitial,interfaceInitial,routeChanges,interfaceChanges;
        private static readonly NetworkCallback routeCallback=(context,row,kind)=>{if(kind==3)Interlocked.Increment(ref routeInitial);else Interlocked.Increment(ref routeChanges);};
        private static readonly NetworkCallback interfaceCallback=(context,row,kind)=>{if(kind==3)Interlocked.Increment(ref interfaceInitial);else Interlocked.Increment(ref interfaceChanges);};
        private static void NetworkNotifications(Action<string> log)
        {
            IntPtr routeHandle=IntPtr.Zero,interfaceHandle=IntPtr.Zero;
            try
            {
                uint routeStatus=NotifyRouteChange2(0,routeCallback,IntPtr.Zero,true,out routeHandle);
                uint interfaceStatus=NotifyIpInterfaceChange(0,interfaceCallback,IntPtr.Zero,true,out interfaceHandle);
                Thread.Sleep(1500);
                log("NOTIFY route_status="+routeStatus+" route_initial="+Volatile.Read(ref routeInitial)+" route_changes="+Volatile.Read(ref routeChanges)+" interface_status="+interfaceStatus+" interface_initial="+Volatile.Read(ref interfaceInitial)+" interface_changes="+Volatile.Read(ref interfaceChanges)+"; initial callbacks only prove registration, not delivery under topology changes.");
            }
            finally
            {
                if(routeHandle!=IntPtr.Zero)log("NOTIFY route_cancel="+CancelMibChangeNotify2(routeHandle));
                if(interfaceHandle!=IntPtr.Zero)log("NOTIFY interface_cancel="+CancelMibChangeNotify2(interfaceHandle));
            }
        }
        private static void Measure(string name,int iterations,int period,Func<int> read,StreamWriter phases,StreamWriter calls,StreamWriter processes,Action<string> log)
        {
            log("BEGIN "+name);
            var before=CpuSnapshot();var clock=Stopwatch.StartNew();double totalWall=0,totalThread=0;int done=0;bool threadAvailable=true;
            try
            {
                for(int i=0;i<iterations;i++)
                {
                    var tick=Stopwatch.StartNew();long cpu=ThreadCpuClock.ReadTicks();int count=read();double elapsed=tick.Elapsed.TotalMilliseconds;double thread=ThreadCpuClock.ElapsedMilliseconds(cpu);
                    totalWall+=elapsed;if(thread<0)threadAvailable=false;else totalThread+=thread;done++;
                    calls.WriteLine(name+"\t"+i+"\t"+Number(elapsed)+"\t"+Number(thread)+"\t"+count);
                    int remaining=period-(int)tick.ElapsedMilliseconds;if(remaining>0)Thread.Sleep(remaining);
                }
            }
            finally
            {
                double seconds=clock.Elapsed.TotalSeconds;var after=CpuSnapshot();
                phases.WriteLine(name+"\t"+done+"\t"+iterations+"\t"+Number(seconds)+"\t"+Number(totalWall)+"\t"+Number(threadAvailable?totalThread:-1));
                foreach(var entry in after)
                {
                    CpuPoint prior;if(!before.TryGetValue(entry.Key,out prior)||prior.Name!=entry.Value.Name||entry.Value.Ticks<prior.Ticks)continue;
                    double ms=(entry.Value.Ticks-prior.Ticks)/10000.0;
                    processes.WriteLine(name+"\t"+entry.Key+"\t"+entry.Value.Name.Split('|')[0]+"\t"+Number(ms)+"\t"+Number(seconds>0?ms/(seconds*10):-1));
                }
                log("END "+name+" calls="+done+"/"+iterations+" elapsed="+Number(seconds)+" s");
            }
        }
        private static void EventDelta(string phase,DnsEtwSignal observer,Dictionary<int,int> before,StreamWriter writer)
        {
            observer.CheckLoss();var after=observer.PidSnapshot();
            foreach(var row in after.OrderByDescending(item=>item.Value))
            {
                int previous;before.TryGetValue(row.Key,out previous);int delta=row.Value-previous;if(delta<=0)continue;
                string name="unknown";try{using(var proc=Process.GetProcessById(row.Key))name=proc.ProcessName;}catch(ArgumentException){}catch(InvalidOperationException){}catch(System.ComponentModel.Win32Exception){}
                writer.WriteLine(phase+"\t"+row.Key+"\t"+name+"\t"+delta+"\t"+observer.HasLoss);
            }
            writer.WriteLine(phase+"\t0\tTOTAL\t"+(after.Sum(item=>item.Value)-before.Sum(item=>item.Value))+"\t"+observer.HasLoss);
        }
        internal static int Run(string folder,bool traceOnly)
        {
            Directory.CreateDirectory(folder);
            using(var journal=new StreamWriter(Path.Combine(folder,"profile.txt"),false))
            using(var phases=new StreamWriter(Path.Combine(folder,"phases.tsv"),false))
            using(var calls=new StreamWriter(Path.Combine(folder,"calls.tsv"),false))
            using(var processes=new StreamWriter(Path.Combine(folder,"process-cpu.tsv"),false))
            using(var events=new StreamWriter(Path.Combine(folder,"etw-counts.tsv"),false))
            {
                journal.AutoFlush=phases.AutoFlush=calls.AutoFlush=processes.AutoFlush=events.AutoFlush=true;
                Action<string> log=line=>journal.WriteLine(DateTime.UtcNow.ToString("o")+" "+line);
                phases.WriteLine("phase\tcompleted\tplanned\tseconds\toperation_wall_ms\toperation_thread_cpu_ms");
                calls.WriteLine("phase\titeration\twall_ms\tthread_cpu_ms\trows");
                processes.WriteLine("phase\tpid\tprocess\tcpu_ms\tone_core_percent");
                events.WriteLine("phase\tpid\tprocess\tevents\tloss");
                try
                {
                    log("RC11 read-only profile; no route mutations. Each regular phase has 12 calls at 500 ms intervals; idle is same duration.");
                    log("OS="+Environment.OSVersion+" bitness="+IntPtr.Size*8+" PID="+Process.GetCurrentProcess().Id);
                    if(!DnsApiCacheReader.SelectMode(log)){log("FAIL: no parity-verified DNSAPI mode");return 2;}
                    var full=DnsApiCacheReader.Read();
                    var names=new HashSet<string>(full.Select(row=>row.Entry).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(n=>n,StringComparer.OrdinalIgnoreCase).Take(10),StringComparer.OrdinalIgnoreCase);
                    if(names.Count==0)throw new InvalidOperationException("No address names for targeted experiment.");
                    var targeted=DnsApiCacheReader.ProfileRead(false,names);var after=DnsApiCacheReader.Read();string detail;
                    bool parity=DnsCacheReader.Equivalent(full.Where(row=>names.Contains(row.Entry)).ToList(),targeted,after.Where(row=>names.Contains(row.Entry)).ToList(),out detail);
                    log("TARGETED names="+names.Count+" parity="+parity+" "+detail);
                    if(traceOnly)
                    {
                        Measure("trace-idle",10,500,()=>0,phases,calls,processes,log);
                        Measure("trace-wmi",20,200,()=>DnsCacheReader.ReadNative().Count,phases,calls,processes,log);
                        Measure("trace-dnsapi",20,200,()=>DnsApiCacheReader.Read().Count,phases,calls,processes,log);
                        Measure("trace-targeted",20,200,()=>DnsApiCacheReader.ProfileRead(false,names).Count,phases,calls,processes,log);
                        log("DONE trace workload; not a production CPU measurement.");return 0;
                    }
                    // Interleave WMI and DNSAPI in reversed order to reduce ordering bias.
                    Measure("idle",12,500,()=>0,phases,calls,processes,log);
                    Measure("wmi-1",12,500,()=>DnsCacheReader.ReadNative().Count,phases,calls,processes,log);
                    Measure("dnsapi-1",12,500,()=>DnsApiCacheReader.Read().Count,phases,calls,processes,log);
                    Measure("index-only",12,500,()=>DnsApiCacheReader.ProfileRead(true).Count,phases,calls,processes,log);
                    Measure("targeted-10",12,500,()=>DnsApiCacheReader.ProfileRead(false,names).Count,phases,calls,processes,log);
                    Measure("route-table",12,500,()=>NativeRoutes.Table().Count,phases,calls,processes,log);
                    Measure("adapters",12,500,()=>AdapterChoice.Find().Count,phases,calls,processes,log);
                    Measure("dnsapi-2",12,500,()=>DnsApiCacheReader.Read().Count,phases,calls,processes,log);
                    Measure("wmi-2",12,500,()=>DnsCacheReader.ReadNative().Count,phases,calls,processes,log);
                    try{NetworkNotifications(log);}catch(Exception error){log("NOTIFY unavailable: "+error.GetBaseException().Message);}
                    foreach(ushort id in new ushort[]{3008,3020})
                    {
                        try
                        {
                            using(var observer=new DnsEtwSignal(log,id,true))
                            {
                                observer.Start();Thread.Sleep(1500);
                                foreach(string operation in new[]{"idle","wmi","dnsapi","targeted"})
                                {
                                    string phase="etw-"+id+"-"+operation;var before=observer.PidSnapshot();
                                    Func<int> reader=()=>0;
                                    if(operation=="wmi")reader=()=>DnsCacheReader.ReadNative().Count;
                                    if(operation=="dnsapi")reader=()=>DnsApiCacheReader.Read().Count;
                                    if(operation=="targeted")reader=()=>DnsApiCacheReader.ProfileRead(false,names).Count;
                                    Measure(phase,8,500,reader,phases,calls,processes,log);
                                    // Buffer delivery is asynchronous. Separate drain from measured CPU.
                                    Thread.Sleep(1500);EventDelta(phase,observer,before,events);
                                }
                                // Positive control: normal system resolver, bypass its lookup cache, no browser.
                                var probeBefore=observer.PidSnapshot();int matchingBefore=observer.ProbeNameEvents;
                                foreach(string host in new[]{"example.com","example.org"})
                                    foreach(ushort type in new ushort[]{1,28})
                                        log("CONTROL id="+id+" host="+host+" type="+type+" status="+DnsApiCacheReader.ProfileNetworkQuery(host,type));
                                Thread.Sleep(2000);EventDelta("etw-"+id+"-network-control",observer,probeBefore,events);
                                log("CONTROL id="+id+" matched probe-name events="+(observer.ProbeNameEvents-matchingBefore));
                                observer.CheckLoss();log("ETW "+id+" "+observer.Statistics()+" loss="+observer.HasLoss);
                            }
                        }
                        catch(Exception error){log("ETW "+id+" unavailable: "+error.GetBaseException().Message);}
                    }
                    var finalBefore=DnsApiCacheReader.Read();var finalTargeted=DnsApiCacheReader.ProfileRead(false,names);var finalAfter=DnsApiCacheReader.Read();
                    bool finalParity=DnsCacheReader.Equivalent(finalBefore.Where(row=>names.Contains(row.Entry)).ToList(),finalTargeted,finalAfter.Where(row=>names.Contains(row.Entry)).ToList(),out detail);
                    log("TARGETED final parity="+finalParity+" "+detail);
                    log("DONE. Targeted parity is limited to selected names; no global correctness or production CPU claim.");return 0;
                }
                catch(Exception error){log("FAIL: "+error);return 1;}
            }
        }
    }
}
