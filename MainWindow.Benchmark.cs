using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Collections.Generic;
using RouteMyHide.Windows;

namespace RouteMyHideApp
{
    public partial class MainWindow
    {
        internal string BenchmarkFolder;
        private DateTime benchmarkNext=DateTime.MinValue;
        private int benchmarkCycles, benchmarkOwned, benchmarkDirect, benchmarkFaults;
        private bool benchmarkArmed;
        private void BenchmarkRefreshed(List<RouteDisplay> rows)
        {
            if(BenchmarkFolder==null)return;
            benchmarkCycles++;
            benchmarkOwned=rows.Count(row=>row.DirectSelected&&(row.State=="Собственный маршрут"||row.State=="Создан Sideys"));
            benchmarkDirect=rows.Count(row=>row.DirectSelected);
        }
        private void BenchmarkFault(){if(BenchmarkFolder!=null)benchmarkFaults++;}
        private void BenchmarkTick()
        {
            if(BenchmarkFolder==null||closingRequested||!initialized)return;
            var now=DateTime.UtcNow;
            try
            {
                if(!benchmarkArmed&&!busy&&File.Exists(Path.Combine(BenchmarkFolder,"enable.flag")))
                {
                    benchmarkArmed=true;
                    if(engine==null||settings==null||legacyActive||recoveryFailed||!StartupPolicy.ShouldArm(true,true,false,settings.AdapterId,settings.FallbackAdapterId))
                    {benchmarkFaults++;}
                    else {enabled=true;AdapterChoice.InvalidateSnapshot();Log("BENCHMARK ENABLE: ordinary WPF engine");RequestRefresh();}
                }
                if(now<benchmarkNext)return;
                if(engine==null||settings==null||legacyActive||recoveryFailed)benchmarkFaults++;
                benchmarkNext=now.AddSeconds(5);
                string state=enabled?"ON":"OFF";
                int pid;using(var process=Process.GetCurrentProcess())pid=process.Id;
                string line=String.Join("\t",new[]{now.ToString("o",CultureInfo.InvariantCulture),pid.ToString(CultureInfo.InvariantCulture),state,benchmarkCycles.ToString(CultureInfo.InvariantCulture),benchmarkOwned.ToString(CultureInfo.InvariantCulture),benchmarkDirect.ToString(CultureInfo.InvariantCulture),benchmarkFaults.ToString(CultureInfo.InvariantCulture),closingRequested?"1":"0",engine==null?"0":engine.DnsCacheReads.ToString(CultureInfo.InvariantCulture),engine==null?"0":engine.DnsCacheSkips.ToString(CultureInfo.InvariantCulture),engine==null?"unavailable":engine.DnsCacheMode,engine==null?"polling":engine.DnsEventMode,engine==null?"0":engine.DnsEventCount.ToString(CultureInfo.InvariantCulture),engine==null?"0":engine.DnsEventChanges.ToString(CultureInfo.InvariantCulture),engine==null?"0":engine.DnsEventDuplicates.ToString(CultureInfo.InvariantCulture),engine==null?"0":engine.DnsEventUnknown.ToString(CultureInfo.InvariantCulture),engine==null?"none":engine.DnsEventStatistics});
                File.AppendAllText(Path.Combine(BenchmarkFolder,"heartbeat.tsv"),line+Environment.NewLine,new System.Text.UTF8Encoding(false));
            }
            catch(Exception error){benchmarkNext=DateTime.UtcNow.AddSeconds(2);Log("BENCHMARK I/O ERROR; retry: "+error.GetBaseException().Message);}
        }
    }
}
