using System;
using System.IO;
using System.Linq;
using System.Collections.Generic;
using System.Windows;
using System.Windows.Controls;
using RouteMyHide.Core;
using RouteMyHide.Windows;

namespace RouteMyHideApp
{
    public partial class MainWindow
    {
        // Construct the real XAML and exercise its data/command paths, but never show or load
        // this window, create a tray icon, touch user files or start the production timer.
        internal static void TestInterface(string path,Action<string> write)
        {
            var window=new MainWindow(path);
            try
            {
                Need(window.Icon!=null&&window.Icon.Width>0&&window.Icon.Height>0,"Window icon not loaded");
                window.InitializeActivity(); window.InitializeDnsObservation();
                window.settings=new WindowsSettings();
                var group=new RuleGroup{Name="Test Ozon",Enabled=false,Domains=new List<string>{"example.com"}};
                var other=new RuleGroup{Name="Test WB",Enabled=false,Domains=new List<string>{"example.net"}};
                window.catalog=new RuleCatalog{Groups=new List<RuleGroup>{group,other}};
                window.catalog.Save(window.catalogPath);
                window.ReloadGroups(group);
                Need(window.Tabs.Items.Count==9,"XAML tabs count");
                foreach(TabItem tab in window.Tabs.Items) write("    TAB: "+tab.Header);
                Need(window.GroupList.Items.Count==2,"Group list");
                window.GroupSearch.Text="example.com";
                Need(window.GroupList.Items.Count==1,"Group filter");
                window.GroupSearch.Text="";
                window.DomainsEditor.Text="draft.example.com";
                window.SetGroupEnabled(group,true);
                Need(group.Enabled&&window.GroupEnabled.IsChecked==true&&window.DomainsEditor.Text=="draft.example.com","Group flag/draft synchronization");
                var persisted=RuleCatalog.Load(window.catalogPath);
                Need(persisted.Groups[0].Enabled&&persisted.Groups[0].Domains.SequenceEqual(new[]{"example.com"}),"Persist only flag");
                window.SetGroupEnabled(group,false);
                Need(!RuleCatalog.Load(window.catalogPath).Groups[0].Enabled,"Disable flag persistence");
                var replacement=window.CopyCatalog(); replacement.Groups[0].Domains.Add("example.org");
                window.ReplaceCatalog(replacement,replacement.Groups[0]);
                Need(RuleCatalog.Load(window.catalogPath).Groups[0].Domains.Contains("example.org"),"Save replacement");
                var conflicts=new List<RouteDisplay>{new RouteDisplay{Address="192.0.2.1",Hosts="example.com",State="Общий IP, пропущен: cdn.example.net",MatchedHosts=new[]{"example.com"},SharedHosts=new[]{"cdn.example.net","cdn.example.net"}}};
                // Enable only the target group; the other group already contains this candidate but is disabled.
                window.SetGroupEnabled(window.catalog.Groups[0],true);
                window.UpdateRelatedSnapshot(conflicts);
                var candidates=RelatedDomains.Find(window.catalog,new[]{new RelatedEvidence{Address="192.0.2.1",MatchedHosts=new[]{"example.com"},SharedHosts=new[]{"cdn.example.net","cdn.example.net"}}});
                Need(candidates.Count==1&&candidates[0].GroupName=="Test Ozon"&&candidates[0].Host=="cdn.example.net"&&candidates[0].OtherGroups.Contains("Test WB"),"Related candidates and disabled group evidence");
                Need(window.RelatedGrid.Items.Count==1,"Related grid");
                window.RelatedSearch.Text="missing"; Need(window.RelatedGrid.Items.Count==0,"Related filter"); window.RelatedSearch.Text="";
                var relatedReplacement=window.CopyCatalog(); var relatedTarget=relatedReplacement.Groups[0];
                Need(RelatedDomains.AddHost(relatedTarget,"cdn.example.net"),"Related add");
                Need(!RelatedDomains.AddHost(relatedTarget,"cdn.example.net"),"Related duplicate");
                window.ReplaceCatalog(relatedReplacement,relatedTarget);
                Need(RuleCatalog.Load(window.catalogPath).Groups[0].Hosts.Contains("cdn.example.net")&&window.RelatedGrid.Items.Count==0,"Related persistence and removal from proposals");
                window.UpdateRelatedSnapshot(new List<RouteDisplay>{new RouteDisplay{Address="192.0.2.1",DirectSelected=true}});
                Need(window.observedWaits.Count==1&&window.firstPendingObservation.Count==0,"Observed route transition");
                window.ResetRelatedSnapshot();
                Need(window.observedWaits.Count==0,"Reset route transition statistics");
                write("    Related domains: conflicts, disabled group evidence, filtering, persistence, duplicate protection.");
                window.RouteGrid.ItemsSource=new List<RouteDisplay>{new RouteDisplay{Address="192.0.2.1",Hosts="example.com"},new RouteDisplay{Address="192.0.2.2",Hosts="example.net"}};
                window.RouteSearch.Text="example.net";
                Need(window.RouteGrid.Items.Count==1,"Route filter");
                window.activityRows.Add(new ActivityRow{Host="example.com",Process="test.exe",Remote="192.0.2.1"});
                window.activityRows.Add(new ActivityRow{Host="example.net",Process="other.exe",Remote="192.0.2.2"});
                window.ActivitySearch.Text="test.exe";
                Need(window.ActivityGrid.Items.Count==1,"Activity filter");
                window.dnsRows.Add(new DnsObservation{Host="cdn.example.net",Process="test.exe",ProcessId=123,Group="Test Ozon"});
                window.dnsRows.Add(new DnsObservation{Host="new.example.org",Process="other.exe",ProcessId=456});
                window.DnsSearch.Text="123";
                Need(window.DnsGrid.Items.Count==1,"DNS event PID filter");
                window.DnsSearch.Text="";window.DnsUnassigned.IsChecked=true;
                Need(window.DnsGrid.Items.Count==1,"DNS unassigned filter");
                window.DnsUnassigned.IsChecked=false;
                var dnsReplacement=window.CopyCatalog();var dnsDestination=dnsReplacement.Groups[0];
                AddObservedDnsHosts(dnsDestination,new[]{"new.example.org","new.example.org"});
                window.ReplaceCatalog(dnsReplacement,dnsDestination);
                Need(RuleCatalog.Load(window.catalogPath).Groups[0].Hosts.Count(host=>host=="new.example.org")==1,"DNS add persistence / duplicates");
                write("    DNS events: PID filter, group filter, isolated add and duplicate protection.");
                window.IntervalEditor.Text="15"; window.CacheIntervalEditor.Text="2";
                window.AutoEnableCheck.IsChecked=true; window.StartHiddenCheck.IsChecked=true;
                window.FallbackSelector.ItemsSource=new[]{new AdapterChoice{Id="test-fallback",Name="Test Wi-Fi"}};
                window.FallbackSelector.SelectedIndex=0;
                window.SaveWindowsSettings();
                var saved=JsonFile.Load<WindowsSettings>(window.settingsPath);
                Need(saved.AutoEnable&&saved.StartHidden&&saved.Interval==15&&saved.CacheInterval==2&&saved.FallbackAdapterId=="test-fallback","Windows settings roundtrip");
                write("    XAML, editor, filters, group toggles, settings: verified with isolated data.");
            }
            finally {window.allowClose=true;window.shutdownSignal.Dispose();window.Close();}
        }
        private static void Need(bool condition,string detail){if(!condition)throw new InvalidOperationException(detail);}
    }
}
