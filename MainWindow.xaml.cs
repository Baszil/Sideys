using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.Serialization;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;
using Microsoft.Win32;
using RouteMyHide.Core;
using RouteMyHide.Windows;
using Forms=System.Windows.Forms;

namespace RouteMyHideApp
{
    [DataContract] internal sealed class WindowsSettings
    {
        [DataMember] public string AdapterId;
        [DataMember] public string FallbackAdapterId;
        [DataMember] public int Interval=15;
        [DataMember] public int CacheInterval=2;
        [DataMember] public bool AllowShared;
        [DataMember] public bool AutoEnable;
        [DataMember] public bool StartHidden;
    }
    public partial class MainWindow : Window
    {
        private readonly string folder;
        private readonly ConcurrentQueue<string> pendingLog=new ConcurrentQueue<string>();
        private readonly object logLock=new object();
        private readonly RuntimeLog runtimeLog;
        private bool logWriteFailed;
        private DateTime nextHealthSample=DateTime.MinValue;
        private long healthPreviousCpu=-1, healthPreviousTimestamp;
        private readonly DispatcherTimer timer=new DispatcherTimer();
        private readonly EventWaitHandle shutdownSignal=new EventWaitHandle(false,EventResetMode.AutoReset,"Local\\RouteMyHide.Shutdown");
        private RuleCatalog catalog;
        private WindowsSettings settings;
        private RouteEngine engine;
        private Forms.NotifyIcon tray;
        private System.Drawing.Icon trayIcon;
        private RuleGroup selectedGroup;
        private bool initialized,busy,refreshing,enabled,closingRequested,allowClose,editorLoading,adapterLoading,refreshRequested,legacyActive,recoveryFailed,disableRequested;
        private DateTime nextRefresh=DateTime.MaxValue;
        private DateTime nextDnsEventRefresh=DateTime.MinValue;
        private string refreshError;
        private string routeSignature;
        private string catalogPath {get {return Path.Combine(folder,"rules.json");}}
        private string settingsPath {get {return Path.Combine(folder,"windows-settings.json");}}
        public MainWindow() : this(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"RouteMyHide")) {}
        internal MainWindow(string dataFolder) { folder=dataFolder; runtimeLog=new RuntimeLog(folder); InitializeComponent(); Title=SideysVersion.DisplayName; }
        private void Log(string message)
        {
            string line=DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss")+" "+message;
            lock(logLock)
            {
                pendingLog.Enqueue(line);
                string discarded;
                while(pendingLog.Count>2000)pendingLog.TryDequeue(out discarded);
                try {runtimeLog.Append(DateTime.Now,line);logWriteFailed=false;}
                catch(IOException error){ReportLogFailure(error);}
                catch(UnauthorizedAccessException error){ReportLogFailure(error);}
            }
        }
        private void ReportLogFailure(Exception error)
        {
            if(!logWriteFailed)pendingLog.Enqueue("LOG ERROR: "+error.Message);
            logWriteFailed=true;
        }
        private void SampleHealth()
        {
            if(DateTime.UtcNow<nextHealthSample||closingRequested||!initialized)return;
            nextHealthSample=DateTime.UtcNow.AddMinutes(5);
            try
            {
                using(var process=Process.GetCurrentProcess())
                {
                    long cpu=(long)process.TotalProcessorTime.TotalMilliseconds;
                    long stamp=Stopwatch.GetTimestamp();
                    double wallMs=(stamp-healthPreviousTimestamp)*1000.0/Stopwatch.Frequency;
                    string text="Uptime="+(DateTime.Now-process.StartTime).ToString("c")+" | private MiB="+(process.PrivateMemorySize64/1048576)+" | working MiB="+(process.WorkingSet64/1048576)+" | handles="+process.HandleCount+" | CPU total ms="+cpu;
                    if(healthPreviousCpu>=0&&wallMs>0&&cpu>=healthPreviousCpu)
                    {
                        double core=100.0*(cpu-healthPreviousCpu)/wallMs;
                        text+=" | CPU interval one logical core %="+core.ToString("F3",System.Globalization.CultureInfo.InvariantCulture)+" | CPU interval all logical cores %="+(core/Environment.ProcessorCount).ToString("F3",System.Globalization.CultureInfo.InvariantCulture);
                    }
                    healthPreviousCpu=cpu;healthPreviousTimestamp=stamp;
                    RuntimeHealth.Text=text;
                    Log("HEALTH "+text+" | enabled="+enabled);
                }
            }
            catch(Exception error){Log("HEALTH ERROR "+error.Message);}
        }
        private void Error(Exception error)
        { string message=error.GetBaseException().Message; Log("ERROR "+message); MessageBox.Show(this,message,"Sideys",MessageBoxButton.OK,MessageBoxImage.Warning); }
        private void Execute(Action action) { try {action();} catch(Exception error){Error(error);} finally {UpdateStatus();} }
        private void WindowLoaded(object sender,RoutedEventArgs arguments)
        {
            if(initialized) return;
            initialized=true;
            InitializeActivity(); InitializeDnsObservation();
            try
            {
                Directory.CreateDirectory(folder);
                catalog=File.Exists(catalogPath)?RuleCatalog.Load(catalogPath):RuleCatalog.Load(Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"catalog.json"));
                if(!File.Exists(catalogPath)) catalog.Save(catalogPath);
                UpdateBuiltInCatalog();
                settings=File.Exists(settingsPath)?JsonFile.Load<WindowsSettings>(settingsPath):new WindowsSettings();
                if(settings==null) throw new IOException("Некорректные настройки.");
                if(settings.Interval<5||settings.Interval>300) settings.Interval=15;
                if(settings.CacheInterval<1||settings.CacheInterval>15) settings.CacheInterval=2;
                IntervalEditor.Text=settings.Interval.ToString(); CacheIntervalEditor.Text=settings.CacheInterval.ToString(); AllowShared.IsChecked=settings.AllowShared;
                ReloadGroups(catalog.Groups.FirstOrDefault()); RefreshAdapters();
                engine=new RouteEngine(folder,Log);
                try { DnsEtwSignal.RecoverOrphan(Log); } catch(Exception error) {Log("DNS ETW recovery: "+error.Message);}
                Log("START "+SideysVersion.Version+" | mode="+(StartedAtLogon?"logon":"manual")+" | IP Helper API | каталог: "+catalogPath);
                try { engine.Stop(); Log("RECOVERY: прежние собственные маршруты проверены"); } catch(Exception error) {recoveryFailed=true; Error(error);}
                try { if(SystemProxy.HasBackup) SystemProxy.Restore(false); legacyActive=SystemProxy.IsLegacyProxyActive(); if(legacyActive) Log("WARNING: включён прокси прежнего RouteMyHide; восстанови его через Настройки"); } catch(Exception error) {legacyActive=true; Log("WARNING PROXY: "+error.Message);}
                SetupTray();
                InitializeDaily();
                StartNetworkEvents();
            }
            catch(Exception error) { Error(error); }
            timer.Interval=TimeSpan.FromMilliseconds(350); timer.Tick+=TimerTick; timer.Start(); UpdateStatus();
            if(BenchmarkFolder!=null) BenchmarkTick();
            if(engine!=null && settings!=null && StartedAtLogon && !legacyActive && !recoveryFailed)
            {
                if(StartupPolicy.ShouldArm(StartedAtLogon,settings.AutoEnable,legacyActive||recoveryFailed,settings.AdapterId,settings.FallbackAdapterId))
                {
                    // Do not save empty UI selections or require a currently available adapter at logon.
                    // RefreshNetwork removes stale routes and waits for an approved adapter.
                    enabled=true;Log("STARTUP armed; waiting for approved network if unavailable");RefreshRoutes();
                }
                else if(settings.AutoEnable)Log("STARTUP not armed: no approved adapter configured");
                if(settings.StartHidden && tray!=null) Hide();
            }
        }
        private void UpdateBuiltInCatalog()
        {
            var defaults=RuleCatalog.Load(Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"catalog.json"));
            ApplyCatalogUpdate("0.4.1",()=>CatalogUpdates.Apply041(catalog,defaults));
            ApplyCatalogUpdate("0.8.1",()=>CatalogUpdates.Apply081(catalog));
        }
        private void ApplyCatalogUpdate(string version,Func<bool> update)
        {
            string marker=Path.Combine(folder,"catalog-update-"+version+".done");
            if(File.Exists(marker)) return;
            if(update())
            {
                string backup=Path.Combine(folder,"rules.before-"+version+".json");
                if(!File.Exists(backup)) File.Copy(catalogPath,backup);
                catalog.Save(catalogPath); Log("CATALOG: обновление "+version+"; прежние правила: "+backup);
            }
            File.WriteAllText(marker,version);
        }
        private void SetupTray()
        {
            trayIcon=System.Drawing.Icon.ExtractAssociatedIcon(System.Reflection.Assembly.GetExecutingAssembly().Location);
            tray=new Forms.NotifyIcon {Icon=trayIcon??System.Drawing.SystemIcons.Application,Text=SideysVersion.DisplayName,Visible=true};
            tray.DoubleClick+=delegate {Dispatcher.BeginInvoke(new Action(ShowWindow));};
            var menu=new Forms.ContextMenuStrip();
            menu.Items.Add("Открыть",null,delegate {Dispatcher.BeginInvoke(new Action(ShowWindow));});
            menu.Items.Add("Выход",null,delegate {Dispatcher.BeginInvoke(new Action(delegate {ShowWindow(); Close();}));});
            tray.ContextMenuStrip=menu;
            ConfigureDailyTray(menu);
        }
        private void ShowWindow() { Show(); WindowState=WindowState.Normal; Activate(); }
        private void TrayClick(object sender,RoutedEventArgs arguments) { if(tray!=null) Hide(); }
        private void TimerTick(object sender,EventArgs arguments)
        {
            if(shutdownSignal.WaitOne(0)) {ShowWindow(); Close();}
            var builder=new StringBuilder(); string line; int count=0;
            while(count++<500&&pendingLog.TryDequeue(out line)) builder.AppendLine(line);
            if(builder.Length>0) { Journal.AppendText(builder.ToString()); if(Journal.Text.Length>250000) Journal.Text=Journal.Text.Substring(Journal.Text.Length-125000); Journal.ScrollToEnd(); }
            SampleHealth();
            BenchmarkTick();
            NetworkTick();
            if(enabled&&!busy&&!closingRequested&&(refreshRequested||DateTime.UtcNow>=nextRefresh||(engine!=null&&engine.DnsEventPending&&DateTime.UtcNow>=nextDnsEventRefresh))) RefreshRoutes();
            ActivityTick(); DnsTick();
            var desiredInterval=TimeSpan.FromMilliseconds(enabled||busy||closingRequested||activityRunning||dnsObserver!=null?350:1000);
            if(timer.Interval!=desiredInterval)timer.Interval=desiredInterval;
        }
        private void UpdateStatus()
        {
            StatusText.Text=closingRequested?"Завершение и удаление собственных маршрутов…":legacyActive?"Остался прокси прежней версии — восстанови его в Настройках":recoveryFailed?"Требуется восстановление маршрутов":disableRequested?"Отключение после текущей проверки…":busy&&!refreshing?"Обновление маршрутов…":enabled?(String.IsNullOrEmpty(refreshError)?"Обход включён · адреса обновляются автоматически":"Обход: "+refreshError):"Обход выключен";
            StatusText.Foreground=legacyActive||recoveryFailed||(enabled&&!String.IsNullOrEmpty(refreshError))?Brushes.DarkOrange:enabled?Brushes.DarkGreen:(Brush)FindResource("Muted");
            EffectiveNetwork.Visibility=enabled&&!String.IsNullOrEmpty(EffectiveNetwork.Text)?Visibility.Visible:Visibility.Collapsed;
            UpdateDailyStatus();
            UpdateAdvancedStatus();
            ToggleButton.Content=enabled?"Выключить обход":"Включить обход";
            ToggleButton.IsEnabled=engine!=null&&(!busy||refreshing)&&!closingRequested&&!disableRequested&&(enabled||(!legacyActive&&!recoveryFailed));
            GroupPanel.IsEnabled=EditorPanel.IsEnabled=SettingsPanel.IsEnabled=AdapterSelector.IsEnabled=catalog!=null&&settings!=null&&(!busy||refreshing)&&!closingRequested;
            EditorPanel.IsEnabled=EditorPanel.IsEnabled&&selectedGroup!=null;
            RecoverButton.IsEnabled=engine!=null&&!busy&&!closingRequested;
        }
        private void RefreshAdapters(bool force=true)
        {
            adapterLoading=true;
            try
            {
                var previous=AdapterSelector.SelectedItem as AdapterChoice;
                var fallback=FallbackSelector.SelectedItem as AdapterChoice;
                string desired=previous==null?settings.AdapterId:previous.Id;
                string backup=fallback==null?settings.FallbackAdapterId:fallback.Id;
                bool cacheHit;
                var choices=AdapterChoice.FindCached(force,out cacheHit);
                FillNetworkSelectors(choices,desired,backup);
            }
            finally {adapterLoading=false;}
        }
        private void AdapterChanged(object sender,SelectionChangedEventArgs arguments)
        {
            if(adapterLoading||settings==null||(busy&&!refreshing)) return;
            Execute(delegate {var adapter=AdapterSelector.SelectedItem as AdapterChoice; if(adapter!=null) {settings.AdapterId=adapter.Id; JsonFile.Save(settingsPath,settings); RequestRefresh(); RefreshActivityLabels();}});
        }
        private void SaveWindowsSettings()
        {
            int interval,cacheInterval;
            if(!Int32.TryParse(IntervalEditor.Text,out interval)||interval<5||interval>300) throw new FormatException("Интервал должен быть от 5 до 300 секунд.");
            if(!Int32.TryParse(CacheIntervalEditor.Text,out cacheInterval)||cacheInterval<1||cacheInterval>15) throw new FormatException("Интервал DNS-кеша должен быть от 1 до 15 секунд.");
            var adapter=AdapterSelector.SelectedItem as AdapterChoice;
            settings.AutoEnable=AutoEnableCheck.IsChecked==true; settings.StartHidden=StartHiddenCheck.IsChecked==true;
            settings.CacheInterval=cacheInterval; settings.Interval=interval; settings.AllowShared=AllowShared.IsChecked==true;
            if(adapter!=null) settings.AdapterId=adapter.Id;
            var fallback=FallbackSelector.SelectedItem as AdapterChoice;
            if(fallback!=null)settings.FallbackAdapterId=fallback.Id;
            JsonFile.Save(settingsPath,settings);
        }
        private void RequestRefresh() {refreshRequested=true;}
        private void RefreshClick(object sender,RoutedEventArgs arguments)
        { if((busy&&!refreshing)||settings==null) return; Execute(delegate {RefreshAdapters(); if(enabled) RequestRefresh();}); }
        private async void ToggleClick(object sender,RoutedEventArgs arguments)
        {
            if(engine==null) return;
            if(busy) { if(refreshing&&enabled) {disableRequested=true; UpdateStatus();} return; }
            if(enabled) { await DisableRoutes(); if(closingRequested) await FinishClose(); return; }
            try
            {
                if(legacyActive||recoveryFailed) throw new InvalidOperationException("Сначала выполни восстановление в Настройках.");
                var adapter=AdapterSelector.SelectedItem as AdapterChoice;
                if(adapter==null) throw new InvalidOperationException("Выбери обычный Ethernet или Wi-Fi, не VPN.");
                SaveWindowsSettings(); AdapterChoice.InvalidateSnapshot(); enabled=true; EffectiveNetwork.Text=""; Log("ENABLE "+adapter.Display); RefreshRoutes();
            }
            catch(Exception error) {Error(error); UpdateStatus();}
        }
        private async void RefreshRoutes()
        {
            if(busy||!enabled||engine==null) return;
            timer.Interval=TimeSpan.FromMilliseconds(350);
            busy=true; refreshing=true; refreshRequested=false; nextDnsEventRefresh=DateTime.UtcNow.AddSeconds(1); UpdateStatus();
            string adapterId=settings.AdapterId; string fallbackId=settings.FallbackAdapterId; bool allowShared=settings.AllowShared; int seedInterval=settings.Interval;
            bool resumed=Interlocked.Exchange(ref resumePending,0)!=0;
            bool allowQuiet=settings.CacheInterval>1;
            // Worker sees a detached snapshot while the user edits rules.
            RuleCatalog snapshot=CopyCatalog();
            try
            {
                var refreshWatch=Stopwatch.StartNew();
                var rows=await Task.Run(()=>engine.RefreshNetwork(snapshot,adapterId,fallbackId,allowShared,seedInterval,resumed,allowQuiet,true));
                RecordRouteMetrics(rows,refreshWatch.ElapsedMilliseconds);
                BenchmarkRefreshed(rows);
                UpdateRelatedSnapshot(rows);
                refreshError=engine.WaitingForAdapter?"ожидание разрешённого адаптера":null;
                string previousNetworkLabel=EffectiveNetwork.Text;
                EffectiveNetwork.Text=engine.WaitingForAdapter?"Ожидание основного или резервного адаптера. Собственные маршруты очищены.":"Активный прямой адаптер: "+engine.EffectiveAdapter;
                if(previousNetworkLabel!=EffectiveNetwork.Text)RefreshActivityLabels();
                string signature=String.Join("\n",rows.Select(row=>row.Address+"|"+row.Hosts+"|"+row.State+"|"+row.Interface+"|"+row.Source));
                if(signature!=routeSignature) {RouteGrid.ItemsSource=rows; routeSignature=signature; ApplyRouteFilter();}
                RouteCount.Text="Адресов: "+rows.Count+" · обновлено "+DateTime.Now.ToString("HH:mm:ss");
            }
            catch(Exception error) {BenchmarkFault(); if(engine.JournalFaulted){disableRequested=true;Log("JOURNAL ERROR: automatic bypass shutdown/recovery requested");} refreshError=error.GetBaseException().Message; EffectiveNetwork.Text=""; Log("REFRESH ERROR "+error.GetBaseException().Message); RouteCount.Text="Ошибка: "+error.GetBaseException().Message; ResetRelatedSnapshot();}
            busy=false; refreshing=false; nextRefresh=DateTime.UtcNow.AddSeconds(settings.CacheInterval); UpdateStatus();
            if(closingRequested) { disableRequested=false; await FinishClose(); }
            else if(disableRequested) {disableRequested=false; await DisableRoutes(); if(closingRequested) await FinishClose();}
        }
        private async Task<bool> DisableRoutes()
        {
            if(busy||engine==null) return false;
            enabled=false; disableRequested=false; refreshError=null; busy=true; UpdateStatus();
            bool success=false;
            try {await Task.Run(()=>engine.Stop()); recoveryFailed=false; success=true; RouteGrid.ItemsSource=null; routeSignature=null; ResetRelatedSnapshot(); RouteMetrics.Text=""; RouteCount.Text="Обход выключен"; EffectiveNetwork.Text=""; Log("DISABLE: собственные маршруты удалены");}
            catch(Exception error) {recoveryFailed=true; Error(error);}
            busy=false; UpdateStatus(); return success;
        }
        private void ReloadGroups(RuleGroup preferred)
        {
            editorLoading=true;
            try {GroupList.ItemsSource=null; GroupList.ItemsSource=catalog.Groups; GroupList.SelectedItem=preferred; LoadEditor(preferred);}
            finally {editorLoading=false;}
            ApplyGroupFilter();
            ReloadActivityGroups();
            RefreshRelatedCandidates();
        }
        private void LoadEditor(RuleGroup group)
        {
            selectedGroup=group;
            GroupName.Text=group==null?"":group.Name; GroupEnabled.IsChecked=group!=null&&group.Enabled;
            DomainsEditor.Text=group==null?"":String.Join(Environment.NewLine,group.Domains); HostsEditor.Text=group==null?"":String.Join(Environment.NewLine,group.Hosts); AddressesEditor.Text=group==null?"":String.Join(Environment.NewLine,group.Addresses);
            EditorPanel.IsEnabled=group!=null&&(!busy||refreshing);
        }
        private bool Dirty()
        {
            return selectedGroup!=null&&(GroupName.Text.Trim()!=selectedGroup.Name||GroupEnabled.IsChecked!=selectedGroup.Enabled||!RuleCatalog.Lines(DomainsEditor.Text).SequenceEqual(selectedGroup.Domains)||!RuleCatalog.Lines(HostsEditor.Text).SequenceEqual(selectedGroup.Hosts)||!RuleCatalog.Lines(AddressesEditor.Text).SequenceEqual(selectedGroup.Addresses));
        }
        private void GroupChanged(object sender,SelectionChangedEventArgs arguments)
        {
            if(editorLoading||catalog==null) return;
            var next=GroupList.SelectedItem as RuleGroup;
            if(Dirty()&&MessageBox.Show(this,"Есть несохранённые изменения. Отбросить их?","Sideys",MessageBoxButton.YesNo,MessageBoxImage.Question)!=MessageBoxResult.Yes)
            {editorLoading=true; GroupList.SelectedItem=selectedGroup; editorLoading=false; return;}
            LoadEditor(next);
            ApplyGroupFilter();
        }
        private void ReplaceCatalog(RuleCatalog replacement,RuleGroup preferred)
        {replacement.Save(catalogPath); catalog=replacement; ReloadGroups(preferred); Log("RULES saved: "+catalog.Groups.Count+" groups"); RequestRefresh();}
        private RuleCatalog CopyCatalog() {return new RuleCatalog {Groups=catalog.Groups.Select(group=>new RuleGroup {Name=group.Name,Enabled=group.Enabled,Domains=new List<string>(group.Domains),Hosts=new List<string>(group.Hosts),Addresses=new List<string>(group.Addresses)}).ToList()};}
        private void SaveGroupClick(object sender,RoutedEventArgs arguments)
        { Execute(delegate {if(selectedGroup==null)return; var replacement=CopyCatalog(); int index=catalog.Groups.IndexOf(selectedGroup); var group=new RuleGroup {Name=GroupName.Text,Enabled=GroupEnabled.IsChecked==true,Domains=RuleCatalog.Lines(DomainsEditor.Text),Hosts=RuleCatalog.Lines(HostsEditor.Text),Addresses=RuleCatalog.Lines(AddressesEditor.Text)}; replacement.Groups[index]=group; ReplaceCatalog(replacement,group);}); }
        private bool DiscardEdits() {return !Dirty()||MessageBox.Show(this,"Отбросить несохранённые изменения?","Sideys",MessageBoxButton.YesNo,MessageBoxImage.Question)==MessageBoxResult.Yes;}
        private void AddGroupClick(object sender,RoutedEventArgs arguments)
        { Execute(delegate {if(!DiscardEdits())return; var replacement=CopyCatalog(); string name="Новая группа"; int number=2; while(replacement.Groups.Any(group=>group.Name==name)) name="Новая группа "+number++; var item=new RuleGroup{Name=name,Enabled=false}; replacement.Groups.Add(item); ReplaceCatalog(replacement,item); GroupName.Focus(); GroupName.SelectAll();}); }
        private void DeleteGroupClick(object sender,RoutedEventArgs arguments)
        { Execute(delegate {if(selectedGroup==null||MessageBox.Show(this,"Удалить группу "+selectedGroup.Name+"?","Sideys",MessageBoxButton.YesNo)!=MessageBoxResult.Yes)return; var replacement=CopyCatalog(); replacement.Groups.RemoveAt(catalog.Groups.IndexOf(selectedGroup)); ReplaceCatalog(replacement,replacement.Groups.FirstOrDefault());}); }
        private void SetGroupEnabled(RuleGroup group,bool desiredState)
        {
            if(group==null||catalog==null||closingRequested||disableRequested||(busy&&!refreshing)) return;
            int groupIndex=catalog.Groups.IndexOf(group);
            if(groupIndex<0||group.Enabled==desiredState) return;
            // Persist only the flag using a detached copy; never save the editor's draft.
            var replacement=CopyCatalog();
            replacement.Groups[groupIndex].Enabled=desiredState;
            replacement.Save(catalogPath);
            group.Enabled=desiredState;
            if(ReferenceEquals(selectedGroup,group)) GroupEnabled.IsChecked=desiredState;
            Log("RULE GROUP "+(desiredState?"ON ":"OFF ")+group.Name);
            RefreshActivityLabels();
            UpdateGroupCounters();
            RefreshRelatedCandidates();
            RequestRefresh();
        }
        private void GroupCheckClick(object sender,RoutedEventArgs arguments)
        {
            var checkBox=sender as CheckBox;
            if(checkBox==null) return;
            arguments.Handled=true;
            Execute(delegate {SetGroupEnabled(checkBox.DataContext as RuleGroup,checkBox.IsChecked==true);});
            // Restore the persisted state if saving failed or the action was unavailable.
            var binding=checkBox.GetBindingExpression(System.Windows.Controls.Primitives.ToggleButton.IsCheckedProperty);
            if(binding!=null) binding.UpdateTarget();
        }
        private void ToggleGroupClick(object sender,RoutedEventArgs arguments)
        { Execute(delegate {if(selectedGroup!=null) SetGroupEnabled(selectedGroup,!selectedGroup.Enabled);}); }
        private void SaveSettingsClick(object sender,RoutedEventArgs arguments) {Execute(delegate {SaveWindowsSettings(); RequestRefresh(); Log("SETTINGS saved");});}
        private void ImportClick(object sender,RoutedEventArgs arguments)
        { Execute(delegate {if(!DiscardEdits())return; var dialog=new OpenFileDialog{Filter="JSON (*.json)|*.json"}; if(dialog.ShowDialog(this)!=true)return; var imported=RuleCatalog.Load(dialog.FileName); if(MessageBox.Show(this,"Заменить текущий каталог импортированным?","Sideys",MessageBoxButton.YesNo)!=MessageBoxResult.Yes)return; ReplaceCatalog(imported,imported.Groups.FirstOrDefault());}); }
        private void ExportClick(object sender,RoutedEventArgs arguments)
        { Execute(delegate {var dialog=new SaveFileDialog{Filter="JSON (*.json)|*.json",FileName="Sideys-rules.json"}; if(dialog.ShowDialog(this)==true) catalog.Save(dialog.FileName);}); }
        private void ImportTextClick(object sender,RoutedEventArgs arguments)
        { Execute(delegate {if(!DiscardEdits())return; var dialog=new OpenFileDialog{Filter="TXT (*.txt)|*.txt"}; if(dialog.ShowDialog(this)!=true)return; var replacement=CopyCatalog(); var item=new RuleGroup {Name="Импорт TXT "+DateTime.Now.ToString("yyyyMMdd-HHmmss"),Enabled=false,Domains=RuleCatalog.Lines(File.ReadAllText(dialog.FileName))}; replacement.Groups.Add(item); ReplaceCatalog(replacement,item);}); }
        private async void RecoverClick(object sender,RoutedEventArgs arguments) {if(!busy&&engine!=null) {await DisableRoutes(); if(closingRequested) await FinishClose();}}
        private void RestoreProxyClick(object sender,RoutedEventArgs arguments)
        { Execute(delegate {if(SystemProxy.HasBackup) SystemProxy.Restore(false); else {var dialog=new OpenFileDialog{Filter="proxy-recovery.dat|proxy-recovery.dat",FileName="proxy-recovery.dat"}; if(dialog.ShowDialog(this)!=true)return; SystemProxy.RestoreFrom(dialog.FileName);} legacyActive=SystemProxy.IsLegacyProxyActive(); Log("LEGACY PROXY restored");}); }
        private void CopyLogClick(object sender,RoutedEventArgs arguments) {Execute(delegate {Clipboard.SetText(Journal.Text);});}
        private void ClearLogClick(object sender,RoutedEventArgs arguments) {Journal.Clear();}
        private void OpenFolderClick(object sender,RoutedEventArgs arguments) {Execute(delegate {Process.Start("explorer.exe","\""+folder+"\"");});}
        private async void WindowClosing(object sender,CancelEventArgs arguments)
        {
            if(allowClose) return;
            arguments.Cancel=true; closingRequested=true; StopActivity(); StopDnsObservation(); CancelDiagnostics(); UpdateStatus();
            if(!busy) await FinishClose();
        }
        private void QueueFinalClose()
        {
            Dispatcher.BeginInvoke(new Action(Close));
        }
        private async Task FinishClose()
        {
            if(busy||allowClose) return;
            if(engine!=null&&!(await DisableRoutes())) {closingRequested=false; UpdateStatus(); return;}
            allowClose=true; timer.Stop(); StopNetworkEvents(); if(tray!=null) {tray.Visible=false; tray.Dispose();} if(trayIcon!=null) {trayIcon.Dispose(); trayIcon=null;} shutdownSignal.Dispose();
            // Dispatch the second Close outside the original Closing event.
            QueueFinalClose();
        }
    }
}
