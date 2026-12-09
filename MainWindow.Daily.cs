using System;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using RouteMyHide.Windows;
using Forms=System.Windows.Forms;

namespace RouteMyHideApp
{
    public partial class MainWindow
    {
        internal bool StartedAtLogon;
        private CancellationTokenSource diagnosticCancellation;
        private Forms.ToolStripMenuItem trayToggle, trayGroups;
        private string ExecutablePath { get { return System.Reflection.Assembly.GetExecutingAssembly().Location; } }
        private void InitializeDaily()
        {
            AutoEnableCheck.IsChecked=settings.AutoEnable;
            StartHiddenCheck.IsChecked=settings.StartHidden;
            UpdateStartupStatus();
        }
        private void UpdateStartupStatus()
        {
            try { StartupStatus.Text=StartupTask.Status(ExecutablePath); }
            catch(Exception error) { StartupStatus.Text="Автозапуск: "+error.GetBaseException().Message; Log("STARTUP STATUS ERROR "+error.GetBaseException().Message); }
        }
        private void StartupEnableClick(object sender,RoutedEventArgs arguments)
        {
            Execute(delegate { SaveWindowsSettings(); StartupTask.Enable(ExecutablePath); Log("STARTUP registered "+ExecutablePath); }); UpdateStartupStatus();
        }
        private void StartupDisableClick(object sender,RoutedEventArgs arguments)
        {
            Execute(delegate { StartupTask.Disable(); Log("STARTUP removed"); }); UpdateStartupStatus();
        }
        private void ConfigureDailyTray(Forms.ContextMenuStrip menu)
        {
            trayToggle=new Forms.ToolStripMenuItem("Включить обход");
            trayToggle.Click+=delegate {Dispatcher.BeginInvoke(new Action(delegate {if(ToggleButton.IsEnabled) ToggleClick(this,new RoutedEventArgs());}));};
            trayGroups=new Forms.ToolStripMenuItem("Группы исключений");
            menu.Items.Insert(1,trayToggle); menu.Items.Insert(2,trayGroups);
            menu.Opening+=delegate
            {
                // NotifyIcon and its menu run on the WPF UI thread.
                UpdateDailyStatus();
                trayToggle.Enabled=ToggleButton.IsEnabled;
                while(trayGroups.DropDownItems.Count>0) {var old=trayGroups.DropDownItems[0]; trayGroups.DropDownItems.RemoveAt(0); old.Dispose();}
                if(catalog==null) return;
                foreach(var group in catalog.Groups)
                {
                    var captured=group;
                    var item=new Forms.ToolStripMenuItem(group.Name){Checked=group.Enabled,Enabled=!closingRequested&&!disableRequested&&(!busy||refreshing)};
                    item.Click+=delegate { Dispatcher.BeginInvoke(new Action(delegate {Execute(delegate {SetGroupEnabled(captured,!captured.Enabled);});})); };
                    trayGroups.DropDownItems.Add(item);
                }
            };
        }
        private void UpdateDailyStatus()
        {
            if(trayToggle!=null) trayToggle.Text=enabled?"Выключить обход":"Включить обход";
            if(tray!=null) { string label=SideysVersion.DisplayName+" — "+(enabled?"обход включён":"обход выключен"); if(tray.Text!=label)tray.Text=label; }
        }
        private async void DiagnosticClick(object sender,RoutedEventArgs arguments)
        {
            if(diagnosticCancellation!=null||catalog==null||settings==null||closingRequested||integrationRunning) return;
            var snapshot=CopyCatalog(); string adapterId=settings.AdapterId; bool active=enabled;
            var effective=NetworkRecovery.Select(AdapterChoice.Find(),settings.AdapterId,settings.FallbackAdapterId); if(effective!=null)adapterId=effective.Id; bool network=DiagnosticNetwork.IsChecked==true;
            var cancellation=new CancellationTokenSource(); diagnosticCancellation=cancellation;
            DiagnosticButton.IsEnabled=false; IntegrationButton.IsEnabled=false; DiagnosticCancelButton.IsEnabled=true; DiagnosticOutput.Clear(); DiagnosticStatus.Text="Проверка выполняется…";
            var progress=new Progress<string>(line=>{if(!closingRequested){DiagnosticOutput.AppendText(line+Environment.NewLine); DiagnosticOutput.ScrollToEnd();}});
            try
            {
                string result=await Task.Run(()=>Diagnostics.Run(snapshot,adapterId,active,folder,ExecutablePath,network,progress,cancellation.Token));
                if(!closingRequested)
                {
                    DiagnosticStatus.Text=result;
                    try
                    {
                        string reportPath=Path.Combine(folder,"SelfTest-"+DateTime.Now.ToString("yyyyMMdd-HHmmssfff")+".txt");
                        File.WriteAllText(reportPath,DiagnosticOutput.Text+Environment.NewLine+result,new System.Text.UTF8Encoding(false));
                        DiagnosticStatus.Text=result+" | отчёт: "+Path.GetFileName(reportPath);
                    }
                    catch(Exception error) {Log("SELF TEST SAVE ERROR "+error.Message); DiagnosticStatus.Text=result+" | не удалось сохранить отчёт: "+error.Message;}
                }
                Log("SELF TEST "+result);
            }
            catch(OperationCanceledException) { if(!closingRequested) DiagnosticStatus.Text="Остановлено"; }
            catch(Exception error) {if(!closingRequested) {DiagnosticStatus.Text="Ошибка: "+error.GetBaseException().Message; DiagnosticOutput.AppendText(DiagnosticStatus.Text);}}
            finally {diagnosticCancellation=null; cancellation.Dispose(); if(!closingRequested){DiagnosticButton.IsEnabled=true; DiagnosticCancelButton.IsEnabled=false; UpdateAdvancedStatus();}}
        }
        private void CancelDiagnostics() {if(diagnosticCancellation!=null) diagnosticCancellation.Cancel(); if(integrationCancellation!=null) integrationCancellation.Cancel();}
        private void DiagnosticCancelClick(object sender,RoutedEventArgs arguments) {CancelDiagnostics();}
        private void DiagnosticCopyClick(object sender,RoutedEventArgs arguments) {Execute(delegate {Clipboard.SetText(DiagnosticOutput.Text);});}
    }
}
