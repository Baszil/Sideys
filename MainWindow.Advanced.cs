using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using RouteMyHide.Core;
using RouteMyHide.Windows;

namespace RouteMyHideApp
{
    public partial class MainWindow
    {
        private bool integrationRunning;
        private CancellationTokenSource integrationCancellation;
        private static bool ContainsText(string value,string query)
        {return !String.IsNullOrEmpty(value)&&value.IndexOf(query,StringComparison.OrdinalIgnoreCase)>=0;}
        private void UpdateGroupCounters()
        {
            if(catalog==null||GroupCounters==null)return;
            GroupCounters.Text="Групп: "+catalog.Groups.Count+" · включено: "+catalog.Groups.Count(group=>group.Enabled)+" · показано: "+GroupList.Items.Count;
        }
        private void ApplyGroupFilter()
        {
            if(GroupList==null||GroupList.ItemsSource==null||GroupSearch==null)return;
            string query=GroupSearch.Text.Trim();
            // Keep the edited group visible even if it no longer matches; never discard a draft due to filtering.
            var view=CollectionViewSource.GetDefaultView(GroupList.ItemsSource);
            view.Filter=item=>{
                var group=item as RuleGroup;
                return group!=null&&(ReferenceEquals(group,selectedGroup)||query.Length==0||ContainsText(group.Name,query)||group.Domains.Concat(group.Hosts).Concat(group.Addresses).Any(value=>ContainsText(value,query)));
            };
            UpdateGroupCounters();
        }
        private void GroupSearchChanged(object sender,TextChangedEventArgs arguments) {ApplyGroupFilter();}
        private void ApplyRouteFilter()
        {
            if(RouteGrid==null||RouteGrid.ItemsSource==null||RouteSearch==null)return;
            string query=RouteSearch.Text.Trim();
            CollectionViewSource.GetDefaultView(RouteGrid.ItemsSource).Filter=item=>{
                var row=item as RouteDisplay;
                return row!=null&&(query.Length==0||new[]{row.Address,row.Hosts,row.State,row.Interface,row.Source}.Any(value=>ContainsText(value,query)));
            };
        }
        private void RouteSearchChanged(object sender,TextChangedEventArgs arguments) {ApplyRouteFilter();}
        private void RecordRouteMetrics(List<RouteDisplay> rows,long elapsed)
        {
            int owned=rows.Count(row=>row.State=="Собственный маршрут"||row.State=="Создан Sideys");
            int direct=rows.Count(row=>row.DirectSelected);
            RouteMetrics.Text="Выбрано напрямую: "+direct+" · собственные (без предупреждений): "+owned+" · без подтверждения прямого маршрута: "+(rows.Count-direct)+" · цикл: "+elapsed+" мс"+(engine==null?"":" · DNS-кеш/обнаружение: "+engine.LastDiscoveryMilliseconds+" мс · обработка маршрутов: "+engine.LastRouteMilliseconds+" мс · CPU потока DNS/маршруты: "+engine.LastDiscoveryCpuMilliseconds.ToString("F1")+" / "+engine.LastRouteCpuMilliseconds.ToString("F1")+" мс · адаптеры: "+engine.LastAdapterMilliseconds+" мс ("+(engine.LastAdapterCacheHit?"кеш":"чтение")+")");
        }
        private void UpdateAdvancedStatus()
        {
            UpdateRelatedButton();
            if(IntegrationButton!=null) IntegrationButton.IsEnabled=engine!=null&&settings!=null&&!enabled&&!busy&&!closingRequested&&!recoveryFailed&&!legacyActive&&diagnosticCancellation==null&&!integrationRunning;
        }
        private async void UdpClick(object sender,RoutedEventArgs arguments)
        {
            UdpButton.IsEnabled=false; UdpStatus.Text="Чтение…";
            try{var rows=await Task.Run(()=>UdpObserver.Read());if(!closingRequested){UdpGrid.ItemsSource=rows;UdpStatus.Text="Сокетов: "+rows.Count+" · "+DateTime.Now.ToString("HH:mm:ss");}}
            catch(Exception error){if(!closingRequested)UdpStatus.Text="Ошибка: "+error.GetBaseException().Message;}
            finally{if(!closingRequested)UdpButton.IsEnabled=true;}
        }
        private async void IntegrationClick(object sender,RoutedEventArgs arguments)
        {
            if(engine==null||settings==null||enabled||busy||closingRequested||recoveryFailed||legacyActive||diagnosticCancellation!=null||integrationRunning)return;
            var adapter=AdapterSelector.SelectedItem as AdapterChoice;
            if(adapter==null){MessageBox.Show(this,"Выбери прямой адаптер.","Sideys");return;}
            if(MessageBox.Show(this,"Временно создать точечные маршруты только для зарезервированных тестовых IP? Реальные сайты, VPN и каталог не изменяются. В конце собственные тестовые маршруты удаляются.","Sideys",MessageBoxButton.YesNo,MessageBoxImage.Question)!=MessageBoxResult.Yes)return;
            string adapterId=adapter.Id;
            var cancellation=new CancellationTokenSource();integrationCancellation=cancellation;integrationRunning=true;busy=true;
            DiagnosticButton.IsEnabled=false;DiagnosticCancelButton.IsEnabled=true;DiagnosticOutput.Clear();DiagnosticStatus.Text="Активный тест выполняется…";UpdateStatus();
            var progress=new Progress<string>(line=>{DiagnosticOutput.AppendText(line+Environment.NewLine);DiagnosticOutput.ScrollToEnd();});
            string result="";
            try {result=await Task.Run(()=>RouteIntegration.Run(folder,adapterId,Log,progress,cancellation.Token));}
            catch(OperationCanceledException){result="Тест отменён; проверяем очистку.";}
            catch(Exception error){result="Ошибка теста: "+error.GetBaseException().Message;}
            {
                // The test used another engine instance and the same durable journal. Reload ownership before ordinary operations.
                try
                {
                    var replacement=new RouteEngine(folder,Log);
                    engine=replacement;
                    await Task.Run(()=>replacement.Stop());
                    recoveryFailed=false;result+=" | журнал очищен";
                }
                catch(Exception error){recoveryFailed=true;result+=" | ОШИБКА восстановления: "+error.GetBaseException().Message;}
                DiagnosticOutput.AppendText(result+Environment.NewLine);DiagnosticStatus.Text=result;
                try{string reportPath=Path.Combine(folder,"IntegrationTest-"+DateTime.Now.ToString("yyyyMMdd-HHmmssfff")+".txt");File.WriteAllText(reportPath,DiagnosticOutput.Text,new System.Text.UTF8Encoding(false));DiagnosticStatus.Text+=" | "+Path.GetFileName(reportPath);}
                catch(Exception error){Log("INTEGRATION SAVE ERROR "+error.Message);DiagnosticStatus.Text+=" | отчёт не сохранён";}
                Log(result);integrationCancellation=null;cancellation.Dispose();integrationRunning=false;busy=false;DiagnosticButton.IsEnabled=true;DiagnosticCancelButton.IsEnabled=false;UpdateStatus();
            }
            if(closingRequested)await FinishClose();
        }
    }
}
