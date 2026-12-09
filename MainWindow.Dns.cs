using System;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Linq;
using System.Windows;
using System.Windows.Data;
using RouteMyHide.Core;
using RouteMyHide.Windows;

namespace RouteMyHideApp
{
    public partial class MainWindow
    {
        private readonly ObservableCollection<DnsObservation> dnsRows = new ObservableCollection<DnsObservation>();
        private ICollectionView dnsView;
        private DnsEventObserver dnsObserver;
        private const int DnsHistoryLimit = 2000;

        private void InitializeDnsObservation()
        {
            dnsView = CollectionViewSource.GetDefaultView(dnsRows);
            dnsView.Filter = DnsMatchesFilter;
            DnsGrid.ItemsSource = dnsView;
        }
        private bool DnsMatchesFilter(object item)
        {
            var row = item as DnsObservation;
            if (row == null) return false;
            if (DnsUnassigned.IsChecked == true && !String.IsNullOrEmpty(row.Group)) return false;
            string search = DnsSearch.Text.Trim();
            return search.Length == 0 || new[] { row.Host, row.ProcessText, row.Answers, row.Group, row.QueryType, row.Status }.Any(value => !String.IsNullOrEmpty(value) && value.IndexOf(search, StringComparison.OrdinalIgnoreCase) >= 0);
        }
        private void DnsFilterChanged(object sender, RoutedEventArgs arguments) { if (dnsView != null) dnsView.Refresh(); }
        private void ReloadDnsGroups()
        {
            if (DnsGroup == null || catalog == null) return;
            var selected = DnsGroup.SelectedItem as RuleGroup;
            string name = selected == null ? null : selected.Name;
            DnsGroup.ItemsSource = null; DnsGroup.ItemsSource = catalog.Groups;
            DnsGroup.SelectedItem = catalog.Groups.FirstOrDefault(group => group.Name == name) ?? catalog.Groups.FirstOrDefault();
            RefreshDnsLabels();
        }
        private void RefreshDnsLabels()
        {
            foreach (var row in dnsRows) row.Group = ActivityGroupLabel(row.Host);
            if (dnsView != null) dnsView.Refresh();
        }
        private void DnsChannelClick(object sender, RoutedEventArgs arguments)
        {
            Execute(delegate {
                bool enabledChannel = DnsEventObserver.ChannelEnabled();
                string message = enabledChannel ? "Выключить системный журнал DNS Client? Это прекратит запись DNS-событий Windows и может затронуть другие средства диагностики. Старые события не удаляются." : "Включить системный журнал DNS Client? Windows будет записывать имена запросов и ответы на диск даже после выхода из Sideys. Выключить журнал можно этой же кнопкой. Существующие события не удаляются.";
                if (MessageBox.Show(this, message, "Sideys", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;
                if (enabledChannel) StopDnsObservation();
                DnsEventObserver.SetChannelEnabled(!enabledChannel);
                UpdateDnsChannelStatus();
            });
        }
        private void UpdateDnsChannelStatus()
        {
            bool channel = DnsEventObserver.ChannelEnabled();
            DnsChannelButton.Content = channel ? "Выключить журнал Windows" : "Включить журнал Windows";
            DnsStatus.Text = channel ? "Журнал Windows включён" : "Журнал Windows выключен";
        }
        private void DnsObserveClick(object sender, RoutedEventArgs arguments)
        {
            Execute(delegate {
                if (dnsObserver != null) { StopDnsObservation(); return; }
                UpdateDnsChannelStatus();
                var observer = new DnsEventObserver();
                try { observer.Start(); dnsObserver = observer; }
                catch { observer.Dispose(); throw; }
                DnsObserveButton.Content = "Остановить";
                DnsStatus.Text = "Наблюдение новых событий…";
            });
        }
        private void StopDnsObservation()
        {
            var observer = dnsObserver; dnsObserver = null;
            if (observer != null) { try { observer.Dispose(); } catch (Exception error) { Log("DNS OBSERVER STOP: " + error.Message); } }
            DnsObserveButton.Content = "Начать наблюдение";
            DnsStatus.Text = "Остановлено · строк: " + dnsRows.Count;
        }
        private void DnsTick()
        {
            if (dnsObserver == null || closingRequested) return;
            int lost; string warning;
            var batch = dnsObserver.Drain(250, out lost, out warning);
            foreach (var row in batch) { row.Group = ActivityGroupLabel(row.Host); dnsRows.Add(row); }
            while (dnsRows.Count > DnsHistoryLimit) dnsRows.RemoveAt(0);
            DnsStatus.Text = "Строк: " + dnsRows.Count + " · потеряно в очереди: " + lost + (String.IsNullOrEmpty(warning) ? "" : " · Ошибка подписки: " + warning);
        }
        private void DnsClearClick(object sender, RoutedEventArgs arguments)
        { if (dnsObserver != null) dnsObserver.Clear(); dnsRows.Clear(); DnsStatus.Text = "История очищена"; }
        private string[] SelectedDnsHosts()
        { return DnsGrid.SelectedItems.Cast<DnsObservation>().Select(row => DnsEventObserver.RuleHost(row.Host)).Where(host => host != null).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(host => host).ToArray(); }
        private void DnsCopyClick(object sender, RoutedEventArgs arguments)
        { Execute(delegate { var names = SelectedDnsHosts(); if (names.Length > 0) Clipboard.SetText(String.Join(Environment.NewLine, names)); }); }
        private void DnsAddClick(object sender, RoutedEventArgs arguments)
        {
            Execute(delegate {
                if (catalog == null || closingRequested || disableRequested || (busy && !refreshing)) return;
                var names = SelectedDnsHosts(); var target = DnsGroup.SelectedItem as RuleGroup;
                if (names.Length == 0 || target == null) { MessageBox.Show(this, "Выдели DNS-имена и выбери существующую группу.", "Sideys"); return; }
                if (!DiscardEdits()) return;
                if (MessageBox.Show(this, "Добавить в группу «" + target.Name + "»?\n\n" + String.Join("\n", names.Take(20)) + (names.Length > 20 ? "\n… ещё " + (names.Length - 20) : "") + "\n\nПравила охватывают поддомены. PID — источник DNS-события, не доказательство конкретного TCP-соединения.", "Sideys", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;
                var replacement = CopyCatalog(); var destination = replacement.Groups[catalog.Groups.IndexOf(target)];
                AddObservedDnsHosts(destination, names);
                ReplaceCatalog(replacement, destination); DnsGroup.SelectedItem = destination;
            });
        }
        private static void AddObservedDnsHosts(RuleGroup destination, string[] names)
        {
            foreach (string host in names)
            {
                if (!destination.Domains.Any(domain => RuleCatalog.Matches(host, domain))) destination.Domains.Add(host);
                if (!destination.Hosts.Contains(host, StringComparer.OrdinalIgnoreCase)) destination.Hosts.Add(host);
            }
        }
    }
}
