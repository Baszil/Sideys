using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Linq;
using System.Net;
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
        private readonly ObservableCollection<ActivityRow> activityRows = new ObservableCollection<ActivityRow>();
        private readonly Dictionary<string, ActivityRow> activityIndex = new Dictionary<string, ActivityRow>(StringComparer.Ordinal);
        private Dictionary<IPAddress, string[]> activityDns = new Dictionary<IPAddress, string[]>();
        private ICollectionView activityView;
        private bool activityRunning, activityReading, activityReadingDns;
        private int activityGeneration;
        private DateTime activityNextSample, activityNextDns;
        private string activityDnsWarning, activityTcpWarning;

        private void InitializeActivity()
        {
            activityView = CollectionViewSource.GetDefaultView(activityRows);
            activityView.Filter = ActivityMatchesFilter;
            ActivityGrid.ItemsSource = activityView;
        }
        private void ReloadActivityGroups()
        {
            string previousName = (ActivityGroup.SelectedItem as RuleGroup) == null ? null : ((RuleGroup)ActivityGroup.SelectedItem).Name;
            ActivityGroup.ItemsSource = null;
            ActivityGroup.ItemsSource = catalog.Groups;
            ActivityGroup.SelectedItem = catalog.Groups.FirstOrDefault(group => group.Name == previousName) ?? catalog.Groups.FirstOrDefault();
            RefreshActivityLabels(); ReloadDnsGroups();
        }
        private string ActivityGroupLabel(string host)
        {
            if (catalog == null || String.IsNullOrEmpty(host)) return "";
            return String.Join(", ", catalog.Groups.Where(group => group.Domains.Any(domain => RuleCatalog.Matches(host, domain))).Select(group => group.Name + (group.Enabled ? "" : " (выкл.)")));
        }
        private string ActivityPath(string adapterId)
        {
            var direct = AdapterSelector.SelectedItem as AdapterChoice;
            string effectiveId=enabled&&engine!=null?engine.EffectiveAdapterId:(direct==null?null:direct.Id);
            if (String.IsNullOrEmpty(adapterId) || String.IsNullOrEmpty(effectiveId)) return "Не определён";
            return adapterId == effectiveId ? "Прямой адаптер" : "Другой адаптер";
        }
        private void RefreshActivityLabels()
        {
            foreach (var row in activityRows) row.Touch(row.LastSeen, ActivityPath(row.AdapterId), ActivityGroupLabel(row.Host), row.Evidence);
            if (activityView != null) activityView.Refresh();
            RefreshDnsLabels();
        }
        private bool ActivityMatchesFilter(object item)
        {
            var row = item as ActivityRow;
            if (row == null) return false;
            int pathFilter = ActivityPathFilter == null ? 0 : ActivityPathFilter.SelectedIndex;
            if (pathFilter > 0 && row.Path != new[] { "", "Прямой адаптер", "Другой адаптер", "Не определён" }[pathFilter]) return false;
            if (ActivityUnassigned != null && ActivityUnassigned.IsChecked == true && !String.IsNullOrEmpty(row.Group)) return false;
            string search = ActivitySearch == null ? "" : ActivitySearch.Text.Trim();
            return search.Length == 0 || new[] { row.Host, row.Remote, row.Process, row.Local, row.Interface, row.Group }.Any(value => !String.IsNullOrEmpty(value) && value.IndexOf(search, StringComparison.OrdinalIgnoreCase) >= 0);
        }
        private void ActivityFilterChanged(object sender, RoutedEventArgs arguments)
        { if (activityView != null) activityView.Refresh(); }
        private void ObserveClick(object sender, RoutedEventArgs arguments)
        {
            if (activityRunning) { StopActivity(); return; }
            activityRunning = true; activityGeneration++; activityDns.Clear(); activityDnsWarning = null; activityTcpWarning = null;
            activityNextSample = activityNextDns = DateTime.MinValue;
            ObserveButton.Content = "Остановить наблюдение";
            ActivityStatus.Text = "Чтение TCP-таблицы и DNS-кеша…";
            ActivityTick();
        }
        private void StopActivity()
        {
            activityRunning = false; activityGeneration++;
            ObserveButton.Content = "Начать наблюдение";
            ActivityStatus.Text = "Наблюдение остановлено · строк: " + activityRows.Count;
        }
        private void ActivityTick()
        {
            if (!activityRunning || closingRequested) return;
            DateTime now = DateTime.UtcNow;
            if (!activityReadingDns && now >= activityNextDns) ReadActivityDns();
            if (!activityReading && now >= activityNextSample) ReadActivityConnections();
        }
        private async void ReadActivityDns()
        {
            activityReadingDns = true; int generation = activityGeneration;
            try
            {
                var result = await Task.Run(() => ActivityObserver.ReadDns());
                if (activityRunning && generation == activityGeneration && !closingRequested)
                { activityDns = result; activityDnsWarning = null; }
            }
            catch (Exception error)
            {
                if (activityRunning && generation == activityGeneration) { activityDns.Clear(); activityDnsWarning = "DNS: " + error.GetBaseException().Message; }
            }
            finally { activityReadingDns = false; activityNextDns = generation == activityGeneration ? DateTime.UtcNow.AddSeconds(4) : DateTime.MinValue; }
        }
        private async void ReadActivityConnections()
        {
            activityReading = true; int generation = activityGeneration;
            try
            {
                var snapshot = await Task.Run(() => ActivityObserver.ReadConnections());
                if (!activityRunning || generation != activityGeneration || closingRequested) return;
                activityTcpWarning = snapshot.Warning;
                DateTime now = DateTime.UtcNow;
                foreach (var connection in snapshot.Connections)
                {
                    string[] names;
                    if (!activityDns.TryGetValue(connection.RemoteAddress, out names) || names.Length == 0) names = new[] { "" };
                    string evidence = names[0].Length == 0 ? "Нет имени" : names.Length == 1 ? "1 кандидат" : names.Length + " кандидатов";
                    foreach (string host in names)
                    {
                        string remote = new IPEndPoint(connection.RemoteAddress, connection.RemotePort).ToString();
                        string process = connection.ProcessName + " / " + connection.ProcessId;
                        string local = connection.LocalAddress.ToString();
                        string key = process + "|" + local + "|" + connection.AdapterId + "|" + remote + "|" + host;
                        ActivityRow row;
                        if (!activityIndex.TryGetValue(key, out row))
                        {
                            row = new ActivityRow { Key = key, Host = host, Remote = remote, Process = process, Local = local, Interface = connection.AdapterName ?? "—", AdapterId = connection.AdapterId };
                            row.Touch(now, ActivityPath(row.AdapterId), ActivityGroupLabel(host), evidence);
                            activityIndex.Add(key, row); activityRows.Add(row);
                        }
                        else row.Touch(now, ActivityPath(row.AdapterId), ActivityGroupLabel(host), evidence);
                    }
                }
                // Bounded in-memory history; no packet capture or traffic content is recorded.
                foreach (var row in activityRows.OrderByDescending(row => row.LastSeen).Skip(1500).ToArray())
                { activityIndex.Remove(row.Key); activityRows.Remove(row); }
                ActivityStatus.Text = "TCP: " + snapshot.Connections.Count + " · строк: " + activityRows.Count + " · DNS IP: " + activityDns.Count + " · " + DateTime.Now.ToString("HH:mm:ss") + (String.IsNullOrEmpty(activityDnsWarning) ? "" : " · " + activityDnsWarning) + (String.IsNullOrEmpty(activityTcpWarning) ? "" : " · " + activityTcpWarning);
            }
            catch (Exception error)
            { if (activityRunning && generation == activityGeneration) ActivityStatus.Text = "Ошибка TCP: " + error.GetBaseException().Message; }
            finally { activityReading = false; activityNextSample = generation == activityGeneration ? DateTime.UtcNow.AddSeconds(1) : DateTime.MinValue; }
        }
        private void ClearActivityClick(object sender, RoutedEventArgs arguments)
        { activityGeneration++; activityIndex.Clear(); activityRows.Clear(); ActivityStatus.Text = activityRunning ? "История очищена · наблюдение продолжается" : "История очищена"; }
        private string[] SelectedActivityNames()
        { return ActivityGrid.SelectedItems.Cast<ActivityRow>().Select(row => row.Host).Where(host => !String.IsNullOrEmpty(host)).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(host => host).ToArray(); }
        private void CopyActivityClick(object sender, RoutedEventArgs arguments)
        { Execute(delegate { var names = SelectedActivityNames(); if (names.Length > 0) Clipboard.SetText(String.Join(Environment.NewLine, names)); else MessageBox.Show(this, "Выдели строки с DNS-именами.", "Sideys"); }); }
        private void AddActivityClick(object sender, RoutedEventArgs arguments)
        {
            Execute(delegate
            {
                if (catalog == null || closingRequested || disableRequested || (busy && !refreshing)) return;
                var names = SelectedActivityNames();
                if (names.Length == 0) { MessageBox.Show(this, "Выдели строки с DNS-именами. Неизвестные IP автоматически не добавляются.", "Sideys"); return; }
                if (!DiscardEdits()) return;
                string newName = ActivityNewGroup.Text.Trim();
                var target = ActivityGroup.SelectedItem as RuleGroup;
                var replacement = CopyCatalog();
                RuleGroup destination;
                if (newName.Length > 0)
                {
                    if (replacement.Groups.Any(group => String.Equals(group.Name, newName, StringComparison.OrdinalIgnoreCase))) throw new FormatException("Группа с таким названием уже существует. Выбери её в списке.");
                    destination = new RuleGroup { Name = newName, Enabled = false }; replacement.Groups.Add(destination);
                }
                else
                {
                    if (target == null) throw new InvalidOperationException("Выбери группу или введи название новой.");
                    destination = replacement.Groups[catalog.Groups.IndexOf(target)];
                }
                string message = "Добавить в группу «" + destination.Name + "» следующие DNS-имена?\n\n" + String.Join("\n", names.Take(20)) + (names.Length > 20 ? "\n… ещё " + (names.Length - 20) : "") + "\n\nDNS-кеш не доказывает, что выбранный процесс запрашивал именно эти имена. Правило включает также их поддомены. " + (destination.Enabled && enabled ? "Обход для группы включён: маршруты будут обновлены." : "Глобальный обход или группа сейчас выключены.");
                if (MessageBox.Show(this, message, "Sideys", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;
                foreach (string host in names)
                {
                    if (!destination.Domains.Any(domain => RuleCatalog.Matches(host, domain))) destination.Domains.Add(host);
                    if (!destination.Hosts.Contains(host, StringComparer.OrdinalIgnoreCase)) destination.Hosts.Add(host);
                }
                ReplaceCatalog(replacement, destination);
                ActivityGroup.SelectedItem = destination; ActivityNewGroup.Clear();
                ActivityStatus.Text = "Добавлено в «" + destination.Name + "»: " + names.Length + " · " + (destination.Enabled ? "группа включена" : "группа выключена");
            });
        }
    }
}
