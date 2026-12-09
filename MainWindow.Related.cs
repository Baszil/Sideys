using System;
using System.Collections.Generic;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using RouteMyHide.Core;
using RouteMyHide.Windows;

namespace RouteMyHideApp
{
    public partial class MainWindow
    {
        private List<RelatedEvidence> relatedEvidence=new List<RelatedEvidence>();
        private string relatedSignature;
        private readonly Dictionary<string,DateTime> firstPendingObservation=new Dictionary<string,DateTime>();
        private readonly Queue<double> observedWaits=new Queue<double>();
        private void UpdateRelatedSnapshot(List<RouteDisplay> rows)
        {
            relatedEvidence=rows.Where(row=>row.State!=null&&row.State.StartsWith("Общий IP, пропущен:",StringComparison.Ordinal)).Select(row=>new RelatedEvidence{Address=row.Address,MatchedHosts=row.MatchedHosts,SharedHosts=row.SharedHosts}).ToList();
            var now=DateTime.UtcNow;
            var present=new HashSet<string>(rows.Select(row=>row.Address));
            foreach(var key in firstPendingObservation.Keys.Where(key=>!present.Contains(key)).ToArray()) firstPendingObservation.Remove(key);
            foreach(var row in rows)
            {
                bool direct=row.DirectSelected;
                DateTime first;
                if(direct)
                {
                    if(firstPendingObservation.TryGetValue(row.Address,out first))
                    {
                        observedWaits.Enqueue((now-first).TotalMilliseconds);
                        while(observedWaits.Count>256) observedWaits.Dequeue();
                        firstPendingObservation.Remove(row.Address);
                    }
                }
                else if(!firstPendingObservation.ContainsKey(row.Address)) firstPendingObservation[row.Address]=now;
            }
            RefreshRelatedCandidates();
        }
        private void ResetRelatedSnapshot()
        {
            relatedEvidence.Clear(); firstPendingObservation.Clear(); observedWaits.Clear(); RefreshRelatedCandidates();
        }
        private void RefreshRelatedCandidates()
        {
            if(RelatedGrid==null||catalog==null)return;
            var candidates=RelatedDomains.Find(catalog,relatedEvidence);
            string signature=String.Join("\n",candidates.Select(item=>item.Key+"|"+item.Addresses+"|"+item.KnownHosts+"|"+item.OtherGroups));
            if(signature!=relatedSignature)
            {
                var previous=RelatedGrid.SelectedItem as RelatedCandidate;
                RelatedGrid.ItemsSource=candidates; relatedSignature=signature;
                ApplyRelatedFilter();
                if(previous!=null) RelatedGrid.SelectedItem=candidates.FirstOrDefault(item=>item.Key==previous.Key);
            }
            RelatedStatus.Text="Кандидатов: "+candidates.Count+" · конфликтующих IP: "+relatedEvidence.Count+" · без подтверждения прямого маршрута: "+firstPendingObservation.Count+
                (observedWaits.Count==0?" · переходы пока не наблюдались":" · переходы в прямой маршрут: "+observedWaits.Count+" · медиана "+MedianWait().ToString("F0")+" мс (между снимками)");
            UpdateRelatedButton();
        }
        private double MedianWait()
        {
            var sorted=observedWaits.OrderBy(value=>value).ToArray(); int middle=sorted.Length/2;
            return sorted.Length%2==0?(sorted[middle-1]+sorted[middle])/2:sorted[middle];
        }
        private void ApplyRelatedFilter()
        {
            if(RelatedGrid==null||RelatedGrid.ItemsSource==null||RelatedSearch==null)return;
            string query=RelatedSearch.Text.Trim();
            CollectionViewSource.GetDefaultView(RelatedGrid.ItemsSource).Filter=item=>{
                var candidate=item as RelatedCandidate;
                return candidate!=null&&(query.Length==0||new[]{candidate.Host,candidate.GroupName,candidate.Addresses,candidate.KnownHosts,candidate.OtherGroups}.Any(value=>ContainsText(value,query)));
            };
        }
        private void OpenRelatedFromRouteClick(object sender,RoutedEventArgs arguments)
        {
            var route=RouteGrid.SelectedItem as RouteDisplay;
            RelatedSearch.Text=route==null?"":route.Address;
            Tabs.SelectedItem=RelatedTab;
        }
        private void RelatedSearchChanged(object sender,TextChangedEventArgs arguments){ApplyRelatedFilter();}
        private void RelatedSelectionChanged(object sender,SelectionChangedEventArgs arguments){UpdateRelatedButton();}
        private void UpdateRelatedButton()
        {
            if(RelatedAddButton!=null) RelatedAddButton.IsEnabled=RelatedGrid!=null&&RelatedGrid.SelectedItem is RelatedCandidate&&catalog!=null&&!closingRequested&&!disableRequested&&(!busy||refreshing);
        }
        private void RelatedCopyClick(object sender,RoutedEventArgs arguments)
        {
            Execute(delegate {var candidate=RelatedGrid.SelectedItem as RelatedCandidate;if(candidate!=null)Clipboard.SetText(candidate.Host+" | "+candidate.GroupName+" | "+candidate.Addresses+" | "+candidate.KnownHosts);});
        }
        private void RelatedAddClick(object sender,RoutedEventArgs arguments)
        {
            Execute(delegate {
                var candidate=RelatedGrid.SelectedItem as RelatedCandidate;
                if(candidate==null||catalog==null||closingRequested||disableRequested||(busy&&!refreshing))return;
                if(Dirty()){MessageBox.Show(this,"Сначала сохрани или отмени черновик в редакторе правил.","Sideys");return;}
                var replacement=CopyCatalog();
                var target=replacement.Groups.FirstOrDefault(group=>group.Name==candidate.GroupName&&group.Enabled);
                if(target==null)return;
                if(!RelatedDomains.AddHost(target,candidate.Host))return;
                string message="Добавить "+candidate.Host+" в группу «"+target.Name+"»?\n\nОбщий IP: "+candidate.Addresses+"\nИзвестные хосты: "+candidate.KnownHosts+"\n\nОбщий адрес не доказывает принадлежность сервису. Будут включены это имя и его поддомены. Другие группы не изменяются.";
                if(MessageBox.Show(this,message,"Sideys",MessageBoxButton.YesNo,MessageBoxImage.Question)!=MessageBoxResult.Yes)return;
                // A modal dialog pumps dispatcher events. Do not overwrite any catalog changes made in the meantime.
                if(closingRequested||disableRequested||(busy&&!refreshing)||Dirty())return;
                var current=RelatedDomains.Find(catalog,relatedEvidence).FirstOrDefault(item=>item.Key==candidate.Key);
                if(current==null){MessageBox.Show(this,"Конфликт исчез или правила изменились. Проверь актуальный список.","Sideys");return;}
                replacement=CopyCatalog();target=replacement.Groups.FirstOrDefault(group=>group.Name==candidate.GroupName&&group.Enabled);
                if(target==null||!RelatedDomains.AddHost(target,candidate.Host))return;
                ReplaceCatalog(replacement,target);
                Log("RELATED ADD "+candidate.Host+" -> "+target.Name);
            });
        }
    }
}
