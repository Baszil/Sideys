using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Threading;
using RouteMyHide.Core;

namespace RouteMyHide.Windows
{
    // Uses the same durable journal as production. Caller must hold exclusive access to the engine.
    internal static class RouteIntegration
    {
        private static void Require(bool condition,string message)
        { if(!condition) throw new InvalidOperationException(message); }
        private static string Fingerprint(NativeRoutes.RouteRow route)
        { return route.InterfaceLuid+"|"+route.Destination.Address.Address()+"/"+route.Destination.Length+"|"+route.NextHop.Address()+"|"+route.Metric+"|"+route.Protocol; }
        private static List<string> Exact(IPAddress address)
        { return NativeRoutes.Table().Where(route=>NativeRoutes.HostRoute(route,address)).Select(Fingerprint).OrderBy(value=>value).ToList(); }
        private static void EmptyLedger(string folder)
        {
            string path=Path.Combine(folder,"owned-routes.json");
            if(File.Exists(path)) Require(JsonFile.Load<List<OwnedRoute>>(path).Count==0,"Журнал собственных маршрутов не пуст; требуется восстановление.");
        }
        internal static string Run(string folder,string adapterId,Action<string> logger,IProgress<string> progress,CancellationToken token)
        {
            int passed=0, failed=0, skipped=0;
            Action<string> write=line=>progress.Report(line);
            write("Sideys 1.0 RC13 | активный тест | "+DateTime.Now.ToString("s"));
            write("Только TEST-NET / 2001:db8. Трафик не отправляется, VPN не отключается, каталог пользователя не меняется.");
            EmptyLedger(folder);
            var adapter=AdapterChoice.Find().FirstOrDefault(item=>item.Id==adapterId);
            Require(adapter!=null,"Прямой адаптер недоступен.");
            foreach(var address in new[]{IPAddress.Parse("192.0.2.173"),IPAddress.Parse("2001:db8::173")})
            {
                token.ThrowIfCancellationRequested();
                var baseline=Exact(address); NativeRoutes.RouteRow previous; string source;
                uint index=adapter.Index(address);
                if(index==0||adapter.Gateway(address)==null||baseline.Count!=0||!NativeRoutes.Best(address,out previous,out source)||previous.InterfaceIndex==index)
                {skipped++;write("[ПРОПУСК] "+address+": нет альтернативного маршрута, шлюза или уже есть точный маршрут.");continue;}
                write("[INFO] "+address+" | исходный if="+previous.InterfaceIndex+" | прямой if="+index);
                var group=new RuleGroup{Name="Integration test",Enabled=true,Addresses=new List<string>{address.ToString()}};
                var catalog=new RuleCatalog{Groups=new List<RuleGroup>{group}}; catalog.Validate();
                bool started=false;
                try
                {
                    var engine=new RouteEngine(folder,logger); started=true;
                    Action verify=delegate {
                        NativeRoutes.RouteRow best; string selected;
                        var records=JsonFile.Load<List<OwnedRoute>>(Path.Combine(folder,"owned-routes.json"));
                        Require(records.Count==1&&records[0].Address==address.ToString()&&NativeRoutes.Table().Any(records[0].Owns),"Собственный тестовый маршрут не подтверждён.");
                        Require(NativeRoutes.Best(address,out best,out selected)&&best.InterfaceIndex==index,"Windows не выбрала прямой интерфейс.");
                    };
                    engine.Refresh(catalog,adapterId,false,15); verify(); passed++;write("[OK] "+address+": создание и выбор маршрута");
                    token.ThrowIfCancellationRequested();
                    engine.Refresh(catalog,adapterId,false,15); verify(); passed++;write("[OK] повторный refresh без дублирования");
                    // Simulate external removal of only the owned reserved route (not a VPN reconnect).
                    var ownedRecord=JsonFile.Load<List<OwnedRoute>>(Path.Combine(folder,"owned-routes.json")).Single();
                    var lostRoute=NativeRoutes.Table().Single(ownedRecord.Owns);
                    Require(NativeRoutes.ExactExists(lostRoute,ownedRecord.Key),"Точечная проверка не нашла существующий маршрут.");
                    Require(NativeRoutes.Remove(lostRoute)==0,"Не удалось имитировать исчезновение тестового маршрута.");
                    Require(!NativeRoutes.Table().Any(ownedRecord.Owns),"Тестовый маршрут не исчез.");
                    Require(!NativeRoutes.ExactExists(lostRoute,ownedRecord.Key),"Точечная проверка нашла удалённый маршрут.");
                    engine.Refresh(catalog,adapterId,false,15); verify(); passed++;write("[OK] восстановление исчезнувшего собственного маршрута при refresh");
                    // Exercise actual cleanup with a simulated absent approved adapter, no interface is disabled.
                    string absentId="RouteMyHide-test-absent-"+Guid.NewGuid().ToString("N");
                    var missing=engine.RefreshNetwork(catalog,absentId,null,false,15,false);
                    Require(engine.WaitingForAdapter&&missing.Count==0,"Ожидание отсутствующего адаптера не сработало.");
                    EmptyLedger(folder); Require(Exact(address).SequenceEqual(baseline),"Маршрут остался при отсутствии адаптера.");
                    passed++;write("[OK] потеря разрешённого адаптера: очистка и ожидание (имитация)");
                    engine.RefreshNetwork(catalog,absentId,adapterId,false,15,false);verify();
                    Require(!engine.WaitingForAdapter,"Резервный адаптер не выбран.");passed++;write("[OK] восстановление через разрешённый резерв (имитация)");
                    engine.RefreshNetwork(catalog,adapterId,null,false,15,true);verify();passed++;write("[OK] повторная проверка после resume (имитация сигнала)");
                    group.Enabled=false; engine.Refresh(catalog,adapterId,false,15); EmptyLedger(folder); Require(Exact(address).SequenceEqual(baseline),"Маршрут не удалён после выключения группы."); passed++;write("[OK] выключение группы и очистка");
                    token.ThrowIfCancellationRequested();
                    group.Enabled=true; engine.Refresh(catalog,adapterId,false,15); verify(); passed++;write("[OK] повторное включение группы");
                    engine.Stop(); EmptyLedger(folder); Require(Exact(address).SequenceEqual(baseline),"Маршрут не удалён при Stop."); passed++;write("[OK] глобальное выключение");
                    token.ThrowIfCancellationRequested();
                    engine.Refresh(catalog,adapterId,false,15); verify();
                    // Discard the first engine and recover using the journal, as on restart.
                    new RouteEngine(folder,logger).Stop(); EmptyLedger(folder); Require(Exact(address).SequenceEqual(baseline),"Восстановление не удалило маршрут."); passed++;write("[OK] восстановление из сохранённого журнала новым экземпляром ядра");
                }
                catch(OperationCanceledException){throw;}
                catch(Exception error){failed++;write("[ОШИБКА] "+address+": "+error.GetBaseException().Message);}
                finally
                {
                    if(started)
                    {
                        new RouteEngine(folder,logger).Stop(); EmptyLedger(folder);
                        Require(Exact(address).SequenceEqual(baseline),"Тестовый IP изменён; требуется проверка таблицы маршрутов.");
                        write("[OK] исходные точные маршруты восстановлены: "+address);
                    }
                }
            }
            string result="Активный тест: OK "+passed+", ошибок "+failed+", семейств пропущено "+skipped;
            write(result); return result;
        }
    }
}
