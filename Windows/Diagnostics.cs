using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Diagnostics;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using RouteMyHide.Core;

namespace RouteMyHide.Windows
{
    internal static class Diagnostics
    {
        private sealed class Report
        {
            private readonly IProgress<string> progress;
            internal int Passed, Failed, Warnings, Skipped;
            internal Report(IProgress<string> progress) {this.progress=progress;}
            internal void Write(string line) {progress.Report(line);}
            internal void Pass(string line) {Passed++;Write("[OK] "+line);}
            internal void Fail(string line) {Failed++;Write("[ОШИБКА] "+line);}
            internal void Warn(string line) {Warnings++;Write("[ВНИМАНИЕ] "+line);}
            internal void Skip(string line) {Skipped++;Write("[ПРОПУСК] "+line);}
            internal void Check(string title,Action action) {try {action();Pass(title);} catch(Exception error){Fail(title+": "+error.GetBaseException().Message);}}
            internal string Summary {get{return "OK: "+Passed+" · ошибок: "+Failed+" · предупреждений: "+Warnings+" · пропущено: "+Skipped;}}
        }
        private static void Require(bool condition,string error) {if(!condition) throw new InvalidOperationException(error);}
        internal static string Run(RuleCatalog catalog,string adapterId,bool enabled,string folder,string executable,bool network,IProgress<string> progress,CancellationToken cancellation)
        {
            var report=new Report(progress);
            report.Write("Sideys 1.0 RC10 | "+DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss")+" | обход: "+(enabled?"включён":"выключен"));
            report.Write("Снимок состояния; сеть может меняться во время проверки. Маршруты и настройки не изменяются.");
            report.Check("Каталог: "+catalog.Groups.Count+" групп",catalog.Validate);
            report.Check("Маски доменов и границы поддоменов",delegate {Require(RuleCatalog.Matches("www.example.com","example.com")&&RuleCatalog.Matches("example.com","example.com")&&!RuleCatalog.Matches("notexample.com","example.com")&&!RuleCatalog.Matches("example.com.other.net","example.com"),"Неверное сопоставление");});
            report.Check("Нормализация IDN, регистра и масок",delegate {Require(RuleCatalog.NormalizeHost("*.EXAMPLE.COM.")=="example.com"&&RuleCatalog.NormalizeHost("пример.рф")=="xn--e1afmkfd.xn--p1ai","Неверная нормализация");});
            report.Check("Проверка неправильного имени",delegate {bool rejected=false;try {RuleCatalog.NormalizeHost("https://example.com/");}catch(ArgumentException){rejected=true;}catch(FormatException){rejected=true;}Require(rejected,"Некорректное имя принято");});
            report.Check("JSON: изолированное сохранение и чтение",delegate {
                string temp=Path.Combine(Path.GetTempPath(),"RouteMyHide-test-"+Guid.NewGuid().ToString("N"));
                try {string path=Path.Combine(temp,"rules.json"); catalog.Save(path); var read=RuleCatalog.Load(path); Require(read.Groups.Count==catalog.Groups.Count,"Число групп отличается");
                    for(int i=0;i<read.Groups.Count;i++){var left=catalog.Groups[i];var right=read.Groups[i];Require(left.Name==right.Name&&left.Enabled==right.Enabled&&left.Domains.SequenceEqual(right.Domains)&&left.Hosts.SequenceEqual(right.Hosts)&&left.Addresses.SequenceEqual(right.Addresses),"Группа отличается: "+left.Name);} catalog.Save(path); RuleCatalog.Load(path);}
                finally {if(Directory.Exists(temp)) Directory.Delete(temp,true);}
            });
            report.Check("Права администратора",delegate {using(var identity=WindowsIdentity.GetCurrent()) Require(new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator),"Нет прав администратора");});
            cancellation.ThrowIfCancellationRequested();
            AdapterChoice adapter=null;
            report.Check("Выбранный прямой адаптер",delegate {adapter=AdapterChoice.Find().FirstOrDefault(choice=>choice.Id==adapterId);Require(adapter!=null,"Адаптер не найден"); report.Write("    "+adapter.Display);});
            List<NativeRoutes.RouteRow> routes=null;
            report.Check("IP Helper: чтение таблицы маршрутов",delegate {routes=NativeRoutes.Table();Require(routes.Count>0,"Таблица пуста");report.Write("    Маршрутов: "+routes.Count);});
            if(routes!=null) report.Check("Журнал собственных маршрутов: чтение и сопоставление",delegate {
                string path=Path.Combine(folder,"owned-routes.json");
                if(!File.Exists(path)&&!File.Exists(path+".wal")){report.Write("    Журнал отсутствует (нет записей)");return;}
                var owned=OwnedRouteJournal.Read(path);Require(owned!=null,"Пустой журнал"); int existing=owned.Count(record=>routes.Any(record.Owns));report.Write("    Записей: "+owned.Count+"; совпало со снимком: "+existing);
                if(existing!=owned.Count)report.Warn("Журнал и снимок отличаются; возможен параллельный цикл обновления");
                if(!enabled&&existing>0)report.Warn("При выключенном обходе присутствуют собственные маршруты");
            });
            cancellation.ThrowIfCancellationRequested();
            Dictionary<IPAddress,string[]> dns=null;
            report.Check("Системный DNS-кеш",delegate {dns=ActivityObserver.ReadDns(); report.Write("    IP с DNS-именами: "+dns.Count);});
            report.Check("Наблюдатель TCP",delegate {var snapshot=ActivityObserver.ReadConnections();report.Write("    Соединений: "+snapshot.Connections.Count);if(!String.IsNullOrEmpty(snapshot.Warning))report.Warn(snapshot.Warning);});
            report.Check("UDP: локальные сокеты",delegate {report.Write("    Сокетов: "+UdpObserver.Read().Count);});
            try {report.Write("[INFO] "+StartupTask.Status(executable));}catch(Exception error){report.Warn("Планировщик: "+error.GetBaseException().Message);}
            if(enabled&&adapter!=null&&dns!=null)
            {
                var enabledGroups=catalog.Groups.Where(group=>group.Enabled).ToList();
                foreach(var group in enabledGroups)
                {
                    cancellation.ThrowIfCancellationRequested();
                    var addresses=dns.Where(pair=>pair.Value.Any(host=>group.Domains.Any(domain=>RuleCatalog.Matches(host,domain)))).Select(pair=>pair.Key).Concat(group.Addresses.Select(IPAddress.Parse)).Where(Discovery.PublicAddress).Distinct().ToList();
                    if(addresses.Count==0){report.Skip(group.Name+": нет IP в снимке DNS-кеша");continue;}
                    int direct=0,other=0,unavailable=0,noGateway=0;
                    foreach(var address in addresses.Take(200))
                    {
                        cancellation.ThrowIfCancellationRequested(); NativeRoutes.RouteRow route; string source;
                        bool hasBest=NativeRoutes.Best(address,out route,out source);
                        if(adapter.Gateway(address)==null||adapter.Index(address)==0)
                        {
                            if(!hasBest){noGateway++;report.Write("    "+group.Name+": "+address+" — нет прямого шлюза и системного маршрута; "+source);}
                            else {other++;report.Write("    "+group.Name+": "+address+" — нет прямого шлюза, но есть системный маршрут if="+route.InterfaceIndex+" src="+source);}
                            continue;
                        }
                        if(!hasBest) {unavailable++;report.Write("    "+group.Name+": "+address+" — маршрут не определён: "+source);continue;}
                        if(route.InterfaceIndex==adapter.Index(address)) direct++; else {other++;if(other<=10)report.Write("    "+group.Name+": "+address+" → if="+route.InterfaceIndex+" src="+source);}
                    }
                    string summary=group.Name+": прямых "+direct+", других "+other+", без проверки "+unavailable+"; без шлюза и маршрута "+noGateway+" из "+Math.Min(200,addresses.Count)+" IP"+(addresses.Count>200?" (ограничено 200)":"");
                    if(other>0||unavailable>0)report.Warn(summary+"; возможны общий IP, отсутствие шлюза или обновление DNS");else if(direct>0)report.Pass(summary);else report.Skip(summary);
                    if(noGateway>0&&direct>0)report.Skip(group.Name+": недоступное семейство IP, адресов "+noGateway);
                }
            }
            else report.Skip("Сверка маршрутов групп: необходим включённый обход, адаптер и DNS-кеш");
            if(network)
            {
                report.Write("HTTPS: по одному известному хосту включённых групп, максимум 20; без cookies, авторизации, редиректов и браузера.");
                var targets=catalog.Groups.Where(group=>group.Enabled&&group.Hosts.Count>0).ToList();
                foreach(var group in targets.Take(20))
                {
                    cancellation.ThrowIfCancellationRequested(); string host=group.Hosts[0];
                    try {Probe(host,adapter,enabled,report,cancellation);}catch(OperationCanceledException){throw;}catch(Exception error){report.Fail(host+": "+error.GetBaseException().Message);}
                }
                if(targets.Count>20)report.Skip("Остальные HTTPS-хосты: "+(targets.Count-20));
            }
            else report.Skip("HTTPS не запрошен");
            cancellation.ThrowIfCancellationRequested(); report.Write("ИТОГ: "+report.Summary); return report.Summary;
        }
        private static void Probe(string host,AdapterChoice adapter,bool enabled,Report report,CancellationToken cancellation)
        {
            var resolution=Dns.GetHostAddressesAsync(host);
            if(!resolution.Wait(4000,cancellation))throw new TimeoutException("DNS > 4 секунд");
            var addresses=resolution.Result.Where(Discovery.PublicAddress).ToList();
            if(addresses.Count==0)throw new IOException("Нет публичного IP");
            // Prefer a currently direct-routed address, but never force or modify the route.
            var destination=addresses.OrderByDescending(address=>{NativeRoutes.RouteRow route;string source;return adapter!=null&&adapter.Gateway(address)!=null&&NativeRoutes.Best(address,out route,out source)&&route.InterfaceIndex==adapter.Index(address);}).First();
            var watch=Stopwatch.StartNew();
            using(var socket=new Socket(destination.AddressFamily,SocketType.Stream,ProtocolType.Tcp))
            {
                var connection=socket.BeginConnect(new IPEndPoint(destination,443),null,null);
                using(var completed=connection.AsyncWaitHandle){int result=WaitHandle.WaitAny(new[]{completed,cancellation.WaitHandle},4000);if(result==1)cancellation.ThrowIfCancellationRequested();if(result==WaitHandle.WaitTimeout)throw new TimeoutException("TCP > 4 секунд");socket.EndConnect(connection);}
                socket.ReceiveTimeout=4000;socket.SendTimeout=4000;
                using(var stream=new NetworkStream(socket,false))
                using(var tls=new SslStream(stream,false))
                {
                    using(cancellation.Register(delegate {try{socket.Close();}catch{}}))
                    {
                        try {
                            var handshake=tls.BeginAuthenticateAsClient(host,null,null);
                            using(var completed=handshake.AsyncWaitHandle){int result=WaitHandle.WaitAny(new[]{completed,cancellation.WaitHandle},5000);if(result==1)cancellation.ThrowIfCancellationRequested();if(result==WaitHandle.WaitTimeout)throw new TimeoutException("TLS > 5 секунд");tls.EndAuthenticateAsClient(handshake);}
                            byte[] request=Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\nHost: "+host+"\r\nUser-Agent: RouteMyHide-Diagnostics/0.7\r\nConnection: close\r\n\r\n");
                            tls.Write(request,0,request.Length);tls.Flush();
                            var bytes=new List<byte>();while(bytes.Count<1024){cancellation.ThrowIfCancellationRequested();if(watch.ElapsedMilliseconds>18000)throw new TimeoutException("HTTP: превышен общий лимит времени");int value=tls.ReadByte();if(value<0||value==10)break;bytes.Add((byte)value);}
                            string status=Encoding.ASCII.GetString(bytes.ToArray()).Trim();Require(status.StartsWith("HTTP/"),"Нет HTTP-ответа");
                            var source=((IPEndPoint)socket.LocalEndPoint).Address;
                            NativeRoutes.RouteRow best;string selected;bool direct=adapter!=null&&adapter.Gateway(destination)!=null&&NativeRoutes.Best(destination,out best,out selected)&&best.InterfaceIndex==adapter.Index(destination)&&selected==source.ToString();
                            string message=host+" → "+destination+" src="+source+" | "+status+" | "+watch.ElapsedMilliseconds+" мс";
                            if(enabled&&!direct)report.Warn(message+" (прямой путь не подтверждён)"); else report.Pass(message+" (HTTP-ответ, не загрузка страницы)");
                        } catch {cancellation.ThrowIfCancellationRequested();throw;}
                    }
                }
            }
        }
    }
}
