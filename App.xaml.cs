using System;
using System.Windows;

namespace RouteMyHideApp
{
    public partial class App : Application
    {
        private RouteMyHide.Windows.InstanceGuard applicationMutex, legacyMutex;

        protected override void OnStartup(StartupEventArgs arguments)
        {
            base.OnStartup(arguments);
            if (arguments.Args.Length == 4 && arguments.Args[0] == "--test-crash-child")
            {
                ShutdownMode = ShutdownMode.OnExplicitShutdown;
                Shutdown(RouteMyHide.Windows.TestAll.CrashChild(arguments.Args[1],arguments.Args[2],arguments.Args[3]));
                return;
            }
            bool rc17=arguments.Args.Length==3 && arguments.Args[0]=="--test-rc17";
            bool uiOnly=arguments.Args.Length==3 && arguments.Args[0]=="--test-ui-only";
            bool dnsOnly=arguments.Args.Length==3 && arguments.Args[0]=="--test-dns-preflight";
            bool profileTrace=arguments.Args.Length==2 && arguments.Args[0]=="--profile-rc11-trace";
            bool profiling=profileTrace || (arguments.Args.Length==2 && arguments.Args[0]=="--profile-rc11");
            bool testing=profiling || dnsOnly || uiOnly || rc17 || (arguments.Args.Length==3 && arguments.Args[0]=="--test-all");
            bool atLogon=Array.Exists(arguments.Args,value=>String.Equals(value,"--startup",StringComparison.OrdinalIgnoreCase));
            string lockError=null;
            try
            {
                applicationMutex=RouteMyHide.Windows.InstanceGuard.TryAcquire("Global\\RouteMyHide.Application");
                if(applicationMutex!=null)legacyMutex=RouteMyHide.Windows.InstanceGuard.TryAcquire("Local\\RouteMyHide.Application");
            }
            catch(Exception error){lockError=error.GetBaseException().Message;}
            if(applicationMutex==null||legacyMutex==null)
            {
                string message=lockError==null?"Sideys (или прежний RouteMyHide) уже запущен. Закрой предыдущую версию.":"Не удалось получить блокировку Sideys: "+lockError;
                if(testing)System.IO.File.WriteAllText(System.IO.Path.Combine(arguments.Args[1],profiling?"profile-error.txt":dnsOnly?"dns-preflight.txt":uiOnly?"ui-recheck.txt":"engine.txt"),"[ОШИБКА] "+message);
                else if(!atLogon)MessageBox.Show(message,"Sideys",MessageBoxButton.OK,MessageBoxImage.Information);
                Shutdown(atLogon&&lockError==null?0:1);return;
            }
            if(testing)
            {
                ShutdownMode=ShutdownMode.OnExplicitShutdown;
                Shutdown(rc17 ? RouteMyHide.Windows.TestAll.RunRc17Targeted(arguments.Args[1],arguments.Args[2]) : profiling ? RouteMyHide.Windows.ProfileRc11.Run(arguments.Args[1],profileTrace) : dnsOnly ? RouteMyHide.Windows.TestAll.RunDnsPreflight(arguments.Args[1],arguments.Args[2]) : uiOnly ? RouteMyHide.Windows.TestAll.RunUiOnly(arguments.Args[1],arguments.Args[2]) : RouteMyHide.Windows.TestAll.Run(arguments.Args[1],arguments.Args[2]));
                return;
            }
            var window = new MainWindow();
            if(arguments.Args.Length==2&&arguments.Args[0]=="--cpu-benchmark")
            {
                if(!System.IO.Directory.Exists(arguments.Args[1])){Shutdown(1);return;}
                window.BenchmarkFolder=System.IO.Path.GetFullPath(arguments.Args[1]);
            }
            window.StartedAtLogon = atLogon;
            MainWindow = window;
            window.Show();
        }

        protected override void OnExit(ExitEventArgs arguments)
        {
            if(legacyMutex!=null)legacyMutex.Dispose();
            if(applicationMutex!=null)applicationMutex.Dispose();
            base.OnExit(arguments);
        }
    }
}
