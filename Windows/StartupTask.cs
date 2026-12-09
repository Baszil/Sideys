using System;
using System.IO;
using System.Security.Principal;
using System.Runtime.InteropServices;

namespace RouteMyHide.Windows
{
    // Task Scheduler 2.0 COM; interactive current user only, no stored password.
    internal static class StartupTask
    {
        private const string Marker = "RouteMyHide per-user elevated logon task";
        private static string Sid { get { using(var identity=WindowsIdentity.GetCurrent()) return identity.User.Value; } }
        private static string Name { get { return "RouteMyHide-"+Sid; } }
        private static dynamic Folder()
        {
            dynamic scheduler=Activator.CreateInstance(Type.GetTypeFromProgID("Schedule.Service",true));
            scheduler.Connect(); return scheduler.GetFolder("\\");
        }
        private static dynamic Find(dynamic folder)
        {
            try { return folder.GetTask(Name); }
            catch(COMException error) { if(unchecked((uint)error.ErrorCode)==0x80070002) return null; throw; }
            catch(FileNotFoundException error) { if(unchecked((uint)error.HResult)==0x80070002) return null; throw; }
        }
        private static void VerifyOwner(dynamic task)
        {
            if((string)task.Definition.RegistrationInfo.Description!=Marker) throw new InvalidOperationException("Задача с таким именем не принадлежит RouteMyHide.");
            string user=(string)task.Definition.Principal.UserId;
            if(!String.Equals(user,Sid,StringComparison.OrdinalIgnoreCase))
            {
                var translated=(SecurityIdentifier)new NTAccount(user).Translate(typeof(SecurityIdentifier));
                if(translated.Value!=Sid) throw new InvalidOperationException("Задача принадлежит другому пользователю.");
            }
        }
        internal static string Status(string executable)
        {
            dynamic folder=Folder(); dynamic task=Find(folder);
            if(task==null) return "Автозапуск не зарегистрирован";
            VerifyOwner(task);
            dynamic definition=task.Definition;
            if((int)definition.Actions.Count!=1 || (int)definition.Triggers.Count!=1) return "Автозапуск: задача изменена, требуется обновление";
            dynamic action=definition.Actions[1]; dynamic trigger=definition.Triggers[1];
            bool correct=(bool)task.Enabled && (int)action.Type==0 && (int)trigger.Type==9 && (bool)trigger.Enabled && (int)definition.Principal.RunLevel==1 && (int)definition.Principal.LogonType==3 && String.Equals((string)action.Path,executable,StringComparison.OrdinalIgnoreCase) && (string)action.Arguments=="--startup" && String.Equals((string)action.WorkingDirectory,Path.GetDirectoryName(executable),StringComparison.OrdinalIgnoreCase) && (int)definition.Settings.MultipleInstances==2 && (bool)definition.Settings.StartWhenAvailable && (int)definition.Settings.RestartCount==3;
            return correct ? "Автозапуск включён · текущий EXE" : "Автозапуск: задача существует, требуется обновление";
        }
        internal static void Enable(string executable)
        {
            if(!File.Exists(executable)) throw new FileNotFoundException("EXE не найден",executable);
            dynamic folder=Folder(); dynamic existing=Find(folder); if(existing!=null) VerifyOwner(existing);
            dynamic scheduler=Activator.CreateInstance(Type.GetTypeFromProgID("Schedule.Service",true)); scheduler.Connect();
            dynamic definition=scheduler.NewTask(0);
            definition.RegistrationInfo.Description=Marker;
            definition.Principal.UserId=Sid; definition.Principal.LogonType=3; definition.Principal.RunLevel=1;
            definition.Settings.Enabled=true; definition.Settings.AllowDemandStart=true; definition.Settings.DisallowStartIfOnBatteries=false;
            definition.Settings.StopIfGoingOnBatteries=false; definition.Settings.ExecutionTimeLimit="PT0S"; definition.Settings.MultipleInstances=2;
            definition.Settings.StartWhenAvailable=true; definition.Settings.RestartInterval="PT1M"; definition.Settings.RestartCount=3;
            dynamic trigger=definition.Triggers.Create(9); trigger.UserId=Sid; trigger.Enabled=true; trigger.Delay="PT10S";
            dynamic action=definition.Actions.Create(0); action.Path=executable; action.Arguments="--startup"; action.WorkingDirectory=Path.GetDirectoryName(executable);
            folder.RegisterTaskDefinition(Name,definition,6,Sid,null,3,null);
        }
        internal static void Disable()
        { dynamic folder=Folder(); dynamic task=Find(folder); if(task!=null) { VerifyOwner(task); folder.DeleteTask(Name,0); } }
    }
}
