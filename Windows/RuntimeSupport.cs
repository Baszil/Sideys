using System;
using System.Globalization;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace RouteMyHide.Windows
{
    // Mutex ownership is bound to the acquiring thread (the WPF dispatcher).
    internal sealed class InstanceGuard : IDisposable
    {
        private Mutex mutex;
        private bool owned;
        private InstanceGuard(Mutex handle) { mutex=handle; }
        internal static InstanceGuard TryAcquire(string name)
        {
            var guard=new InstanceGuard(new Mutex(false,name));
            try
            {
                try { guard.owned=guard.mutex.WaitOne(0); }
                catch(AbandonedMutexException) { guard.owned=true; }
                if(guard.owned) return guard;
                guard.Dispose(); return null;
            }
            catch { guard.Dispose(); throw; }
        }
        public void Dispose()
        {
            if(mutex==null)return;
            try {if(owned)mutex.ReleaseMutex();}
            finally {owned=false;mutex.Dispose();mutex=null;}
        }
    }

    internal sealed class RuntimeLog
    {
        internal const int MaximumBytes=2*1024*1024;
        internal const int RetentionDays=14;
        private readonly string folder;
        private readonly int maximumBytes;
        private readonly int retentionDays;
        private DateTime lastPruned=DateTime.MinValue;
        private static readonly UTF8Encoding Encoding=new UTF8Encoding(false);
        private static readonly Regex FilePattern=new Regex(@"^RouteMyHide-(\d{4}-\d{2}-\d{2})\.log(?:\.[12])?$",RegexOptions.CultureInvariant);
        internal RuntimeLog(string dataFolder,int limit=MaximumBytes,int retention=RetentionDays)
        {
            if(limit<1||retention<1)throw new ArgumentOutOfRangeException();
            folder=dataFolder;maximumBytes=limit;retentionDays=retention;
        }
        // Called serially by the application. Only daily runtime logs, never reports or route ledgers.
        internal void Append(DateTime now,string line)
        {
            Directory.CreateDirectory(folder);
            string path=Path.Combine(folder,"RouteMyHide-"+now.ToString("yyyy-MM-dd",CultureInfo.InvariantCulture)+".log");
            byte[] data=Encoding.GetBytes(line+Environment.NewLine);
            if(data.Length>maximumBytes) data=Encoding.GetBytes("[log entry exceeds size limit]"+Environment.NewLine);
            if(data.Length>maximumBytes)return;
            bool written=false;
            using(var stream=new FileStream(path,FileMode.OpenOrCreate,FileAccess.Write,FileShare.Read))
            {
                if(stream.Length+data.Length<=maximumBytes)
                {stream.Seek(0,SeekOrigin.End);stream.Write(data,0,data.Length);written=true;}
            }
            if(!written)
            {
                if(File.Exists(path+".2"))File.Delete(path+".2");
                if(File.Exists(path+".1"))File.Move(path+".1",path+".2");
                File.Move(path,path+".1");
                using(var stream=new FileStream(path,FileMode.Append,FileAccess.Write,FileShare.Read))stream.Write(data,0,data.Length);
            }
            if(lastPruned.Date!=now.Date)
            {
                Prune(now);
                lastPruned=now.Date;
            }
        }
        internal void Prune(DateTime now)
        {
            if(!Directory.Exists(folder))return;
            foreach(string path in Directory.EnumerateFiles(folder,"RouteMyHide-*.log*"))
            {
                var match=FilePattern.Match(Path.GetFileName(path)); DateTime date;
                if(match.Success&&DateTime.TryParseExact(match.Groups[1].Value,"yyyy-MM-dd",CultureInfo.InvariantCulture,DateTimeStyles.None,out date)&&date.Date<=now.Date.AddDays(-retentionDays))File.Delete(path);
            }
        }
    }

    internal static class StartupPolicy
    {
        internal static bool ShouldArm(bool startedAtLogon,bool autoEnable,bool recoveryBlocked,string primaryId,string fallbackId)
        {return startedAtLogon&&autoEnable&&!recoveryBlocked&&(!String.IsNullOrWhiteSpace(primaryId)||!String.IsNullOrWhiteSpace(fallbackId));}
    }
}
