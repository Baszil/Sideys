using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

internal sealed class ProxyState
{
    public int Flags;
    public string Server;
    public string Bypass;
    public bool Same(ProxyState other)
    {
        return Flags == other.Flags && String.Equals(Server ?? "", other.Server ?? "", StringComparison.Ordinal) && String.Equals(Bypass ?? "", other.Bypass ?? "", StringComparison.Ordinal);
    }
}
internal static class SystemProxy
{
    private const int PerConnectionOption = 75;
    private const int FlagsOption = 1;
    private const int ServerOption = 2;
    private const int BypassOption = 3;
    private static readonly string BackupPath = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "proxy-recovery.dat");
    private static readonly ProxyState Desired = new ProxyState { Flags = 3, Server = "https=127.0.0.1:18791", Bypass = "<local>" };
    [StructLayout(LayoutKind.Sequential)]
    private struct Option { public int Id; public IntPtr Value; }
    [StructLayout(LayoutKind.Sequential)]
    private struct OptionList { public int Size; public IntPtr Connection; public int Count; public int Error; public IntPtr Options; }
    [DllImport("wininet.dll", EntryPoint="InternetQueryOptionW", SetLastError=true)]
    private static extern bool Query(IntPtr handle, int option, ref OptionList buffer, ref int length);
    [DllImport("wininet.dll", EntryPoint="InternetSetOptionW", SetLastError=true)]
    private static extern bool Set(IntPtr handle, int option, ref OptionList buffer, int length);
    [DllImport("wininet.dll", EntryPoint="InternetSetOptionW", SetLastError=true)]
    private static extern bool Notify(IntPtr handle, int option, IntPtr buffer, int length);
    [DllImport("kernel32.dll")] private static extern IntPtr GlobalFree(IntPtr pointer);
    private static IntPtr At(IntPtr buffer, int index) { return IntPtr.Add(buffer, index * Marshal.SizeOf(typeof(Option))); }
    private static Option Get(IntPtr buffer, int index) { return (Option)Marshal.PtrToStructure(At(buffer,index), typeof(Option)); }
    private static void Put(IntPtr buffer, int index, int id, IntPtr value) { Marshal.StructureToPtr(new Option { Id=id, Value=value }, At(buffer,index), false); }
    private static OptionList List(IntPtr buffer) { return new OptionList { Size=Marshal.SizeOf(typeof(OptionList)), Count=3, Options=buffer }; }
    internal static ProxyState Read()
    {
        IntPtr buffer=Marshal.AllocHGlobal(3*Marshal.SizeOf(typeof(Option)));
        try
        {
            Put(buffer,0,FlagsOption,IntPtr.Zero); Put(buffer,1,ServerOption,IntPtr.Zero); Put(buffer,2,BypassOption,IntPtr.Zero);
            var list=List(buffer); int size=list.Size;
            if (!Query(IntPtr.Zero,PerConnectionOption,ref list,ref size)) throw new Win32Exception(Marshal.GetLastWin32Error());
            return new ProxyState { Flags=Get(buffer,0).Value.ToInt32(), Server=Marshal.PtrToStringUni(Get(buffer,1).Value) ?? "", Bypass=Marshal.PtrToStringUni(Get(buffer,2).Value) ?? "" };
        }
        finally
        {
            for(int index=1;index<3;index++) { IntPtr value=Get(buffer,index).Value; if(value!=IntPtr.Zero) GlobalFree(value); }
            Marshal.FreeHGlobal(buffer);
        }
    }
    private static void Write(ProxyState state)
    {
        IntPtr buffer=Marshal.AllocHGlobal(3*Marshal.SizeOf(typeof(Option)));
        IntPtr server=Marshal.StringToHGlobalUni(state.Server ?? "");
        IntPtr bypass=Marshal.StringToHGlobalUni(state.Bypass ?? "");
        try
        {
            Put(buffer,0,FlagsOption,new IntPtr(state.Flags)); Put(buffer,1,ServerOption,server); Put(buffer,2,BypassOption,bypass);
            var list=List(buffer);
            if(!Set(IntPtr.Zero,PerConnectionOption,ref list,list.Size)) throw new Win32Exception(Marshal.GetLastWin32Error());
            Notify(IntPtr.Zero,39,IntPtr.Zero,0); Notify(IntPtr.Zero,37,IntPtr.Zero,0);
        }
        finally { Marshal.FreeHGlobal(server); Marshal.FreeHGlobal(bypass); Marshal.FreeHGlobal(buffer); }
    }
    internal static bool HasBackup { get { return File.Exists(BackupPath); } }
    private static ProxyState LoadBackup(string path)
    {
        using(var reader=new BinaryReader(File.OpenRead(path),Encoding.UTF8))
        {
            if(reader.ReadString()!="RouteMyHide.ProxyState.1") throw new IOException("Неверный файл восстановления прокси.");
            return new ProxyState { Flags=reader.ReadInt32(), Server=reader.ReadString(), Bypass=reader.ReadString() };
        }
    }
    internal static void Restore(bool force)
    {
        if(!HasBackup) return;
        var previous=LoadBackup(BackupPath); var current=Read();
        if(!current.Same(previous))
        {
            if(!force && !current.Same(Desired)) throw new InvalidOperationException("Настройки прокси изменены другой программой. Для восстановления нужно явное подтверждение.");
            Write(previous);
            if(!Read().Same(previous)) throw new IOException("Windows не подтвердила восстановление прокси.");
        }
        File.Delete(BackupPath);
    }
    internal static bool IsLegacyProxyActive() { var current=Read(); return (current.Flags & 2)!=0 && (current.Server ?? "").IndexOf("127.0.0.1:18791",StringComparison.OrdinalIgnoreCase)>=0; }
    internal static void RestoreFrom(string path)
    {
        var previous=LoadBackup(path); var current=Read();
        if(!current.Same(Desired) && !current.Same(previous)) throw new InvalidOperationException("Текущие настройки отличаются от настроек прежнего RouteMyHide. Восстановление заблокировано.");
        if(!current.Same(previous)) { Write(previous); if(!Read().Same(previous)) throw new IOException("Windows не подтвердила восстановление."); }
        File.Delete(path);
    }
}
