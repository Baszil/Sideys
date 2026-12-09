using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;

namespace RouteMyHide.Windows
{
    internal sealed class UdpEndpoint
    {
        public string Process {get;set;}
        public int ProcessId {get;set;}
        public string Local {get;set;}
        public string Family {get;set;}
    }
    internal static class UdpObserver
    {
        [DllImport("iphlpapi.dll")]
        private static extern uint GetExtendedUdpTable(IntPtr table,ref int size,[MarshalAs(UnmanagedType.Bool)] bool order,int family,int tableClass,uint reserved);
        internal static List<UdpEndpoint> Read()
        {
            var rows=new List<UdpEndpoint>(); var processes=new Dictionary<int,string>();
            ReadFamily(2,rows,processes); ReadFamily(23,rows,processes); return rows;
        }
        private static void ReadFamily(int family,List<UdpEndpoint> rows,Dictionary<int,string> processes)
        {
            int size=0; uint code=GetExtendedUdpTable(IntPtr.Zero,ref size,false,family,1,0);
            if(code!=0&&code!=122) throw new Win32Exception((int)code);
            for(int attempt=0;attempt<4;attempt++)
            {
                if(size<4||size>64*1024*1024) throw new InvalidOperationException("Некорректный размер UDP-таблицы.");
                int capacity=size; IntPtr pointer=Marshal.AllocHGlobal(capacity);
                try
                {
                    code=GetExtendedUdpTable(pointer,ref size,false,family,1,0);
                    if(code==122)continue;
                    if(code!=0)throw new Win32Exception((int)code);
                    int count=Marshal.ReadInt32(pointer), rowSize=family==2?12:28;
                    if(count<0||count>(capacity-4)/rowSize)throw new InvalidOperationException("Некорректная UDP-таблица.");
                    for(int i=0;i<count;i++)
                    {
                        IntPtr row=IntPtr.Add(pointer,4+i*rowSize); var bytes=new byte[family==2?4:16]; Marshal.Copy(row,bytes,0,bytes.Length);
                        var address=family==2?new IPAddress(bytes):new IPAddress(bytes,unchecked((uint)Marshal.ReadInt32(row,16)));
                        int portOffset=family==2?4:20; int port=(Marshal.ReadByte(row,portOffset)<<8)|Marshal.ReadByte(row,portOffset+1);
                        int processId=Marshal.ReadInt32(row,portOffset+4); string name;
                        if(!processes.TryGetValue(processId,out name))
                        { try{using(var process=Process.GetProcessById(processId))name=process.ProcessName+".exe";}catch{name="Неизвестный процесс";} processes[processId]=name; }
                        rows.Add(new UdpEndpoint{Process=name,ProcessId=processId,Local=new IPEndPoint(address,port).ToString(),Family=family==2?"IPv4":"IPv6"});
                    }
                    return;
                }
                finally{Marshal.FreeHGlobal(pointer);}
            }
            throw new InvalidOperationException("UDP-таблица меняется слишком быстро.");
        }
    }
}
