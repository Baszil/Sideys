using System;
using System.Runtime.InteropServices;

namespace RouteMyHide.Windows
{
    internal static class ThreadCpuClock
    {
        [DllImport("kernel32.dll")] private static extern IntPtr GetCurrentThread();
        [DllImport("kernel32.dll", SetLastError=true)] [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetThreadTimes(IntPtr thread,out long creation,out long exit,out long kernel,out long user);
        // FILETIME units: 100 ns. The pseudo-handle must not be closed.
        internal static long ReadTicks()
        {
            long creation,exit,kernel,user;
            return GetThreadTimes(GetCurrentThread(),out creation,out exit,out kernel,out user)?kernel+user:-1;
        }
        internal static double ElapsedMilliseconds(long start)
        {
            if(start<0)return -1;
            long end=ReadTicks(); return end<start?-1:(end-start)/10000.0;
        }
    }
}
