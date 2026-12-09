using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Linq;
using System.Management;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using RouteMyHide.Core;

namespace RouteMyHide.Windows
{
    internal sealed class ObservedConnection
    {
        public string ProcessName, AdapterName, AdapterId;
        public int ProcessId, RemotePort, State;
        public IPAddress LocalAddress, RemoteAddress;
    }
    internal sealed class ConnectionSnapshot
    {
        public List<ObservedConnection> Connections = new List<ObservedConnection>();
        public string Warning;
    }
    internal static class ActivityObserver
    {
        // TCP_TABLE_OWNER_PID_CONNECTIONS = 4. Rows consist of 32-bit fields and byte arrays.
        [DllImport("iphlpapi.dll")]
        private static extern uint GetExtendedTcpTable(IntPtr table, ref int size,
            [MarshalAs(UnmanagedType.Bool)] bool order, int family, int tableClass, uint reserved);
        private static byte[] ReadBytes(IntPtr pointer, int offset, int length)
        {
            var bytes = new byte[length]; Marshal.Copy(IntPtr.Add(pointer, offset), bytes, 0, length); return bytes;
        }
        private static int Port(IntPtr pointer, int offset)
        { return (Marshal.ReadByte(pointer, offset) << 8) | Marshal.ReadByte(pointer, offset + 1); }
        private static void ReadTable(int family, List<ObservedConnection> connections)
        {
            int size = 0;
            uint code = GetExtendedTcpTable(IntPtr.Zero, ref size, false, family, 4, 0);
            if (code != 122 && code != 0) throw new Win32Exception((int)code);
            for (int attempt = 0; attempt < 4; attempt++)
            {
                if (size < 4 || size > 64 * 1024 * 1024) throw new InvalidOperationException("Некорректный размер TCP-таблицы.");
                int capacity = size;
                IntPtr pointer = Marshal.AllocHGlobal(capacity);
                try
                {
                    code = GetExtendedTcpTable(pointer, ref size, false, family, 4, 0);
                    if (code == 122) continue;
                    if (code != 0) throw new Win32Exception((int)code);
                    int count = Marshal.ReadInt32(pointer), rowSize = family == 2 ? 24 : 56;
                    if (count < 0 || count > (capacity - 4) / rowSize) throw new InvalidOperationException("Некорректная TCP-таблица.");
                    for (int rowIndex = 0; rowIndex < count; rowIndex++)
                    {
                        IntPtr row = IntPtr.Add(pointer, 4 + rowIndex * rowSize);
                        var connection = new ObservedConnection();
                        if (family == 2)
                        {
                            connection.State = Marshal.ReadInt32(row, 0);
                            connection.LocalAddress = new IPAddress(ReadBytes(row, 4, 4));
                            connection.RemoteAddress = new IPAddress(ReadBytes(row, 12, 4));
                            connection.RemotePort = Port(row, 16);
                            connection.ProcessId = Marshal.ReadInt32(row, 20);
                        }
                        else
                        {
                            // Global addresses are compared without scope; link-local destinations are excluded.
                            connection.LocalAddress = new IPAddress(ReadBytes(row, 0, 16));
                            connection.RemoteAddress = new IPAddress(ReadBytes(row, 24, 16));
                            connection.RemotePort = Port(row, 44);
                            connection.State = Marshal.ReadInt32(row, 48);
                            connection.ProcessId = Marshal.ReadInt32(row, 52);
                        }
                        if (connection.RemoteAddress.IsIPv4MappedToIPv6) connection.RemoteAddress = connection.RemoteAddress.MapToIPv4();
                        if (connection.LocalAddress.IsIPv4MappedToIPv6) connection.LocalAddress = connection.LocalAddress.MapToIPv4();
                        if (connection.ProcessId <= 0 || connection.RemotePort == 0 || connection.State < 3 || connection.State > 9 || !Discovery.PublicAddress(connection.RemoteAddress)) continue;
                        connections.Add(connection);
                    }
                    return;
                }
                finally { Marshal.FreeHGlobal(pointer); }
            }
            throw new InvalidOperationException("TCP-таблица меняется слишком быстро; повтори наблюдение.");
        }
        internal static ConnectionSnapshot ReadConnections()
        {
            var snapshot = new ConnectionSnapshot();
            ReadTable(2, snapshot.Connections);
            try { ReadTable(23, snapshot.Connections); }
            catch (Exception error) { snapshot.Warning = "IPv6: " + error.GetBaseException().Message; }
            var processNames = new Dictionary<int, string>();
            foreach (var connection in snapshot.Connections)
            {
                string processName;
                if (!processNames.TryGetValue(connection.ProcessId, out processName))
                {
                    try { using (var process = Process.GetProcessById(connection.ProcessId)) processName = process.ProcessName + ".exe"; }
                    catch { processName = "Неизвестный процесс"; }
                    processNames[connection.ProcessId] = processName;
                }
                connection.ProcessName = processName;
            }
            var adapters = new Dictionary<string, List<NetworkInterface>>(StringComparer.OrdinalIgnoreCase);
            foreach (var adapter in NetworkInterface.GetAllNetworkInterfaces())
            {
                try
                {
                    foreach (var unicast in adapter.GetIPProperties().UnicastAddresses)
                    {
                        var address = unicast.Address;
                        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
                        if (address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6) address = new IPAddress(address.GetAddressBytes());
                        List<NetworkInterface> matches;
                        if (!adapters.TryGetValue(address.ToString(), out matches)) adapters[address.ToString()] = matches = new List<NetworkInterface>();
                        if (!matches.Any(item => item.Id == adapter.Id)) matches.Add(adapter);
                    }
                }
                catch (NetworkInformationException) { }
            }
            foreach (var connection in snapshot.Connections)
            {
                List<NetworkInterface> matches;
                if (adapters.TryGetValue(connection.LocalAddress.ToString(), out matches) && matches.Count == 1)
                { connection.AdapterName = matches[0].Name; connection.AdapterId = matches[0].Id; }
            }
            return snapshot;
        }
        internal static Dictionary<IPAddress, string[]> ReadDns()
        {
            var names = new Dictionary<IPAddress, HashSet<string>>();
            var options = new EnumerationOptions { ReturnImmediately = true, Timeout = TimeSpan.FromSeconds(4) };
            using (var search = new ManagementObjectSearcher(new ManagementScope(@"root\StandardCimv2"), new ObjectQuery("SELECT Entry,Name,Type,Data,Status FROM MSFT_DNSClientCache"), options))
            using (var records = search.Get())
                foreach (ManagementObject record in records)
                using (record)
                {
                    IPAddress address; int type = Convert.ToInt32(record["Type"]);
                    if ((type != 1 && type != 28) || Convert.ToUInt32(record["Status"]) != 0 || !IPAddress.TryParse(Convert.ToString(record["Data"]), out address) || !Discovery.PublicAddress(address)) continue;
                    HashSet<string> hosts;
                    if (!names.TryGetValue(address, out hosts)) names[address] = hosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    foreach (string value in new[] { Convert.ToString(record["Entry"]), Convert.ToString(record["Name"]) })
                    {
                        if (String.IsNullOrWhiteSpace(value)) continue;
                        try { hosts.Add(RuleCatalog.NormalizeHost(value)); } catch (ArgumentException) { } catch (FormatException) { }
                    }
                }
            return names.ToDictionary(item => item.Key, item => item.Value.OrderBy(host => host).ToArray());
        }
    }
}
