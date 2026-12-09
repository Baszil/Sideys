using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.Xml;
using RouteMyHide.Core;

namespace RouteMyHide.Windows
{
    public sealed class DnsObservation
    {
        public DateTime Time { get; set; }
        public int EventId { get; set; }
        public int ProcessId { get; set; }
        public string Process { get; set; }
        public string Host { get; set; }
        public string QueryType { get; set; }
        public string Status { get; set; }
        public string Answers { get; set; }
        public string Group { get; set; }
        public string TimeText { get { return Time.ToLocalTime().ToString("HH:mm:ss.fff"); } }
        public string Phase { get { return EventId == 3006 ? "Запрос" : "Ответ"; } }
        public string ProcessText { get { return (Process ?? "—") + " / " + (ProcessId > 0 ? ProcessId.ToString() : "—"); } }
    }

    internal sealed class DnsEventObserver : IDisposable
    {
        internal const string Channel = "Microsoft-Windows-DNS-Client/Operational";
        private readonly object sync = new object();
        private readonly Queue<DnsObservation> pending = new Queue<DnsObservation>();
        private EventLogWatcher watcher;
        private bool disposed;
        private int dropped;
        private string error;

        internal static bool ChannelEnabled()
        { using (var configuration = new EventLogConfiguration(Channel)) return configuration.IsEnabled; }
        internal static void SetChannelEnabled(bool enabled)
        {
            using (var configuration = new EventLogConfiguration(Channel))
            { if (configuration.IsEnabled != enabled) { configuration.IsEnabled = enabled; configuration.SaveChanges(); } }
        }
        internal static DnsObservation Parse(string xml)
        {
            var document = new XmlDocument { XmlResolver = null };
            using (var reader = XmlReader.Create(new System.IO.StringReader(xml), new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null })) document.Load(reader);
            var namespaces = new XmlNamespaceManager(document.NameTable);
            namespaces.AddNamespace("e", "http://schemas.microsoft.com/win/2004/08/events/event");
            var system = document.SelectSingleNode("/e:Event/e:System", namespaces);
            if (system == null) return null;
            var provider = system.SelectSingleNode("e:Provider/@Name", namespaces);
            if (provider == null || provider.Value != "Microsoft-Windows-DNS-Client") return null;
            var eventId = system.SelectSingleNode("e:EventID", namespaces);
            int id;
            if (eventId == null || !Int32.TryParse(eventId.InnerText, out id) || (id != 3006 && id != 3008)) return null;
            var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (XmlNode data in document.SelectNodes("/e:Event/e:EventData/e:Data", namespaces))
            { var name = data.Attributes["Name"]; if (name != null) values[name.Value] = data.InnerText; }
            string host;
            if (!values.TryGetValue("QueryName", out host) || String.IsNullOrWhiteSpace(host)) return null;
            // Single-label and reverse DNS events are useful for observation, even if not valid rule domains.
            host = host.Trim().TrimEnd('.');
            int processId = 0;
            var pidNode = system.SelectSingleNode("e:Execution/@ProcessID", namespaces);
            if (pidNode != null) Int32.TryParse(pidNode.Value, out processId);
            DateTimeOffset time;
            var timeNode = system.SelectSingleNode("e:TimeCreated/@SystemTime", namespaces);
            if (timeNode == null || !DateTimeOffset.TryParse(timeNode.Value, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out time)) return null;
            string queryType, status, answers;
            values.TryGetValue("QueryType", out queryType); values.TryGetValue("QueryStatus", out status); values.TryGetValue("QueryResults", out answers);
            if (queryType == "1") queryType = "A"; else if (queryType == "28") queryType = "AAAA"; else if (queryType == "5") queryType = "CNAME"; else if (queryType == "12") queryType = "PTR";
            return new DnsObservation { Time = time.UtcDateTime, EventId = id, ProcessId = processId, Host = host, QueryType = queryType ?? "—", Status = id == 3006 ? "—" : status ?? "—", Answers = answers ?? "" };
        }
        internal static string RuleHost(string host)
        {
            try
            {
                string normalized = RuleCatalog.NormalizeHost(host);
                if (normalized.EndsWith(".in-addr.arpa", StringComparison.OrdinalIgnoreCase) || normalized.EndsWith(".ip6.arpa", StringComparison.OrdinalIgnoreCase)) return null;
                return normalized;
            }
            catch (ArgumentException) { return null; }
            catch (FormatException) { return null; }
        }
        internal void Start()
        {
            if (!ChannelEnabled()) throw new InvalidOperationException("Журнал DNS Client Windows выключен. Включи его на вкладке DNS.");
            lock (sync)
            {
                if (disposed || watcher != null) throw new InvalidOperationException("Наблюдатель уже запущен или закрыт.");
                watcher = new EventLogWatcher(new EventLogQuery(Channel, PathType.LogName, "*[System[(EventID=3006 or EventID=3008)]]"), null, false);
                watcher.EventRecordWritten += OnEvent;
            }
            try { watcher.Enabled = true; }
            catch { Dispose(); throw; }
        }
        private void OnEvent(object sender, EventRecordWrittenEventArgs arguments)
        {
            try
            {
                using (var record = arguments.EventRecord)
                {
                    if (arguments.EventException != null) throw arguments.EventException;
                    if (record == null) return;
                    var row = Parse(record.ToXml());
                    if (row == null) return;
                    if (row.ProcessId > 0)
                    {
                        try { using (var process = Process.GetProcessById(row.ProcessId)) if (process.StartTime.ToUniversalTime() <= row.Time) row.Process = process.ProcessName; }
                        catch (Exception) { /* Process exited, access denied, or PID reused. */ }
                    }
                    lock (sync)
                    {
                        if (disposed) return;
                        if (pending.Count >= 3000) { pending.Dequeue(); dropped++; }
                        pending.Enqueue(row);
                    }
                }
            }
            catch (Exception exception) { lock (sync) if (!disposed) error = exception.GetBaseException().Message; }
        }
        internal List<DnsObservation> Drain(int limit, out int lost, out string warning)
        {
            lock (sync)
            {
                var rows = new List<DnsObservation>();
                while (rows.Count < limit && pending.Count > 0) rows.Add(pending.Dequeue());
                lost = dropped; warning = error; return rows;
            }
        }
        internal void Clear() { lock (sync) { pending.Clear(); dropped = 0; } }
        public void Dispose()
        {
            EventLogWatcher previous;
            lock (sync) { if (disposed) return; disposed = true; previous = watcher; watcher = null; pending.Clear(); }
            if (previous != null) { previous.EventRecordWritten -= OnEvent; previous.Dispose(); }
        }
    }
}
