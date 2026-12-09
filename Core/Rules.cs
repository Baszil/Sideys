using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Linq;
using System.Globalization;
using System.Net;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;

namespace RouteMyHide.Core
{
    [DataContract] public sealed class RuleGroup : INotifyPropertyChanged
    {
        [DataMember(Name="name")] public string Name { get; set; }
        private bool enabled;
        public event PropertyChangedEventHandler PropertyChanged;
        [DataMember(Name="enabled")] public bool Enabled
        {
            get { return enabled; }
            set
            {
                if(enabled==value) return;
                enabled=value;
                var handler=PropertyChanged;
                if(handler!=null) handler(this,new PropertyChangedEventArgs("Enabled"));
            }
        }
        [DataMember(Name="domains")] public List<string> Domains { get; set; }
        [DataMember(Name="hosts")] public List<string> Hosts { get; set; }
        [DataMember(Name="addresses")] public List<string> Addresses { get; set; }
        public string Summary { get { return String.Join(", ", Domains ?? new List<string>()); } }
        public RuleGroup() { Domains=new List<string>(); Hosts=new List<string>(); Addresses=new List<string>(); }
    }
    [DataContract] public sealed class RuleCatalog
    {
        [DataMember(Name="schemaVersion")] public int SchemaVersion { get; set; }
        [DataMember(Name="groups")] public List<RuleGroup> Groups { get; set; }
        public RuleCatalog() { SchemaVersion=1; Groups=new List<RuleGroup>(); }
        public static string NormalizeHost(string value)
        {
            string host=(value ?? "").Trim().TrimEnd('.');
            if(host.StartsWith("*.")) host=host.Substring(2);
            host=new IdnMapping().GetAscii(host).ToLowerInvariant();
            if(Uri.CheckHostName(host)!=UriHostNameType.Dns || !host.Contains(".")) throw new FormatException("Неверное имя домена: "+value);
            return host;
        }
        public static bool Matches(string host,string domain)
        { return host.Equals(domain,StringComparison.OrdinalIgnoreCase)||host.EndsWith("."+domain,StringComparison.OrdinalIgnoreCase); }
        public static List<string> Lines(string value)
        { return (value??"").Split(new[]{'\r','\n',',',';'},StringSplitOptions.RemoveEmptyEntries).Select(line=>line.Trim()).Where(line=>line.Length>0&&!line.StartsWith("#")).Distinct(StringComparer.OrdinalIgnoreCase).ToList(); }
        public void Validate()
        {
            if(SchemaVersion!=1||Groups==null) throw new FormatException("Неподдерживаемый формат каталога.");
            var names=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach(var group in Groups)
            {
                if(group==null||String.IsNullOrWhiteSpace(group.Name)||!names.Add(group.Name.Trim())) throw new FormatException("Названия групп должны быть непустыми и уникальными.");
                group.Name=group.Name.Trim();
                group.Domains=(group.Domains??new List<string>()).Select(NormalizeHost).Distinct().ToList();
                group.Hosts=(group.Hosts??new List<string>()).Select(NormalizeHost).Distinct().ToList();
                if(group.Hosts.Any(host=>!group.Domains.Any(domain=>Matches(host,domain)))) throw new FormatException("Дополнительные хосты должны принадлежать доменам группы: "+group.Name);
                group.Addresses=(group.Addresses??new List<string>()).Select(value=>IPAddress.Parse(value).ToString()).Distinct().ToList();
            }
        }
        public static RuleCatalog Load(string path) { var catalog=JsonFile.Load<RuleCatalog>(path); catalog.Validate(); return catalog; }
        public void Save(string path) { Validate(); JsonFile.Save(path,this); }
    }
    public static class JsonFile
    {
        public static T Load<T>(string path) { using(var stream=File.OpenRead(path)) return (T)new DataContractJsonSerializer(typeof(T)).ReadObject(stream); }
        public static void Save<T>(string path,T value)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path)));
            string temporary=path+".tmp";
            using(var stream=new FileStream(temporary,FileMode.Create,FileAccess.Write,FileShare.None)) { new DataContractJsonSerializer(typeof(T)).WriteObject(stream,value); stream.Flush(true); }
            if(File.Exists(path)) File.Replace(temporary,path,null); else File.Move(temporary,path);
        }
    }
}
