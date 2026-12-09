using System;
using System.ComponentModel;

namespace RouteMyHideApp
{
    internal sealed class ActivityRow : INotifyPropertyChanged
    {
        public event PropertyChangedEventHandler PropertyChanged;
        public string Key { get; set; }
        public string Host { get; set; }
        public string Remote { get; set; }
        public string Process { get; set; }
        public string Local { get; set; }
        public string Interface { get; set; }
        public string AdapterId { get; set; }
        public string Path { get; set; }
        public string Group { get; set; }
        public string Evidence { get; set; }
        public DateTime LastSeen { get; private set; }
        public string LastSeenText { get { return LastSeen.ToLocalTime().ToString("HH:mm:ss"); } }
        public void Touch(DateTime time, string path, string group, string evidence)
        {
            LastSeen = time; Path = path; Group = group; Evidence = evidence;
            var handler = PropertyChanged;
            if (handler != null) handler(this, new PropertyChangedEventArgs(String.Empty));
        }
    }
}
