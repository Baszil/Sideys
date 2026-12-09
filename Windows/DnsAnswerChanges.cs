using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Text;

namespace RouteMyHide.Windows
{
    // One consumer thread. Compare the entire last event payload for each name/type.
    // Never use ETW answers as routes. A -> B -> A always triggers another scan.
    // Unknown or malformed events always pass; memory is bounded.
    internal sealed class DnsAnswerChanges
    {
        private sealed class Seen {internal byte[] Payload;internal long Accepted;}
        private readonly Dictionary<string,Seen> entries=new Dictionary<string,Seen>(StringComparer.Ordinal);
        internal bool IsChange(byte version,byte[] payload,int typeBytes,long stamp)
        {return IsChange(version,payload,payload==null?0:payload.Length,typeBytes,stamp);}
        internal bool IsChange(byte version,byte[] payload,int length,int typeBytes,long stamp)
        {
            if(payload==null||length>payload.Length||length>8192||length<8||(typeBytes!=2&&typeBytes!=4))return true;
            int end=0;
            while(end+1<length&&(payload[end]!=0||payload[end+1]!=0))end+=2;
            if(end==0||end>512||end+2+typeBytes>length)return true;
            string name=Encoding.Unicode.GetString(payload,0,end);
            if(name.IndexOf('\uFFFD')>=0)return true;
            int offset=end+2;
            uint kind=(uint)(payload[offset]|payload[offset+1]<<8);
            if(typeBytes==4)kind|=(uint)(payload[offset+2]<<16|payload[offset+3]<<24);
            string key=version.ToString()+"|"+kind.ToString()+"|"+name;
            Seen prior;
            if(entries.TryGetValue(key,out prior)&&stamp>=prior.Accepted&&stamp-prior.Accepted<8L*Stopwatch.Frequency&&Same(prior.Payload,payload,length))return false;
            if(entries.Count>=4096&&!entries.ContainsKey(key))entries.Clear();
            var copy=new byte[length];Buffer.BlockCopy(payload,0,copy,0,length);
            entries[key]=new Seen{Payload=copy,Accepted=stamp};return true;
        }
        private static bool Same(byte[] left,byte[] right,int length)
        {
            if(left.Length!=length)return false;
            for(int i=0;i<left.Length;i++)if(left[i]!=right[i])return false;
            return true;
        }
    }
}
