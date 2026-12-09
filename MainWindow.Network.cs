using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.NetworkInformation;
using System.Threading;
using System.Windows;
using Microsoft.Win32;
using RouteMyHide.Windows;

namespace RouteMyHideApp
{
    public partial class MainWindow
    {
        private int networkChangePending, resumePending;
        private bool networkEventsSubscribed;
        private IntPtr nativeInterfaceHandle;
        [System.Runtime.InteropServices.UnmanagedFunctionPointer(System.Runtime.InteropServices.CallingConvention.Winapi)]
        private delegate void InterfaceCallback(IntPtr context,IntPtr row,int kind);
        private static int nativeInterfacePending;
        private static readonly InterfaceCallback nativeInterfaceCallback=(context,row,kind)=>{Interlocked.Exchange(ref nativeInterfacePending,1);};
        [System.Runtime.InteropServices.DllImport("iphlpapi.dll",ExactSpelling=true)]
        private static extern uint NotifyIpInterfaceChange(ushort family,InterfaceCallback callback,IntPtr context,[System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.U1)]bool initial,out IntPtr handle);
        [System.Runtime.InteropServices.DllImport("iphlpapi.dll",ExactSpelling=true)]
        private static extern uint CancelMibChangeNotify2(IntPtr handle);
        private DateTime nextAdapterPoll=DateTime.MinValue;
        private string adapterListSignature;
        private void StartNetworkEvents()
        {
            if(networkEventsSubscribed)return;
            try
            {
                NetworkChange.NetworkAddressChanged+=NetworkAddressChanged;
                NetworkChange.NetworkAvailabilityChanged+=NetworkAvailabilityChanged;
                SystemEvents.PowerModeChanged+=NetworkPowerChanged;
                networkEventsSubscribed=true;
                try
                {
                    uint status=NotifyIpInterfaceChange(0,nativeInterfaceCallback,IntPtr.Zero,false,out nativeInterfaceHandle);
                    if(status==0&&nativeInterfaceHandle!=IntPtr.Zero){AdapterChoice.SetNativeNotifications(true);Log("NETWORK native interface notifications active");}
                    else{nativeInterfaceHandle=IntPtr.Zero;Log("NETWORK native interface notifications unavailable: "+status);}
                }
                catch(Exception nativeError){Log("NETWORK native interface notification: "+nativeError.Message);}
            }
            catch(Exception error){StopNetworkEvents();Log("NETWORK event subscription: "+error.Message+"; polling remains active");}
        }
        private void StopNetworkEvents()
        {
            try {NetworkChange.NetworkAddressChanged-=NetworkAddressChanged;} catch(Exception error){Log("NETWORK unsubscribe: "+error.Message);}
            try {NetworkChange.NetworkAvailabilityChanged-=NetworkAvailabilityChanged;} catch(Exception error){Log("NETWORK unsubscribe: "+error.Message);}
            try {SystemEvents.PowerModeChanged-=NetworkPowerChanged;} catch(Exception error){Log("NETWORK unsubscribe: "+error.Message);}
            AdapterChoice.SetNativeNotifications(false);
            if(nativeInterfaceHandle!=IntPtr.Zero)
            {
                try{uint status=CancelMibChangeNotify2(nativeInterfaceHandle);if(status!=0)Log("NETWORK notification cancel: "+status);}
                catch(Exception nativeError){Log("NETWORK notification cancel: "+nativeError.Message);}
                nativeInterfaceHandle=IntPtr.Zero;
            }
            networkEventsSubscribed=false;
        }
        private void NetworkAddressChanged(object sender,EventArgs arguments){AdapterChoice.InvalidateSnapshot();Interlocked.Exchange(ref networkChangePending,1);}
        private void NetworkAvailabilityChanged(object sender,NetworkAvailabilityEventArgs arguments){AdapterChoice.InvalidateSnapshot();Interlocked.Exchange(ref networkChangePending,1);}
        private void NetworkPowerChanged(object sender,PowerModeChangedEventArgs arguments)
        {if(arguments.Mode==PowerModes.Resume){AdapterChoice.InvalidateSnapshot();Interlocked.Exchange(ref resumePending,1);Interlocked.Exchange(ref networkChangePending,1);}}
        private void NetworkTick()
        {
            if(settings==null||closingRequested||busy)return;
            bool changed=Interlocked.Exchange(ref networkChangePending,0)!=0;
            if(Interlocked.Exchange(ref nativeInterfacePending,0)!=0){AdapterChoice.InvalidateSnapshot();changed=true;}
            if(changed||DateTime.UtcNow>=nextAdapterPoll)
            {
                nextAdapterPoll=DateTime.UtcNow.AddSeconds(nativeInterfaceHandle!=IntPtr.Zero?15:5);
                try {RefreshAdapters(changed);} catch(Exception error){Log("NETWORK adapters: "+error.Message);}
            }
            if(changed){Log("NETWORK notification: address/availability/resume; recheck requested");if(enabled)RequestRefresh();}
        }
        private static AdapterChoice MissingAdapter(string id)
        {return new AdapterChoice{Id=id,Name="Недоступен: "+id};}
        private void FillNetworkSelectors(List<AdapterChoice> choices,string primaryId,string fallbackId)
        {
            string signature=String.Join(";",choices.Select(NetworkRecovery.AdapterSignature))+"|"+primaryId+"|"+fallbackId;
            if(signature==adapterListSignature)return;
            var primaryChoices=new List<AdapterChoice>(choices);
            if(!String.IsNullOrEmpty(primaryId)&&!primaryChoices.Any(choice=>choice.Id==primaryId))primaryChoices.Add(MissingAdapter(primaryId));
            var fallbackChoices=new List<AdapterChoice>{new AdapterChoice{Id="",Name="Не использовать резерв"}};
            fallbackChoices.AddRange(choices);
            if(!String.IsNullOrEmpty(fallbackId)&&!fallbackChoices.Any(choice=>choice.Id==fallbackId))fallbackChoices.Add(MissingAdapter(fallbackId));
            AdapterSelector.ItemsSource=primaryChoices;
            AdapterSelector.SelectedItem=primaryChoices.FirstOrDefault(choice=>choice.Id==primaryId);
            FallbackSelector.ItemsSource=fallbackChoices;
            FallbackSelector.SelectedItem=fallbackChoices.FirstOrDefault(choice=>choice.Id==(fallbackId??""));
            adapterListSignature=signature;
        }
    }
}
