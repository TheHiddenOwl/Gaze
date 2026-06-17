use std::net::IpAddr;
#[cfg(windows)]
use std::sync::atomic::Ordering;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

pub struct RawConnectionEvent {
    pub timestamp: chrono::DateTime<chrono::Utc>,
    pub pid: u32,
    pub process_path: Option<String>,
    pub protocol: String,
    pub direction: String,
    pub local_ip: String,
    pub local_port: u16,
    pub remote_ip: String,
    pub remote_port: u16,
    pub ip_version: u8,
    pub action: String,
}

pub fn run_wfp(tx: std::sync::mpsc::SyncSender<RawConnectionEvent>, filter_private: bool, running: Arc<AtomicBool>) {
    #[cfg(windows)]
    {
        use windows::Win32::NetworkManagement::WindowsFilteringPlatform::*;
        use windows::Win32::Foundation::HANDLE;
        use windows::Win32::System::Rpc::RPC_C_AUTHN_DEFAULT;
        use std::net::{Ipv4Addr, Ipv6Addr};

        unsafe extern "system" fn net_event_callback(
            context: *mut core::ffi::c_void,
            event: *const FWPM_NET_EVENT2,
        ) {
            let (tx, filter_private) = &*(context as *const (std::sync::mpsc::SyncSender<RawConnectionEvent>, bool));
            let event = &*event;

            let (action, header) = match event.type_ {
                FWPM_NET_EVENT_TYPE_CLASSIFY_ALLOW => ("allowed", &event.Anonymous.classifyAllow.header),
                FWPM_NET_EVENT_TYPE_CLASSIFY_DROP => ("blocked", &event.Anonymous.classifyDrop.header),
                _ => return,
            };

            let (local_ip_addr, remote_ip_addr, ip_version) = if header.ipVersion == FWP_IP_VERSION_V4 {
                let local = Ipv4Addr::from(u32::from_be(header.localAddrAndPort.Anonymous.ipv4Addr));
                let remote = Ipv4Addr::from(u32::from_be(header.remoteAddrAndPort.Anonymous.ipv4Addr));
                (IpAddr::V4(local), IpAddr::V4(remote), 4)
            } else {
                let local = Ipv6Addr::from(header.localAddrAndPort.Anonymous.ipv6Addr);
                let remote = Ipv6Addr::from(header.remoteAddrAndPort.Anonymous.ipv6Addr);
                (IpAddr::V6(local), IpAddr::V6(remote), 6)
            };

            if remote_ip_addr.is_loopback() {
                return;
            }

            if *filter_private && is_private_ip(remote_ip_addr) {
                return;
            }

            let protocol = match header.ipProtocol {
                6 => "TCP",
                17 => "UDP",
                _ => "Other",
            };

            let direction = if header.direction == FWP_DIRECTION_OUTBOUND { "outbound" } else { "inbound" };

            let process_path = if !header.appId.data.is_null() && header.appId.size > 0 {
                let slice = std::slice::from_raw_parts(header.appId.data as *const u16, header.appId.size as usize / 2);
                Some(String::from_utf16_lossy(slice))
            } else {
                None
            };

            let ev = RawConnectionEvent {
                timestamp: chrono::Utc::now(),
                pid: 0,
                process_path,
                protocol: protocol.to_string(),
                direction: direction.to_string(),
                local_ip: local_ip_addr.to_string(),
                local_port: header.localAddrAndPort.port,
                remote_ip: remote_ip_addr.to_string(),
                remote_port: header.remoteAddrAndPort.port,
                ip_version,
                action: action.to_string(),
            };

            let _ = tx.send(ev);
        }

        let mut engine_handle = HANDLE::default();
        if unsafe { FwpmEngineOpen0(None, RPC_C_AUTHN_DEFAULT, None, None, &mut engine_handle) }.is_ok() {
            let mut sub_handle = HANDLE::default();
            let subscription = FWPM_NET_EVENT_SUBSCRIPTION0::default();
            let ctx = (tx, filter_private);
            unsafe {
                let _ = FwpmNetEventSubscribe2(
                    engine_handle,
                    &subscription,
                    Some(net_event_callback),
                    &ctx as *const _ as *mut _,
                    &mut sub_handle,
                );
            }

            while running.load(Ordering::SeqCst) {
                std::thread::sleep(std::time::Duration::from_millis(500));
            }

            unsafe {
                let _ = FwpmNetEventUnsubscribeAll0(engine_handle, sub_handle);
                let _ = FwpmEngineClose0(engine_handle);
            }
            tracing::info!("WFP collector stopped.");
        }
    }

    #[cfg(not(windows))]
    {
        let _ = tx;
        let _ = filter_private;
        let _ = running;
        tracing::warn!("WFP collector is only supported on Windows");
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
}

#[allow(dead_code)]
fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ipv4) => ipv4.is_private(),
        IpAddr::V6(ipv6) => {
            (ipv6.segments()[0] & 0xfe00) == 0xfc00 || (ipv6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}
