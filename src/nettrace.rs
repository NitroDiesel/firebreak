//! Bytes per process and per UDP socket, from one real-time ETW session on the
//! Microsoft-Windows-Kernel-Network provider. Its send and receive events carry
//! the process id, the size, and both endpoints. Event metadata only; no
//! payload is read. The C build reads Winsock AFD events for its UDP numbers
//! (udpstats.c); the kernel network events cover TCP as well.
//!
//! Two parts of the program share the session: the usage counter, all the time,
//! and the Connections tab, for UDP speeds. It runs while either wants it.
//! Needs administrator rights.

use std::collections::HashMap;
use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use windows::core::{GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::ERROR_SUCCESS;
use windows::Win32::System::Diagnostics::Etw::{
    CloseTrace, ControlTraceW, EnableTraceEx2, OpenTraceW, ProcessTrace, StartTraceW, CONTROLTRACE_HANDLE,
    EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_RECORD, EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_LOGFILEW,
    EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE, PROCESS_TRACE_MODE_EVENT_RECORD,
    PROCESS_TRACE_MODE_REAL_TIME, WNODE_FLAG_TRACED_GUID,
};

use crate::apps::wide;

const SESSION: &str = "Firebreak network traffic";
/// The session of 4.0.3 and older, which a crash could have left running.
const OLD_SESSION: &str = "Firebreak UDP traffic";
/// Microsoft-Windows-Kernel-Network.
const KERNEL_NETWORK: GUID = GUID::from_u128(0x7dd42a49_5329_4832_8dfd_43d979153a88);
/// KERNEL_NETWORK_KEYWORD_IPV4 | KERNEL_NETWORK_KEYWORD_IPV6.
const KEYWORDS: u64 = 0x10 | 0x20;
const TRACE_LEVEL_INFORMATION: u8 = 4;
/// Wait this long after the session could not be started.
const RETRY: Duration = Duration::from_secs(60);
const SYSTEM_PID: u32 = 4;

/// Bytes received and sent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Bytes {
    pub down: u64,
    pub up: u64,
}

impl Bytes {
    pub fn total(self) -> u64 {
        self.down.saturating_add(self.up)
    }

    pub fn add(&mut self, other: Bytes) {
        self.down = self.down.saturating_add(other.down);
        self.up = self.up.saturating_add(other.up);
    }

    /// What is left after taking `other` away, never below zero.
    pub fn minus(self, other: Bytes) -> Bytes {
        Bytes { down: self.down.saturating_sub(other.down), up: self.up.saturating_sub(other.up) }
    }

    fn count(&mut self, receive: bool, size: u64) {
        self.add(if receive { Bytes { down: size, up: 0 } } else { Bytes { down: 0, up: size } });
    }
}

/// (process id, local port) to the bytes of that UDP socket.
pub type Sockets = HashMap<(u32, u16), (u64, u64)>;

/// This computer's addresses, and whether each is on a physical adapter.
pub type Addresses = HashMap<IpAddr, bool>;

/// What the session counted since the last `drain`.
#[derive(Default)]
pub struct Counted {
    /// Program path (or "System") and its internet traffic.
    pub apps: Vec<(String, Bytes)>,
    /// Traffic with the local network, headers included, as adapters count it.
    pub lan: Bytes,
}

/// Who the session runs for.
#[derive(Clone, Copy)]
pub enum Client {
    Usage,
    Sockets,
}

#[derive(Default)]
struct Counts {
    /// Path and bytes per process id. The path is looked up when the process is
    /// first seen after a drain, so a reused id is not credited to the old program.
    apps: HashMap<u32, (Option<String>, Bytes)>,
    lan: Bytes,
    sockets: Sockets,
    addresses: Addresses,
    /// Which clients to count for, by `Client`.
    wants: [bool; 2],
}

struct Session {
    /// False once its consumer has returned, such as when another program stopped it.
    alive: Arc<AtomicBool>,
}

#[derive(Default)]
struct State {
    session: Option<Session>,
    failed: Option<Instant>,
}

#[derive(Default)]
pub struct NetTrace {
    state: Mutex<State>,
    counts: Arc<Mutex<Counts>>,
}

impl NetTrace {
    /// Say whether `client` needs the session. Both clients call this on every
    /// round, which starts, stops, and restarts the session as needed.
    pub fn want(&self, client: Client, on: bool) {
        let mut state = self.state.lock().unwrap();
        let any = {
            let mut counts = self.counts.lock().unwrap();
            counts.wants[client as usize] = on;
            if !on {
                match client {
                    Client::Usage => (counts.apps, counts.lan) = Default::default(),
                    Client::Sockets => counts.sockets = Sockets::new(),
                }
            }
            counts.wants.contains(&true)
        };
        if !any {
            state.session = None;
            state.failed = None;
            return;
        }
        if state.session.as_ref().is_some_and(|s| !s.alive.load(Ordering::Acquire)) {
            state.session = None;
            state.failed = Some(Instant::now());
        }
        if state.session.is_none() && !state.failed.is_some_and(|at| at.elapsed() < RETRY) {
            state.session = Session::start(self.counts.clone()).ok();
            state.failed = state.session.is_none().then(Instant::now);
        }
    }

    pub fn running(&self) -> bool {
        self.state.lock().unwrap().session.is_some()
    }

    /// Totals per UDP socket, or None when the session is not running.
    pub fn sockets(&self) -> Option<Sockets> {
        self.running().then(|| self.counts.lock().unwrap().sockets.clone())
    }

    pub fn set_addresses(&self, addresses: Addresses) {
        self.counts.lock().unwrap().addresses = addresses;
    }

    /// Take the usage counted so far.
    pub fn drain(&self) -> Counted {
        let mut counts = self.counts.lock().unwrap();
        let lan = std::mem::take(&mut counts.lan);
        let apps = counts.apps.drain().filter_map(|(_, (path, bytes))| Some((path?, bytes))).collect();
        Counted { apps, lan }
    }
}

impl Session {
    /// Start the session and its consumer thread.
    fn start(counts: Arc<Mutex<Counts>>) -> Result<Self, String> {
        if !crate::wfp::is_admin() {
            return Err("Administrator rights are required for traffic statistics.".into());
        }
        stop_session(OLD_SESSION);
        stop_session(SESSION);
        let name = wide(SESSION);
        let mut props = properties();
        let mut handle = CONTROLTRACE_HANDLE::default();
        unsafe {
            let status = StartTraceW(&mut handle, PCWSTR(name.as_ptr()), props.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES);
            if status != ERROR_SUCCESS {
                return Err(format!("Could not start the network trace ({}).", status.0));
            }
            let status = EnableTraceEx2(
                handle,
                &KERNEL_NETWORK,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER.0,
                TRACE_LEVEL_INFORMATION,
                KEYWORDS,
                0,
                0,
                None,
            );
            if status != ERROR_SUCCESS {
                stop_session(SESSION);
                return Err(format!("Could not enable the kernel network events ({}).", status.0));
            }
        }
        let alive = Arc::new(AtomicBool::new(true));
        let ended = alive.clone();
        std::thread::spawn(move || unsafe {
            let mut name = wide(SESSION);
            let mut logfile = EVENT_TRACE_LOGFILEW {
                LoggerName: PWSTR(name.as_mut_ptr()),
                Context: &*counts as *const Mutex<Counts> as *mut c_void,
                ..Default::default()
            };
            logfile.Anonymous1.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
            logfile.Anonymous2.EventRecordCallback = Some(on_event);
            let trace = OpenTraceW(&mut logfile);
            if trace.Value != u64::MAX {
                // Returns when the session is stopped. `counts` lives until then.
                let _ = ProcessTrace(&[trace], None, None);
                let _ = CloseTrace(trace);
            }
            drop(counts);
            ended.store(false, Ordering::Release);
        });
        Ok(Self { alive })
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        stop_session(SESSION);
    }
}

/// EVENT_TRACE_PROPERTIES followed by room for the session name. The buffer is
/// made of u64s because the structure needs their alignment.
fn properties() -> Vec<u64> {
    let size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() + 1024;
    let mut buf = vec![0u64; size / 8];
    let props = buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
    unsafe {
        (*props).Wnode.BufferSize = (buf.len() * 8) as u32;
        (*props).Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        // Query performance counter time stamps.
        (*props).Wnode.ClientContext = 1;
        (*props).BufferSize = 64;
        (*props).MaximumBuffers = 64;
        (*props).FlushTimer = 1;
        (*props).LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        (*props).LoggerNameOffset = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() as u32;
    }
    buf
}

/// Stop a session, including one left behind by a previous run.
fn stop_session(name: &str) {
    let name = wide(name);
    let mut props = properties();
    unsafe {
        let _ = ControlTraceW(
            CONTROLTRACE_HANDLE::default(),
            PCWSTR(name.as_ptr()),
            props.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES,
            EVENT_TRACE_CONTROL_STOP,
        );
    }
}

unsafe extern "system" fn on_event(event: *mut EVENT_RECORD) {
    let Some(event) = event.as_ref() else {
        return;
    };
    if event.EventHeader.ProviderId != KERNEL_NETWORK || event.UserData.is_null() || event.UserContext.is_null() {
        return;
    }
    let data = std::slice::from_raw_parts(event.UserData as *const u8, event.UserDataLength as usize);
    let Some(flow) = parse(event.EventHeader.EventDescriptor.Id, data) else {
        return;
    };
    let counts = &*(event.UserContext as *const Mutex<Counts>);
    if let Ok(mut counts) = counts.lock() {
        counts.add(&flow, program);
    }
}

/// The path of a running process, as the usage history names it.
fn program(pid: u32) -> Option<String> {
    if pid == SYSTEM_PID {
        Some(crate::model::SYSTEM_APP.into())
    } else {
        crate::apps::process_path(pid)
    }
}

/// One send or receive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Flow {
    pid: u32,
    size: u32,
    receive: bool,
    udp: bool,
    local: (IpAddr, u16),
    remote: IpAddr,
}

/// Where a flow went.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Route {
    Internet,
    /// The local network, through a physical adapter.
    Lan,
    /// This computer, a virtual network, or a group address. Too small to
    /// matter, or counted elsewhere: a VPN's traffic is its client's.
    Other,
}

impl Counts {
    fn add(&mut self, flow: &Flow, program: impl FnOnce(u32) -> Option<String>) {
        let size = flow.size as u64;
        if self.wants[Client::Sockets as usize] && flow.udp {
            let entry = self.sockets.entry((flow.pid, flow.local.1)).or_default();
            if flow.receive {
                entry.0 += size;
            } else {
                entry.1 += size;
            }
        }
        if !self.wants[Client::Usage as usize] {
            return;
        }
        match route(flow, &self.addresses) {
            Route::Internet => {
                let entry = self.apps.entry(flow.pid).or_insert_with(|| (program(flow.pid), Bytes::default()));
                entry.1.count(flow.receive, size);
            }
            Route::Lan => self.lan.count(flow.receive, wire_size(flow)),
            Route::Other => {}
        }
    }
}

/// `size` with Ethernet, IP, and TCP or UDP headers: adapters count those too,
/// and the local network's share is taken off their totals.
fn wire_size(flow: &Flow) -> u64 {
    let ip = if flow.local.0.is_ipv4() { 20 } else { 40 };
    let header = 14 + ip + if flow.udp { 8 } else { 20 };
    let packets = (flow.size as u64).div_ceil(1500 - header + 14).max(1);
    flow.size as u64 + packets * header
}

fn route(flow: &Flow, addresses: &Addresses) -> Route {
    let (local, remote) = (flow.local.0, flow.remote);
    let group = |ip: IpAddr| match ip {
        // The last address of a private network is nearly always its broadcast.
        IpAddr::V4(v4) => v4.is_multicast() || v4.is_broadcast() || (v4.is_private() && v4.octets()[3] == 255),
        IpAddr::V6(v6) => v6.is_multicast(),
    };
    if group(local)
        || group(remote)
        || remote.is_unspecified()
        || remote.is_loopback()
        || remote == local
        || addresses.contains_key(&remote)
    {
        Route::Other
    } else if !nearby(remote, local) {
        Route::Internet
    } else if addresses.get(&local) == Some(&true) {
        Route::Lan
    } else {
        Route::Other
    }
}

/// A remote address on the local network.
fn nearby(remote: IpAddr, local: IpAddr) -> bool {
    match (remote, local) {
        (IpAddr::V4(remote), _) => remote.is_private() || remote.is_link_local(),
        (IpAddr::V6(remote), local) => {
            let first = remote.segments()[0];
            // fe80::/10 and fc00::/7, or the same /64 as this computer.
            (first & 0xffc0) == 0xfe80
                || (first & 0xfe00) == 0xfc00
                || matches!(local, IpAddr::V6(local) if local.segments()[..4] == remote.segments()[..4])
        }
    }
}

/// Read a TCP or UDP send or receive event. Layout: PID, size, daddr, saddr,
/// dport, sport; addresses are 4 or 16 bytes and ports are in network order.
///
/// The source is this computer, except in UDP receive events: those name the
/// datagram's own source and destination, while TCP receive events keep the
/// connection's local end in the source fields.
fn parse(id: u16, data: &[u8]) -> Option<Flow> {
    let (v6, receive, udp) = match id {
        10 => (false, false, false),
        11 => (false, true, false),
        26 => (true, false, false),
        27 => (true, true, false),
        42 => (false, false, true),
        43 => (false, true, true),
        58 => (true, false, true),
        59 => (true, true, true),
        _ => return None,
    };
    let u32_at = |at: usize| Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?));
    let port_at = |at: usize| Some(u16::from_be_bytes(data.get(at..at + 2)?.try_into().ok()?));
    let ip_at = |at: usize| -> Option<IpAddr> {
        if v6 {
            let bytes: [u8; 16] = data.get(at..at + 16)?.try_into().ok()?;
            Some(IpAddr::V6(Ipv6Addr::from(bytes)).to_canonical())
        } else {
            let bytes: [u8; 4] = data.get(at..at + 4)?.try_into().ok()?;
            Some(IpAddr::V4(Ipv4Addr::from(bytes)))
        }
    };
    let width = if v6 { 16 } else { 4 };
    let ports = 8 + 2 * width;
    let destination = (ip_at(8)?, port_at(ports)?);
    let source = (ip_at(8 + width)?, port_at(ports + 2)?);
    let (local, remote) = if udp && receive { (destination, source) } else { (source, destination) };
    Some(Flow { pid: u32_at(0)?, size: u32_at(4)?, receive, udp, local, remote: remote.0 })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(size: u32, daddr: &str, dport: u16, saddr: &str, sport: u16) -> Vec<u8> {
        let mut data = Vec::new();
        data.extend(1234u32.to_le_bytes());
        data.extend(size.to_le_bytes());
        for address in [daddr, saddr] {
            match address.parse().unwrap() {
                IpAddr::V4(v4) => data.extend(v4.octets()),
                IpAddr::V6(v6) => data.extend(v6.octets()),
            }
        }
        data.extend(dport.to_be_bytes());
        data.extend(sport.to_be_bytes());
        data
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn the_local_end_depends_on_the_event() {
        // UDP names each datagram's source and destination.
        let sent = parse(42, &event(512, "1.2.3.4", 53, "10.0.0.5", 50000)).unwrap();
        assert_eq!((sent.local, sent.remote, sent.receive, sent.udp), ((ip("10.0.0.5"), 50000), ip("1.2.3.4"), false, true));
        let received = parse(43, &event(512, "10.0.0.5", 50000, "1.2.3.4", 53)).unwrap();
        assert_eq!((received.local, received.remote, received.receive), ((ip("10.0.0.5"), 50000), ip("1.2.3.4"), true));
        // TCP has the local end in the source fields both ways.
        for (id, receive) in [(10, false), (11, true)] {
            let mut data = event(1460, "1.2.3.4", 443, "10.0.0.5", 50001);
            // TCP events carry more after the ports.
            data.extend([0; 12]);
            let flow = parse(id, &data).unwrap();
            assert_eq!((flow.pid, flow.size, flow.receive, flow.udp), (1234, 1460, receive, false));
            assert_eq!((flow.local, flow.remote), ((ip("10.0.0.5"), 50001), ip("1.2.3.4")));
        }
        let v6 = parse(27, &event(99, "2606:4700::1", 443, "2001:db8::5", 50002)).unwrap();
        assert_eq!((v6.local, v6.remote, v6.receive), ((ip("2001:db8::5"), 50002), ip("2606:4700::1"), true));
    }

    #[test]
    fn other_and_short_events_are_ignored() {
        let v4 = event(512, "1.2.3.4", 53, "10.0.0.5", 50000);
        // Retransmits and "copied in protocol" repeat bytes that were counted.
        for id in [14, 18, 30, 34] {
            assert_eq!(parse(id, &v4), None);
        }
        assert_eq!(parse(58, &v4), None, "too short for IPv6");
        assert_eq!(parse(10, &v4[..19]), None);
    }

    fn flow(local: &str, remote: &str) -> Flow {
        Flow { pid: 1234, size: 1000, receive: true, udp: false, local: (ip(local), 50000), remote: ip(remote) }
    }

    fn addresses() -> Addresses {
        // Ethernet, its global IPv6 address, and a VPN adapter.
        [("192.168.1.5", true), ("2001:db8:0:1::5", true), ("10.8.0.2", false)]
            .map(|(address, physical)| (ip(address), physical))
            .into()
    }

    #[test]
    fn local_traffic_is_told_from_the_internet() {
        let known = addresses();
        let to = |local, remote| route(&flow(local, remote), &known);
        assert_eq!(to("192.168.1.5", "142.250.1.1"), Route::Internet);
        assert_eq!(to("192.168.1.5", "192.168.1.20"), Route::Lan);
        assert_eq!(to("2001:db8:0:1::5", "2001:db8:0:1::20"), Route::Lan);
        assert_eq!(to("2001:db8:0:1::5", "2606:4700::1"), Route::Internet);
        // Over a VPN, the internet still is; its private network never crosses
        // the physical adapter as local traffic.
        assert_eq!(to("10.8.0.2", "142.250.1.1"), Route::Internet);
        assert_eq!(to("10.8.0.2", "10.0.0.9"), Route::Other);
        for (local, remote) in [
            ("127.0.0.1", "127.0.0.1"),
            ("192.168.1.5", "10.8.0.2"),
            ("239.255.255.250", "192.168.1.1"),
            ("192.168.1.255", "192.168.1.20"),
        ] {
            assert_eq!(to(local, remote), Route::Other, "{local} {remote}");
        }
    }

    #[test]
    fn usage_is_counted_per_program() {
        let trace = NetTrace::default();
        {
            let mut counts = trace.counts.lock().unwrap();
            counts.wants = [true, false];
            counts.addresses = addresses();
            let name = |_| Some("a.exe".to_string());
            counts.add(&flow("192.168.1.5", "142.250.1.1"), name);
            counts.add(&Flow { receive: false, size: 40, ..flow("192.168.1.5", "142.250.1.1") }, name);
            counts.add(&flow("192.168.1.5", "192.168.1.20"), name);
            // Gone before its path could be read: left for the remainder.
            counts.add(&Flow { pid: 99, ..flow("192.168.1.5", "142.250.1.1") }, |_| None);
            assert!(counts.sockets.is_empty());
        }
        let counted = trace.drain();
        assert_eq!(counted.apps, vec![("a.exe".to_string(), Bytes { down: 1000, up: 40 })]);
        assert_eq!(counted.lan, Bytes { down: 1054, up: 0 });
        assert!(trace.drain().apps.is_empty());
    }

    /// Runs where the tests are elevated, as they are on GitHub.
    #[test]
    fn a_live_session_counts_udp_sockets() {
        if !crate::wfp::is_admin() {
            return;
        }
        let trace = NetTrace::default();
        trace.want(Client::Sockets, true);
        assert!(trace.running());
        let receiver = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let (from, to) = (sender.local_addr().unwrap().port(), receiver.local_addr().unwrap().port());
        let pid = std::process::id();
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            sender.send_to(&[7; 700], ("127.0.0.1", to)).unwrap();
            receiver.recv_from(&mut [0; 1500]).unwrap();
            let sockets = trace.sockets().unwrap();
            let sent = sockets.get(&(pid, from)).map_or(0, |b| b.1);
            let received = sockets.get(&(pid, to)).map_or(0, |b| b.0);
            if sent >= 700 && received >= 700 {
                break;
            }
            assert!(Instant::now() < deadline, "sent {sent}, received {received}");
            std::thread::sleep(Duration::from_millis(200));
        }
        trace.want(Client::Sockets, false);
        assert!(!trace.running());
    }
}
