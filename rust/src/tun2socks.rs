// Adapted from meow-android, Copyright (c) 2026 Max Lv. MIT.
// See ../licenses/meow-android.txt. Local changes: owned FD, startup readiness,
// joined shutdown, live resolver slot, and the vendored single-owner meow-lwip.
//! tun2socks using lwip netstack: reads raw IP packets from the Android
//! TUN fd, routes TCP through a userspace TCP/IP stack (lwip), and
//! dispatches every accepted flow in-process via
//! `meow_tunnel::tcp::handle_tcp` — same pattern as meow-ios.
//!
//! DNS is handled in-process: configured TCP/UDP port 53 targets are intercepted and
//! every query goes to `DnsServer::handle_query` — A/AAAA for fake-IP
//! synthesis, other qtypes forwarded over the same upstreams. No loopback
//! DNS server socket exists.

use crate::engine;
use crate::logging;
use crate::platform as owner;
use bytes::Bytes;
use futures::{SinkExt, StreamExt};
use meow_common::{ConnType, Metadata, Network, ProxyConn};
use meow_dns::{events::QueryUid, DnsServer};
use meow_tunnel::udp::UdpSession;
use parking_lot::Mutex;
use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::io::RawFd;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncRead, AsyncWrite, Interest, ReadBuf};
use tokio::sync::{mpsc, oneshot, Notify, Semaphore};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::Instant;
use tracing::warn;

type UdpMsg = (Bytes, SocketAddr, SocketAddr);
type QueuedDatagram = (Vec<u8>, tokio::sync::OwnedSemaphorePermit);
type Senders = Arc<Mutex<UdpWriters>>;

#[derive(Default)]
struct UdpWriters {
    busy: HashMap<NatKey, mpsc::Sender<QueuedDatagram>>,
    // Only empty writers between dispatches can be evicted. Dropping the
    // sender wakes the old worker without tearing down its NAT reader.
    idle: BTreeMap<NatKey, mpsc::Sender<QueuedDatagram>>,
}
type NatKey = (SocketAddr, SocketAddr);
/// The NAT session each running reply reader serves, by NAT key. Holding the
/// session (not just the key) lets a replacement session get its own reader
/// while the evicted one's reader is still winding down.
#[derive(Default)]
struct Readers {
    sessions: HashMap<NatKey, Arc<UdpSession>>,
    tasks: JoinSet<()>,
    reply_drops: u64,
}
type ReplyReaders = Arc<Mutex<Readers>>;

static TUN2SOCKS_ACTIVE: AtomicBool = AtomicBool::new(false);
static TUN2SOCKS_STOP_REQUESTED: AtomicBool = AtomicBool::new(false);
// Wakes the TUN reader, which sleeps until the fd is readable and so would
// not notice the flag above on an idle VPN.
static TUN2SOCKS_STOP_NOTIFY: Notify = Notify::const_new();
// Handle of the running session's top-level task, so `stop()` can wait for
// it to finish touching the TUN fd before the owned duplicate is closed.
static TUN2SOCKS_TASK: Mutex<Option<JoinHandle<()>>> = Mutex::new(None);
type FailureCallback = Arc<dyn Fn() + Send + Sync>;
static TUN: Mutex<Option<Tun>> = Mutex::new(None);

pub struct Tun {
    fd: OwnedFd,
    dns: String,
    mtu: u16,
    on_failure: Option<FailureCallback>,
}

impl Tun {
    pub fn restart(&self) -> Result<(), String> {
        start(
            self.fd.as_raw_fd(),
            &self.dns,
            self.mtu,
            self.on_failure.clone(),
        )
    }

    pub fn failed(self) {
        let callback = self.on_failure;
        drop(self.fd);
        if let Some(notify) = callback {
            notify();
        }
    }
}

pub fn retain_for_reload() -> io::Result<Option<Tun>> {
    let mut guard = TUN.lock();
    let Some(tun) = guard.as_mut() else {
        return Ok(None);
    };
    let fd = tun.fd.try_clone()?;
    // The replacement (or rollback) owns failure reporting from here on.
    Ok(Some(Tun {
        fd,
        dns: tun.dns.clone(),
        mtu: tun.mtu,
        on_failure: tun.on_failure.take(),
    }))
}

const DNS_BURST_CAP: usize = 256;
// Match the lwIP UDP queue for short bursts. The shared budget also charges
// small datagrams for bookkeeping, so many slow dials cannot fill every queue.
const UDP_QUEUE_CAP: usize = 256;
const UDP_WORKER_CAP: usize = 1024;
const UDP_QUEUE_BYTES: usize = 8 * 1024 * 1024;
const DNS_TASK_TIMEOUT: Duration = Duration::from_secs(5);
static DNS_CAP_LOG_LAST_MS: AtomicU64 = AtomicU64::new(0);

/// How often a UDP reply reader checks whether its session is still live.
/// A DIRECT session's read never ends on its own, so this bounds how long a
/// reader outlives a swept (or flushed) session.
const UDP_REPLY_CHECK_INTERVAL: Duration = Duration::from_secs(5);

fn warn_capped(slot: &AtomicU64, msg: &str) {
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let last = slot.load(Ordering::Relaxed);
    if now_ms.saturating_sub(last) >= 1000
        && slot
            .compare_exchange(last, now_ms, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    {
        warn!("{}", msg);
    }
}

pub fn start(
    fd: i32,
    dns: &str,
    mtu: u16,
    on_failure: Option<FailureCallback>,
) -> Result<(), String> {
    if mtu < 1280 {
        return Err("TUN MTU must be at least 1280".into());
    }
    if TUN2SOCKS_ACTIVE.load(Ordering::SeqCst) {
        return Err("TUN is already running".into());
    }
    let dns_targets: Vec<std::net::IpAddr> = dns
        .split(',')
        .filter(|v| !v.trim().is_empty())
        .map(|v| {
            v.trim()
                .parse()
                .map_err(|_| format!("invalid DNS hijack address: {v}"))
        })
        .collect::<Result<_, _>>()?;
    // Reap any previous task before reusing lwIP's process-global C state.
    stop();
    let duplicate = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if duplicate < 0 {
        return Err(io::Error::last_os_error().to_string());
    }
    let owned = unsafe { OwnedFd::from_raw_fd(duplicate) };
    let flags = unsafe { libc::fcntl(owned.as_raw_fd(), libc::F_GETFL) };
    if flags < 0
        || unsafe { libc::fcntl(owned.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
    {
        return Err(io::Error::last_os_error().to_string());
    }
    *TUN.lock() = Some(Tun {
        fd: owned,
        dns: dns.to_owned(),
        mtu,
        on_failure,
    });
    TUN2SOCKS_STOP_REQUESTED.store(false, Ordering::SeqCst);
    TUN2SOCKS_ACTIVE.store(true, Ordering::SeqCst);
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
    let handle = crate::get_runtime().spawn(async move {
        let mut ready = Some(ready_tx);
        let result = run_tun2socks(duplicate, dns_targets, mtu, &mut ready).await;
        let started = ready.is_none();
        if let Some(tx) = ready {
            let _ = tx.send(Err(result
                .as_ref()
                .err()
                .map(ToString::to_string)
                .unwrap_or_else(|| "TUN exited before readiness".into())));
        }
        TUN2SOCKS_ACTIVE.store(false, Ordering::SeqCst);
        if let Err(error) = result {
            tracing::error!("TUN stopped: {error}");
            if started && !TUN2SOCKS_STOP_REQUESTED.load(Ordering::SeqCst) {
                let failed = TUN.lock().take();
                if let Some(tun) = failed {
                    tun.failed();
                }
            }
        }
    });
    *TUN2SOCKS_TASK.lock() = Some(handle);
    match ready_rx.recv().map_err(|e| e.to_string()).and_then(|r| r) {
        Ok(()) => Ok(()),
        Err(error) => {
            stop();
            Err(error)
        }
    }
}

/// Join every reader/writer/flow and lwIP itself before closing the owned FD.
pub fn stop() {
    TUN2SOCKS_STOP_REQUESTED.store(true, Ordering::SeqCst);
    TUN2SOCKS_STOP_NOTIFY.notify_waiters();
    let handle = TUN2SOCKS_TASK.lock().take();
    if let Some(handle) = handle {
        crate::get_runtime().block_on(async {
            let _ = handle.await;
        });
    }
    TUN.lock().take();
    TUN2SOCKS_ACTIVE.store(false, Ordering::SeqCst);
}

// ---------------------------------------------------------------------------
// Main tun2socks loop
// ---------------------------------------------------------------------------

async fn run_tun2socks(
    fd: RawFd,
    dns_targets: Vec<std::net::IpAddr>,
    mtu: u16,
    ready: &mut Option<std::sync::mpsc::SyncSender<Result<(), String>>>,
) -> io::Result<()> {
    // The duplicate stays owned until all TUN I/O and readers have stopped.
    let tun =
        unsafe { AsyncFd::register_with_interest(fd, Interest::READABLE | Interest::WRITABLE)? };
    logging::bridge_log("tun2socks: building lwip netstack");

    let (mut stack, mut tcp_listener, udp_socket) =
        lwip::NetStack::with_buffer_size_and_mtu(1024, UDP_QUEUE_CAP, mtu)
            .map_err(|e| io::Error::other(e.to_string()))?;
    let mut core_done = stack.core_done();
    if let Some(tx) = ready.take() {
        let _ = tx.send(Ok(()));
    }

    let (udp_write, mut udp_read) = udp_socket.split();

    let (udp_reply_tx, mut udp_reply_rx) = mpsc::channel::<UdpMsg>(UDP_QUEUE_CAP);
    let readers = ReplyReaders::default();
    let mut tasks = JoinSet::new();
    let mut drops = [0u64; 3];
    let stopped = TUN2SOCKS_STOP_NOTIFY.notified();
    tokio::pin!(stopped);
    let result = {
        let tasks = &mut tasks;
        let readers = readers.clone();
        let drops = &mut drops;
        // Poll lwIP on a single task. Keep at most one additional frame
        // outside the core's bounded egress queue while the TUN is busy.
        let pump = async move {
            let mut incoming = vec![0u8; 65535];
            let mut pending: Option<Vec<u8>> = None;
            let dns_slots = Arc::new(Semaphore::new(DNS_BURST_CAP));
            let senders = Senders::default();
            let budget = Arc::new(Semaphore::new(UDP_QUEUE_BYTES));
            loop {
                tokio::select! {
                    _ = tasks.join_next(), if !tasks.is_empty() => {}
                    n = tun.async_io(Interest::READABLE, |_| {
                        let n = unsafe { libc::read(fd, incoming.as_mut_ptr().cast(), incoming.len()) };
                        if n < 0 { Err(io::Error::last_os_error()) } else { Ok(n as usize) }
                    }) => {
                        match n {
                            Ok(0) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof)),
                            Ok(n) => stack.send(incoming[..n].to_vec()).await?,
                            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                            Err(e) => return Err(e),
                        }
                    }
                    frame = stack.next(), if pending.is_none() => {
                        pending = Some(frame.ok_or(io::ErrorKind::BrokenPipe)??);
                    }
                    result = tun.async_io(Interest::WRITABLE, |_| {
                        let pkt = pending.as_ref().expect("guarded by pending");
                        let n = unsafe { libc::write(fd, pkt.as_ptr().cast(), pkt.len()) };
                        if n < 0 { Err(io::Error::last_os_error()) } else { Ok(n as usize) }
                    }), if pending.is_some() => {
                        match result {
                            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                            Err(err) if matches!(err.raw_os_error(), Some(libc::EMSGSIZE | libc::ENOBUFS | libc::ENOMEM)) => drops[2] += 1,
                            Err(err) => return Err(err),
                            Ok(n) if n != pending.as_ref().unwrap().len() => drops[2] += 1,
                            Ok(_) => {}
                        }
                        pending = None;
                    }
                    accepted = tcp_listener.next() => {
                        let (stream, local, remote) = accepted.ok_or(io::ErrorKind::BrokenPipe)?;
                        let hijack = hijack_dns(&dns_targets, remote.ip(), remote.port());
                        tasks.spawn(async move {
                            if hijack {
                                if let Some(tunnel) = engine::tunnel() {
                                    let owner = tcp_dns_owner(tunnel.clone(), local, remote);
                                    let _ = meow_dns::server::serve_tcp_with_uid_lookup(
                                        stream, tunnel.resolver_slot(), owner,
                                    ).await;
                                }
                            } else {
                                dispatch_tcp(stream, local, remote).await;
                            }
                        });
                    }
                    udp_pkt = udp_read.next() => {
                        let (payload, src, dst) = udp_pkt.ok_or(io::ErrorKind::BrokenPipe)?;
                        if hijack_dns(&dns_targets, dst.ip(), dst.port()) {
                            let Ok(permit) = dns_slots.clone().try_acquire_owned() else {
                                warn_capped(&DNS_CAP_LOG_LAST_MS, "tun2socks: DNS burst cap reached");
                                continue;
                            };
                            let reply_tx = udp_reply_tx.clone();
                            tasks.spawn(async move {
                                let _permit = permit;
                                if let Some(tunnel) = engine::tunnel() {
                                    let deadline = Instant::now() + DNS_TASK_TIMEOUT;
                                    let uid = pending_dns_uid(&tunnel, src, dst, deadline);
                                    if let Ok(response) = DnsServer::handle_query_with_deadline(
                                        &payload, &tunnel.resolver(), uid, deadline,
                                    ).await {
                                        let _ = reply_tx.send((Bytes::from(response), dst, src)).await;
                                    }
                                }
                            });
                        } else {
                            let Ok(charge) = budget.clone().try_acquire_many_owned(payload.len().max(256) as u32) else {
                                drops[0] += 1;
                                continue;
                            };
                            let key = (src, dst);
                            let mut writers = senders.lock();
                            if let Some(sender) = writers.idle.remove(&key) {
                                writers.busy.insert(key, sender);
                            }
                            if let Some(sender) = writers.busy.get(&key).filter(|tx| !tx.is_closed()) {
                                if sender.try_send((payload, charge)).is_err() {
                                    drops[0] += 1;
                                }
                                continue;
                            }
                            if writers.busy.len() + writers.idle.len() >= UDP_WORKER_CAP
                                && !writers.busy.contains_key(&key)
                                && writers.idle.pop_first().is_none()
                            {
                                drops[0] += 1;
                                continue;
                            }
                            let (tx, rx) = mpsc::channel(UDP_QUEUE_CAP);
                            writers.busy.insert(key, tx);
                            tasks.spawn(udp_worker(key, (payload, charge), rx, senders.clone(),
                                udp_reply_tx.clone(), readers.clone()));
                        }
                    }
                    Some((data, from, to)) = udp_reply_rx.recv() => {
                        if let Err(err) = udp_write.send_to(&data, &from, &to) {
                            if err.kind() == io::ErrorKind::WouldBlock {
                                drops[1] += 1;
                            } else {
                                return Err(err);
                            }
                        }
                    }
                }
            }
        };
        if TUN2SOCKS_STOP_REQUESTED.load(Ordering::SeqCst) {
            Ok(())
        } else {
            tokio::select! {
                _ = &mut stopped => Ok(()),
                result = pump => result,
            }
        }
    };
    tasks.shutdown().await;
    // Dropping the pump closes the reply channel. Wait for readers to
    // compare-and-remove their own NAT sessions before a reload can reuse them.
    let mut replies = std::mem::take(&mut readers.lock().tasks);
    while replies.join_next().await.is_some() {}
    let _ = core_done.wait_for(|done| *done).await;
    let udp_replies = readers.lock().reply_drops;
    if drops != [0; 3] || udp_replies != 0 {
        warn!(
            udp_replies,
            udp_ingress = drops[0],
            udp_stack = drops[1],
            tun_write = drops[2],
            "TUN packet drops"
        );
    }
    result
}

// One ordered writer per tuple coalesces startup dials. Keep an idle writer
// warm for up to a second only when dispatch obtained a NAT session.
async fn udp_worker(
    key: NatKey,
    mut current: QueuedDatagram,
    mut rx: mpsc::Receiver<QueuedDatagram>,
    senders: Senders,
    reply_tx: mpsc::Sender<UdpMsg>,
    readers: ReplyReaders,
) {
    loop {
        let live = dispatch_udp(&current.0, key.0, key.1, &reply_tx, &readers).await;
        drop(current);
        if let Ok(packet) = rx.try_recv() {
            current = packet;
            continue;
        }
        {
            let mut writers = senders.lock();
            // Check again under the enqueue lock before advertising an idle slot.
            if let Ok(packet) = rx.try_recv() {
                current = packet;
                continue;
            }
            let Some(sender) = writers.busy.remove(&key) else {
                break;
            };
            if !live {
                break;
            }
            writers.idle.insert(key, sender);
        }
        current = match tokio::time::timeout(Duration::from_secs(1), rx.recv()).await {
            Ok(Some(packet)) => packet,
            Ok(None) => break,
            Err(_) => {
                let mut writers = senders.lock();
                match rx.try_recv() {
                    Ok(packet) => packet,
                    // An evicted writer must not remove its replacement.
                    Err(mpsc::error::TryRecvError::Disconnected) => break,
                    Err(mpsc::error::TryRecvError::Empty) => {
                        writers.idle.remove(&key);
                        break;
                    }
                }
            }
        };
    }
}

// ---------------------------------------------------------------------------
// TCP dispatch
// ---------------------------------------------------------------------------

static DNS_UID_BUDGET: Semaphore = Semaphore::const_new(DNS_BURST_CAP);

fn tcp_dns_owner(
    tunnel: meow_tunnel::Tunnel,
    source: SocketAddr,
    destination: SocketAddr,
) -> impl FnMut() -> QueryUid {
    const RETRY_DELAY: Duration = Duration::from_millis(250);
    let mut connection: Option<(tokio::sync::watch::Receiver<Option<Option<u32>>>, Instant)> = None;
    move || {
        if tunnel.process_lookup_mode() == meow_common::ProcessLookupMode::Off {
            return QueryUid::Known(None);
        }
        if let Some((receiver, _)) = &connection {
            if let Some(Some(uid)) = *receiver.borrow() {
                return QueryUid::Known(Some(uid));
            }
        }
        if !meow_dns::events::has_subscribers() || !owner::needs_owner(&tunnel) {
            return QueryUid::Known(None);
        }
        if let Some((receiver, started)) = &connection {
            if receiver.borrow().is_none() {
                return QueryUid::Connection(receiver.clone());
            }
            if started.elapsed() < RETRY_DELAY {
                return QueryUid::Known(None);
            }
        }
        let Ok(permit) = DNS_UID_BUDGET.try_acquire() else {
            return QueryUid::Known(None);
        };
        let (sender, receiver) = tokio::sync::watch::channel(None);
        connection = Some((receiver.clone(), Instant::now()));
        tokio::spawn(async move {
            let _permit = permit;
            let uid = owner::lookup_uid(owner::IPPROTO_TCP, source, destination).await;
            let _ = sender.send(Some(uid));
        });
        QueryUid::Connection(receiver)
    }
}

fn pending_dns_uid(
    tunnel: &meow_tunnel::Tunnel,
    source: SocketAddr,
    destination: SocketAddr,
    deadline: Instant,
) -> QueryUid {
    if !meow_dns::events::has_subscribers() || !owner::needs_owner(tunnel) {
        return QueryUid::Known(None);
    }
    let Ok(permit) = DNS_UID_BUDGET.try_acquire() else {
        return QueryUid::Known(None);
    };
    let (sender, receiver) = oneshot::channel();
    tokio::spawn(async move {
        let _permit = permit;
        let result = owner::lookup_uid(owner::IPPROTO_UDP, source, destination).await;
        let _ = sender.send(result);
    });
    QueryUid::Pending { receiver, deadline }
}

async fn dispatch_tcp(stream: lwip::TcpStream, src_addr: SocketAddr, dst_addr: SocketAddr) {
    let tunnel = match engine::tunnel() {
        Some(t) => t,
        None => {
            warn!(
                "tun2socks: TCP {} -> {} dropped: engine not running",
                src_addr, dst_addr
            );
            return;
        }
    };

    tracing::debug!("tun2socks: dispatch {} -> {}", src_addr, dst_addr);

    let mut metadata = Metadata {
        network: Network::Tcp,
        conn_type: ConnType::Tun,
        local_origin: meow_common::global_host_addr_cache().contains(src_addr.ip()),
        src_ip: Some(src_addr.ip()),
        src_port: src_addr.port(),
        dst_ip: Some(dst_addr.ip()),
        dst_port: dst_addr.port(),
        ..Default::default()
    };
    let owner = if owner::needs_owner(&tunnel) {
        owner::lookup(owner::IPPROTO_TCP, src_addr, dst_addr).await
    } else {
        None
    };
    apply_owner(&mut metadata, owner);

    let proxy_conn: Box<dyn ProxyConn> = Box::new(NetstackConn(stream));
    let inner = tunnel.inner().clone();
    meow_tunnel::tcp::handle_tcp(&inner, proxy_conn, metadata).await;
    tracing::debug!("tun2socks: flow done {} -> {}", src_addr, dst_addr);
}

/// Tag a flow with the app that opened it (see [`owner`]): the uid feeds
/// UID rules, the package name PROCESS-NAME rules and the connections list.
pub(crate) fn apply_owner(metadata: &mut Metadata, owner: Option<owner::Owner>) {
    if let Some(owner) = owner {
        metadata.uid = Some(owner.uid);
        if let Some(package) = owner.package {
            metadata.process = (&*package).into();
        }
    }
    // The authenticated UID and every lookup outcome, including a miss, are final.
    // The native matcher and ledger share this memo across metadata clones.
    metadata.flow_lookup.record_process(metadata.uid.map(|uid| {
        meow_common::process_lookup::ProcessInfo {
            name: metadata.process.to_string(),
            path: metadata.process_path.to_string(),
            uid: Some(uid),
        }
    }));
}

struct NetstackConn(lwip::TcpStream);

impl AsyncRead for NetstackConn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for NetstackConn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl ProxyConn for NetstackConn {}

// ---------------------------------------------------------------------------
// UDP dispatch
// ---------------------------------------------------------------------------

async fn dispatch_udp(
    payload: &[u8],
    src: SocketAddr,
    dst: SocketAddr,
    reply_tx: &mpsc::Sender<UdpMsg>,
    reply_readers: &ReplyReaders,
) -> bool {
    let Some(tunnel) = engine::tunnel() else {
        return false;
    };
    let inner = tunnel.inner();

    let mut metadata = Metadata {
        network: Network::Udp,
        conn_type: ConnType::Tun,
        local_origin: meow_common::global_host_addr_cache().contains(src.ip()),
        src_ip: Some(src.ip()),
        src_port: src.port(),
        dst_ip: Some(dst.ip()),
        dst_port: dst.port(),
        ..Default::default()
    };

    // Derive the NAT key exactly as `handle_udp` does, so the session it
    // creates is the one found below. An unmapped fake-IP is dropped (#618),
    // and a fake-IP rewritten back to its hostname still needs a real
    // address even when no rule asks for one.
    if matches!(
        inner.pre_handle_metadata(&mut metadata),
        meow_tunnel::PreHandleVerdict::Drop
    ) {
        return false;
    }
    inner.pre_resolve(&mut metadata).await;
    if metadata.dst_ip.is_none() && !metadata.host.is_empty() {
        metadata.dst_ip = inner.resolver().resolve_ip_real(&metadata.host).await;
    }
    let Some(resolved_ip) = metadata.dst_ip else {
        return false;
    };
    let key = (src, SocketAddr::new(resolved_ip, metadata.dst_port));

    // Rules run once per flow, on the packet that opens its session; the
    // packets after it skip the owner lookup's binder round trip.
    let owner = if !inner.nat_table.contains_key(&key) {
        owner::lookup_bridge(&tunnel, owner::IPPROTO_UDP, src, dst, None).await
    } else {
        None
    };
    apply_owner(&mut metadata, owner);

    meow_tunnel::udp::handle_udp(inner, payload, src, metadata).await;

    let Some(session) = inner.nat_table.get(&key).map(|r| Arc::clone(r.value())) else {
        return false;
    };
    {
        let mut readers = reply_readers.lock();
        if readers
            .sessions
            .get(&key)
            .is_some_and(|served| Arc::ptr_eq(served, &session))
        {
            return true;
        }
        readers.sessions.insert(key, Arc::clone(&session));
    }

    spawn_udp_reply_reader(
        key,
        session,
        src,
        dst,
        reply_tx.clone(),
        reply_readers.clone(),
        Arc::clone(inner),
    );
    true
}

fn spawn_udp_reply_reader(
    key: NatKey,
    session: Arc<UdpSession>,
    app_src: SocketAddr,
    app_dst: SocketAddr,
    reply_tx: mpsc::Sender<UdpMsg>,
    reply_readers: ReplyReaders,
    tunnel_inner: Arc<meow_tunnel::tunnel::TunnelInner>,
) {
    let mut state = reply_readers.lock();
    while state.tasks.try_join_next().is_some() {}
    let reply_readers = reply_readers.clone();
    state.tasks.spawn(async move {
        let relay = relay_udp_replies(&session, app_src, app_dst, &reply_tx, &reply_readers);
        tokio::pin!(relay);
        // The read is polled in place rather than raced against a timeout:
        // cancelling a read mid-datagram would desync a stream-framed
        // (Trojan, VLESS, …) packet conn.
        let mut check = tokio::time::interval(UDP_REPLY_CHECK_INTERVAL);
        check.tick().await;
        loop {
            tokio::select! {
                () = &mut relay => break,
                _ = reply_tx.closed() => break,
                _ = check.tick() => {
                    // Stop once the session left the NAT table (swept, failed
                    // a write, flushed) or went idle both ways.
                    let live = tunnel_inner
                        .nat_table
                        .get(&key)
                        .is_some_and(|s| Arc::ptr_eq(s.value(), &session));
                    if !live || session.idle_for() >= meow_tunnel::udp::DEFAULT_UDP_IDLE {
                        break;
                    }
                }
            }
        }
        // Compare-and-remove: a newer session under the same key keeps its
        // NAT entry and its own reader.
        tunnel_inner
            .nat_table
            .remove_if(&key, |_, s| Arc::ptr_eq(s, &session));
        let mut readers = reply_readers.lock();
        if readers
            .sessions
            .get(&key)
            .is_some_and(|served| Arc::ptr_eq(served, &session))
        {
            readers.sessions.remove(&key);
        }
    });
}

// Keep a single in-place read for stream-framed adapters. A full-size buffer
// avoids both silent truncation and buffer-too-small errors on legal replies.
async fn relay_udp_replies(
    session: &UdpSession,
    app_src: SocketAddr,
    app_dst: SocketAddr,
    reply_tx: &mpsc::Sender<UdpMsg>,
    readers: &ReplyReaders,
) {
    let mut buf = vec![0; 65535];
    while let Ok((n, _)) = session.conn.read_packet(&mut buf).await {
        // Replies are activity too: refresh the NAT sweeper's idle clock.
        session.touch();
        match reply_tx.try_reserve() {
            Ok(slot) => slot.send((Bytes::copy_from_slice(&buf[..n]), app_dst, app_src)),
            Err(mpsc::error::TrySendError::Full(_)) => readers.lock().reply_drops += 1,
            Err(mpsc::error::TrySendError::Closed(_)) => break,
        }
    }
}

fn hijack_dns(targets: &[std::net::IpAddr], destination: std::net::IpAddr, port: u16) -> bool {
    port == 53
        && targets
            .iter()
            .any(|ip| ip.is_unspecified() || *ip == destination)
}
