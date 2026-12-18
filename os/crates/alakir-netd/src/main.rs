#![no_std]
#![no_main]

use core::cell::UnsafeCell;
use core::fmt::Write as _;
use core::mem::offset_of;
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicBool, Ordering};

use alakir_os_abi::WASM_OP_HTTP;
use alakir_syscall::{
    CapSlot, ElfId, MappedMmio, NETD_CAP_MMIO, NETD_CAP_SHM_WASM, NETD_CAP_WASM_EP, PhysAddr,
    SysError, VirtAddr, uprintln,
    user::{self, SharedPage},
};
use alakir_virtio::{
    VIRTQ_AVAIL_F_NO_INTERRUPT, VRING_DESC_F_WRITE, VirtioPci, VirtqAvail, VirtqDesc, VirtqUsed,
    dmb_sy,
};
use xarxa::tcp::{State as TcpState, TcpHandle};
use xarxa::time::{Duration, Instant};
use xarxa::wire::IpAddr;
use xarxa::{Stack, StaticPool};
use xarxa_driver::{
    Capabilities, ChecksumCapabilities, Driver, DriverBuf, HardwareAddress, LinkState, Medium,
    RxWanted,
};

const MMIO_VA: VirtAddr = VirtAddr(0x0050_0000);
const SHM_VA: VirtAddr = VirtAddr(0x0060_0000);
const DMA_VA: VirtAddr = VirtAddr(0x0070_0000);

const QUEUE_SIZE: usize = 16;
const SLOT_BYTES: usize = 2048;
const VIRTIO_NET_HDR_LEN: usize = 12;
const VIRTIO_NET_F_MAC: u32 = 1 << 5;

const HTTP_PORT: u16 = 8080;
const MAX_CONNS: usize = 4;
const CONN_IDLE_TIMEOUT_MS: u64 = 2_000;
const MAX_HTTP_BODY_LEN: usize = 768;

#[repr(C, align(4096))]
struct NetDmaMeta {
    rx_descs: [VirtqDesc; QUEUE_SIZE],
    rx_avail: VirtqAvail<QUEUE_SIZE>,
    rx_used: VirtqUsed<QUEUE_SIZE>,
    tx_descs: [VirtqDesc; QUEUE_SIZE],
    tx_avail: VirtqAvail<QUEUE_SIZE>,
    tx_used: VirtqUsed<QUEUE_SIZE>,
}

#[repr(C, align(4096))]
struct NetDmaArea {
    meta: NetDmaMeta,
    rx_bufs: [[u8; SLOT_BYTES]; QUEUE_SIZE],
    tx_bufs: [[u8; SLOT_BYTES]; QUEUE_SIZE],
}

const NET_DMA_PAGES: u64 = (core::mem::size_of::<NetDmaArea>() / 4096) as u64;
const _: () = assert!(core::mem::size_of::<NetDmaArea>().is_multiple_of(4096));

struct VirtioNet {
    pci: VirtioPci,
    rx_notify_off: u16,
    tx_notify_off: u16,
    mac: [u8; 6],
    dma: *mut NetDmaArea,
    dma_pa: PhysAddr,
    rx_avail_idx: u16,
    rx_used_idx: u16,
    tx_avail_idx: u16,
    tx_used_idx: u16,
    tx_free: [bool; QUEUE_SIZE],
    rx_stash: [Option<DriverBuf>; 4],
}

impl VirtioNet {
    fn init(mmio: MappedMmio, dma_va: VirtAddr, dma_pa: PhysAddr) -> Result<Self, SysError> {
        let pci = VirtioPci::new(mmio)?;
        let accepted = pci.reset_and_negotiate(VIRTIO_NET_F_MAC)?;
        let mac = if accepted & VIRTIO_NET_F_MAC != 0 {
            [
                pci.device_cfg_u8(0)?,
                pci.device_cfg_u8(1)?,
                pci.device_cfg_u8(2)?,
                pci.device_cfg_u8(3)?,
                pci.device_cfg_u8(4)?,
                pci.device_cfg_u8(5)?,
            ]
        } else {
            [0x52, 0x54, 0x00, 0x12, 0x34, 0x56]
        };

        let dma = dma_va.as_usize() as *mut NetDmaArea;
        unsafe {
            core::ptr::write_volatile(
                &raw mut (*dma).meta.rx_avail.flags,
                VIRTQ_AVAIL_F_NO_INTERRUPT,
            );
            core::ptr::write_volatile(
                &raw mut (*dma).meta.tx_avail.flags,
                VIRTQ_AVAIL_F_NO_INTERRUPT,
            );
        }

        let meta_off = offset_of!(NetDmaArea, meta);
        let rx_notify_off = pci.setup_queue(
            0,
            QUEUE_SIZE as u16,
            dma_pa.add((meta_off + offset_of!(NetDmaMeta, rx_descs)) as u64),
            dma_pa.add((meta_off + offset_of!(NetDmaMeta, rx_avail)) as u64),
            dma_pa.add((meta_off + offset_of!(NetDmaMeta, rx_used)) as u64),
        )?;
        let tx_notify_off = pci.setup_queue(
            1,
            QUEUE_SIZE as u16,
            dma_pa.add((meta_off + offset_of!(NetDmaMeta, tx_descs)) as u64),
            dma_pa.add((meta_off + offset_of!(NetDmaMeta, tx_avail)) as u64),
            dma_pa.add((meta_off + offset_of!(NetDmaMeta, tx_used)) as u64),
        )?;
        pci.driver_ok();

        let mut dev = Self {
            pci,
            rx_notify_off,
            tx_notify_off,
            mac,
            dma,
            dma_pa,
            rx_avail_idx: 0,
            rx_used_idx: 0,
            tx_avail_idx: 0,
            tx_used_idx: 0,
            tx_free: [true; QUEUE_SIZE],
            rx_stash: [const { None }; 4],
        };

        for slot in 0..QUEUE_SIZE {
            dev.post_rx_slot(slot);
        }
        dev.pci.notify(0, dev.rx_notify_off)?;
        Ok(dev)
    }

    #[inline]
    fn rx_buf_pa(&self, slot: usize) -> u64 {
        self.dma_pa
            .add((offset_of!(NetDmaArea, rx_bufs) + slot * SLOT_BYTES) as u64)
            .as_u64()
    }

    #[inline]
    fn tx_buf_pa(&self, slot: usize) -> u64 {
        self.dma_pa
            .add((offset_of!(NetDmaArea, tx_bufs) + slot * SLOT_BYTES) as u64)
            .as_u64()
    }

    fn post_rx_slot(&mut self, slot: usize) {
        unsafe {
            let meta = &raw mut (*self.dma).meta;
            let descs = &raw mut (*meta).rx_descs as *mut VirtqDesc;
            core::ptr::write_volatile(
                descs.add(slot),
                VirtqDesc {
                    addr: self.rx_buf_pa(slot),
                    len: SLOT_BYTES as u32,
                    flags: VRING_DESC_F_WRITE,
                    next: 0,
                },
            );
            let ring_idx = (self.rx_avail_idx as usize) % QUEUE_SIZE;
            core::ptr::write_volatile(&raw mut (*meta).rx_avail.ring[ring_idx], slot as u16);
            dmb_sy();
            self.rx_avail_idx = self.rx_avail_idx.wrapping_add(1);
            core::ptr::write_volatile(&raw mut (*meta).rx_avail.idx, self.rx_avail_idx);
        }
    }

    fn reclaim_tx(&mut self) {
        // Bound iterations to QUEUE_SIZE so a corrupt hw_idx cannot spin 65k times.
        for _ in 0..QUEUE_SIZE {
            let hw_idx =
                unsafe { core::ptr::read_volatile(&raw const (*self.dma).meta.tx_used.idx) };
            if hw_idx == self.tx_used_idx {
                break;
            }
            dmb_sy();
            let ring_idx = (self.tx_used_idx as usize) % QUEUE_SIZE;
            let elem = unsafe {
                core::ptr::read_volatile(&raw const (*self.dma).meta.tx_used.ring[ring_idx])
            };
            let slot = elem.id as usize;
            if slot < QUEUE_SIZE {
                self.tx_free[slot] = true;
            }
            self.tx_used_idx = self.tx_used_idx.wrapping_add(1);
        }
    }
}

impl Driver for VirtioNet {
    fn capabilities(&self) -> Capabilities {
        let mut caps = Capabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = 1514;
        caps.checksum = ChecksumCapabilities::default();
        caps.tx_headroom = 0;
        caps
    }

    fn hardware_address(&self) -> HardwareAddress {
        HardwareAddress::Ethernet(self.mac)
    }

    fn link_state(&mut self) -> LinkState {
        LinkState::Up
    }

    fn rx_wanted(&mut self) -> RxWanted {
        let empty = self.rx_stash.iter().filter(|s| s.is_none()).count();
        let held = self.rx_stash.len() - empty;
        RxWanted {
            count: empty,
            starved: held == 0,
        }
    }

    fn rx_give(&mut self, buf: DriverBuf) {
        for slot in &mut self.rx_stash {
            if slot.is_none() {
                *slot = Some(buf);
                return;
            }
        }
    }

    fn receive(&mut self) -> Option<DriverBuf> {
        // Apply backpressure: if we have no stash buffer, leave packets in the VirtIO RX ring.
        let stash_idx = self.rx_stash.iter().position(Option::is_some)?;

        for _ in 0..QUEUE_SIZE {
            let hw_idx =
                unsafe { core::ptr::read_volatile(&raw const (*self.dma).meta.rx_used.idx) };
            if hw_idx == self.rx_used_idx {
                return None;
            }
            dmb_sy();
            let ring_idx = (self.rx_used_idx as usize) % QUEUE_SIZE;
            let elem = unsafe {
                core::ptr::read_volatile(&raw const (*self.dma).meta.rx_used.ring[ring_idx])
            };
            self.rx_used_idx = self.rx_used_idx.wrapping_add(1);

            let slot = elem.id as usize;
            let total_len = (elem.len as usize).min(SLOT_BYTES);
            let mut delivered: Option<DriverBuf> = None;

            if slot < QUEUE_SIZE && total_len > VIRTIO_NET_HDR_LEN {
                let frame_len = total_len - VIRTIO_NET_HDR_LEN;
                let fits = self.rx_stash[stash_idx]
                    .as_ref()
                    .is_some_and(|b| frame_len <= b.capacity());
                if fits {
                    let mut buf = self.rx_stash[stash_idx].take().unwrap();
                    buf.reserve(0);
                    buf.set_len(frame_len);
                    unsafe {
                        let src = &raw const (*self.dma).rx_bufs[slot][VIRTIO_NET_HDR_LEN];
                        core::ptr::copy_nonoverlapping(src, buf.as_mut_ptr(), frame_len);
                    }
                    delivered = Some(buf);
                }
            }

            if slot < QUEUE_SIZE {
                self.post_rx_slot(slot);
                let _ = self.pci.notify(0, self.rx_notify_off);
            }

            if delivered.is_some() {
                return delivered;
            }
        }
        None
    }

    fn can_transmit(&mut self) -> bool {
        self.reclaim_tx();
        self.tx_free.iter().any(|&f| f)
    }

    fn transmit(&mut self, buf: DriverBuf) -> Result<(), DriverBuf> {
        self.reclaim_tx();
        let Some(slot) = self.tx_free.iter().position(|&f| f) else {
            return Err(buf);
        };
        let frame_len = buf.len();
        if VIRTIO_NET_HDR_LEN + frame_len > SLOT_BYTES {
            return Ok(());
        }
        self.tx_free[slot] = false;

        unsafe {
            let dst = (&raw mut (*self.dma).tx_bufs[slot]) as *mut u8;
            core::ptr::write_bytes(dst, 0, VIRTIO_NET_HDR_LEN);
            core::ptr::copy_nonoverlapping(buf.as_ptr(), dst.add(VIRTIO_NET_HDR_LEN), frame_len);

            let meta = &raw mut (*self.dma).meta;
            let descs = &raw mut (*meta).tx_descs as *mut VirtqDesc;
            core::ptr::write_volatile(
                descs.add(slot),
                VirtqDesc {
                    addr: self.tx_buf_pa(slot),
                    len: (VIRTIO_NET_HDR_LEN + frame_len) as u32,
                    flags: 0,
                    next: 0,
                },
            );
            let ring_idx = (self.tx_avail_idx as usize) % QUEUE_SIZE;
            core::ptr::write_volatile(&raw mut (*meta).tx_avail.ring[ring_idx], slot as u16);
            dmb_sy();
            self.tx_avail_idx = self.tx_avail_idx.wrapping_add(1);
            core::ptr::write_volatile(&raw mut (*meta).tx_avail.idx, self.tx_avail_idx);
        }
        let _ = self.pci.notify(1, self.tx_notify_off);
        Ok(())
    }
}

/// One-shot static cell guaranteeing `StaticPool` can only ever be borrowed once.
struct TakeOnce<T> {
    taken: AtomicBool,
    val: UnsafeCell<T>,
}
unsafe impl<T: Send> Sync for TakeOnce<T> {}

impl<T> TakeOnce<T> {
    const fn new(val: T) -> Self {
        Self {
            taken: AtomicBool::new(false),
            val: UnsafeCell::new(val),
        }
    }

    fn take(&self) -> Option<&'static mut T> {
        if self.taken.swap(true, Ordering::AcqRel) {
            return None;
        }
        // Safety: `taken` guarantees unique `'static` access.
        Some(unsafe { &mut *self.val.get() })
    }
}

static POOL: TakeOnce<StaticPool<1536, 16, 8>> = TakeOnce::new(StaticPool::new());

struct ConnSlot {
    handle: TcpHandle,
    active: bool,
    req_buf: [u8; 1024],
    req_len: usize,
    replied: bool,
    deadline_ms: u64,
}

struct FmtBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> FmtBuf<N> {
    const fn new() -> Self {
        Self {
            buf: [0; N],
            len: 0,
        }
    }

    fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    fn write_bytes(&mut self, bytes: &[u8]) {
        let take = bytes.len().min(N - self.len);
        self.buf[self.len..self.len + take].copy_from_slice(&bytes[..take]);
        self.len += take;
    }
}

impl<const N: usize> core::fmt::Write for FmtBuf<N> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        for &b in s.as_bytes() {
            if self.len >= N {
                return Err(core::fmt::Error);
            }
            self.buf[self.len] = b;
            self.len += 1;
        }
        Ok(())
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

fn parse_request_line(req: &[u8]) -> Option<(&[u8], &[u8])> {
    let first_line = req.split(|&b| b == b'\r' || b == b'\n').next()?;
    let mut parts = first_line.split(|&b| b == b' ');
    let method = parts.next()?;
    let path = parts.next()?;
    let version = parts.next()?;
    if parts.next().is_some()
        || method.is_empty()
        || path.is_empty()
        || !version.starts_with(b"HTTP/1.")
    {
        return None;
    }
    Some((method, path))
}

const fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        _ => "Internal Server Error",
    }
}

/// Forward parsed HTTP request `(method, path)` to isolated EL0 `alakir-wasm-sys` over `#wasm`.
/// `netd` holds ZERO disk / `#blk` capabilities.
fn dispatch_to_wasm(
    req: &[u8],
    shm: SharedPage,
    now_ms: u64,
    shutdown_deadline_ms: &mut Option<u64>,
) -> FmtBuf<1024> {
    let mut resp = FmtBuf::<1024>::new();
    let Some((method, path)) = parse_request_line(req) else {
        let _ = write!(
            resp,
            "HTTP/1.1 400 Bad Request\r\nContent-Length: 11\r\nConnection: close\r\n\r\nbad request"
        );
        return resp;
    };

    let Some(total_len) = 4usize
        .checked_add(method.len())
        .and_then(|v| v.checked_add(path.len()))
    else {
        let _ = write!(
            resp,
            "HTTP/1.1 400 Bad Request\r\nContent-Length: 11\r\nConnection: close\r\n\r\nbad request"
        );
        return resp;
    };
    if total_len > 1024 {
        let _ = write!(
            resp,
            "HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        return resp;
    }

    let mut hdr = [0u8; 4];
    hdr[0..2].copy_from_slice(&(method.len() as u16).to_le_bytes());
    hdr[2..4].copy_from_slice(&(path.len() as u16).to_le_bytes());
    shm.write_from(0, &hdr);
    shm.write_from(4, method);
    shm.write_from(4 + method.len(), path);

    match user::ipc_call(NETD_CAP_WASM_EP, [WASM_OP_HTTP, total_len as u64, 0, 0]) {
        Ok(reply) => {
            let status = (reply[0] as u16).clamp(100, 599);
            let body_len = (reply[1] as usize).min(MAX_HTTP_BODY_LEN);
            let shutdown = reply[2] != 0;

            let mut body = [0u8; MAX_HTTP_BODY_LEN];
            if body_len > 0 {
                shm.read_into(0, &mut body[..body_len]);
            }

            let _ = write!(
                resp,
                "HTTP/1.1 {} {}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                status,
                reason_phrase(status),
                body_len
            );
            resp.write_bytes(&body[..body_len]);
            if shutdown {
                *shutdown_deadline_ms = Some(now_ms.saturating_add(150));
            }
        }
        Err(e) => {
            uprintln!("EL0[netd]: wasm-sys IPC error {e}");
            let _ = write!(
                resp,
                "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 9\r\nConnection: close\r\n\r\nipc error"
            );
        }
    }
    resp
}

fn run() -> Result<(), SysError> {
    let mmio = user::map_mmio(NETD_CAP_MMIO, MMIO_VA)?;
    // Verify EL1 rejects SYS_WRITE over UserDevice MMIO BAR pages.
    if user::write_raw(mmio.base(), 16) != Err(SysError::Fault) {
        uprintln!("EL0[netd]: FAIL SYS_WRITE on MMIO page was not rejected");
        return Err(SysError::Fault);
    }

    let shm = user::map_shared(NETD_CAP_SHM_WASM, SHM_VA)?;
    // Verify netd has ZERO Root or disk capabilities (slot 3+ is empty; spawn/new_shared denied).
    if user::spawn(ElfId::Init, 0) != Err(SysError::Perm)
        || user::ipc_call(CapSlot(3), [0; 4]) != Err(SysError::Perm)
    {
        uprintln!("EL0[netd]: FAIL unexpected privilege on netd");
        return Err(SysError::Fault);
    }

    let dma_pa = user::alloc_dma(NET_DMA_PAGES, DMA_VA)?;
    let mut driver = VirtioNet::init(mmio, DMA_VA, dma_pa)?;
    let pci_handle = driver.pci;
    let mac = driver.mac;
    uprintln!(
        "EL0[netd]: virtio-net-pci ready in ring 3 (mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x})",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5],
    );

    // Mix clock + MAC bytes into TCP ISN seed (upgraded to virtio-rng in later slices).
    let mac_mix = u64::from_le_bytes([mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], 0xA1, 0x05]);
    let seed = mac_mix ^ user::clock_ms().wrapping_mul(0x9E37_79B9_7F4A_7C15);

    // Stack-owned TCP buffers borrowed once into pre-allocated sockets (zero static aliasing UB).
    let mut rx_bufs = [[0u8; 1024]; MAX_CONNS];
    let mut tx_bufs = [[0u8; 1024]; MAX_CONNS];

    let pool = POOL.take().ok_or(SysError::Fault)?;
    let mut stack = Stack::new(pool, seed);
    let iface = stack
        .add_iface_borrowed(&mut driver)
        .map_err(|_| SysError::Io)?;
    stack
        .iface(iface)
        .set_dhcpv4(Some(Default::default()))
        .map_err(|_| SysError::Io)?;

    let listener = stack.add_tcp_listener().map_err(|_| SysError::NoMem)?;
    stack
        .tcp_listener(listener)
        .listen(HTTP_PORT)
        .map_err(|_| SysError::Io)?;

    let mut handles = [None; MAX_CONNS];
    for (slot, (rx, tx)) in handles
        .iter_mut()
        .zip(rx_bufs.iter_mut().zip(tx_bufs.iter_mut()))
    {
        *slot = Some(
            stack
                .add_tcp_socket_with_bufs(rx, tx)
                .map_err(|_| SysError::NoMem)?,
        );
    }
    let mut conns = handles.map(|h| ConnSlot {
        handle: h.unwrap(),
        active: false,
        req_buf: [0; 1024],
        req_len: 0,
        replied: false,
        deadline_ms: 0,
    });

    let mut ip_logged = false;
    let mut shutdown_deadline_ms: Option<u64> = None;

    loop {
        let now_ms = user::clock_ms();
        stack.poll(Instant::from_millis(now_ms as u32));

        if !ip_logged
            && let Some(entry) = stack.iface(iface).ip_addrs().first().copied()
            && let IpAddr::V4(v4) = entry.cidr.address()
        {
            let o = v4.octets();
            uprintln!(
                "EL0[netd]: dhcpv4 up ip={}.{}.{}.{}/{}, listening on :{}",
                o[0], o[1], o[2], o[3],
                entry.cidr.prefix_len(),
                HTTP_PORT
            );
            ip_logged = true;
        }

        // Accept queued connections into free pre-allocated sockets (stop once shutting down).
        if shutdown_deadline_ms.is_none() {
            for conn in &mut conns {
                if conn.active {
                    continue;
                }
                let Some(token) = stack.tcp_listener(listener).accept() else {
                    break;
                };
                let mut sock = stack.tcp_socket(conn.handle);
                if sock.accept(token).is_ok() {
                    sock.set_timeout(Some(Duration::from_secs(2)));
                    conn.active = true;
                    conn.req_len = 0;
                    conn.replied = false;
                    conn.deadline_ms = now_ms.saturating_add(CONN_IDLE_TIMEOUT_MS);
                }
            }
        }

        for conn in &mut conns {
            if !conn.active {
                continue;
            }
            let mut sock = stack.tcp_socket(conn.handle);

            if !conn.replied
                && sock.can_recv()
                && conn.req_len < conn.req_buf.len()
                && let Ok(n) = sock.recv_slice(&mut conn.req_buf[conn.req_len..])
            {
                conn.req_len += n;
            }

            if !conn.replied {
                if find_header_end(&conn.req_buf[..conn.req_len]).is_some() {
                    let resp = dispatch_to_wasm(
                        &conn.req_buf[..conn.req_len],
                        shm,
                        now_ms,
                        &mut shutdown_deadline_ms,
                    );
                    let _ = sock.send_slice(resp.as_bytes());
                    sock.close();
                    conn.replied = true;
                } else if conn.req_len == conn.req_buf.len() {
                    let _ = sock.send_slice(
                        b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                    sock.close();
                    conn.replied = true;
                } else if sock.state() == TcpState::CloseWait || now_ms >= conn.deadline_ms {
                    sock.abort();
                }
            } else if now_ms >= conn.deadline_ms {
                sock.abort();
            }

            if sock.state() == TcpState::TimeWait {
                sock.abort();
            }
            // Wait until `!sock.is_open()` (all pending RST/FIN frames flushed by poll())
            // before reusing this socket slot for `accept()`.
            if !sock.is_open() {
                conn.active = false;
            }
        }

        stack.poll(Instant::from_millis(user::clock_ms() as u32));

        let shutdown_ready = shutdown_deadline_ms.is_some_and(|deadline| {
            conns.iter().all(|c| !c.active) || user::clock_ms() >= deadline
        });
        if shutdown_ready {
            drop(stack);
            // Quiesce VirtIO-Net DMA cleanly before exiting.
            pci_handle.reset();
            uprintln!("EL0[netd]: shutdown complete");
            return Ok(());
        }

        user::yield_now();
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(_arg0: u64) -> ! {
    match run() {
        Ok(()) => user::exit(0),
        Err(e) => {
            uprintln!("EL0[netd]: FAIL {e}");
            user::exit(1);
        }
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    uprintln!("EL0[netd]: panic");
    user::exit(101);
}
