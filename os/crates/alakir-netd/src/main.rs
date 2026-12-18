#![no_std]
#![no_main]

use core::cell::UnsafeCell;
use core::fmt::Write as _;
use core::mem::offset_of;
use core::panic::PanicInfo;

use alakir_syscall::{
    BlkReq, MappedMmio, NETD_CAP_BLK_EP, NETD_CAP_MMIO, NETD_CAP_SHM, PhysAddr, SysError, VirtAddr,
    uprintln,
    user::{self, SharedPage},
};
use alakir_virtio::{
    VRING_DESC_F_WRITE, VirtioPci, VirtqAvail, VirtqDesc, VirtqUsed, dmb_sy,
};
use xarxa::tcp::{State as TcpState, TcpHandle};
use xarxa::time::Instant;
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
const HTTP_MAGIC: &[u8; 8] = b"ALKRNET1";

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
        let pci = VirtioPci::new(mmio);
        let accepted = pci.reset_and_negotiate(VIRTIO_NET_F_MAC)?;
        let mac = if accepted & VIRTIO_NET_F_MAC != 0 {
            [
                pci.device_cfg_u8(0),
                pci.device_cfg_u8(1),
                pci.device_cfg_u8(2),
                pci.device_cfg_u8(3),
                pci.device_cfg_u8(4),
                pci.device_cfg_u8(5),
            ]
        } else {
            [0x52, 0x54, 0x00, 0x12, 0x34, 0x56]
        };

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
            dma: dma_va.as_usize() as *mut NetDmaArea,
            dma_pa,
            rx_avail_idx: 0,
            rx_used_idx: 0,
            tx_avail_idx: 0,
            tx_used_idx: 0,
            tx_free: [true; QUEUE_SIZE],
            rx_stash: [const { None }; 4],
        };

        // Pre-populate all 16 RX slots so incoming DHCP/ARP/TCP frames land immediately.
        for slot in 0..QUEUE_SIZE {
            dev.post_rx_slot(slot);
        }
        dev.pci.notify(0, dev.rx_notify_off);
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
        loop {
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
        let hw_idx = unsafe { core::ptr::read_volatile(&raw const (*self.dma).meta.rx_used.idx) };
        if hw_idx == self.rx_used_idx {
            return None;
        }
        dmb_sy();
        let ring_idx = (self.rx_used_idx as usize) % QUEUE_SIZE;
        let elem = unsafe {
            core::ptr::read_volatile(&raw const (*self.dma).meta.rx_used.ring[ring_idx])
        };
        self.rx_used_idx = self.rx_used_idx.wrapping_add(1);
        let _ = self.pci.ack_isr();

        let slot = elem.id as usize;
        let total_len = (elem.len as usize).min(SLOT_BYTES);
        let mut out: Option<DriverBuf> = None;

        if slot < QUEUE_SIZE && total_len > VIRTIO_NET_HDR_LEN {
            let frame_len = total_len - VIRTIO_NET_HDR_LEN;
            if let Some(mut buf) = self.rx_stash.iter_mut().find_map(Option::take)
                && frame_len <= buf.capacity()
            {
                buf.reserve(0);
                buf.set_len(frame_len);
                unsafe {
                    let src = &raw const (*self.dma).rx_bufs[slot][VIRTIO_NET_HDR_LEN];
                    core::ptr::copy_nonoverlapping(src, buf.as_mut_ptr(), frame_len);
                }
                out = Some(buf);
            }
        }

        if slot < QUEUE_SIZE {
            self.post_rx_slot(slot);
            self.pci.notify(0, self.rx_notify_off);
        }
        out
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
            // Zero 12-byte VirtioNetHdr (no offload flags, modern VIRTIO_F_VERSION_1).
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
        self.pci.notify(1, self.tx_notify_off);
        Ok(())
    }
}

struct SyncCell<T>(UnsafeCell<T>);
unsafe impl<T> Sync for SyncCell<T> {}

const MAX_CONNS: usize = 4;

static POOL: SyncCell<StaticPool<1536, 16, 8>> = SyncCell(UnsafeCell::new(StaticPool::new()));
static TCP_RX_BUFS: SyncCell<[[u8; 1024]; MAX_CONNS]> = SyncCell(UnsafeCell::new([[0; 1024]; MAX_CONNS]));
static TCP_TX_BUFS: SyncCell<[[u8; 1024]; MAX_CONNS]> = SyncCell(UnsafeCell::new([[0; 1024]; MAX_CONNS]));

struct ConnSlot {
    handle: Option<TcpHandle>,
    req_buf: [u8; 1024],
    req_len: usize,
    replied: bool,
}

impl ConnSlot {
    const fn empty() -> Self {
        Self {
            handle: None,
            req_buf: [0; 1024],
            req_len: 0,
            replied: false,
        }
    }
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

fn increment_persisted_counter(shm: SharedPage) -> Result<u64, SysError> {
    user::blk_call(NETD_CAP_BLK_EP, BlkReq::Read { lba: 0 })?;
    let mut hdr = [0u8; 16];
    shm.read_into(0, &mut hdr);
    let prev = if &hdr[0..8] == HTTP_MAGIC {
        u64::from_le_bytes(hdr[8..16].try_into().unwrap())
    } else {
        0
    };
    let next = prev + 1;

    shm.zero();
    shm.write_from(0, HTTP_MAGIC);
    shm.write_from(8, &next.to_le_bytes());

    user::blk_call(NETD_CAP_BLK_EP, BlkReq::Write { lba: 0 })?;
    user::blk_call(NETD_CAP_BLK_EP, BlkReq::Flush)?;
    Ok(next)
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

fn run() -> Result<(), SysError> {
    let mmio = user::map_mmio(NETD_CAP_MMIO, MMIO_VA)?;
    let shm = SharedPage::from_va(user::map_shared(NETD_CAP_SHM, SHM_VA)?);
    let dma_pa = user::alloc_dma(NET_DMA_PAGES, DMA_VA)?;

    let mut driver = VirtioNet::init(mmio, DMA_VA, dma_pa)?;
    uprintln!(
        "EL0[netd]: virtio-net-pci ready in ring 3 (mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x})",
        driver.mac[0],
        driver.mac[1],
        driver.mac[2],
        driver.mac[3],
        driver.mac[4],
        driver.mac[5],
    );

    let pool = unsafe { &mut *POOL.0.get() };
    let mut stack = Stack::new(pool, 0xA1A4_1050 ^ user::clock_ms());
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

    let mut conns = [const { ConnSlot::empty() }; MAX_CONNS];
    let mut ip_logged = false;
    let mut shutdown_deadline_ms: Option<u64> = None;

    loop {
        let now_ms = user::clock_ms();
        let now = Instant::from_millis(now_ms as u32);
        stack.poll(now);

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

        // Accept queued connections into free slots.
        while let Some(slot_idx) = conns.iter().position(|c| c.handle.is_none()) {
            let Some(token) = stack.tcp_listener(listener).accept() else {
                break;
            };
            let rx_buf = unsafe { &mut (*TCP_RX_BUFS.0.get())[slot_idx] };
            let tx_buf = unsafe { &mut (*TCP_TX_BUFS.0.get())[slot_idx] };
            let handle = stack
                .add_tcp_socket_with_bufs(rx_buf, tx_buf)
                .map_err(|_| SysError::NoMem)?;
            if stack.tcp_socket(handle).accept(token).is_ok() {
                conns[slot_idx].handle = Some(handle);
                conns[slot_idx].req_len = 0;
                conns[slot_idx].replied = false;
            } else {
                stack.remove_tcp_socket(handle);
            }
        }

        for conn in &mut conns {
            let Some(handle) = conn.handle else {
                continue;
            };
            let mut reclaim = false;
            {
                let mut sock = stack.tcp_socket(handle);
                if !conn.replied
                    && sock.can_recv()
                    && conn.req_len < conn.req_buf.len()
                    && let Ok(n) = sock.recv_slice(&mut conn.req_buf[conn.req_len..])
                {
                    conn.req_len += n;
                }

                if !conn.replied && find_header_end(&conn.req_buf[..conn.req_len]).is_some() {
                    let is_shutdown = conn.req_buf[..conn.req_len].starts_with(b"POST /shutdown ");
                    let mut resp = FmtBuf::<256>::new();
                    if is_shutdown {
                        let _ = write!(
                            resp,
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbye\n"
                        );
                        shutdown_deadline_ms = Some(now_ms + 150);
                    } else {
                        match increment_persisted_counter(shm) {
                            Ok(count) => {
                                let mut body = FmtBuf::<64>::new();
                                let _ = writeln!(body, "alakir-os counter={count}");
                                let _ = write!(
                                    resp,
                                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    body.as_bytes().len()
                                );
                                let _ = resp.write_str(
                                    core::str::from_utf8(body.as_bytes()).unwrap_or(""),
                                );
                            }
                            Err(e) => {
                                uprintln!("EL0[netd]: blkd error {e}");
                                let _ = write!(
                                    resp,
                                    "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 5\r\nConnection: close\r\n\r\nerror"
                                );
                            }
                        }
                    }
                    let _ = sock.send_slice(resp.as_bytes());
                    sock.close();
                    conn.replied = true;
                }

                let st = sock.state();
                if st == TcpState::Closed || st == TcpState::TimeWait {
                    reclaim = true;
                }
            }
            if reclaim {
                stack.remove_tcp_socket(handle);
                conn.handle = None;
            }
        }

        if shutdown_deadline_ms.is_some() && conns.iter().all(|c| c.handle.is_none()) {
            uprintln!("EL0[netd]: shutdown complete");
            return Ok(());
        }

        stack.poll(Instant::from_millis(user::clock_ms() as u32));

        if let Some(deadline) = shutdown_deadline_ms
            && user::clock_ms() >= deadline
        {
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
