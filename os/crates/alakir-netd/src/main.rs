#![no_std]
#![no_main]

use core::cell::UnsafeCell;
use core::mem::offset_of;
use core::net::Ipv4Addr;
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use alakir_os_abi::{
    DNS_MAX_PACKET_LEN, DnsDecode, FmtBuf, MAX_HTTP_BODY_LEN, MAX_HTTP_HEADER_BYTES,
    MAX_HTTP_REQ_BODY_LEN, MAX_HTTP_REQ_BODY_LEN_V2, MAX_HTTP_RESP_BODY_LEN_V2,
    MAX_NET_IPC_CHUNKED_LEN, MAX_PG_BRANCH_LEN, decode_cqe_http_v2, decode_dns_a_response_status,
    encode_dns_a_query, encode_http_headers_from_raw, encode_http_wire, encode_http_wire_v2,
    encode_pg_wire, find_http_header_end, is_valid_app_name, is_valid_hostname,
    is_valid_http_reply, parse_cluster_peer_addrs, parse_dhcp_option_121_default_gw,
    parse_http_request_head_with_max_body, write_http_response_head, write_http_response_head_v2,
};
use alakir_ring::{
    NET_RING_CAP, NET_SLAB_BYTES, NetSqProducer, NetTlsChannel, NetWasmChannel, Producer,
    RING_FLAG_CHUNK_CONT, RING_FLAG_CHUNK_END, RING_FLAG_CHUNK_START, RING_FLAG_HTTP_V2, RingErr,
    TLS_CHUNK_BYTES, TLS_NET_CLOSE, TLS_NET_CLOSED, TLS_NET_DNS_QUERY, TLS_NET_DNS_RESULT,
    TLS_NET_DNS_SET_SERVER, TLS_NET_OPEN_CLIENT_EGRESS, TLS_NET_OPEN_CLIENT_PEER,
    TLS_NET_OPEN_SERVER_ADMIN, TLS_NET_OPEN_SERVER_PEER, TLS_NET_OPEN_SERVER_PUBLIC_HTTP,
    TLS_NET_OPEN_SERVER_PUBLIC_HTTPS, TLS_NET_RX_DATA, TLS_NET_RX_EOF, TLS_NET_TX_ACK,
    TLS_NET_TX_DATA, TLS_RING_CAP, TlsNetRec,
};
use alakir_syscall::{
    ANON_PROT_RW, MappedMmio, NETD_CAP_EP, NETD_CAP_INGRESS_EP, NETD_CAP_MMIO,
    NETD_CAP_SHM_INGRESS, NETD_CAP_SHM_TLS, NETD_CAP_SHM_WASM, NETD_CAP_SHM_WORKER0,
    NETD_CAP_SHM_WORKER1, NETD_CAP_TLS_EP, NETD_CAP_WASM_EP, NETD_CAP_WORKER0_EP,
    NETD_CAP_WORKER1_EP, NOTIFY_BADGE, PhysAddr, SysError, VirtAddr, WORKER_COUNT,
    unpack_boot_cluster_cfg, uprintln, user,
};
use alakir_virtio::{
    VIRTQ_AVAIL_F_NO_INTERRUPT, VRING_DESC_F_WRITE, VirtioPci, VirtqAvail, VirtqDesc, VirtqUsed,
    dmb_sy,
};
use xarxa::iface::dhcpv4::DhcpConfig;
use xarxa::tcp::{State as TcpState, TcpHandle};
use xarxa::time::{Duration, Instant};
use xarxa::wire::IpAddr;
use xarxa::{Stack, StaticPool};
use xarxa_driver::{
    Capabilities, ChecksumCapabilities, Driver, DriverBuf, HardwareAddress, LinkState, Medium,
    RxWanted,
};

// Keep MMIO/DMA well above the ELF + `.bss` window (`0x0040_0000..0x0100_0000`) and below the stack (`0x0200_0000`).
const MMIO_VA: VirtAddr = VirtAddr(0x0100_0000);
// 1 MiB spacing above stack (`0x0202_0000`) fits 556 KiB `NetWasmChannel` (w/ 32 KiB slab pools).
const SHM_VA: VirtAddr = VirtAddr(0x0300_0000);
const SHM_TLS_VA: VirtAddr = VirtAddr(0x0310_0000);
const SHM_WORKER0_VA: VirtAddr = VirtAddr(0x0320_0000);
const SHM_WORKER1_VA: VirtAddr = VirtAddr(0x0330_0000);
const SHM_INGRESS_VA: VirtAddr = VirtAddr(0x0340_0000);
const DMA_VA: VirtAddr = VirtAddr(0x0110_0000);

const QUEUE_SIZE: usize = 16;
const SLOT_BYTES: usize = 2048;
const VIRTIO_NET_HDR_LEN: usize = 12;
const VIRTIO_NET_F_MAC: u32 = 1 << 5;

const TAG: &str = "EL0[netd]";
const HTTP_PORT: u16 = 8080;
const PUBLIC_HTTP_PORT: u16 = 80;
const PUBLIC_HTTPS_PORT: u16 = 443;
const ADMIN_TLS_PORT: u16 = 8443;
const PEER_PORT: u16 = 9000;
const PG_PORT: u16 = 5432;
const MAX_CONNS: usize = 8;
const MAX_PG_CONNS: usize = 4;
const MAX_ADMIN_TLS_CONNS: usize = 2;
const MAX_PEER_IN_CONNS: usize = 4;
const MAX_PEER_OUT_CONNS: usize = 3;
const MAX_EGRESS_TLS_CONNS: usize = 6;
const MAX_PUBLIC_HTTPS_CONNS: usize = 6;
const MAX_PUBLIC_HTTP_CONNS: usize = 4;
const MAX_TLS_SOCKS: usize = MAX_ADMIN_TLS_CONNS
    + MAX_PEER_IN_CONNS
    + MAX_PEER_OUT_CONNS
    + MAX_EGRESS_TLS_CONNS
    + MAX_PUBLIC_HTTPS_CONNS;
const MAX_NETD_TLS_CONN_ID: u64 = (1u64 << 61) - 1;
const PG_REQ_ID_BIT: u64 = 1u64 << 62;
const PG_SSL_REQUEST_CODE: u32 = 8087_7103;
const PG_PROTO_V3: u32 = 0x0003_0000;
const PG_BUF_LEN: usize = 9 * 1024; // Fits 8 KiB SQL query + PG v3 framing header
const PG_STARTUP_TIMEOUT_MS: u64 = 4_000;
const PG_MSG_TIMEOUT_MS: u64 = 4_000;
const PG_IDLE_TIMEOUT_MS: u64 = 30_000;
const PG_QUERY_TIMEOUT_MS: u64 = 6_000;
const _: () = assert!((MAX_CONNS as u64) < (PG_REQ_ID_BIT >> 32));
const PEER_TICK_NOTIFY_MS: u64 = 50;
const PEER_RECONNECT_MS: u64 = 200;
const PEER_IDLE_TIMEOUT_MS: u64 = 10_000;
const TX_STASH_MAX_STALL_MS: u64 = 1_500;
const TLS_TX_STASH_CAP: usize = 2048;
const CONN_IDLE_TIMEOUT_MS: u64 = 4_000;
const CONN_HARD_TIMEOUT_MS: u64 = 15_000;
const ADMIN_TLS_TIMEOUT_MS: u64 = 75_000;
const PUBLIC_HTTPS_IDLE_TIMEOUT_MS: u64 = 8_000;
const PUBLIC_HTTPS_HARD_TIMEOUT_MS: u64 = 25_000;
const PUBLIC_HTTP_TIMEOUT_MS: u64 = 5_000;
const MAX_DNS_QUERIES: usize = 4;
const DNS_RETRY_MS: u64 = 800;
const DNS_TIMEOUT_MS: u64 = 2_500;
const DNS_FALLBACK_SERVER: ([u8; 4], u16) = ([1, 1, 1, 1], 53);

fn is_valid_dhcp_dns_ip(ip: [u8; 4], self_ip: Option<[u8; 4]>) -> bool {
    if self_ip == Some(ip) {
        return false;
    }
    let [a, b, _, _] = ip;
    if a == 0 || a == 127 || a >= 224 {
        return false;
    }
    // Block link-local except AWS VPC DNS `169.254.169.253`.
    if a == 169 && b == 254 && ip != [169, 254, 169, 253] {
        return false;
    }
    true
}
const EGRESS_TLS_TIMEOUT_MS: u64 = 6_000;
const EGRESS_TLS_HARD_TIMEOUT_MS: u64 = 30_000;
const CONN_CLOSE_GRACE_MS: u64 = 1_000;
const HTTP_REQ_BUF_LEN: usize = MAX_HTTP_HEADER_BYTES + MAX_HTTP_REQ_BODY_LEN;
const HTTP_RESP_BUF_LEN: usize = MAX_HTTP_BODY_LEN + 256;
const HTTP_RESP_HEAD_CAP: usize = MAX_HTTP_HEADER_BYTES + 512;
const LARGE_HTTP_SLOTS: usize = 4;
const LARGE_HTTP_BUF_LEN: usize = MAX_NET_IPC_CHUNKED_LEN;
const MAX_IPC_CHUNKS: u16 = 16;
const _: () = assert!(128 + MAX_HTTP_BODY_LEN <= HTTP_RESP_BUF_LEN);
const _: () = assert!(HTTP_RESP_HEAD_CAP + MAX_HTTP_REQ_BODY_LEN_V2 <= LARGE_HTTP_BUF_LEN);
const _: () = assert!(HTTP_RESP_HEAD_CAP + MAX_HTTP_RESP_BODY_LEN_V2 <= LARGE_HTTP_BUF_LEN);
const _: () = assert!(WORKER_COUNT == 2);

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
    last_arp_reply_ms: u64,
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
            last_arp_reply_ms: 0,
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

    /// Transmit a raw Ethernet frame directly on VirtIO TX (used by the `/32` on-link gateway ARP shim).
    fn transmit_raw_frame(&mut self, frame: &[u8]) -> bool {
        self.reclaim_tx();
        let Some(slot) = self.tx_free.iter().position(|&f| f) else {
            return false;
        };
        let frame_len = frame.len();
        if VIRTIO_NET_HDR_LEN + frame_len > SLOT_BYTES {
            return false;
        }
        self.tx_free[slot] = false;
        unsafe {
            let dst = (&raw mut (*self.dma).tx_bufs[slot]) as *mut u8;
            core::ptr::write_bytes(dst, 0, VIRTIO_NET_HDR_LEN);
            core::ptr::copy_nonoverlapping(frame.as_ptr(), dst.add(VIRTIO_NET_HDR_LEN), frame_len);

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
        NET_IO_EVENTS.fetch_add(1, Ordering::Relaxed);
        true
    }

    fn inspect_onlink_gw_arp(&mut self, frame: &[u8]) {
        let gw_be = ONLINK_GW.gw_ip_be.load(Ordering::Acquire);
        let self_be = ONLINK_GW.self_ip_be.load(Ordering::Relaxed);
        if gw_be == 0 || self_be == 0 || frame.len() < 42 {
            return;
        }
        if frame[12] != 0x08
            || frame[13] != 0x06
            || frame[14..20] != [0x00, 0x01, 0x08, 0x00, 6, 4]
        {
            return;
        }
        let eth_dst = &frame[0..6];
        let eth_src = &frame[6..12];
        let op = u16::from_be_bytes([frame[20], frame[21]]);
        let sha = [frame[22], frame[23], frame[24], frame[25], frame[26], frame[27]];
        let spa_be = u32::from_be_bytes([frame[28], frame[29], frame[30], frame[31]]);
        let tha = &frame[32..38];
        let tpa_be = u32::from_be_bytes([frame[38], frame[39], frame[40], frame[41]]);
        // Strict L2/ARP anti-spoofing validation:
        // - sender IP must match configured on-link gateway, target IP must match our leased IP
        // - sender MAC must be valid unicast, match Ethernet src MAC, and not equal our own MAC
        if spa_be != gw_be
            || tpa_be != self_be
            || (sha[0] & 1) != 0
            || sha == [0; 6]
            || sha == self.mac
            || eth_src != sha
        {
            return;
        }
        let now_ms = user::clock_ms();
        match op {
            1 => {
                // ARP Request from on-link gateway asking for our `/32` IP: must target us or broadcast.
                if eth_dst != self.mac && eth_dst != [0xFF; 6] {
                    return;
                }
                ONLINK_GW.set_mac(sha, now_ms);
                // Rate-limit ARP replies (<= 1 per 100 ms) so an ARP burst can never starve the 16-slot TX ring.
                if now_ms.saturating_sub(self.last_arp_reply_ms) >= ARP_REPLY_MIN_INTERVAL_MS {
                    let reply = build_eth_arp_frame(
                        sha,
                        self.mac,
                        2,
                        self.mac,
                        self_be.to_be_bytes(),
                        sha,
                        gw_be.to_be_bytes(),
                    );
                    if self.transmit_raw_frame(&reply) {
                        self.last_arp_reply_ms = now_ms;
                    }
                }
            }
            2 => {
                // ARP Reply from on-link gateway: require strict unicast targeting our own MAC.
                if eth_dst != self.mac || tha != self.mac {
                    return;
                }
                ONLINK_GW.set_mac(sha, now_ms);
            }
            _ => {}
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
        // Send pending on-link `/32` gateway ARP probe if requested.
        if ONLINK_GW.want_arp_probe.load(Ordering::Acquire) {
            let gw_be = ONLINK_GW.gw_ip_be.load(Ordering::Acquire);
            let self_be = ONLINK_GW.self_ip_be.load(Ordering::Relaxed);
            if gw_be != 0 && self_be != 0 {
                let req = build_eth_arp_frame(
                    [0xFF; 6],
                    self.mac,
                    1,
                    self.mac,
                    self_be.to_be_bytes(),
                    [0; 6],
                    gw_be.to_be_bytes(),
                );
                if self.transmit_raw_frame(&req) {
                    ONLINK_GW.want_arp_probe.store(false, Ordering::Release);
                }
            } else {
                ONLINK_GW.want_arp_probe.store(false, Ordering::Release);
            }
        }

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
                    if delivered.is_none() {
                        delivered = Some(buf);
                    }
                }
            }

            if slot < QUEUE_SIZE {
                self.post_rx_slot(slot);
                let _ = self.pci.notify(0, self.rx_notify_off);
            }

            if let Some(ref b) = delivered {
                NET_IO_EVENTS.fetch_add(1, Ordering::Relaxed);
                self.inspect_onlink_gw_arp(b);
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
        NET_IO_EVENTS.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

/// Monotonic count of VirtIO-Net RX/TX frames processed by `netd` (drives adaptive NAPI idle sleep).
static NET_IO_EVENTS: AtomicU64 = AtomicU64::new(0);
/// Stay in zero-latency `yield_now()` spin mode for 10 ms while client sockets/DNS are active
/// (zero latency hit on bursts, TLS handshakes, and benchmarks), and 2 ms for idle peer-only
/// Raft heartbeats (keeps idle 3-node cluster CPU < 1% across all cores).
const CLIENT_SPIN_WINDOW_MS: u64 = 10;
const PEER_IDLE_SPIN_WINDOW_MS: u64 = 2;
/// Idle hardware-timer poll interval when no client sockets/DNS queries/stashes are open (<= 5 ms
/// cold-SYN latency, near-zero idle CPU across all cores via EL1 `wfi`).
const IDLE_SLEEP_MS: u64 = 5;
/// Shorter idle poll interval while non-peer client sockets, DNS queries, or stalled TX stashes are open.
const ACTIVE_CLIENT_SLEEP_MS: u64 = 2;

/// Lock-free state for cloud `/32` on-link gateway ARP resolution (e.g. Hetzner Cloud
/// `ip/32` via `172.31.1.1` delivered via DHCP Option 121). `xarxa`'s built-in ARP handler
/// drops ARP frames whose sender IP is outside the interface's `/32` CIDR, so `VirtioNet`
/// answers ARP Requests from `gw_ip` for `self_ip` and feeds learned `gw_mac` into `xarxa`'s
/// `NeighborCache`. Inactive (`gw_ip_be == 0`) on standard `/24` LANs.
const ARP_REPLY_MIN_INTERVAL_MS: u64 = 100;
const ONLINK_GW_REPROBE_MS: u64 = 30_000;
const ONLINK_GW_STALE_EVICT_MS: u64 = 90_000;

struct OnlinkGwState {
    self_ip_be: AtomicU32,
    gw_ip_be: AtomicU32,
    /// Non-zero when learned: `(1 << 48) | (m0<<40) | (m1<<32) | (m2<<24) | (m3<<16) | (m4<<8) | m5`.
    gw_mac_packed: AtomicU64,
    last_seen_ms: AtomicU64,
    want_arp_probe: AtomicBool,
}

impl OnlinkGwState {
    const fn new() -> Self {
        Self {
            self_ip_be: AtomicU32::new(0),
            gw_ip_be: AtomicU32::new(0),
            gw_mac_packed: AtomicU64::new(0),
            last_seen_ms: AtomicU64::new(0),
            want_arp_probe: AtomicBool::new(false),
        }
    }

    fn configure(&self, self_ip: [u8; 4], gw_ip: [u8; 4]) {
        let s = u32::from_be_bytes(self_ip);
        let g = u32::from_be_bytes(gw_ip);
        if self.self_ip_be.load(Ordering::Relaxed) != s || self.gw_ip_be.load(Ordering::Relaxed) != g
        {
            self.gw_mac_packed.store(0, Ordering::Release);
            self.last_seen_ms.store(0, Ordering::Release);
            self.self_ip_be.store(s, Ordering::Relaxed);
            self.gw_ip_be.store(g, Ordering::Release);
            self.want_arp_probe.store(true, Ordering::Release);
        }
    }

    fn clear(&self) {
        self.gw_ip_be.store(0, Ordering::Release);
        self.self_ip_be.store(0, Ordering::Relaxed);
        self.gw_mac_packed.store(0, Ordering::Release);
        self.last_seen_ms.store(0, Ordering::Release);
        self.want_arp_probe.store(false, Ordering::Release);
    }

    fn clear_mac(&self) {
        self.gw_mac_packed.store(0, Ordering::Release);
        self.want_arp_probe.store(true, Ordering::Release);
    }

    fn set_mac(&self, mac: [u8; 6], now_ms: u64) {
        let packed = (1u64 << 48)
            | ((mac[0] as u64) << 40)
            | ((mac[1] as u64) << 32)
            | ((mac[2] as u64) << 24)
            | ((mac[3] as u64) << 16)
            | ((mac[4] as u64) << 8)
            | (mac[5] as u64);
        self.last_seen_ms.store(now_ms, Ordering::Release);
        self.gw_mac_packed.store(packed, Ordering::Release);
    }

    fn last_seen_ms(&self) -> u64 {
        self.last_seen_ms.load(Ordering::Acquire)
    }

    fn mac(&self) -> Option<[u8; 6]> {
        let p = self.gw_mac_packed.load(Ordering::Acquire);
        if (p & (1u64 << 48)) == 0 {
            return None;
        }
        Some([
            (p >> 40) as u8,
            (p >> 32) as u8,
            (p >> 24) as u8,
            (p >> 16) as u8,
            (p >> 8) as u8,
            p as u8,
        ])
    }
}

static ONLINK_GW: OnlinkGwState = OnlinkGwState::new();

/// DHCPv4 Parameter Request List including Option 121 (RFC 3442 Classless Static Routes)
/// required by Hetzner Cloud `/32` DHCP leases.
const DHCP_PARAM_REQ_LIST: &[u8] = &[1, 3, 6, 121];
const DHCP_OPT_CLASSLESS_STATIC_ROUTES: u8 = 121;

fn build_eth_arp_frame(
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    op: u16,
    sha: [u8; 6],
    spa: [u8; 4],
    tha: [u8; 6],
    tpa: [u8; 4],
) -> [u8; 42] {
    let mut f = [0u8; 42];
    f[0..6].copy_from_slice(&dst_mac);
    f[6..12].copy_from_slice(&src_mac);
    f[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
    f[14..16].copy_from_slice(&1u16.to_be_bytes()); // HTYPE = Ethernet
    f[16..18].copy_from_slice(&0x0800u16.to_be_bytes()); // PTYPE = IPv4
    f[18] = 6;
    f[19] = 4;
    f[20..22].copy_from_slice(&op.to_be_bytes());
    f[22..28].copy_from_slice(&sha);
    f[28..32].copy_from_slice(&spa);
    f[32..38].copy_from_slice(&tha);
    f[38..42].copy_from_slice(&tpa);
    f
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

struct NetBufs {
    http_rx: [[u8; 4096]; MAX_CONNS],
    http_tx: [[u8; HTTP_RESP_BUF_LEN]; MAX_CONNS],
    pg_rx: [[u8; 4096]; MAX_PG_CONNS],
    pg_tx: [[u8; HTTP_RESP_BUF_LEN]; MAX_PG_CONNS],
    tls_rx: [[u8; 4096]; MAX_TLS_SOCKS],
    tls_tx: [[u8; 28672]; MAX_TLS_SOCKS],
    pub80_rx: [[u8; 4096]; MAX_PUBLIC_HTTP_CONNS],
    pub80_tx: [[u8; 4096]; MAX_PUBLIC_HTTP_CONNS],
}

/// Pre-allocated heapless `.bss` staging buffers for HTTP/PG requests, responses, large 256 KiB
/// HTTP v2 payloads, and 32 KiB IPC slabs (zero `alloc`, zero `SYS_MAP_ANON`, zero large arrays
/// on the 128 KiB EL0 stack).
struct NetScratch {
    conn_req_bufs: [[u8; HTTP_REQ_BUF_LEN]; MAX_CONNS],
    large_http_bufs: [[u8; LARGE_HTTP_BUF_LEN]; LARGE_HTTP_SLOTS],
    pg_rx_bufs: [[u8; PG_BUF_LEN]; MAX_PG_CONNS],
    ipc_buf: [u8; NET_SLAB_BYTES],
    hdr_wire_buf: [u8; MAX_HTTP_HEADER_BYTES],
    resp_head_buf: [u8; HTTP_RESP_HEAD_CAP],
    resp_buf: FmtBuf<HTTP_RESP_BUF_LEN>,
}

static POOL: TakeOnce<StaticPool<1536, 32, 16>> = TakeOnce::new(StaticPool::new());
static NET_BUFS: TakeOnce<NetBufs> = TakeOnce::new(NetBufs {
    http_rx: [[0; 4096]; MAX_CONNS],
    http_tx: [[0; HTTP_RESP_BUF_LEN]; MAX_CONNS],
    pg_rx: [[0; 4096]; MAX_PG_CONNS],
    pg_tx: [[0; HTTP_RESP_BUF_LEN]; MAX_PG_CONNS],
    tls_rx: [[0; 4096]; MAX_TLS_SOCKS],
    tls_tx: [[0; 28672]; MAX_TLS_SOCKS],
    pub80_rx: [[0; 4096]; MAX_PUBLIC_HTTP_CONNS],
    pub80_tx: [[0; 4096]; MAX_PUBLIC_HTTP_CONNS],
});
static NET_SCRATCH: TakeOnce<NetScratch> = TakeOnce::new(NetScratch {
    conn_req_bufs: [[0; HTTP_REQ_BUF_LEN]; MAX_CONNS],
    large_http_bufs: [[0; LARGE_HTTP_BUF_LEN]; LARGE_HTTP_SLOTS],
    pg_rx_bufs: [[0; PG_BUF_LEN]; MAX_PG_CONNS],
    ipc_buf: [0; NET_SLAB_BYTES],
    hdr_wire_buf: [0; MAX_HTTP_HEADER_BYTES],
    resp_head_buf: [0; HTTP_RESP_HEAD_CAP],
    resp_buf: FmtBuf::new(),
});

// Keep static `.bss` well below the ELF window (`MMIO_VA = 0x0100_0000`, 12 MiB available).
const _: () = assert!(
    core::mem::size_of::<NetBufs>() + core::mem::size_of::<NetScratch>() < 3 * 1024 * 1024
);

struct PgConnSlot {
    handle: TcpHandle,
    active: bool,
    started: bool,
    closing: bool,
    in_ext_error: bool,
    generation: u32,
    branch: [u8; MAX_PG_BRANCH_LEN],
    branch_len: usize,
    rx_buf: &'static mut [u8; PG_BUF_LEN],
    rx_len: usize,
    in_flight_req_id: Option<u64>,
    deadline_ms: u64,
}

fn pg_startup_ok_bytes() -> FmtBuf<256> {
    let mut out = FmtBuf::<256>::new();
    // AuthenticationOk ('R', len=8, 0)
    let _ = out.push_bytes(&[b'R', 0, 0, 0, 8, 0, 0, 0, 0]);
    const PARAMS: &[&[u8]] = &[
        b"server_version\x0016.0-alakir-mini-neon\0",
        b"client_encoding\0UTF8\0",
        b"server_encoding\0UTF8\0",
        b"standard_conforming_strings\0on\0",
        b"DateStyle\0ISO, MDY\0",
        b"TimeZone\0UTC\0",
        b"integer_datetimes\0on\0",
    ];
    for p in PARAMS {
        let _ = out.push_bytes(b"S");
        let _ = out.push_bytes(&((p.len() + 4) as u32).to_be_bytes());
        let _ = out.push_bytes(p);
    }
    // ReadyForQuery ('Z', len=5, 'I')
    let _ = out.push_bytes(&[b'Z', 0, 0, 0, 5, b'I']);
    out
}

fn pg_error_bytes(
    severity: &[u8; 5],
    sqlstate: &[u8; 5],
    msg: &[u8],
    with_ready: bool,
) -> FmtBuf<192> {
    let mut out = FmtBuf::<192>::new();
    let msg = &msg[..msg.len().min(140)];
    // Payload: 'S'<5B>\0 'V'<5B>\0 'C'<5B>\0 'M'<msg>\0 \0
    // Exact byte count: 7 + 7 + 7 + 1 + msg.len() + 2 = 24 + msg.len().
    let payload_len = 24 + msg.len();
    let _ = out.push_bytes(b"E");
    let _ = out.push_bytes(&((payload_len + 4) as u32).to_be_bytes());
    let _ = out.push_bytes(b"S");
    let _ = out.push_bytes(severity);
    let _ = out.push_bytes(b"\0V");
    let _ = out.push_bytes(severity);
    let _ = out.push_bytes(b"\0C");
    let _ = out.push_bytes(sqlstate);
    let _ = out.push_bytes(b"\0M");
    let _ = out.push_bytes(msg);
    let _ = out.push_bytes(&[0, 0]);
    if with_ready {
        let _ = out.push_bytes(&[b'Z', 0, 0, 0, 5, b'I']);
    }
    out
}

fn pg_error_ready_bytes(sqlstate: &[u8; 5], msg: &[u8]) -> FmtBuf<192> {
    pg_error_bytes(b"ERROR", sqlstate, msg, true)
}

fn pg_fatal_bytes(sqlstate: &[u8; 5], msg: &[u8]) -> FmtBuf<192> {
    pg_error_bytes(b"FATAL", sqlstate, msg, false)
}

/// Extract `database` parameter from a PG v3 StartupMessage parameter list (`k\0v\0...\0`).
fn parse_pg_startup_database(params: &[u8]) -> Option<&[u8]> {
    let mut pos = 0usize;
    while pos < params.len() {
        let k_end = params[pos..].iter().position(|&b| b == 0)?;
        let key = &params[pos..pos + k_end];
        pos += k_end + 1;
        if key.is_empty() {
            break;
        }
        let v_end = params[pos..].iter().position(|&b| b == 0)?;
        let val = &params[pos..pos + v_end];
        pos += v_end + 1;
        if key == b"database" && !val.is_empty() {
            return Some(val);
        }
    }
    None
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReqTarget {
    WasmSys,
    Worker(usize),
}

struct ConnSlot {
    handle: TcpHandle,
    active: bool,
    generation: u32,
    in_flight_req_id: Option<u64>,
    in_flight_target: Option<ReqTarget>,
    req_is_head: bool,
    req_buf: &'static mut [u8; HTTP_REQ_BUF_LEN],
    req_len: usize,
    large_slot: Option<usize>,
    sq_tx_off: usize,
    sq_tx_len: usize,
    cq_receiving_chunks: bool,
    cq_rx_len: usize,
    cq_chunks: u16,
    cq_status: u16,
    cq_is_v2: bool,
    tx_in_large: bool,
    tx_off: usize,
    tx_len: usize,
    replied: bool,
    deadline_ms: u64,
    hard_deadline_ms: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TlsSockKind {
    Admin,
    PeerIn,
    PeerOut { remote_node: u64 },
    Egress,
    PublicHttps,
    PublicHttp,
}

struct TlsSock {
    handle: TcpHandle,
    kind: TlsSockKind,
    busy: bool,
    conn_id: u64,
    pending_closed_cid: u64,
    awaiting_connect: bool,
    closing: bool,
    close_after_stash: bool,
    eof_sent: bool,
    next_connect_ms: u64,
    deadline_ms: u64,
    hard_deadline_ms: u64,
    tx_stash_off: usize,
    tx_stash_len: usize,
    tx_stash_since_ms: u64,
    tx_received_from_tlsd: u64,
    tx_acked_to_tlsd: u64,
}

static TLS_TX_STASH: TakeOnce<[[u8; TLS_TX_STASH_CAP]; MAX_TLS_SOCKS]> =
    TakeOnce::new([[0u8; TLS_TX_STASH_CAP]; MAX_TLS_SOCKS]);
static PUB80_TX_STASH: TakeOnce<[[u8; TLS_TX_STASH_CAP]; MAX_PUBLIC_HTTP_CONNS]> =
    TakeOnce::new([[0u8; TLS_TX_STASH_CAP]; MAX_PUBLIC_HTTP_CONNS]);

#[derive(Clone, Copy)]
struct DnsQuerySlot {
    active: bool,
    query_id: u64,
    txid: u16,
    host: [u8; 253],
    host_len: u8,
    server_ip: [u8; 4],
    server_port: u16,
    started_ms: u64,
    next_send_ms: u64,
    attempts: u8,
}

impl DnsQuerySlot {
    const fn empty() -> Self {
        Self {
            active: false,
            query_id: 0,
            txid: 0,
            host: [0u8; 253],
            host_len: 0,
            server_ip: [0u8; 4],
            server_port: 0,
            started_ms: 0,
            next_send_ms: 0,
            attempts: 0,
        }
    }
}

static DNS_QUERY_SLOTS: TakeOnce<[DnsQuerySlot; MAX_DNS_QUERIES]> =
    TakeOnce::new([DnsQuerySlot::empty(); MAX_DNS_QUERIES]);
static DNS_PKT_BUF: TakeOnce<[u8; DNS_MAX_PACKET_LEN]> = TakeOnce::new([0u8; DNS_MAX_PACKET_LEN]);

/// RAII guard ensuring VirtIO-Net DMA is always quiesced after `Stack` drops on any return path.
struct PciResetGuard(VirtioPci);

impl Drop for PciResetGuard {
    fn drop(&mut self) {
        self.0.reset();
    }
}

fn write_static_response_ex(status: u16, body: &str, is_head: bool) -> FmtBuf<256> {
    let mut resp = FmtBuf::<256>::new();
    let _ = write_http_response_head(&mut resp, status, body.len());
    if !is_head {
        let _ = resp.push_bytes(body.as_bytes());
    }
    resp
}

fn write_static_response(status: u16, body: &str) -> FmtBuf<256> {
    write_static_response_ex(status, body, false)
}

fn format_cqe_response<'a>(
    resp: &'a mut FmtBuf<HTTP_RESP_BUF_LEN>,
    status: u16,
    body: &[u8],
    is_head: bool,
) -> &'a [u8] {
    resp.clear();
    if is_valid_http_reply(status, body.len())
        && write_http_response_head(resp, status, body.len())
        && (is_head || resp.push_bytes(body))
    {
        return resp.as_bytes();
    }
    resp.clear();
    let msg = b"bad gateway\n";
    let _ = write_http_response_head(resp, 502, msg.len());
    if !is_head {
        let _ = resp.push_bytes(msg);
    }
    resp.as_bytes()
}

fn alloc_large_slot(large_used: &mut [bool; LARGE_HTTP_SLOTS]) -> Option<usize> {
    for (idx, used) in large_used.iter_mut().enumerate() {
        if !*used {
            *used = true;
            return Some(idx);
        }
    }
    None
}

fn release_large_slot(conn: &mut ConnSlot, large_used: &mut [bool; LARGE_HTTP_SLOTS]) {
    if let Some(s) = conn.large_slot.take() {
        large_used[s] = false;
    }
    conn.tx_in_large = false;
    conn.sq_tx_off = 0;
    conn.sq_tx_len = 0;
    conn.cq_receiving_chunks = false;
    conn.cq_rx_len = 0;
    conn.cq_chunks = 0;
}

fn send_http_and_close(
    sock: &mut xarxa::tcp::TcpSocket<'_, '_>,
    conn: &mut ConnSlot,
    large_used: &mut [bool; LARGE_HTTP_SLOTS],
    bytes: &[u8],
    now_ms: u64,
) {
    release_large_slot(conn, large_used);
    match sock.send_slice(bytes) {
        Ok(n) if n == bytes.len() => {
            sock.close();
            conn.tx_off = 0;
            conn.tx_len = 0;
        }
        Ok(n) if bytes.len() - n <= conn.req_buf.len() => {
            let rem = bytes.len() - n;
            conn.req_buf[..rem].copy_from_slice(&bytes[n..]);
            conn.tx_in_large = false;
            conn.tx_off = 0;
            conn.tx_len = rem;
        }
        _ => {
            sock.abort();
            conn.tx_off = 0;
            conn.tx_len = 0;
        }
    }
    conn.replied = true;
    conn.deadline_ms = now_ms.saturating_add(CONN_CLOSE_GRACE_MS);
}

fn start_staged_http_tx(
    sock: &mut xarxa::tcp::TcpSocket<'_, '_>,
    conn: &mut ConnSlot,
    large_http_bufs: &[[u8; LARGE_HTTP_BUF_LEN]; LARGE_HTTP_SLOTS],
    large_used: &mut [bool; LARGE_HTTP_SLOTS],
    now_ms: u64,
) {
    conn.replied = true;
    conn.deadline_ms = now_ms.saturating_add(CONN_IDLE_TIMEOUT_MS);
    pump_staged_http_tx(sock, conn, large_http_bufs, large_used, now_ms);
}

fn pump_staged_http_tx(
    sock: &mut xarxa::tcp::TcpSocket<'_, '_>,
    conn: &mut ConnSlot,
    large_http_bufs: &[[u8; LARGE_HTTP_BUF_LEN]; LARGE_HTTP_SLOTS],
    large_used: &mut [bool; LARGE_HTTP_SLOTS],
    now_ms: u64,
) {
    if conn.tx_off >= conn.tx_len {
        return;
    }
    let slice: &[u8] = if conn.tx_in_large {
        let Some(s) = conn.large_slot else {
            sock.abort();
            conn.tx_off = 0;
            conn.tx_len = 0;
            return;
        };
        &large_http_bufs[s][conn.tx_off..conn.tx_len]
    } else {
        &conn.req_buf[conn.tx_off..conn.tx_len]
    };
    match sock.send_slice(slice) {
        Ok(n) => {
            conn.tx_off += n;
            if n > 0 {
                conn.deadline_ms = now_ms
                    .saturating_add(CONN_IDLE_TIMEOUT_MS)
                    .min(conn.hard_deadline_ms);
            }
            if conn.tx_off >= conn.tx_len {
                conn.tx_off = 0;
                conn.tx_len = 0;
                if conn.tx_in_large {
                    release_large_slot(conn, large_used);
                }
                sock.close();
                conn.deadline_ms = now_ms.saturating_add(CONN_CLOSE_GRACE_MS);
            }
        }
        Err(_) => {
            release_large_slot(conn, large_used);
            conn.tx_off = 0;
            conn.tx_len = 0;
            sock.abort();
        }
    }
}

/// Format a completed `wasm-worker` CQE (v1 raw body or v2 `[hlen:u16 | headers | body]`) into
/// `conn.req_buf` (small fast path) or `large_http_bufs[slot]` and start progressive TCP TX.
#[allow(clippy::too_many_arguments)]
fn stage_worker_http_reply(
    sock: &mut xarxa::tcp::TcpSocket<'_, '_>,
    conn: &mut ConnSlot,
    large_http_bufs: &mut [[u8; LARGE_HTTP_BUF_LEN]; LARGE_HTTP_SLOTS],
    large_used: &mut [bool; LARGE_HTTP_SLOTS],
    resp_head_buf: &mut [u8; HTTP_RESP_HEAD_CAP],
    status: u16,
    is_v2: bool,
    payload_in_large: bool,
    payload_slice_small: &[u8],
    payload_len: usize,
    now_ms: u64,
) {
    let is_head = conn.req_is_head;
    let fail_502 = |sock: &mut xarxa::tcp::TcpSocket<'_, '_>,
                    conn: &mut ConnSlot,
                    large_used: &mut [bool; LARGE_HTTP_SLOTS]| {
        let resp = write_static_response_ex(502, "bad gateway\n", is_head);
        send_http_and_close(sock, conn, large_used, resp.as_bytes(), now_ms);
    };

    if payload_in_large {
        let Some(s) = conn.large_slot else {
            fail_502(sock, conn, large_used);
            return;
        };
        let (head_len, body_off, body_len) = if is_v2 {
            let Some((hdrs, body)) = decode_cqe_http_v2(&large_http_bufs[s][..payload_len]) else {
                fail_502(sock, conn, large_used);
                return;
            };
            let b_off = 2 + hdrs.len();
            let b_len = body.len();
            let Some(hl) = write_http_response_head_v2(resp_head_buf, status, hdrs, b_len) else {
                fail_502(sock, conn, large_used);
                return;
            };
            (hl, b_off, b_len)
        } else {
            if !is_valid_http_reply(status, payload_len) {
                fail_502(sock, conn, large_used);
                return;
            }
            let mut f = FmtBuf::<256>::new();
            if !write_http_response_head(&mut f, status, payload_len) {
                fail_502(sock, conn, large_used);
                return;
            }
            let hl = f.as_bytes().len();
            resp_head_buf[..hl].copy_from_slice(f.as_bytes());
            (hl, 0, payload_len)
        };
        let tx_body_len = if is_head { 0 } else { body_len };
        let Some(total) = head_len.checked_add(tx_body_len) else {
            fail_502(sock, conn, large_used);
            return;
        };
        if total > LARGE_HTTP_BUF_LEN {
            fail_502(sock, conn, large_used);
            return;
        }
        if tx_body_len > 0 {
            large_http_bufs[s].copy_within(body_off..body_off + tx_body_len, head_len);
        }
        large_http_bufs[s][..head_len].copy_from_slice(&resp_head_buf[..head_len]);
        conn.cq_receiving_chunks = false;
        conn.cq_rx_len = 0;
        conn.cq_chunks = 0;
        conn.tx_in_large = true;
        conn.tx_off = 0;
        conn.tx_len = total;
        start_staged_http_tx(sock, conn, large_http_bufs, large_used, now_ms);
        return;
    }

    let raw = &payload_slice_small[..payload_len];
    let (head_len, body): (usize, &[u8]) = if is_v2 {
        let Some((hdrs, body)) = decode_cqe_http_v2(raw) else {
            fail_502(sock, conn, large_used);
            return;
        };
        let Some(hl) = write_http_response_head_v2(resp_head_buf, status, hdrs, body.len()) else {
            fail_502(sock, conn, large_used);
            return;
        };
        (hl, body)
    } else {
        if !is_valid_http_reply(status, raw.len()) {
            fail_502(sock, conn, large_used);
            return;
        }
        let mut f = FmtBuf::<256>::new();
        if !write_http_response_head(&mut f, status, raw.len()) {
            fail_502(sock, conn, large_used);
            return;
        }
        let hl = f.as_bytes().len();
        resp_head_buf[..hl].copy_from_slice(f.as_bytes());
        (hl, raw)
    };

    let tx_body: &[u8] = if is_head { &[] } else { body };
    let Some(total) = head_len.checked_add(tx_body.len()) else {
        fail_502(sock, conn, large_used);
        return;
    };
    if total <= conn.req_buf.len() {
        release_large_slot(conn, large_used);
        conn.req_buf[..head_len].copy_from_slice(&resp_head_buf[..head_len]);
        conn.req_buf[head_len..total].copy_from_slice(tx_body);
        conn.tx_in_large = false;
        conn.tx_off = 0;
        conn.tx_len = total;
        start_staged_http_tx(sock, conn, large_http_bufs, large_used, now_ms);
    } else if total <= LARGE_HTTP_BUF_LEN {
        let slot = match conn.large_slot {
            Some(s) => s,
            None => match alloc_large_slot(large_used) {
                Some(s) => {
                    conn.large_slot = Some(s);
                    s
                }
                None => {
                    let resp = write_static_response_ex(503, "busy\n", is_head);
                    send_http_and_close(sock, conn, large_used, resp.as_bytes(), now_ms);
                    return;
                }
            },
        };
        large_http_bufs[slot][..head_len].copy_from_slice(&resp_head_buf[..head_len]);
        large_http_bufs[slot][head_len..total].copy_from_slice(tx_body);
        conn.tx_in_large = true;
        conn.tx_off = 0;
        conn.tx_len = total;
        start_staged_http_tx(sock, conn, large_http_bufs, large_used, now_ms);
    } else {
        fail_502(sock, conn, large_used);
    }
}

/// Derive per-worker in-flight request counts directly from active `ConnSlot`s so counter drift,
/// leaks on timeout/reset, or spoofed-CQE underflows are structurally impossible.
fn count_worker_inflight(conns: &[ConnSlot]) -> [usize; WORKER_COUNT] {
    let mut counts = [0usize; WORKER_COUNT];
    for c in conns {
        if c.active
            && let Some(ReqTarget::Worker(w)) = c.in_flight_target
            && w < WORKER_COUNT
        {
            counts[w] += 1;
        }
    }
    counts
}

fn pick_healthy_worker(
    worker_inflight: &[usize; WORKER_COUNT],
    worker_dead: &[bool; WORKER_COUNT],
    worker_rr: &mut usize,
) -> Option<[usize; 2]> {
    let first = match (worker_dead[0], worker_dead[1]) {
        (true, true) => return None,
        (true, false) => 1,
        (false, true) => 0,
        (false, false) => {
            if worker_inflight[0] < worker_inflight[1] {
                0
            } else if worker_inflight[1] < worker_inflight[0] {
                1
            } else {
                let pick = *worker_rr % WORKER_COUNT;
                *worker_rr = worker_rr.wrapping_add(1);
                pick
            }
        }
    };
    Some([first, 1 - first])
}

/// Pump remaining chunks of a `> 32 KiB` HTTP v2 request from `large_http_bufs[slot]` into
/// `worker_sq[w]`. Emits `RING_FLAG_CHUNK_START` on chunk 0, `RING_FLAG_CHUNK_CONT` on middle
/// chunks, and `RING_FLAG_CHUNK_END` on the final chunk (releasing `large_slot` once complete).
#[allow(clippy::too_many_arguments)]
fn pump_chunked_worker_sq(
    conn: &mut ConnSlot,
    large_http_bufs: &[[u8; LARGE_HTTP_BUF_LEN]; LARGE_HTTP_SLOTS],
    large_used: &mut [bool; LARGE_HTTP_SLOTS],
    worker_sq: &mut [NetSqProducer; WORKER_COUNT],
    worker_dead: &mut [bool; WORKER_COUNT],
) -> bool {
    if conn.sq_tx_off >= conn.sq_tx_len {
        return true;
    }
    let (Some(req_id), Some(ReqTarget::Worker(w)), Some(slot)) =
        (conn.in_flight_req_id, conn.in_flight_target, conn.large_slot)
    else {
        return false;
    };
    if worker_dead[w] {
        return false;
    }
    let eps = [NETD_CAP_WORKER0_EP, NETD_CAP_WORKER1_EP];
    let mut sent_any = false;
    while conn.sq_tx_off < conn.sq_tx_len {
        let rem = conn.sq_tx_len - conn.sq_tx_off;
        let take = rem.min(NET_SLAB_BYTES);
        let is_end = conn.sq_tx_off + take == conn.sq_tx_len;
        let flags = if conn.sq_tx_off == 0 {
            RING_FLAG_CHUNK_START
        } else if is_end {
            RING_FLAG_CHUNK_END
        } else {
            RING_FLAG_CHUNK_CONT
        };
        let chunk = &large_http_bufs[slot][conn.sq_tx_off..conn.sq_tx_off + take];
        match worker_sq[w].try_send_flags(req_id, flags, chunk) {
            Ok(()) => {
                conn.sq_tx_off += take;
                sent_any = true;
                if is_end {
                    release_large_slot(conn, large_used);
                    break;
                }
            }
            Err(RingErr::Full) => break,
            Err(RingErr::TooLarge | RingErr::CorruptPeer) => {
                uprintln!("{TAG}: quarantining corrupt wasm-worker-{w} SQ ring (chunked)");
                worker_dead[w] = true;
                return false;
            }
        }
    }
    if sent_any && let Err(e) = user::notify(eps[w]) {
        uprintln!("{TAG}: quarantining dead wasm-worker-{w} on notify ({e})");
        worker_dead[w] = true;
        return false;
    }
    true
}

fn alloc_tls_conn_id(next: &mut u64) -> u64 {
    let id = (*next) & MAX_NETD_TLS_CONN_ID;
    let id = if id == 0 { 1 } else { id };
    let next_id = id.wrapping_add(1) & MAX_NETD_TLS_CONN_ID;
    *next = if next_id == 0 { 1 } else { next_id };
    id
}

fn abort_tls_slot(
    slot: &mut TlsSock,
    sock: &mut xarxa::tcp::TcpSocket<'_, '_>,
    tls_sq: &mut Producer<TlsNetRec, TLS_RING_CAP>,
    notify_tlsd: &mut bool,
    now_ms: u64,
) -> Result<(), SysError> {
    let cid = slot.conn_id;
    slot.conn_id = 0;
    slot.awaiting_connect = false;
    slot.closing = true;
    slot.close_after_stash = false;
    slot.eof_sent = false;
    slot.tx_stash_off = 0;
    slot.tx_stash_len = 0;
    slot.tx_stash_since_ms = 0;
    slot.tx_received_from_tlsd = 0;
    slot.tx_acked_to_tlsd = 0;
    slot.deadline_ms = now_ms.saturating_add(CONN_CLOSE_GRACE_MS);
    sock.abort();
    if cid != 0 {
        match tls_sq.try_push(TlsNetRec::ctrl(cid, TLS_NET_CLOSED, 0)) {
            Ok(()) => *notify_tlsd = true,
            Err(RingErr::Full | RingErr::TooLarge) => slot.pending_closed_cid = cid,
            Err(RingErr::CorruptPeer) => {
                uprintln!("{TAG}: tlsd SQ ring corrupt -- exiting loudly");
                return Err(SysError::Fault);
            }
        }
    }
    Ok(())
}

impl PgConnSlot {
    fn consume(&mut self, n: usize) {
        self.rx_buf.copy_within(n..self.rx_len, 0);
        self.rx_len -= n;
    }

    fn set_next_deadline(&mut self, now_ms: u64) {
        self.deadline_ms = now_ms.saturating_add(if self.rx_len > 0 {
            PG_MSG_TIMEOUT_MS
        } else {
            PG_IDLE_TIMEOUT_MS
        });
    }
}

enum SubmitOutcome {
    Enqueued(u64, ReqTarget),
    Immediate(u16, &'static str),
}

/// Non-blocking enqueue of a parsed HTTP request onto either `SHM_NET_WASM` (`wasm-sys`, v1)
/// or least-loaded round-robin `SHM_NET_WORKER{0,1}` (`wasm-worker-{0,1}` for `/w/*`, full HTTP v2).
/// Dead/corrupt user workers are quarantined cleanly (never crashing `netd` or node ingress!).
#[allow(clippy::too_many_arguments)]
fn enqueue_http_request(
    raw_head: &[u8],
    method: &[u8],
    path: &[u8],
    body: &[u8],
    req_id: u64,
    ipc_buf: &mut [u8; NET_SLAB_BYTES],
    hdr_wire_buf: &mut [u8; MAX_HTTP_HEADER_BYTES],
    net_sq: &mut NetSqProducer,
    worker_sq: &mut [NetSqProducer; WORKER_COUNT],
    worker_inflight: &mut [usize; WORKER_COUNT],
    worker_dead: &mut [bool; WORKER_COUNT],
    worker_rr: &mut usize,
    _now_ms: u64,
    _shutdown_deadline_ms: &mut Option<u64>,
) -> Result<SubmitOutcome, SysError> {
    #[cfg(feature = "test-hooks")]
    if method == b"POST" && path == b"/shutdown" {
        *_shutdown_deadline_ms = Some(_now_ms.saturating_add(150));
        return Ok(SubmitOutcome::Immediate(200, "bye\n"));
    }

    if path.starts_with(b"/w/") {
        let Some(hdr_len) = encode_http_headers_from_raw(raw_head, hdr_wire_buf) else {
            return Ok(SubmitOutcome::Immediate(431, "headers too large\n"));
        };
        let Some(frame_len) =
            encode_http_wire_v2(ipc_buf, method, path, &hdr_wire_buf[..hdr_len], body)
        else {
            return Ok(SubmitOutcome::Immediate(413, "payload too large\n"));
        };
        let wire = &ipc_buf[..frame_len];
        let Some(order) = pick_healthy_worker(worker_inflight, worker_dead, worker_rr) else {
            return Ok(SubmitOutcome::Immediate(503, "workers unavailable\n"));
        };
        let eps = [NETD_CAP_WORKER0_EP, NETD_CAP_WORKER1_EP];
        for w in order {
            if worker_dead[w] {
                continue;
            }
            match worker_sq[w].try_send(req_id, wire) {
                Ok(()) => match user::notify(eps[w]) {
                    Ok(()) => {
                        worker_inflight[w] = worker_inflight[w].saturating_add(1);
                        return Ok(SubmitOutcome::Enqueued(req_id, ReqTarget::Worker(w)));
                    }
                    Err(e) => {
                        uprintln!("{TAG}: quarantining dead wasm-worker-{w} on notify ({e})");
                        worker_dead[w] = true;
                        continue;
                    }
                },
                Err(RingErr::Full) => continue,
                Err(RingErr::TooLarge) => {
                    return Ok(SubmitOutcome::Immediate(413, "payload too large\n"));
                }
                Err(RingErr::CorruptPeer) => {
                    uprintln!("{TAG}: quarantining corrupt wasm-worker-{w} SQ ring");
                    worker_dead[w] = true;
                    continue;
                }
            }
        }
        return Ok(SubmitOutcome::Immediate(503, "busy\n"));
    }

    let Some(frame_len) = encode_http_wire(ipc_buf, method, path, body) else {
        return Ok(SubmitOutcome::Immediate(431, ""));
    };
    let wire = &ipc_buf[..frame_len];
    match net_sq.try_send(req_id, wire) {
        Ok(()) => {
            user::notify(NETD_CAP_WASM_EP)?;
            Ok(SubmitOutcome::Enqueued(req_id, ReqTarget::WasmSys))
        }
        Err(RingErr::Full) => Ok(SubmitOutcome::Immediate(503, "busy\n")),
        Err(RingErr::TooLarge) => Ok(SubmitOutcome::Immediate(413, "payload too large\n")),
        Err(RingErr::CorruptPeer) => Err(SysError::Fault),
    }
}

fn run(boot_cfg: u64) -> Result<(), SysError> {
    let mmio = user::map_mmio(NETD_CAP_MMIO, MMIO_VA)?;
    // Verify EL1 rejects SYS_WRITE over UserDevice MMIO BAR pages.
    if user::write_raw(mmio.base(), 16) != Err(SysError::Fault) {
        uprintln!("EL0[netd]: FAIL SYS_WRITE on MMIO page was not rejected");
        return Err(SysError::Fault);
    }

    let chan = user::map_shared_typed::<NetWasmChannel>(NETD_CAP_SHM_WASM, SHM_VA)?;
    let (mut net_sq, mut net_cq) = unsafe { NetWasmChannel::split_client(chan) };

    let tls_chan = user::map_shared_typed::<NetTlsChannel>(NETD_CAP_SHM_TLS, SHM_TLS_VA)?;
    let (mut tls_sq, mut tls_cq) = unsafe { NetTlsChannel::split_netd(tls_chan) };

    let ingress_chan =
        user::map_shared_typed::<NetTlsChannel>(NETD_CAP_SHM_INGRESS, SHM_INGRESS_VA)?;
    let (mut ingress_sq, mut ingress_cq) = unsafe { NetTlsChannel::split_netd(ingress_chan) };

    let w0_chan = user::map_shared_typed::<NetWasmChannel>(NETD_CAP_SHM_WORKER0, SHM_WORKER0_VA)?;
    let w1_chan = user::map_shared_typed::<NetWasmChannel>(NETD_CAP_SHM_WORKER1, SHM_WORKER1_VA)?;
    let (w0_sq, w0_cq) = unsafe { NetWasmChannel::split_client(w0_chan) };
    let (w1_sq, w1_cq) = unsafe { NetWasmChannel::split_client(w1_chan) };
    let mut worker_sq = [w0_sq, w1_sq];
    let mut worker_cq = [w0_cq, w1_cq];
    let mut worker_dead = [false; WORKER_COUNT];
    let mut worker_rr = 0usize;

    // Full 32-slot hygiene check: netd has ZERO Root, ZERO #blk, ZERO SHM_TLS_WASM (slots 12..32 empty),
    // and ZERO anonymous heap quota (strictly heapless). Probe VAs stay well outside ELF+`.bss` & MMIO!
    user::verify_cap_hygiene(
        TAG,
        12,
        false,
        VirtAddr(0x0120_0000),
        VirtAddr(0x0350_0000),
        VirtAddr(0x0130_0000),
    )?;
    user::expect_err(
        user::map_anon(VirtAddr(0), 1, ANON_PROT_RW),
        SysError::NoMem,
        TAG,
        "heapless netd zero anon quota",
    )?;

    let dma_pa = user::alloc_dma(NET_DMA_PAGES, DMA_VA)?;
    let mut driver = VirtioNet::init(mmio, DMA_VA, dma_pa)?;
    let _pci_guard = PciResetGuard(driver.pci);
    let mac = driver.mac;

    // Authoritative `(node_id, cluster_size)` comes strictly from EL1 -> supervisor `arg0`
    // (identical to `tlsd`), with optional compile-time `ALAKIR_PEER_ADDRS` for cloud VPS meshes
    // and automatic fallback to QEMU's `52:54:a1:<base_hi>:<base_lo>:<node_id>` synthetic MAC.
    let Some((node_id, cluster_size)) = unpack_boot_cluster_cfg(boot_cfg) else {
        uprintln!("{TAG}: FAIL invalid boot_cfg={boot_cfg:#x} from supervisor");
        return Err(SysError::InvalidArg);
    };
    let peer_addrs = match parse_cluster_peer_addrs(env!("ALAKIR_PEER_ADDRS")) {
        Ok(addrs) => addrs,
        Err(_) => {
            uprintln!("{TAG}: FAIL invalid compile-time ALAKIR_PEER_ADDRS");
            return Err(SysError::InvalidArg);
        }
    };
    if peer_addrs.is_some() && cluster_size != 3 {
        uprintln!(
            "{TAG}: FAIL ALAKIR_PEER_ADDRS requires cluster_size=3 (got cluster_size={cluster_size})"
        );
        return Err(SysError::InvalidArg);
    }
    let qemu_peer_base_port =
        if mac[0] == 0x52 && mac[1] == 0x54 && mac[2] == 0xA1 && (1..=3).contains(&mac[5]) {
            let base = u16::from_be_bytes([mac[3], mac[4]]);
            if (1..=u16::MAX - 3).contains(&base) {
                base
            } else {
                0u16
            }
        } else {
            0u16
        };
    if cluster_size > 1 && peer_addrs.is_none() && qemu_peer_base_port == 0 {
        uprintln!(
            "{TAG}: FAIL cluster_size={cluster_size} requires ALAKIR_PEER_ADDRS or QEMU synthetic MAC"
        );
        return Err(SysError::InvalidArg);
    }

    uprintln!(
        "EL0[netd]: virtio-net-pci ready in ring 3 (mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}, node={}, cluster={})",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], node_id, cluster_size,
    );
    if cluster_size > 1 {
        if let Some(addrs) = peer_addrs {
            let (ip1, p1) = addrs[0];
            let (ip2, p2) = addrs[1];
            let (ip3, p3) = addrs[2];
            uprintln!(
                "EL0[netd]: cluster peer mesh configured (mode=static-addrs, n1={}.{}.{}.{}:{}, n2={}.{}.{}.{}:{}, n3={}.{}.{}.{}:{})",
                ip1[0], ip1[1], ip1[2], ip1[3], p1,
                ip2[0], ip2[1], ip2[2], ip2[3], p2,
                ip3[0], ip3[1], ip3[2], ip3[3], p3,
            );
        } else {
            uprintln!(
                "EL0[netd]: cluster peer mesh configured (mode=qemu-slirp, base_port={})",
                qemu_peer_base_port
            );
        }
    }

    // Seed TCP ISN generator strictly from EL1 hardware VirtIO-RNG (`SYS_GETRANDOM`).
    let mut seed_bytes = [0u8; 8];
    if user::getrandom(&mut seed_bytes)? != 8 {
        return Err(SysError::Io);
    }
    let seed = u64::from_le_bytes(seed_bytes);

    let pool = POOL.take().ok_or(SysError::Fault)?;
    let bufs = NET_BUFS.take().ok_or(SysError::Fault)?;
    let mut stack = Stack::new(pool, seed);
    let iface = stack
        .add_iface_borrowed(&mut driver)
        .map_err(|_| SysError::Io)?;
    let mut dhcp_cfg = DhcpConfig::default();
    dhcp_cfg.parameter_request_list = Some(DHCP_PARAM_REQ_LIST);
    stack
        .iface(iface)
        .set_dhcpv4(Some(dhcp_cfg))
        .map_err(|_| SysError::Io)?;

    let listener = stack.add_tcp_listener().map_err(|_| SysError::NoMem)?;
    stack
        .tcp_listener(listener)
        .listen(HTTP_PORT)
        .map_err(|_| SysError::Io)?;

    let admin_listener = stack.add_tcp_listener().map_err(|_| SysError::NoMem)?;
    stack
        .tcp_listener(admin_listener)
        .listen(ADMIN_TLS_PORT)
        .map_err(|_| SysError::Io)?;

    let pg_listener = stack.add_tcp_listener().map_err(|_| SysError::NoMem)?;
    stack
        .tcp_listener(pg_listener)
        .listen(PG_PORT)
        .map_err(|_| SysError::Io)?;

    let https_listener = stack.add_tcp_listener().map_err(|_| SysError::NoMem)?;
    stack
        .tcp_listener(https_listener)
        .listen(PUBLIC_HTTPS_PORT)
        .map_err(|_| SysError::Io)?;

    let pub80_listener = stack.add_tcp_listener().map_err(|_| SysError::NoMem)?;
    stack
        .tcp_listener(pub80_listener)
        .listen(PUBLIC_HTTP_PORT)
        .map_err(|_| SysError::Io)?;

    let peer_listener = if cluster_size > 1 {
        let listen_port = peer_addrs
            .map(|addrs| addrs[(node_id - 1) as usize].1)
            .unwrap_or(PEER_PORT);
        if matches!(
            listen_port,
            HTTP_PORT | PUBLIC_HTTP_PORT | PUBLIC_HTTPS_PORT | ADMIN_TLS_PORT | PG_PORT
        ) {
            uprintln!("{TAG}: FAIL peer listen port {listen_port} collides with service port");
            return Err(SysError::InvalidArg);
        }
        let pl = stack.add_tcp_listener().map_err(|_| SysError::NoMem)?;
        stack
            .tcp_listener(pl)
            .listen(listen_port)
            .map_err(|_| SysError::Io)?;
        Some(pl)
    } else {
        None
    };

    let mut handles = [None; MAX_CONNS];
    for (slot, (rx, tx)) in handles
        .iter_mut()
        .zip(bufs.http_rx.iter_mut().zip(bufs.http_tx.iter_mut()))
    {
        *slot = Some(
            stack
                .add_tcp_socket_with_bufs(rx, tx)
                .map_err(|_| SysError::NoMem)?,
        );
    }
    let scratch = NET_SCRATCH.take().ok_or(SysError::Fault)?;
    let mut conn_req_iter = scratch.conn_req_bufs.iter_mut();
    let mut conns = handles.map(|h| ConnSlot {
        handle: h.unwrap(),
        active: false,
        generation: 0,
        in_flight_req_id: None,
        in_flight_target: None,
        req_is_head: false,
        req_buf: conn_req_iter.next().unwrap(),
        req_len: 0,
        large_slot: None,
        sq_tx_off: 0,
        sq_tx_len: 0,
        cq_receiving_chunks: false,
        cq_rx_len: 0,
        cq_chunks: 0,
        cq_status: 0,
        cq_is_v2: false,
        tx_in_large: false,
        tx_off: 0,
        tx_len: 0,
        replied: false,
        deadline_ms: 0,
        hard_deadline_ms: 0,
    });
    let large_http_bufs = &mut scratch.large_http_bufs;
    let mut large_used = [false; LARGE_HTTP_SLOTS];

    let mut pg_handles = [None; MAX_PG_CONNS];
    for (slot, (rx, tx)) in pg_handles
        .iter_mut()
        .zip(bufs.pg_rx.iter_mut().zip(bufs.pg_tx.iter_mut()))
    {
        *slot = Some(
            stack
                .add_tcp_socket_with_bufs(rx, tx)
                .map_err(|_| SysError::NoMem)?,
        );
    }
    let mut pg_rx_iter = scratch.pg_rx_bufs.iter_mut();
    let mut pg_conns = pg_handles.map(|h| PgConnSlot {
        handle: h.unwrap(),
        active: false,
        started: false,
        closing: false,
        in_ext_error: false,
        generation: 0,
        branch: [0; MAX_PG_BRANCH_LEN],
        branch_len: 0,
        rx_buf: pg_rx_iter.next().unwrap(),
        rx_len: 0,
        in_flight_req_id: None,
        deadline_ms: 0,
    });
    let ipc_buf = &mut scratch.ipc_buf;
    let hdr_wire_buf = &mut scratch.hdr_wire_buf;
    let resp_head_buf = &mut scratch.resp_head_buf;
    let resp_buf = &mut scratch.resp_buf;

    let mut tls_handles = [None; MAX_TLS_SOCKS];
    for (slot, (rx, tx)) in tls_handles
        .iter_mut()
        .zip(bufs.tls_rx.iter_mut().zip(bufs.tls_tx.iter_mut()))
    {
        *slot = Some(
            stack
                .add_tcp_socket_with_bufs(rx, tx)
                .map_err(|_| SysError::NoMem)?,
        );
    }
    let peer_out_start = MAX_ADMIN_TLS_CONNS + MAX_PEER_IN_CONNS;
    let egress_start = peer_out_start + MAX_PEER_OUT_CONNS;
    let pub_https_start = egress_start + MAX_EGRESS_TLS_CONNS;
    let mut tls_socks: [TlsSock; MAX_TLS_SOCKS] = core::array::from_fn(|i| {
        let kind = if i < MAX_ADMIN_TLS_CONNS {
            TlsSockKind::Admin
        } else if i < peer_out_start {
            TlsSockKind::PeerIn
        } else if i < egress_start {
            let peer_idx = i - peer_out_start;
            TlsSockKind::PeerOut {
                remote_node: (peer_idx + 1) as u64,
            }
        } else if i < pub_https_start {
            TlsSockKind::Egress
        } else {
            TlsSockKind::PublicHttps
        };
        TlsSock {
            handle: tls_handles[i].unwrap(),
            kind,
            busy: false,
            conn_id: 0,
            pending_closed_cid: 0,
            awaiting_connect: false,
            closing: false,
            close_after_stash: false,
            eof_sent: false,
            next_connect_ms: 0,
            deadline_ms: 0,
            hard_deadline_ms: 0,
            tx_stash_off: 0,
            tx_stash_len: 0,
            tx_stash_since_ms: 0,
            tx_received_from_tlsd: 0,
            tx_acked_to_tlsd: 0,
        }
    });
    let tls_tx_stashes = TLS_TX_STASH.take().ok_or(SysError::Fault)?;

    let mut pub80_handles = [None; MAX_PUBLIC_HTTP_CONNS];
    for (slot, (rx, tx)) in pub80_handles
        .iter_mut()
        .zip(bufs.pub80_rx.iter_mut().zip(bufs.pub80_tx.iter_mut()))
    {
        *slot = Some(
            stack
                .add_tcp_socket_with_bufs(rx, tx)
                .map_err(|_| SysError::NoMem)?,
        );
    }
    let mut pub80_socks: [TlsSock; MAX_PUBLIC_HTTP_CONNS] = core::array::from_fn(|i| TlsSock {
        handle: pub80_handles[i].unwrap(),
        kind: TlsSockKind::PublicHttp,
        busy: false,
        conn_id: 0,
        pending_closed_cid: 0,
        awaiting_connect: false,
        closing: false,
        close_after_stash: false,
        eof_sent: false,
        next_connect_ms: 0,
        deadline_ms: 0,
        hard_deadline_ms: 0,
        tx_stash_off: 0,
        tx_stash_len: 0,
        tx_stash_since_ms: 0,
        tx_received_from_tlsd: 0,
        tx_acked_to_tlsd: 0,
    });
    let pub80_tx_stashes = PUB80_TX_STASH.take().ok_or(SysError::Fault)?;
    let mut next_pub80_conn_id = 1u64;
    let mut ingress_dead = false;

    let dns_udp_handles: [xarxa::udp::UdpHandle; MAX_DNS_QUERIES] = [
        stack.add_udp_socket().map_err(|_| SysError::NoMem)?,
        stack.add_udp_socket().map_err(|_| SysError::NoMem)?,
        stack.add_udp_socket().map_err(|_| SysError::NoMem)?,
        stack.add_udp_socket().map_err(|_| SysError::NoMem)?,
    ];
    let dns_slots = DNS_QUERY_SLOTS.take().ok_or(SysError::Fault)?;
    let dns_pkt_buf = DNS_PKT_BUF.take().ok_or(SysError::Fault)?;
    let mut dns_override: Option<([u8; 4], u16)> = None;
    let mut self_ipv4: Option<[u8; 4]> = None;

    let mut next_tls_conn_id = 1u64;
    let mut ip_logged = false;
    let mut last_iface_gen: u32 = 0;
    let mut last_gw_mac_inserted: Option<[u8; 6]> = None;
    let mut next_gw_refresh_ms: u64 = 0;
    let mut next_gw_probe_ms: u64 = 0;
    let mut last_tick_notify_ms = 0u64;
    let mut last_active_ms = user::clock_ms();
    let mut shutdown_deadline_ms: Option<u64> = None;

    loop {
        let now_ms = user::clock_ms();
        let io_before = NET_IO_EVENTS.load(Ordering::Relaxed);
        stack.poll(Instant::from_millis(now_ms as u32));

        // Sync DHCPv4 lease changes, including Hetzner `/32` + RFC 3442 Option 121 on-link gateways!
        let cur_iface_gen = stack.iface(iface).config_generation();
        if cur_iface_gen != last_iface_gen {
            last_iface_gen = cur_iface_gen;
            let lease_info = stack.iface(iface).dhcpv4_lease().map(|lease| {
                // RFC 3396: concatenate all Option 121 chunks in order (zero alloc, 256B stack buf).
                let mut opt121_buf = [0u8; 256];
                let mut opt121_len = 0usize;
                let mut has_opt121 = false;
                for opt in lease.options.iter() {
                    if opt.kind == DHCP_OPT_CLASSLESS_STATIC_ROUTES {
                        has_opt121 = true;
                        let take = opt.data.len().min(opt121_buf.len() - opt121_len);
                        opt121_buf[opt121_len..opt121_len + take]
                            .copy_from_slice(&opt.data[..take]);
                        opt121_len += take;
                    }
                }
                let opt121_gw = if has_opt121 {
                    parse_dhcp_option_121_default_gw(&opt121_buf[..opt121_len]).map(Ipv4Addr::from)
                } else {
                    None
                };
                (lease.address, lease.router, has_opt121, opt121_gw)
            });

            // Always drain any prior default routes (both Dhcpv4 and Manual) so expired leases or
            // Option-121 -> Option-3 renewals can never leak a stale `RouteOrigin::Manual` route.
            while stack.routes_mut().remove_default_ipv4_route().is_some() {}

            if let Some((addr_cidr, opt3_gw, has_opt121, opt121_gw)) = lease_info {
                let ip_octets = addr_cidr.address().octets();
                if let Some(addrs) = peer_addrs {
                    for (idx, &(peer_ip, _)) in addrs.iter().enumerate() {
                        if idx != (node_id - 1) as usize && peer_ip == ip_octets {
                            uprintln!(
                                "{TAG}: FAIL local DHCPv4 {}.{}.{}.{} belongs to cluster node {} (this image is node {}) -- refusing duplicate Raft identity",
                                ip_octets[0], ip_octets[1], ip_octets[2], ip_octets[3],
                                idx + 1, node_id
                            );
                            return Err(SysError::InvalidArg);
                        }
                    }
                }
                self_ipv4 = Some(ip_octets);
                // Strict RFC 3442 §"Router Option": if Option 121 is present, ignore Option 3!
                let raw_gw = if has_opt121 { opt121_gw } else { opt3_gw };
                let gw = raw_gw.filter(|&g| g != addr_cidr.address());
                if let Some(gw_ip) = gw {
                    let _ = stack.routes_mut().add_default_ipv4_route(gw_ip, iface);
                    if !addr_cidr.contains_addr(&gw_ip) {
                        ONLINK_GW.configure(addr_cidr.address().octets(), gw_ip.octets());
                        last_gw_mac_inserted = None;
                        next_gw_probe_ms = now_ms.saturating_add(1_000);
                        let g = gw_ip.octets();
                        uprintln!(
                            "EL0[netd]: on-link /{} gateway {}.{}.{}.{} configured (Option 121 / ARP shim active)",
                            addr_cidr.prefix_len(),
                            g[0], g[1], g[2], g[3]
                        );
                    } else {
                        ONLINK_GW.clear();
                        last_gw_mac_inserted = None;
                    }
                } else {
                    ONLINK_GW.clear();
                    last_gw_mac_inserted = None;
                }
            } else {
                self_ipv4 = None;
                ONLINK_GW.clear();
                last_gw_mac_inserted = None;
            }
        }

        // Feed learned on-link `/32` gateway MAC into `xarxa`'s NeighborCache, periodically
        // re-probe so cloud router MAC failover / VM live migration recovers automatically,
        // and evict stale MACs if unconfirmed for 90s.
        let gw_be = ONLINK_GW.gw_ip_be.load(Ordering::Acquire);
        if gw_be != 0 {
            if let Some(gw_mac) = ONLINK_GW.mac() {
                if now_ms.saturating_sub(ONLINK_GW.last_seen_ms()) >= ONLINK_GW_STALE_EVICT_MS {
                    ONLINK_GW.clear_mac();
                    last_gw_mac_inserted = None;
                    next_gw_probe_ms = now_ms.saturating_add(1_000);
                } else {
                    if last_gw_mac_inserted != Some(gw_mac) || now_ms >= next_gw_refresh_ms {
                        let gw_ip = Ipv4Addr::from(gw_be.to_be_bytes());
                        let exp = Instant::from_millis(now_ms.wrapping_add(60_000) as u32);
                        let _ = stack.neighbor_cache_mut().insert(
                            iface,
                            IpAddr::V4(gw_ip),
                            xarxa::wire::HardwareAddress::Ethernet(xarxa::wire::EthernetAddress(
                                gw_mac,
                            )),
                            exp,
                        );
                        if last_gw_mac_inserted != Some(gw_mac) {
                            let g = gw_ip.octets();
                            uprintln!(
                                "EL0[netd]: resolved on-link gateway {}.{}.{}.{} -> {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                                g[0], g[1], g[2], g[3],
                                gw_mac[0], gw_mac[1], gw_mac[2], gw_mac[3], gw_mac[4], gw_mac[5]
                            );
                            last_gw_mac_inserted = Some(gw_mac);
                            next_gw_probe_ms = now_ms.saturating_add(ONLINK_GW_REPROBE_MS);
                        }
                        next_gw_refresh_ms = now_ms.saturating_add(15_000);
                    }
                    if now_ms >= next_gw_probe_ms {
                        ONLINK_GW.want_arp_probe.store(true, Ordering::Release);
                        next_gw_probe_ms = now_ms.saturating_add(ONLINK_GW_REPROBE_MS);
                    }
                }
            } else if now_ms >= next_gw_probe_ms {
                ONLINK_GW.want_arp_probe.store(true, Ordering::Release);
                next_gw_probe_ms = now_ms.saturating_add(1_000);
            }
        }

        if !ip_logged
            && let Some(entry) = stack.iface(iface).ip_addrs().first().copied()
            && let IpAddr::V4(v4) = entry.cidr.address()
        {
            let o = v4.octets();
            self_ipv4 = Some(o);
            if cluster_size > 1 {
                let listen_port = peer_addrs
                    .map(|addrs| addrs[(node_id - 1) as usize].1)
                    .unwrap_or(PEER_PORT);
                if let Some(addrs) = peer_addrs {
                    for (idx, &(peer_ip, _)) in addrs.iter().enumerate() {
                        if idx != (node_id - 1) as usize && peer_ip == o {
                            uprintln!(
                                "{TAG}: FAIL local DHCPv4 {}.{}.{}.{} belongs to cluster node {} (this image is node {}) -- refusing duplicate Raft identity",
                                o[0], o[1], o[2], o[3], idx + 1, node_id
                            );
                            return Err(SysError::InvalidArg);
                        }
                    }
                    let (expected_ip, _) = addrs[(node_id - 1) as usize];
                    if expected_ip != o {
                        uprintln!(
                            "EL0[netd]: WARN local dhcpv4 {}.{}.{}.{} differs from ALAKIR_PEER_ADDRS[node={}] {}.{}.{}.{}",
                            o[0], o[1], o[2], o[3],
                            node_id,
                            expected_ip[0], expected_ip[1], expected_ip[2], expected_ip[3],
                        );
                    }
                }
                uprintln!(
                    "EL0[netd]: dhcpv4 up ip={}.{}.{}.{}/{}, listening on :{} (http), :{} (public http), :{} (public https), :{} (mTLS admin), :{} (mTLS peer)",
                    o[0], o[1], o[2], o[3],
                    entry.cidr.prefix_len(),
                    HTTP_PORT,
                    PUBLIC_HTTP_PORT,
                    PUBLIC_HTTPS_PORT,
                    ADMIN_TLS_PORT,
                    listen_port
                );
            } else {
                uprintln!(
                    "EL0[netd]: dhcpv4 up ip={}.{}.{}.{}/{}, listening on :{} (http), :{} (public http), :{} (public https), :{} (mTLS admin)",
                    o[0], o[1], o[2], o[3],
                    entry.cidr.prefix_len(),
                    HTTP_PORT,
                    PUBLIC_HTTP_PORT,
                    PUBLIC_HTTPS_PORT,
                    ADMIN_TLS_PORT
                );
            }
            ip_logged = true;
        }

        // Accept queued plain HTTP (:8080) connections (stop once shutting down).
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
                    sock.set_timeout(Some(Duration::from_secs(10)));
                    conn.active = true;
                    conn.in_flight_req_id = None;
                    conn.in_flight_target = None;
                    conn.req_is_head = false;
                    conn.req_len = 0;
                    release_large_slot(conn, &mut large_used);
                    conn.tx_off = 0;
                    conn.tx_len = 0;
                    conn.replied = false;
                    conn.deadline_ms = now_ms.saturating_add(CONN_IDLE_TIMEOUT_MS);
                    conn.hard_deadline_ms = now_ms.saturating_add(CONN_HARD_TIMEOUT_MS);
                }
            }

            // Accept queued native PostgreSQL v3 (:5432) connections.
            for pg in &mut pg_conns {
                if pg.active {
                    continue;
                }
                let Some(token) = stack.tcp_listener(pg_listener).accept() else {
                    break;
                };
                let mut sock = stack.tcp_socket(pg.handle);
                if sock.accept(token).is_ok() {
                    sock.set_timeout(Some(Duration::from_secs(30)));
                    pg.active = true;
                    pg.started = false;
                    pg.closing = false;
                    pg.in_ext_error = false;
                    pg.branch_len = 0;
                    pg.rx_len = 0;
                    pg.in_flight_req_id = None;
                    pg.deadline_ms = now_ms.saturating_add(PG_STARTUP_TIMEOUT_MS);
                }
            }
        }

        // 0. Flush any deferred `TLS_NET_CLOSED` notifications before accepting/reading new data
        //    so `tlsd` never leaks session slots on transient `tls_sq` saturation.
        let mut notify_tlsd = false;
        for slot in &mut tls_socks {
            if slot.pending_closed_cid != 0 {
                match tls_sq.try_push(TlsNetRec::ctrl(slot.pending_closed_cid, TLS_NET_CLOSED, 0)) {
                    Ok(()) => {
                        slot.pending_closed_cid = 0;
                        slot.busy = false;
                        notify_tlsd = true;
                    }
                    Err(RingErr::Full | RingErr::TooLarge) => break,
                    Err(RingErr::CorruptPeer) => {
                        uprintln!("{TAG}: tlsd SQ ring corrupt -- exiting loudly");
                        return Err(SysError::Fault);
                    }
                }
            }
        }

        // Bridge opaque TLS ciphertext sockets (:8443 admin mTLS + :9000 Raft peer mTLS) <-> `tlsd`.
        if shutdown_deadline_ms.is_none() {
            // 1. Accept inbound :8443 Admin mTLS connections.
            for slot in &mut tls_socks {
                if slot.kind != TlsSockKind::Admin || slot.busy {
                    continue;
                }
                let Some(token) = stack.tcp_listener(admin_listener).accept() else {
                    break;
                };
                let mut sock = stack.tcp_socket(slot.handle);
                if sock.accept(token).is_ok() {
                    sock.set_timeout(Some(Duration::from_secs(12)));
                    let cid = alloc_tls_conn_id(&mut next_tls_conn_id);
                    match tls_sq.try_push(TlsNetRec::ctrl(cid, TLS_NET_OPEN_SERVER_ADMIN, 0)) {
                        Ok(()) => {
                            slot.busy = true;
                            slot.conn_id = cid;
                            slot.closing = false;
                            slot.close_after_stash = false;
                            slot.eof_sent = false;
                            slot.tx_stash_off = 0;
                            slot.tx_stash_len = 0;
                            slot.tx_stash_since_ms = 0;
                            slot.tx_received_from_tlsd = 0;
                            slot.tx_acked_to_tlsd = 0;
                            slot.hard_deadline_ms = 0;
                            slot.deadline_ms = now_ms.saturating_add(ADMIN_TLS_TIMEOUT_MS);
                            notify_tlsd = true;
                        }
                        Err(RingErr::Full | RingErr::TooLarge) => sock.abort(),
                        Err(RingErr::CorruptPeer) => {
                            uprintln!("{TAG}: tlsd SQ ring corrupt -- exiting loudly");
                            return Err(SysError::Fault);
                        }
                    }
                }
            }

            // 1b. Accept inbound :443 Public HTTPS connections (opaque ciphertext -> `tlsd`).
            for slot in &mut tls_socks {
                if slot.kind != TlsSockKind::PublicHttps || slot.busy {
                    continue;
                }
                let Some(token) = stack.tcp_listener(https_listener).accept() else {
                    break;
                };
                let mut sock = stack.tcp_socket(slot.handle);
                if sock.accept(token).is_ok() {
                    sock.set_timeout(Some(Duration::from_secs(12)));
                    let cid = alloc_tls_conn_id(&mut next_tls_conn_id);
                    match tls_sq.try_push(TlsNetRec::ctrl(
                        cid,
                        TLS_NET_OPEN_SERVER_PUBLIC_HTTPS,
                        0,
                    )) {
                        Ok(()) => {
                            slot.busy = true;
                            slot.conn_id = cid;
                            slot.closing = false;
                            slot.close_after_stash = false;
                            slot.eof_sent = false;
                            slot.tx_stash_off = 0;
                            slot.tx_stash_len = 0;
                            slot.tx_stash_since_ms = 0;
                            slot.tx_received_from_tlsd = 0;
                            slot.tx_acked_to_tlsd = 0;
                            slot.hard_deadline_ms =
                                now_ms.saturating_add(PUBLIC_HTTPS_HARD_TIMEOUT_MS);
                            slot.deadline_ms =
                                now_ms.saturating_add(PUBLIC_HTTPS_IDLE_TIMEOUT_MS);
                            notify_tlsd = true;
                        }
                        Err(RingErr::Full | RingErr::TooLarge) => sock.abort(),
                        Err(RingErr::CorruptPeer) => {
                            uprintln!("{TAG}: tlsd SQ ring corrupt -- exiting loudly");
                            return Err(SysError::Fault);
                        }
                    }
                }
            }

            // 2. Maintain :9000 Raft peer mTLS mesh in 3-node cluster mode (after DHCPv4 is up).
            if cluster_size > 1 && ip_logged {
                if let Some(pl) = peer_listener {
                    for slot in &mut tls_socks {
                        if slot.kind != TlsSockKind::PeerIn || slot.busy {
                            continue;
                        }
                        // When static cloud peer IPs are configured, filter inbound `:9000` SYNs
                        // BEFORE sending SYN|ACK or allocating a socket/TLS session so public-Internet
                        // scanners can never exhaust `MAX_PEER_IN_CONNS = 4`.
                        let mut accepted_token = None;
                        for _ in 0..16 {
                            let Some(tok) = stack.tcp_listener(pl).accept() else {
                                break;
                            };
                            if let Some(addrs) = peer_addrs {
                                let src = tok.remote_addr().addr;
                                let allowed = addrs.iter().enumerate().any(|(idx, &(ip, _))| {
                                    idx != (node_id - 1) as usize
                                        && src == IpAddr::V4(Ipv4Addr::from(ip))
                                });
                                if !allowed {
                                    continue;
                                }
                            }
                            accepted_token = Some(tok);
                            break;
                        }
                        let Some(token) = accepted_token else {
                            break;
                        };
                        let mut sock = stack.tcp_socket(slot.handle);
                        if sock.accept(token).is_ok() {
                            sock.set_timeout(Some(Duration::from_secs(10)));
                            let cid = alloc_tls_conn_id(&mut next_tls_conn_id);
                            match tls_sq.try_push(TlsNetRec::ctrl(cid, TLS_NET_OPEN_SERVER_PEER, 0))
                            {
                                Ok(()) => {
                                    slot.busy = true;
                                    slot.conn_id = cid;
                                    slot.closing = false;
                                    slot.close_after_stash = false;
                                    slot.eof_sent = false;
                                    slot.tx_stash_off = 0;
                                    slot.tx_stash_len = 0;
                                    slot.tx_stash_since_ms = 0;
                                    slot.tx_received_from_tlsd = 0;
                                    slot.tx_acked_to_tlsd = 0;
                                    slot.hard_deadline_ms = 0;
                                    slot.deadline_ms = now_ms.saturating_add(PEER_IDLE_TIMEOUT_MS);
                                    notify_tlsd = true;
                                }
                                Err(RingErr::Full | RingErr::TooLarge) => sock.abort(),
                                Err(RingErr::CorruptPeer) => {
                                    uprintln!("{TAG}: tlsd SQ ring corrupt -- exiting loudly");
                                    return Err(SysError::Fault);
                                }
                            }
                        }
                    }
                }

                // Keep persistent outbound peer TCP sockets connected & hand off to `tlsd` once Established.
                // On cloud `/32` links (e.g. Hetzner CAX21), wait until both DHCPv4 and the on-link
                // gateway ARP MAC are active so initial SYNs are never blackholed before ARP resolves.
                let net_ready = self_ipv4.is_some()
                    && (ONLINK_GW.gw_ip_be.load(Ordering::Acquire) == 0
                        || last_gw_mac_inserted.is_some());
                for slot in &mut tls_socks {
                    let TlsSockKind::PeerOut { remote_node } = slot.kind else {
                        continue;
                    };
                    if remote_node == node_id {
                        continue;
                    }
                    let mut sock = stack.tcp_socket(slot.handle);
                    if !slot.busy {
                        if matches!(sock.state(), TcpState::CloseWait | TcpState::TimeWait) {
                            sock.abort();
                        }
                        if !sock.is_open() && net_ready && now_ms >= slot.next_connect_ms {
                            let (remote_ip, remote_port) = if let Some(addrs) = peer_addrs {
                                let (ip, port) = addrs[(remote_node - 1) as usize];
                                if self_ipv4 == Some(ip) {
                                    slot.next_connect_ms = now_ms.saturating_add(PEER_RECONNECT_MS);
                                    continue;
                                }
                                (Ipv4Addr::from(ip), port)
                            } else {
                                (
                                    Ipv4Addr::new(10, 0, 2, 2),
                                    qemu_peer_base_port.wrapping_add(remote_node as u16),
                                )
                            };
                            let _ = sock.connect((IpAddr::V4(remote_ip), remote_port), 0u16);
                            sock.set_timeout(Some(Duration::from_secs(10)));
                            slot.next_connect_ms = now_ms.saturating_add(PEER_RECONNECT_MS);
                        } else if sock.state() == TcpState::Established {
                            let cid = alloc_tls_conn_id(&mut next_tls_conn_id);
                            match tls_sq.try_push(TlsNetRec::ctrl(
                                cid,
                                TLS_NET_OPEN_CLIENT_PEER,
                                remote_node as u32,
                            )) {
                                Ok(()) => {
                                    slot.busy = true;
                                    slot.conn_id = cid;
                                    slot.closing = false;
                                    slot.close_after_stash = false;
                                    slot.eof_sent = false;
                                    slot.tx_stash_off = 0;
                                    slot.tx_stash_len = 0;
                                    slot.tx_stash_since_ms = 0;
                                    slot.tx_received_from_tlsd = 0;
                                    slot.tx_acked_to_tlsd = 0;
                                    slot.hard_deadline_ms = 0;
                                    slot.deadline_ms = now_ms.saturating_add(PEER_IDLE_TIMEOUT_MS);
                                    notify_tlsd = true;
                                }
                                Err(RingErr::Full | RingErr::TooLarge) => {}
                                Err(RingErr::CorruptPeer) => {
                                    uprintln!("{TAG}: tlsd SQ ring corrupt -- exiting loudly");
                                    return Err(SysError::Fault);
                                }
                            }
                        }
                    }
                }

                // Periodic 50 ms Raft tick wakeup so `core-raft` drives heartbeats/elections when idle.
                if now_ms >= last_tick_notify_ms.saturating_add(PEER_TICK_NOTIFY_MS) {
                    last_tick_notify_ms = now_ms;
                    if let Err(e) = user::notify(NETD_CAP_WASM_EP) {
                        uprintln!("{TAG}: wasm-sys tick notify fatal {e} -- exiting loudly");
                        return Err(e);
                    }
                }
            }
        }

        // 2b. Flush per-slot stashed TLS TX ciphertext; abort ONLY an errored or chronically
        //     stalled socket (`TX_STASH_MAX_STALL_MS`) so one slow peer never head-of-line blocks.
        for (sidx, slot) in tls_socks.iter_mut().enumerate() {
            if slot.busy && !slot.closing && slot.tx_stash_off < slot.tx_stash_len {
                let mut sock = stack.tcp_socket(slot.handle);
                let stash = &tls_tx_stashes[sidx];
                let mut abort_slot = false;
                match sock.send_slice(&stash[slot.tx_stash_off..slot.tx_stash_len]) {
                    Ok(n) => {
                        slot.tx_stash_off += n;
                        if n > 0 {
                            slot.tx_stash_since_ms = now_ms;
                            if matches!(slot.kind, TlsSockKind::PeerIn | TlsSockKind::PeerOut { .. }) {
                                slot.deadline_ms = now_ms.saturating_add(PEER_IDLE_TIMEOUT_MS);
                            } else if slot.kind == TlsSockKind::Egress {
                                slot.deadline_ms = now_ms
                                    .saturating_add(EGRESS_TLS_TIMEOUT_MS)
                                    .min(slot.hard_deadline_ms);
                            } else if slot.kind == TlsSockKind::PublicHttps {
                                slot.deadline_ms = now_ms
                                    .saturating_add(PUBLIC_HTTPS_IDLE_TIMEOUT_MS)
                                    .min(slot.hard_deadline_ms);
                            }
                        }
                        if slot.tx_stash_off >= slot.tx_stash_len {
                            slot.tx_stash_off = 0;
                            slot.tx_stash_len = 0;
                            slot.tx_stash_since_ms = 0;
                            if slot.close_after_stash {
                                slot.close_after_stash = false;
                                slot.closing = true;
                                slot.deadline_ms = now_ms.saturating_add(CONN_CLOSE_GRACE_MS);
                                sock.close();
                            }
                        } else if now_ms >= slot.tx_stash_since_ms.saturating_add(TX_STASH_MAX_STALL_MS) {
                            abort_slot = true;
                        }
                    }
                    Err(_) => abort_slot = true,
                }
                if abort_slot {
                    abort_tls_slot(slot, &mut sock, &mut tls_sq, &mut notify_tlsd, now_ms)?;
                }
            }
        }

        // 3. Always drain outbound egress connect requests, encrypted TX ciphertext, and close
        //    commands from `tlsd` (per-slot TX backpressure avoids global head-of-line blocking).
        //    Guard `tls_sq` free headroom before popping so `TLS_NET_CLOSED` on `!opened` is never lost!
        for _ in 0..TLS_RING_CAP {
            match tls_sq.used_slots() {
                Ok(used) if used + 2 >= TLS_RING_CAP => break,
                Ok(_) => {}
                Err(_) => {
                    uprintln!("{TAG}: tlsd SQ ring corrupt -- exiting loudly");
                    return Err(SysError::Fault);
                }
            }
            let rec = match tls_cq.try_pop() {
                Ok(Some(r)) => r,
                Ok(None) => break,
                Err(_) => {
                    uprintln!("{TAG}: tlsd CQ ring corrupt -- exiting loudly");
                    return Err(SysError::Fault);
                }
            };
            if rec.op == TLS_NET_OPEN_CLIENT_EGRESS {
                let port = rec.arg as u16;
                let dst_ip = [rec.data[0], rec.data[1], rec.data[2], rec.data[3]];
                let opened = if ip_logged
                    && shutdown_deadline_ms.is_none()
                    && rec.conn_id != 0
                    && port != 0
                    && rec.len == 4
                    && self_ipv4 != Some(dst_ip)
                    && let Some(slot) = tls_socks
                        .iter_mut()
                        .find(|s| s.kind == TlsSockKind::Egress && !s.busy)
                {
                    let mut sock = stack.tcp_socket(slot.handle);
                    let ip = Ipv4Addr::from(dst_ip);
                    if !sock.is_open() && sock.connect((IpAddr::V4(ip), port), 0u16).is_ok() {
                        sock.set_timeout(Some(Duration::from_secs(12)));
                        slot.busy = true;
                        slot.conn_id = rec.conn_id;
                        slot.awaiting_connect = true;
                        slot.closing = false;
                        slot.eof_sent = false;
                        slot.tx_stash_off = 0;
                        slot.tx_stash_len = 0;
                        slot.tx_stash_since_ms = 0;
                        slot.tx_received_from_tlsd = 0;
                        slot.tx_acked_to_tlsd = 0;
                        slot.deadline_ms = now_ms.saturating_add(EGRESS_TLS_TIMEOUT_MS);
                        slot.hard_deadline_ms = now_ms.saturating_add(EGRESS_TLS_HARD_TIMEOUT_MS);
                        true
                    } else {
                        false
                    }
                } else {
                    false
                };
                if !opened {
                    match tls_sq.try_push(TlsNetRec::ctrl(rec.conn_id, TLS_NET_CLOSED, 0)) {
                        Ok(()) => notify_tlsd = true,
                        Err(RingErr::Full | RingErr::TooLarge) => {}
                        Err(RingErr::CorruptPeer) => {
                            uprintln!("{TAG}: tlsd SQ ring corrupt -- exiting loudly");
                            return Err(SysError::Fault);
                        }
                    }
                }
                continue;
            }
            if rec.op == TLS_NET_DNS_SET_SERVER {
                if rec.len == 4 && rec.arg > 0 && rec.arg <= 65535 {
                    dns_override = Some((
                        [rec.data[0], rec.data[1], rec.data[2], rec.data[3]],
                        rec.arg as u16,
                    ));
                } else if rec.len == 0 {
                    dns_override = None;
                }
                // Cancel any in-flight queries bound to the previous DNS server!
                for (i, slot) in dns_slots.iter_mut().enumerate() {
                    if slot.active {
                        slot.active = false;
                        stack.udp_socket(dns_udp_handles[i]).close();
                    }
                }
                continue;
            }
            if rec.op == TLS_NET_DNS_QUERY {
                let hlen = (rec.len as usize).min(TLS_CHUNK_BYTES);
                let host = &rec.data[..hlen];
                let queued = if ip_logged
                    && shutdown_deadline_ms.is_none()
                    && rec.conn_id != 0
                    && hlen > 0
                    && hlen <= 253
                    && is_valid_hostname(host)
                {
                    let slot_idx = dns_slots
                        .iter()
                        .position(|s| !s.active)
                        .unwrap_or_else(|| {
                            // Evict oldest active slot so superseded queries never starve fresh lookups.
                            dns_slots
                                .iter()
                                .enumerate()
                                .min_by_key(|(_, s)| s.started_ms)
                                .map_or(0, |(idx, _)| idx)
                        });
                    if dns_slots[slot_idx].active && dns_slots[slot_idx].query_id != 0 {
                        let evicted_qid = dns_slots[slot_idx].query_id;
                        match tls_sq.try_push(TlsNetRec::ctrl(evicted_qid, TLS_NET_DNS_RESULT, 0)) {
                            Ok(()) => notify_tlsd = true,
                            Err(RingErr::Full | RingErr::TooLarge) => {}
                            Err(RingErr::CorruptPeer) => {
                                uprintln!("{TAG}: tlsd SQ ring corrupt -- exiting loudly");
                                return Err(SysError::Fault);
                            }
                        }
                    }
                    let (srv_ip, srv_port) = dns_override
                        .or_else(|| {
                            stack
                                .iface(iface)
                                .dhcpv4_lease()
                                .and_then(|l| {
                                    l.dns_servers
                                        .iter()
                                        .copied()
                                        .find(|ip| is_valid_dhcp_dns_ip(ip.octets(), self_ipv4))
                                })
                                .map(|ip| (ip.octets(), 53))
                        })
                        .unwrap_or(DNS_FALLBACK_SERVER);
                    // Unpack CSPRNG 16-bit txid + 14-bit randomized ephemeral UDP port (30-bit entropy!).
                    let txid = (rec.arg & 0xFFFF) as u16;
                    let port_seed = ((rec.arg >> 16) & 0x3FFF) as u16;
                    let mut udp = stack.udp_socket(dns_udp_handles[slot_idx]);
                    if udp.is_open() {
                        udp.close();
                    }
                    let mut bound = false;
                    for attempt in 0..8u16 {
                        let eph_port = 49152u16 + ((port_seed.wrapping_add(attempt * 137)) & 0x3FFF);
                        if udp.bind(eph_port, 0u16).is_ok() {
                            bound = true;
                            break;
                        }
                    }
                    if bound {
                        let slot = &mut dns_slots[slot_idx];
                        slot.active = true;
                        slot.query_id = rec.conn_id;
                        slot.txid = txid;
                        slot.host[..hlen].copy_from_slice(host);
                        slot.host_len = hlen as u8;
                        slot.server_ip = srv_ip;
                        slot.server_port = srv_port;
                        slot.started_ms = now_ms;
                        slot.next_send_ms = now_ms;
                        slot.attempts = 0;
                        true
                    } else {
                        dns_slots[slot_idx].active = false;
                        false
                    }
                } else {
                    false
                };
                if !queued {
                    match tls_sq.try_push(TlsNetRec::ctrl(rec.conn_id, TLS_NET_DNS_RESULT, 0)) {
                        Ok(()) => notify_tlsd = true,
                        Err(RingErr::Full | RingErr::TooLarge) => {}
                        Err(RingErr::CorruptPeer) => {
                            uprintln!("{TAG}: tlsd SQ ring corrupt -- exiting loudly");
                            return Err(SysError::Fault);
                        }
                    }
                }
                continue;
            }
            let Some((sidx, slot)) = tls_socks
                .iter_mut()
                .enumerate()
                .find(|(_, s)| s.busy && !s.closing && s.conn_id == rec.conn_id)
            else {
                continue;
            };
            let mut sock = stack.tcp_socket(slot.handle);
            match rec.op {
                TLS_NET_TX_DATA => {
                    let len = (rec.len as usize).min(TLS_CHUNK_BYTES);
                    if len > 0 {
                        slot.tx_received_from_tlsd =
                            slot.tx_received_from_tlsd.saturating_add(len as u64);
                        let mut abort_slot = false;
                        let stash = &mut tls_tx_stashes[sidx];
                        if slot.tx_stash_off < slot.tx_stash_len {
                            let rem = slot.tx_stash_len - slot.tx_stash_off;
                            if slot.tx_stash_off > 0 {
                                stash.copy_within(slot.tx_stash_off..slot.tx_stash_len, 0);
                                slot.tx_stash_off = 0;
                                slot.tx_stash_len = rem;
                            }
                            if rem + len <= TLS_TX_STASH_CAP {
                                stash[rem..rem + len].copy_from_slice(&rec.data[..len]);
                                slot.tx_stash_len = rem + len;
                            } else {
                                abort_slot = true;
                            }
                        } else {
                            match sock.send_slice(&rec.data[..len]) {
                                Ok(n) if n == len => {
                                    if matches!(
                                        slot.kind,
                                        TlsSockKind::PeerIn | TlsSockKind::PeerOut { .. }
                                    ) {
                                        slot.deadline_ms = now_ms.saturating_add(PEER_IDLE_TIMEOUT_MS);
                                    } else if slot.kind == TlsSockKind::Egress {
                                        slot.deadline_ms = now_ms
                                            .saturating_add(EGRESS_TLS_TIMEOUT_MS)
                                            .min(slot.hard_deadline_ms);
                                    } else if slot.kind == TlsSockKind::PublicHttps {
                                        slot.deadline_ms = now_ms
                                            .saturating_add(PUBLIC_HTTPS_IDLE_TIMEOUT_MS)
                                            .min(slot.hard_deadline_ms);
                                    }
                                }
                                Ok(n) => {
                                    let rem = len - n;
                                    stash[..rem].copy_from_slice(&rec.data[n..len]);
                                    slot.tx_stash_off = 0;
                                    slot.tx_stash_len = rem;
                                    slot.tx_stash_since_ms = now_ms;
                                    if n > 0 {
                                        if matches!(
                                            slot.kind,
                                            TlsSockKind::PeerIn | TlsSockKind::PeerOut { .. }
                                        ) {
                                            slot.deadline_ms =
                                                now_ms.saturating_add(PEER_IDLE_TIMEOUT_MS);
                                        } else if slot.kind == TlsSockKind::Egress {
                                            slot.deadline_ms = now_ms
                                                .saturating_add(EGRESS_TLS_TIMEOUT_MS)
                                                .min(slot.hard_deadline_ms);
                                        } else if slot.kind == TlsSockKind::PublicHttps {
                                            slot.deadline_ms = now_ms
                                                .saturating_add(PUBLIC_HTTPS_IDLE_TIMEOUT_MS)
                                                .min(slot.hard_deadline_ms);
                                        }
                                    }
                                }
                                Err(_) => abort_slot = true,
                            }
                        }
                        if abort_slot {
                            abort_tls_slot(slot, &mut sock, &mut tls_sq, &mut notify_tlsd, now_ms)?;
                        }
                    }
                }
                TLS_NET_CLOSE => {
                    slot.conn_id = 0;
                    slot.awaiting_connect = false;
                    if slot.tx_stash_off < slot.tx_stash_len {
                        // Drain remaining TLS ciphertext (and `close_notify`) before TCP FIN.
                        slot.close_after_stash = true;
                    } else {
                        slot.closing = true;
                        slot.close_after_stash = false;
                        slot.tx_stash_off = 0;
                        slot.tx_stash_len = 0;
                        slot.tx_stash_since_ms = 0;
                        slot.deadline_ms = now_ms.saturating_add(CONN_CLOSE_GRACE_MS);
                        sock.close();
                    }
                }
                _ => {}
            }
        }

        // 4. Notify established egress sockets, pump inbound ciphertext -> `tlsd` (`SHM_NET_TLS` SQ),
        //    and reap closed / timed-out TLS sockets cleanly.
        for slot in &mut tls_socks {
            if !slot.busy || slot.pending_closed_cid != 0 {
                continue;
            }
            let mut sock = stack.tcp_socket(slot.handle);
            if !slot.closing && slot.conn_id != 0 {
                if slot.awaiting_connect && sock.state() == TcpState::Established {
                    match tls_sq.try_push(TlsNetRec::ctrl(
                        slot.conn_id,
                        TLS_NET_OPEN_CLIENT_EGRESS,
                        0,
                    )) {
                        Ok(()) => {
                            slot.awaiting_connect = false;
                            notify_tlsd = true;
                        }
                        Err(RingErr::Full | RingErr::TooLarge) => {}
                        Err(RingErr::CorruptPeer) => {
                            uprintln!("{TAG}: tlsd SQ ring corrupt -- exiting loudly");
                            return Err(SysError::Fault);
                        }
                    }
                }
                if !slot.awaiting_connect {
                    // Replenish per-connection TX credit back to `tlsd` as TCP ACKs drain `tls_tx`.
                    let in_netd = (sock.send_queue()
                        .saturating_add(slot.tx_stash_len.saturating_sub(slot.tx_stash_off)))
                        as u64;
                    let drained = slot.tx_received_from_tlsd.saturating_sub(in_netd);
                    let ack_delta = drained.saturating_sub(slot.tx_acked_to_tlsd);
                    if ack_delta >= 4096 || (ack_delta > 0 && in_netd == 0) {
                        let used = match tls_sq.used_slots() {
                            Ok(u) => u,
                            Err(_) => {
                                uprintln!("{TAG}: tlsd SQ ring corrupt -- exiting loudly");
                                return Err(SysError::Fault);
                            }
                        };
                        if used + 2 < TLS_RING_CAP {
                            let send_ack = ack_delta.min(u32::MAX as u64) as u32;
                            match tls_sq.try_push(TlsNetRec::ctrl(
                                slot.conn_id,
                                TLS_NET_TX_ACK,
                                send_ack,
                            )) {
                                Ok(()) => {
                                    slot.tx_acked_to_tlsd =
                                        slot.tx_acked_to_tlsd.saturating_add(send_ack as u64);
                                    notify_tlsd = true;
                                }
                                Err(RingErr::Full | RingErr::TooLarge) => {}
                                Err(RingErr::CorruptPeer) => {
                                    uprintln!("{TAG}: tlsd SQ ring corrupt -- exiting loudly");
                                    return Err(SysError::Fault);
                                }
                            }
                        }
                    }
                    while sock.can_recv() {
                        let used = match tls_sq.used_slots() {
                            Ok(u) => u,
                            Err(_) => {
                                uprintln!("{TAG}: tlsd SQ ring corrupt -- exiting loudly");
                                return Err(SysError::Fault);
                            }
                        };
                        // Reserve 2 `tls_sq` slots for control/CLOSED notifications.
                        if used + 2 >= TLS_RING_CAP {
                            break;
                        }
                        let mut rx_rec = TlsNetRec::ctrl(slot.conn_id, TLS_NET_RX_DATA, 0);
                        match sock.recv_slice(&mut rx_rec.data) {
                            Ok(n) if n > 0 => {
                                if matches!(slot.kind, TlsSockKind::PeerIn | TlsSockKind::PeerOut { .. }) {
                                    slot.deadline_ms = now_ms.saturating_add(PEER_IDLE_TIMEOUT_MS);
                                } else if slot.kind == TlsSockKind::Egress {
                                    slot.deadline_ms = now_ms
                                        .saturating_add(EGRESS_TLS_TIMEOUT_MS)
                                        .min(slot.hard_deadline_ms);
                                } else if slot.kind == TlsSockKind::PublicHttps {
                                    slot.deadline_ms = now_ms
                                        .saturating_add(PUBLIC_HTTPS_IDLE_TIMEOUT_MS)
                                        .min(slot.hard_deadline_ms);
                                }
                                rx_rec.len = n as u32;
                                match tls_sq.try_push(rx_rec) {
                                    Ok(()) => notify_tlsd = true,
                                    Err(RingErr::Full | RingErr::TooLarge) => break,
                                    Err(RingErr::CorruptPeer) => {
                                        uprintln!("{TAG}: tlsd SQ ring corrupt -- exiting loudly");
                                        return Err(SysError::Fault);
                                    }
                                }
                            }
                            _ => break,
                        }
                    }
                    if slot.kind == TlsSockKind::PublicHttps
                        && sock.state() == TcpState::CloseWait
                        && !sock.can_recv()
                        && !slot.eof_sent
                    {
                        let used = match tls_sq.used_slots() {
                            Ok(u) => u,
                            Err(_) => {
                                uprintln!("{TAG}: tlsd SQ ring corrupt -- exiting loudly");
                                return Err(SysError::Fault);
                            }
                        };
                        if used + 2 < TLS_RING_CAP {
                            match tls_sq.try_push(TlsNetRec::ctrl(
                                slot.conn_id,
                                TLS_NET_RX_EOF,
                                0,
                            )) {
                                Ok(()) => {
                                    slot.eof_sent = true;
                                    notify_tlsd = true;
                                }
                                Err(RingErr::Full | RingErr::TooLarge) => {}
                                Err(RingErr::CorruptPeer) => {
                                    uprintln!("{TAG}: tlsd SQ ring corrupt -- exiting loudly");
                                    return Err(SysError::Fault);
                                }
                            }
                        }
                    }
                }
                if now_ms >= slot.deadline_ms {
                    sock.abort();
                }
            } else if (slot.closing || slot.close_after_stash) && now_ms >= slot.deadline_ms {
                sock.abort();
            }

            // Never abort an active Admin or PublicHttps session on client half-close (`CloseWait`)
            // while awaiting reply; only abort `CloseWait` once closing or on other drained sockets.
            if sock.state() == TcpState::TimeWait
                || (sock.state() == TcpState::CloseWait
                    && !sock.can_recv()
                    && (slot.closing
                        || !matches!(slot.kind, TlsSockKind::Admin | TlsSockKind::PublicHttps)))
            {
                sock.abort();
            }
            if !sock.is_open() {
                let old_cid = slot.conn_id;
                slot.conn_id = 0;
                slot.awaiting_connect = false;
                slot.closing = false;
                slot.close_after_stash = false;
                slot.eof_sent = false;
                slot.tx_stash_off = 0;
                slot.tx_stash_len = 0;
                slot.tx_received_from_tlsd = 0;
                slot.tx_acked_to_tlsd = 0;
                if old_cid != 0 {
                    match tls_sq.try_push(TlsNetRec::ctrl(old_cid, TLS_NET_CLOSED, 0)) {
                        Ok(()) => {
                            slot.busy = false;
                            notify_tlsd = true;
                        }
                        Err(RingErr::Full | RingErr::TooLarge) => slot.pending_closed_cid = old_cid,
                        Err(RingErr::CorruptPeer) => {
                            uprintln!("{TAG}: tlsd SQ ring corrupt -- exiting loudly");
                            return Err(SysError::Fault);
                        }
                    }
                } else {
                    slot.busy = false;
                }
            }
        }

        // 4b. Pump live UDP DNS `A`-record queries/responses (1 per-query ephemeral UDP socket per slot!).
        if ip_logged {
            for (sidx, slot) in dns_slots.iter_mut().enumerate() {
                if !slot.active {
                    continue;
                }
                let mut udp = stack.udp_socket(dns_udp_handles[sidx]);
                // Send initial or retry DNS query.
                if slot.attempts < 2 && now_ms >= slot.next_send_ms {
                    let host = &slot.host[..slot.host_len as usize];
                    if let Some(pkt_len) = encode_dns_a_query(dns_pkt_buf, slot.txid, host) {
                        let dest = (IpAddr::V4(Ipv4Addr::from(slot.server_ip)), slot.server_port);
                        if udp.send_slice(&dns_pkt_buf[..pkt_len], dest).is_ok() {
                            slot.attempts += 1;
                            slot.next_send_ms = now_ms.saturating_add(DNS_RETRY_MS);
                        }
                    } else {
                        slot.attempts = 2;
                        slot.started_ms = 0;
                    }
                }
                // Check `tls_sq` headroom BEFORE dequeuing UDP datagrams so valid replies are never lost!
                for _ in 0..4 {
                    if !slot.active || !udp.can_recv() {
                        break;
                    }
                    let used = match tls_sq.used_slots() {
                        Ok(u) => u,
                        Err(_) => {
                            uprintln!("{TAG}: tlsd SQ ring corrupt -- exiting loudly");
                            return Err(SysError::Fault);
                        }
                    };
                    if used + 2 >= TLS_RING_CAP {
                        break;
                    }
                    let (n, meta) = match udp.recv_slice(dns_pkt_buf) {
                        Ok(v) => v,
                        Err(xarxa::udp::RecvError::Truncated) => continue,
                        Err(_) => break,
                    };
                    let IpAddr::V4(src_v4) = meta.remote_addr.addr;
                    if src_v4.octets() != slot.server_ip || meta.remote_addr.port != slot.server_port
                    {
                        continue;
                    }
                    let host = &slot.host[..slot.host_len as usize];
                    match decode_dns_a_response_status(&dns_pkt_buf[..n], slot.txid, host) {
                        DnsDecode::Ok(resp) => {
                            let mut ip_bytes = [0u8; 16];
                            for i in 0..resp.count {
                                ip_bytes[i * 4..i * 4 + 4].copy_from_slice(&resp.addrs[i]);
                            }
                            let rec = TlsNetRec::with_data(
                                slot.query_id,
                                TLS_NET_DNS_RESULT,
                                resp.min_ttl,
                                &ip_bytes[..resp.count * 4],
                            );
                            match tls_sq.try_push(rec) {
                                Ok(()) => {
                                    slot.active = false;
                                    udp.close();
                                    notify_tlsd = true;
                                }
                                Err(RingErr::Full | RingErr::TooLarge) => {}
                                Err(RingErr::CorruptPeer) => {
                                    uprintln!("{TAG}: tlsd SQ ring corrupt -- exiting loudly");
                                    return Err(SysError::Fault);
                                }
                            }
                        }
                        DnsDecode::Failed => {
                            match tls_sq.try_push(TlsNetRec::ctrl(
                                slot.query_id,
                                TLS_NET_DNS_RESULT,
                                0,
                            )) {
                                Ok(()) => {
                                    slot.active = false;
                                    udp.close();
                                    notify_tlsd = true;
                                }
                                Err(RingErr::Full | RingErr::TooLarge) => {}
                                Err(RingErr::CorruptPeer) => {
                                    uprintln!("{TAG}: tlsd SQ ring corrupt -- exiting loudly");
                                    return Err(SysError::Fault);
                                }
                            }
                        }
                        DnsDecode::Mismatch => {}
                    }
                }
                // Expire timed-out DNS query.
                if slot.active && now_ms.saturating_sub(slot.started_ms) >= DNS_TIMEOUT_MS {
                    let used = match tls_sq.used_slots() {
                        Ok(u) => u,
                        Err(_) => {
                            uprintln!("{TAG}: tlsd SQ ring corrupt -- exiting loudly");
                            return Err(SysError::Fault);
                        }
                    };
                    if used + 2 < TLS_RING_CAP {
                        match tls_sq.try_push(TlsNetRec::ctrl(
                            slot.query_id,
                            TLS_NET_DNS_RESULT,
                            0,
                        )) {
                            Ok(()) => {
                                slot.active = false;
                                udp.close();
                                notify_tlsd = true;
                            }
                            Err(RingErr::Full | RingErr::TooLarge) => {}
                            Err(RingErr::CorruptPeer) => {
                                uprintln!("{TAG}: tlsd SQ ring corrupt -- exiting loudly");
                                return Err(SysError::Fault);
                            }
                        }
                    }
                }
            }
        }

        if notify_tlsd && let Err(e) = user::notify(NETD_CAP_TLS_EP) {
            uprintln!("{TAG}: tlsd notify fatal {e} -- exiting loudly");
            return Err(e);
        }

        // Bridge raw public HTTP (:80) sockets <-> `ingressd` (`SHM_NET_INGRESS`) for ACME HTTP-01 & 308 redirect.
        // Fault isolation: if `ingressd` dies or corrupts `SHM_NET_INGRESS`, quarantine `:80` only
        // and abort active `:80` sockets without bringing down `netd` (`:8080`, `:5432`, `:8443`, `:9000`).
        let mut notify_ingressd = false;
        let mut quarantine_pub80 = false;
        if !ingress_dead {
            for slot in &mut pub80_socks {
                if slot.pending_closed_cid != 0 {
                    match ingress_sq
                        .try_push(TlsNetRec::ctrl(slot.pending_closed_cid, TLS_NET_CLOSED, 0))
                    {
                        Ok(()) => {
                            slot.pending_closed_cid = 0;
                            slot.busy = false;
                            notify_ingressd = true;
                        }
                        Err(RingErr::Full | RingErr::TooLarge) => break,
                        Err(RingErr::CorruptPeer) => {
                            quarantine_pub80 = true;
                            break;
                        }
                    }
                }
            }
        }
        if !ingress_dead && !quarantine_pub80 && shutdown_deadline_ms.is_none() {
            for slot in &mut pub80_socks {
                if slot.busy {
                    continue;
                }
                let Some(token) = stack.tcp_listener(pub80_listener).accept() else {
                    break;
                };
                let mut sock = stack.tcp_socket(slot.handle);
                if sock.accept(token).is_ok() {
                    sock.set_timeout(Some(Duration::from_secs(6)));
                    let cid = alloc_tls_conn_id(&mut next_pub80_conn_id);
                    match ingress_sq.try_push(TlsNetRec::ctrl(
                        cid,
                        TLS_NET_OPEN_SERVER_PUBLIC_HTTP,
                        0,
                    )) {
                        Ok(()) => {
                            slot.busy = true;
                            slot.conn_id = cid;
                            slot.closing = false;
                            slot.close_after_stash = false;
                            slot.eof_sent = false;
                            slot.tx_stash_off = 0;
                            slot.tx_stash_len = 0;
                            slot.tx_stash_since_ms = 0;
                            slot.tx_received_from_tlsd = 0;
                            slot.tx_acked_to_tlsd = 0;
                            slot.deadline_ms = now_ms.saturating_add(PUBLIC_HTTP_TIMEOUT_MS);
                            notify_ingressd = true;
                        }
                        Err(RingErr::Full | RingErr::TooLarge) => sock.abort(),
                        Err(RingErr::CorruptPeer) => {
                            sock.abort();
                            quarantine_pub80 = true;
                            break;
                        }
                    }
                }
            }
        }
        if !ingress_dead && !quarantine_pub80 {
            for (sidx, slot) in pub80_socks.iter_mut().enumerate() {
                if slot.busy && !slot.closing && slot.tx_stash_off < slot.tx_stash_len {
                    let mut sock = stack.tcp_socket(slot.handle);
                    let stash = &pub80_tx_stashes[sidx];
                    let mut abort_slot = false;
                    match sock.send_slice(&stash[slot.tx_stash_off..slot.tx_stash_len]) {
                        Ok(n) => {
                            slot.tx_stash_off += n;
                            if n > 0 {
                                slot.tx_stash_since_ms = now_ms;
                            }
                            if slot.tx_stash_off >= slot.tx_stash_len {
                                slot.tx_stash_off = 0;
                                slot.tx_stash_len = 0;
                                slot.tx_stash_since_ms = 0;
                                if slot.close_after_stash {
                                    slot.close_after_stash = false;
                                    slot.closing = true;
                                    slot.deadline_ms = now_ms.saturating_add(CONN_CLOSE_GRACE_MS);
                                    sock.close();
                                }
                            } else if now_ms
                                >= slot.tx_stash_since_ms.saturating_add(TX_STASH_MAX_STALL_MS)
                            {
                                abort_slot = true;
                            }
                        }
                        Err(_) => abort_slot = true,
                    }
                    if abort_slot
                        && abort_tls_slot(slot, &mut sock, &mut ingress_sq, &mut notify_ingressd, now_ms)
                            .is_err()
                    {
                        quarantine_pub80 = true;
                        break;
                    }
                }
            }
        }
        if !ingress_dead && !quarantine_pub80 {
            for _ in 0..TLS_RING_CAP {
                let rec = match ingress_cq.try_pop() {
                    Ok(Some(r)) => r,
                    Ok(None) => break,
                    Err(_) => {
                        quarantine_pub80 = true;
                        break;
                    }
                };
                let Some((sidx, slot)) = pub80_socks
                    .iter_mut()
                    .enumerate()
                    .find(|(_, s)| s.busy && !s.closing && s.conn_id == rec.conn_id)
                else {
                    continue;
                };
                let mut sock = stack.tcp_socket(slot.handle);
                match rec.op {
                    TLS_NET_TX_DATA => {
                        let len = (rec.len as usize).min(TLS_CHUNK_BYTES);
                        if len > 0 {
                            slot.tx_received_from_tlsd =
                                slot.tx_received_from_tlsd.saturating_add(len as u64);
                            let mut abort_slot = false;
                            let stash = &mut pub80_tx_stashes[sidx];
                            if slot.tx_stash_off < slot.tx_stash_len {
                                let rem = slot.tx_stash_len - slot.tx_stash_off;
                                if slot.tx_stash_off > 0 {
                                    stash.copy_within(slot.tx_stash_off..slot.tx_stash_len, 0);
                                    slot.tx_stash_off = 0;
                                    slot.tx_stash_len = rem;
                                }
                                if rem + len <= TLS_TX_STASH_CAP {
                                    stash[rem..rem + len].copy_from_slice(&rec.data[..len]);
                                    slot.tx_stash_len = rem + len;
                                } else {
                                    abort_slot = true;
                                }
                            } else {
                                match sock.send_slice(&rec.data[..len]) {
                                    Ok(n) if n == len => {}
                                    Ok(n) => {
                                        let rem = len - n;
                                        stash[..rem].copy_from_slice(&rec.data[n..len]);
                                        slot.tx_stash_off = 0;
                                        slot.tx_stash_len = rem;
                                        slot.tx_stash_since_ms = now_ms;
                                    }
                                    Err(_) => abort_slot = true,
                                }
                            }
                            if abort_slot
                                && abort_tls_slot(
                                    slot,
                                    &mut sock,
                                    &mut ingress_sq,
                                    &mut notify_ingressd,
                                    now_ms,
                                )
                                .is_err()
                            {
                                quarantine_pub80 = true;
                                break;
                            }
                        }
                    }
                    TLS_NET_CLOSE => {
                        slot.conn_id = 0;
                        if slot.tx_stash_off < slot.tx_stash_len {
                            slot.close_after_stash = true;
                        } else {
                            slot.closing = true;
                            slot.close_after_stash = false;
                            slot.deadline_ms = now_ms.saturating_add(CONN_CLOSE_GRACE_MS);
                            sock.close();
                        }
                    }
                    _ => {}
                }
            }
        }
        if !ingress_dead && !quarantine_pub80 {
            for slot in &mut pub80_socks {
                if !slot.busy || slot.pending_closed_cid != 0 {
                    continue;
                }
                let mut sock = stack.tcp_socket(slot.handle);
                if !slot.closing && slot.conn_id != 0 {
                    let in_netd = (sock.send_queue()
                        .saturating_add(slot.tx_stash_len.saturating_sub(slot.tx_stash_off)))
                        as u64;
                    let drained = slot.tx_received_from_tlsd.saturating_sub(in_netd);
                    let ack_delta = drained.saturating_sub(slot.tx_acked_to_tlsd);
                    if ack_delta >= 2048 || (ack_delta > 0 && in_netd == 0) {
                        let used = match ingress_sq.used_slots() {
                            Ok(u) => u,
                            Err(_) => {
                                quarantine_pub80 = true;
                                break;
                            }
                        };
                        if used + 2 < TLS_RING_CAP {
                            let send_ack = ack_delta.min(u32::MAX as u64) as u32;
                            match ingress_sq
                                .try_push(TlsNetRec::ctrl(slot.conn_id, TLS_NET_TX_ACK, send_ack))
                            {
                                Ok(()) => {
                                    slot.tx_acked_to_tlsd =
                                        slot.tx_acked_to_tlsd.saturating_add(send_ack as u64);
                                    notify_ingressd = true;
                                }
                                Err(RingErr::Full | RingErr::TooLarge) => {}
                                Err(RingErr::CorruptPeer) => {
                                    quarantine_pub80 = true;
                                    break;
                                }
                            }
                        }
                    }
                    while sock.can_recv() {
                        let used = match ingress_sq.used_slots() {
                            Ok(u) => u,
                            Err(_) => {
                                quarantine_pub80 = true;
                                break;
                            }
                        };
                        if used + 2 >= TLS_RING_CAP {
                            break;
                        }
                        let mut rx_rec = TlsNetRec::ctrl(slot.conn_id, TLS_NET_RX_DATA, 0);
                        match sock.recv_slice(&mut rx_rec.data) {
                            Ok(n) if n > 0 => {
                                rx_rec.len = n as u32;
                                match ingress_sq.try_push(rx_rec) {
                                    Ok(()) => notify_ingressd = true,
                                    Err(RingErr::Full | RingErr::TooLarge) => break,
                                    Err(RingErr::CorruptPeer) => {
                                        quarantine_pub80 = true;
                                        break;
                                    }
                                }
                            }
                            _ => break,
                        }
                    }
                    if quarantine_pub80 {
                        break;
                    }
                    if sock.state() == TcpState::CloseWait && !sock.can_recv() && !slot.eof_sent {
                        let used = match ingress_sq.used_slots() {
                            Ok(u) => u,
                            Err(_) => {
                                quarantine_pub80 = true;
                                break;
                            }
                        };
                        if used + 2 < TLS_RING_CAP {
                            match ingress_sq.try_push(TlsNetRec::ctrl(
                                slot.conn_id,
                                TLS_NET_RX_EOF,
                                0,
                            )) {
                                Ok(()) => {
                                    slot.eof_sent = true;
                                    notify_ingressd = true;
                                }
                                Err(RingErr::Full | RingErr::TooLarge) => {}
                                Err(RingErr::CorruptPeer) => {
                                    quarantine_pub80 = true;
                                    break;
                                }
                            }
                        }
                    }
                    if now_ms >= slot.deadline_ms {
                        sock.abort();
                    }
                } else if (slot.closing || slot.close_after_stash) && now_ms >= slot.deadline_ms {
                    sock.abort();
                }
                if sock.state() == TcpState::TimeWait
                    || (sock.state() == TcpState::CloseWait && !sock.can_recv() && slot.closing)
                {
                    sock.abort();
                }
                if !sock.is_open() {
                    let old_cid = slot.conn_id;
                    slot.conn_id = 0;
                    slot.closing = false;
                    slot.close_after_stash = false;
                    slot.eof_sent = false;
                    slot.tx_stash_off = 0;
                    slot.tx_stash_len = 0;
                    slot.tx_received_from_tlsd = 0;
                    slot.tx_acked_to_tlsd = 0;
                    if old_cid != 0 {
                        match ingress_sq.try_push(TlsNetRec::ctrl(old_cid, TLS_NET_CLOSED, 0)) {
                            Ok(()) => {
                                slot.busy = false;
                                notify_ingressd = true;
                            }
                            Err(RingErr::Full | RingErr::TooLarge) => {
                                slot.pending_closed_cid = old_cid
                            }
                            Err(RingErr::CorruptPeer) => {
                                quarantine_pub80 = true;
                                break;
                            }
                        }
                    } else {
                        slot.busy = false;
                    }
                }
            }
        }
        if !ingress_dead
            && !quarantine_pub80
            && notify_ingressd
            && let Err(e) = user::notify(NETD_CAP_INGRESS_EP)
        {
            uprintln!("{TAG}: quarantining dead ingressd on notify ({e})");
            quarantine_pub80 = true;
        }
        if quarantine_pub80 {
            if !ingress_dead {
                uprintln!("{TAG}: quarantining ingressd (:80 halted; core services unaffected)");
            }
            ingress_dead = true;
            for slot in &mut pub80_socks {
                let mut sock = stack.tcp_socket(slot.handle);
                if sock.is_open() {
                    sock.abort();
                }
                slot.busy = false;
                slot.conn_id = 0;
                slot.pending_closed_cid = 0;
                slot.closing = false;
                slot.close_after_stash = false;
                slot.eof_sent = false;
                slot.tx_stash_off = 0;
                slot.tx_stash_len = 0;
            }
        }

        // Drain completed plain HTTP (:8080) & native PostgreSQL v3 (:5432) responses from `wasm-sys` CQ ring.
        for _ in 0..NET_RING_CAP {
            let (cqe_req_id, cqe_status, plen) = match net_cq.try_recv(ipc_buf) {
                Ok(Some(v)) => v,
                Ok(None) => break,
                Err(_) => {
                    uprintln!("{TAG}: wasm-sys CQ ring corrupt -- exiting loudly");
                    return Err(SysError::Fault);
                }
            };
            if (cqe_req_id & PG_REQ_ID_BIT) != 0 {
                let pg_idx = ((cqe_req_id & !PG_REQ_ID_BIT) >> 32) as usize;
                if let Some(pg) = pg_conns.get_mut(pg_idx)
                    && pg.active
                    && pg.in_flight_req_id == Some(cqe_req_id)
                {
                    pg.in_flight_req_id = None;
                    pg.deadline_ms = now_ms.saturating_add(PG_IDLE_TIMEOUT_MS);
                    let mut sock = stack.tcp_socket(pg.handle);
                    if cqe_status == 200 {
                        if sock.send_slice(&ipc_buf[..plen]) != Ok(plen) {
                            sock.abort();
                        }
                    } else if cqe_status == 504 {
                        let err = pg_fatal_bytes(b"08006", b"query timeout (outcome unknown)");
                        let b = err.as_bytes();
                        if sock.send_slice(b) == Ok(b.len()) {
                            sock.close();
                        } else {
                            sock.abort();
                        }
                        pg.closing = true;
                        pg.deadline_ms = now_ms.saturating_add(CONN_CLOSE_GRACE_MS);
                    } else if cqe_status == 413 {
                        let err = pg_error_ready_bytes(b"54000", b"query too large");
                        let b = err.as_bytes();
                        if sock.send_slice(b) != Ok(b.len()) {
                            sock.abort();
                        }
                    } else {
                        let err = pg_error_ready_bytes(b"58000", b"mini-neon host error");
                        let b = err.as_bytes();
                        if sock.send_slice(b) != Ok(b.len()) {
                            sock.abort();
                        }
                    }
                }
                continue;
            }
            let idx = (cqe_req_id >> 32) as usize;
            if let Some(conn) = conns.get_mut(idx)
                && conn.active
                && conn.in_flight_req_id == Some(cqe_req_id)
                && conn.in_flight_target == Some(ReqTarget::WasmSys)
            {
                conn.in_flight_req_id = None;
                conn.in_flight_target = None;
                let resp = format_cqe_response(resp_buf, cqe_status, &ipc_buf[..plen], conn.req_is_head);
                let mut sock = stack.tcp_socket(conn.handle);
                send_http_and_close(&mut sock, conn, &mut large_used, resp, now_ms);
            }
        }
        for (w, wcq) in worker_cq.iter_mut().enumerate() {
            if worker_dead[w] {
                continue;
            }
            for _ in 0..NET_RING_CAP {
                let (cqe_req_id, cqe_status, cqe_flags, plen) = match wcq.try_recv_flags(ipc_buf) {
                    Ok(Some(v)) => v,
                    Ok(None) => break,
                    Err(_) => {
                        uprintln!("{TAG}: quarantining corrupt wasm-worker-{w} CQ ring");
                        worker_dead[w] = true;
                        break;
                    }
                };
                let cf = u32::from(cqe_flags);
                let is_start = (cf & RING_FLAG_CHUNK_START) != 0;
                let is_cont = (cf & RING_FLAG_CHUNK_CONT) != 0;
                let is_end = (cf & RING_FLAG_CHUNK_END) != 0;
                let is_v2 = (cf & RING_FLAG_HTTP_V2) != 0;
                let idx = (cqe_req_id >> 32) as usize;
                if let Some(conn) = conns.get_mut(idx)
                    && conn.active
                    && conn.in_flight_req_id == Some(cqe_req_id)
                    && conn.in_flight_target == Some(ReqTarget::Worker(w))
                {
                    let mut sock = stack.tcp_socket(conn.handle);
                    let is_head = conn.req_is_head;
                    // Guard `large_http_bufs` ownership if an early CQE arrives while SQ is still streaming!
                    if conn.sq_tx_off < conn.sq_tx_len {
                        if is_start || is_cont || is_end {
                            conn.in_flight_req_id = None;
                            conn.in_flight_target = None;
                            let resp = write_static_response_ex(502, "bad gateway\n", is_head);
                            send_http_and_close(
                                &mut sock,
                                conn,
                                &mut large_used,
                                resp.as_bytes(),
                                now_ms,
                            );
                            continue;
                        }
                        // Single-frame early error CQE (`ipc_buf` only): cancel remaining SQ & release slot first.
                        release_large_slot(conn, &mut large_used);
                    }
                    if !is_start && !is_cont && !is_end {
                        // Fast path: complete single-frame reply (<= 32 KiB).
                        if conn.cq_receiving_chunks {
                            conn.in_flight_req_id = None;
                            conn.in_flight_target = None;
                            let resp = write_static_response_ex(502, "bad gateway\n", is_head);
                            send_http_and_close(
                                &mut sock,
                                conn,
                                &mut large_used,
                                resp.as_bytes(),
                                now_ms,
                            );
                        } else {
                            conn.in_flight_req_id = None;
                            conn.in_flight_target = None;
                            stage_worker_http_reply(
                                &mut sock,
                                conn,
                                large_http_bufs,
                                &mut large_used,
                                resp_head_buf,
                                cqe_status,
                                is_v2,
                                false,
                                ipc_buf,
                                plen,
                                now_ms,
                            );
                        }
                    } else if is_start {
                        // Chunk 0 of a multi-chunk reply: reject duplicate START fail-closed.
                        if conn.cq_receiving_chunks || plen > LARGE_HTTP_BUF_LEN {
                            conn.in_flight_req_id = None;
                            conn.in_flight_target = None;
                            let resp = write_static_response_ex(502, "bad gateway\n", is_head);
                            send_http_and_close(
                                &mut sock,
                                conn,
                                &mut large_used,
                                resp.as_bytes(),
                                now_ms,
                            );
                        } else {
                            let s = match conn.large_slot {
                                Some(s) => Some(s),
                                None => alloc_large_slot(&mut large_used),
                            };
                            if let Some(s) = s {
                                conn.large_slot = Some(s);
                                conn.cq_receiving_chunks = true;
                                conn.cq_rx_len = plen;
                                conn.cq_chunks = 1;
                                conn.cq_status = cqe_status;
                                conn.cq_is_v2 = is_v2;
                                large_http_bufs[s][..plen].copy_from_slice(&ipc_buf[..plen]);
                                conn.deadline_ms = now_ms
                                    .saturating_add(CONN_IDLE_TIMEOUT_MS)
                                    .min(conn.hard_deadline_ms);
                            } else {
                                conn.in_flight_req_id = None;
                                conn.in_flight_target = None;
                                let resp = write_static_response_ex(503, "busy\n", is_head);
                                send_http_and_close(
                                    &mut sock,
                                    conn,
                                    &mut large_used,
                                    resp.as_bytes(),
                                    now_ms,
                                );
                            }
                        }
                    } else if is_cont {
                        // Middle chunk: requires an active `CHUNK_START` stream & bounded chunk count.
                        if !conn.cq_receiving_chunks
                            || conn.cq_status != cqe_status
                            || conn.cq_is_v2 != is_v2
                            || conn.cq_chunks >= MAX_IPC_CHUNKS
                        {
                            conn.in_flight_req_id = None;
                            conn.in_flight_target = None;
                            let resp = write_static_response_ex(502, "bad gateway\n", is_head);
                            send_http_and_close(
                                &mut sock,
                                conn,
                                &mut large_used,
                                resp.as_bytes(),
                                now_ms,
                            );
                        } else if let Some(s) = conn.large_slot
                            && conn
                                .cq_rx_len
                                .checked_add(plen)
                                .is_some_and(|e| e <= LARGE_HTTP_BUF_LEN)
                        {
                            large_http_bufs[s][conn.cq_rx_len..conn.cq_rx_len + plen]
                                .copy_from_slice(&ipc_buf[..plen]);
                            conn.cq_rx_len += plen;
                            conn.cq_chunks += 1;
                            conn.deadline_ms = now_ms
                                .saturating_add(CONN_IDLE_TIMEOUT_MS)
                                .min(conn.hard_deadline_ms);
                        } else {
                            conn.in_flight_req_id = None;
                            conn.in_flight_target = None;
                            let resp = write_static_response_ex(502, "bad gateway\n", is_head);
                            send_http_and_close(
                                &mut sock,
                                conn,
                                &mut large_used,
                                resp.as_bytes(),
                                now_ms,
                            );
                        }
                    } else {
                        // `is_end`: finalize multi-chunk reply.
                        conn.in_flight_req_id = None;
                        conn.in_flight_target = None;
                        if !conn.cq_receiving_chunks
                            || conn.cq_status != cqe_status
                            || conn.cq_is_v2 != is_v2
                            || conn.cq_chunks >= MAX_IPC_CHUNKS
                        {
                            let resp = write_static_response_ex(502, "bad gateway\n", is_head);
                            send_http_and_close(
                                &mut sock,
                                conn,
                                &mut large_used,
                                resp.as_bytes(),
                                now_ms,
                            );
                        } else if let Some(s) = conn.large_slot
                            && conn
                                .cq_rx_len
                                .checked_add(plen)
                                .is_some_and(|e| e <= LARGE_HTTP_BUF_LEN)
                        {
                            large_http_bufs[s][conn.cq_rx_len..conn.cq_rx_len + plen]
                                .copy_from_slice(&ipc_buf[..plen]);
                            let total_payload = conn.cq_rx_len + plen;
                            stage_worker_http_reply(
                                &mut sock,
                                conn,
                                large_http_bufs,
                                &mut large_used,
                                resp_head_buf,
                                cqe_status,
                                is_v2,
                                true,
                                &[],
                                total_payload,
                                now_ms,
                            );
                        } else {
                            let resp = write_static_response_ex(502, "bad gateway\n", is_head);
                            send_http_and_close(
                                &mut sock,
                                conn,
                                &mut large_used,
                                resp.as_bytes(),
                                now_ms,
                            );
                        }
                    }
                }
            }
        }
        // Fail any active HTTP connections awaiting a newly quarantined dead worker with 502.
        for conn in &mut conns {
            if conn.active
                && !conn.replied
                && let Some(ReqTarget::Worker(w)) = conn.in_flight_target
                && worker_dead[w]
            {
                conn.in_flight_req_id = None;
                conn.in_flight_target = None;
                let resp = write_static_response_ex(502, "worker unavailable\n", conn.req_is_head);
                let mut sock = stack.tcp_socket(conn.handle);
                send_http_and_close(&mut sock, conn, &mut large_used, resp.as_bytes(), now_ms);
            }
        }

        // Derive live per-worker in-flight counts from ground-truth `conns` every iteration.
        let mut worker_inflight = count_worker_inflight(&conns);
        for (conn_idx, conn) in conns.iter_mut().enumerate() {
            if !conn.active {
                continue;
            }
            let mut sock = stack.tcp_socket(conn.handle);

            // Pump progressive HTTP TX for any active replied connection.
            if conn.replied && conn.tx_off < conn.tx_len {
                pump_staged_http_tx(&mut sock, conn, large_http_bufs, &mut large_used, now_ms);
            }

            // Pump any remaining chunks of an in-flight large (> 32 KiB) SQ request to `wasm-worker`.
            if !conn.replied
                && conn.sq_tx_off < conn.sq_tx_len
                && !pump_chunked_worker_sq(
                    conn,
                    large_http_bufs,
                    &mut large_used,
                    &mut worker_sq,
                    &mut worker_dead,
                )
            {
                conn.in_flight_req_id = None;
                conn.in_flight_target = None;
                let resp = write_static_response_ex(502, "worker unavailable\n", conn.req_is_head);
                send_http_and_close(&mut sock, conn, &mut large_used, resp.as_bytes(), now_ms);
            }

            if !conn.replied && conn.in_flight_req_id.is_none() && sock.can_recv() {
                if let Some(s) = conn.large_slot {
                    if conn.req_len < large_http_bufs[s].len()
                        && let Ok(n) = sock.recv_slice(&mut large_http_bufs[s][conn.req_len..])
                        && n > 0
                    {
                        conn.req_len += n;
                        conn.deadline_ms = now_ms
                            .saturating_add(CONN_IDLE_TIMEOUT_MS)
                            .min(conn.hard_deadline_ms);
                    }
                } else if conn.req_len < conn.req_buf.len()
                    && let Ok(n) = sock.recv_slice(&mut conn.req_buf[conn.req_len..])
                    && n > 0
                {
                    conn.req_len += n;
                    conn.deadline_ms = now_ms
                        .saturating_add(CONN_IDLE_TIMEOUT_MS)
                        .min(conn.hard_deadline_ms);
                }
            }

            if !conn.replied {
                if conn.in_flight_req_id.is_some() {
                    if now_ms >= conn.deadline_ms || now_ms >= conn.hard_deadline_ms {
                        conn.in_flight_req_id = None;
                        conn.in_flight_target = None;
                        let resp =
                            write_static_response_ex(504, "gateway timeout\n", conn.req_is_head);
                        send_http_and_close(
                            &mut sock,
                            conn,
                            &mut large_used,
                            resp.as_bytes(),
                            now_ms,
                        );
                    }
                } else {
                    let cur_rx: &[u8] = match conn.large_slot {
                        Some(s) => &large_http_bufs[s][..conn.req_len],
                        None => &conn.req_buf[..conn.req_len],
                    };
                    if let Some(header_end) = find_http_header_end(cur_rx) {
                        if header_end > MAX_HTTP_HEADER_BYTES {
                            let msg = b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                            send_http_and_close(&mut sock, conn, &mut large_used, msg, now_ms);
                        } else {
                            let parsed_head = match parse_http_request_head_with_max_body(
                                &cur_rx[..header_end],
                                MAX_HTTP_REQ_BODY_LEN_V2,
                            ) {
                                Err(status) => Err(status),
                                Ok((method, path, content_len)) => {
                                    let m_len = method.len();
                                    let p_len = path.len();
                                    if m_len > 16 || p_len > resp_head_buf.len() {
                                        Err(431)
                                    } else {
                                        let mut m_copy = [0u8; 16];
                                        m_copy[..m_len].copy_from_slice(method);
                                        resp_head_buf[..p_len].copy_from_slice(path);
                                        Ok((m_copy, m_len, p_len, content_len))
                                    }
                                }
                            };
                            match parsed_head {
                                Err(status) => {
                                    let msg = if status == 413 {
                                        "payload too large\n"
                                    } else if status == 431 {
                                        "headers too large\n"
                                    } else {
                                        "bad request"
                                    };
                                    let resp = write_static_response(status, msg);
                                    send_http_and_close(
                                        &mut sock,
                                        conn,
                                        &mut large_used,
                                        resp.as_bytes(),
                                        now_ms,
                                    );
                                }
                                Ok((m_copy, m_len, p_len, content_len)) => {
                                    let method = &m_copy[..m_len];
                                    let path = &resp_head_buf[..p_len];
                                    conn.req_is_head = method == b"HEAD";
                                    let is_head = conn.req_is_head;
                                    let is_user_worker = path.starts_with(b"/w/");
                                    if !is_user_worker && content_len > MAX_HTTP_REQ_BODY_LEN {
                                        let resp = write_static_response_ex(
                                            413,
                                            "payload too large\n",
                                            is_head,
                                        );
                                        send_http_and_close(
                                            &mut sock,
                                            conn,
                                            &mut large_used,
                                            resp.as_bytes(),
                                            now_ms,
                                        );
                                    } else {
                                        let total_needed = header_end + content_len;
                                        if total_needed > LARGE_HTTP_BUF_LEN {
                                            let resp = write_static_response_ex(
                                                413,
                                                "payload too large\n",
                                                is_head,
                                            );
                                            send_http_and_close(
                                                &mut sock,
                                                conn,
                                                &mut large_used,
                                                resp.as_bytes(),
                                                now_ms,
                                            );
                                        } else if conn.large_slot.is_none()
                                            && total_needed > conn.req_buf.len()
                                            && conn.req_len >= conn.req_buf.len()
                                        {
                                            // Defer `large_slot` allocation until the 20 KiB `req_buf` is
                                            // actually full so an 80-byte Slowloris header cannot pin a slot!
                                            if let Some(s) = alloc_large_slot(&mut large_used) {
                                                large_http_bufs[s][..conn.req_len]
                                                    .copy_from_slice(&conn.req_buf[..conn.req_len]);
                                                conn.large_slot = Some(s);
                                            } else {
                                                let resp =
                                                    write_static_response_ex(503, "busy\n", is_head);
                                                send_http_and_close(
                                                    &mut sock,
                                                    conn,
                                                    &mut large_used,
                                                    resp.as_bytes(),
                                                    now_ms,
                                                );
                                            }
                                        }
                                        if !conn.replied && conn.req_len >= total_needed {
                                            conn.generation = conn.generation.wrapping_add(1).max(1);
                                            let req_id = ((conn_idx as u64) << 32)
                                                | (conn.generation as u64);
                                            // Determine if this `/w/*` request needs chunked (> 32 KiB) SQ streaming.
                                            let needs_chunked_sq = if is_user_worker {
                                                let rx_slice: &[u8] = match conn.large_slot {
                                                    Some(s) => &large_http_bufs[s][..total_needed],
                                                    None => &conn.req_buf[..total_needed],
                                                };
                                                if let Some(hdr_len) = encode_http_headers_from_raw(
                                                    &rx_slice[..header_end],
                                                    hdr_wire_buf,
                                                ) {
                                                    let wire_len = 11
                                                        + m_len
                                                        + p_len
                                                        + hdr_len
                                                        + content_len;
                                                    if wire_len > NET_SLAB_BYTES {
                                                        Some((hdr_len, wire_len))
                                                    } else {
                                                        None
                                                    }
                                                } else {
                                                    let resp = write_static_response_ex(
                                                        431,
                                                        "headers too large\n",
                                                        is_head,
                                                    );
                                                    send_http_and_close(
                                                        &mut sock,
                                                        conn,
                                                        &mut large_used,
                                                        resp.as_bytes(),
                                                        now_ms,
                                                    );
                                                    None
                                                }
                                            } else {
                                                None
                                            };

                                            if !conn.replied {
                                                if let Some((hdr_len, wire_len)) = needs_chunked_sq {
                                                    // Large (> 32 KiB) `/w/*` request: assemble canonical `TAG_IN_HTTP_REQ_V2`
                                                    // frame in-place inside `large_http_bufs[slot]` and stream chunks!
                                                    if wire_len > LARGE_HTTP_BUF_LEN {
                                                        let resp = write_static_response_ex(
                                                            413,
                                                            "payload too large\n",
                                                            is_head,
                                                        );
                                                        send_http_and_close(
                                                            &mut sock,
                                                            conn,
                                                            &mut large_used,
                                                            resp.as_bytes(),
                                                            now_ms,
                                                        );
                                                    } else if let Some(order) = pick_healthy_worker(
                                                        &worker_inflight,
                                                        &worker_dead,
                                                        &mut worker_rr,
                                                    ) {
                                                        // Ensure request sits in a `large_slot`.
                                                        let slot_opt = match conn.large_slot {
                                                            Some(s) => Some(s),
                                                            None => {
                                                                if let Some(s) = alloc_large_slot(
                                                                    &mut large_used,
                                                                ) {
                                                                    large_http_bufs[s]
                                                                        [..total_needed]
                                                                        .copy_from_slice(
                                                                            &conn.req_buf
                                                                                [..total_needed],
                                                                        );
                                                                    conn.large_slot = Some(s);
                                                                    Some(s)
                                                                } else {
                                                                    None
                                                                }
                                                            }
                                                        };
                                                        if let Some(s) = slot_opt {
                                                            let wire_head_len =
                                                                11 + m_len + p_len + hdr_len;
                                                            large_http_bufs[s].copy_within(
                                                                header_end..total_needed,
                                                                wire_head_len,
                                                            );
                                                            let dst = &mut large_http_bufs[s];
                                                            dst[0] =
                                                                alakir_os_abi::TAG_IN_HTTP_REQ_V2;
                                                            dst[1..3].copy_from_slice(
                                                                &(m_len as u16).to_le_bytes(),
                                                            );
                                                            dst[3..5].copy_from_slice(
                                                                &(p_len as u16).to_le_bytes(),
                                                            );
                                                            dst[5..7].copy_from_slice(
                                                                &(hdr_len as u16).to_le_bytes(),
                                                            );
                                                            dst[7..11].copy_from_slice(
                                                                &(content_len as u32).to_le_bytes(),
                                                            );
                                                            let mut o = 11;
                                                            dst[o..o + m_len]
                                                                .copy_from_slice(method);
                                                            o += m_len;
                                                            dst[o..o + p_len].copy_from_slice(path);
                                                            o += p_len;
                                                            dst[o..o + hdr_len].copy_from_slice(
                                                                &hdr_wire_buf[..hdr_len],
                                                            );

                                                            let mut started = false;
                                                            for w in order {
                                                                if worker_dead[w] {
                                                                    continue;
                                                                }
                                                                conn.in_flight_req_id =
                                                                    Some(req_id);
                                                                conn.in_flight_target =
                                                                    Some(ReqTarget::Worker(w));
                                                                conn.sq_tx_off = 0;
                                                                conn.sq_tx_len = wire_len;
                                                                conn.deadline_ms = now_ms
                                                                    .saturating_add(
                                                                        CONN_IDLE_TIMEOUT_MS,
                                                                    )
                                                                    .min(conn.hard_deadline_ms);
                                                                if pump_chunked_worker_sq(
                                                                    conn,
                                                                    large_http_bufs,
                                                                    &mut large_used,
                                                                    &mut worker_sq,
                                                                    &mut worker_dead,
                                                                ) {
                                                                    worker_inflight[w] =
                                                                        worker_inflight[w]
                                                                            .saturating_add(1);
                                                                    started = true;
                                                                    break;
                                                                }
                                                                if conn.sq_tx_off > 0 {
                                                                    // Chunk 0 already left on dead worker; do not duplicate.
                                                                    break;
                                                                }
                                                            }
                                                            if !started {
                                                                conn.in_flight_req_id = None;
                                                                conn.in_flight_target = None;
                                                                let resp = write_static_response_ex(
                                                                    502,
                                                                    "worker unavailable\n",
                                                                    is_head,
                                                                );
                                                                send_http_and_close(
                                                                    &mut sock,
                                                                    conn,
                                                                    &mut large_used,
                                                                    resp.as_bytes(),
                                                                    now_ms,
                                                                );
                                                            }
                                                        } else {
                                                            let resp = write_static_response_ex(
                                                                503, "busy\n", is_head,
                                                            );
                                                            send_http_and_close(
                                                                &mut sock,
                                                                conn,
                                                                &mut large_used,
                                                                resp.as_bytes(),
                                                                now_ms,
                                                            );
                                                        }
                                                    } else {
                                                        let resp = write_static_response_ex(
                                                            503,
                                                            "workers unavailable\n",
                                                            is_head,
                                                        );
                                                        send_http_and_close(
                                                            &mut sock,
                                                            conn,
                                                            &mut large_used,
                                                            resp.as_bytes(),
                                                            now_ms,
                                                        );
                                                    }
                                                } else {
                                                    let rx_slice: &[u8] = match conn.large_slot {
                                                        Some(s) => {
                                                            &large_http_bufs[s][..total_needed]
                                                        }
                                                        None => &conn.req_buf[..total_needed],
                                                    };
                                                    let raw_head = &rx_slice[..header_end];
                                                    let body = &rx_slice[header_end..total_needed];
                                                    let outcome = match enqueue_http_request(
                                                        raw_head,
                                                        method,
                                                        path,
                                                        body,
                                                        req_id,
                                                        ipc_buf,
                                                        hdr_wire_buf,
                                                        &mut net_sq,
                                                        &mut worker_sq,
                                                        &mut worker_inflight,
                                                        &mut worker_dead,
                                                        &mut worker_rr,
                                                        now_ms,
                                                        &mut shutdown_deadline_ms,
                                                    ) {
                                                        Ok(o) => o,
                                                        Err(e) => {
                                                            uprintln!("{TAG}: wasm/worker async ring fatal {e} -- exiting loudly");
                                                            return Err(e);
                                                        }
                                                    };
                                                    release_large_slot(conn, &mut large_used);
                                                    match outcome {
                                                        SubmitOutcome::Enqueued(req_id, target) => {
                                                            conn.in_flight_req_id = Some(req_id);
                                                            conn.in_flight_target = Some(target);
                                                            conn.deadline_ms = now_ms
                                                                .saturating_add(
                                                                    CONN_IDLE_TIMEOUT_MS,
                                                                )
                                                                .min(conn.hard_deadline_ms);
                                                        }
                                                        SubmitOutcome::Immediate(status, body) => {
                                                            let resp = write_static_response_ex(
                                                                status, body, is_head,
                                                            );
                                                            send_http_and_close(
                                                                &mut sock,
                                                                conn,
                                                                &mut large_used,
                                                                resp.as_bytes(),
                                                                now_ms,
                                                            );
                                                        }
                                                    }
                                                }
                                            }
                                        } else if !conn.replied
                                            && (sock.state() == TcpState::CloseWait
                                                || now_ms >= conn.deadline_ms
                                                || now_ms >= conn.hard_deadline_ms)
                                        {
                                            release_large_slot(conn, &mut large_used);
                                            sock.abort();
                                        }
                                    }
                                }
                            }
                        }
                    } else if conn.req_len >= MAX_HTTP_HEADER_BYTES {
                        let msg = b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        send_http_and_close(&mut sock, conn, &mut large_used, msg, now_ms);
                    } else if sock.state() == TcpState::CloseWait
                        || now_ms >= conn.deadline_ms
                        || now_ms >= conn.hard_deadline_ms
                    {
                        release_large_slot(conn, &mut large_used);
                        sock.abort();
                    }
                }
            } else if now_ms >= conn.deadline_ms
                || (conn.tx_off < conn.tx_len && now_ms >= conn.hard_deadline_ms)
            {
                release_large_slot(conn, &mut large_used);
                sock.abort();
            }

            if sock.state() == TcpState::TimeWait {
                sock.abort();
            }
            if !sock.is_open() {
                release_large_slot(conn, &mut large_used);
                conn.active = false;
                conn.in_flight_req_id = None;
                conn.in_flight_target = None;
                conn.tx_off = 0;
                conn.tx_len = 0;
            }
        }

        // Pump persistent native PostgreSQL v3 (:5432) sessions -> `wasm-sys` (`ActorId::MiniNeon`).
        for (pg_idx, pg) in pg_conns.iter_mut().enumerate() {
            if !pg.active {
                continue;
            }
            let mut sock = stack.tcp_socket(pg.handle);
            let prev_rx_len = pg.rx_len;
            if !pg.closing
                && sock.can_recv()
                && pg.rx_len < pg.rx_buf.len()
                && let Ok(n) = sock.recv_slice(&mut pg.rx_buf[pg.rx_len..])
                && n > 0
            {
                pg.rx_len += n;
                if pg.started && pg.in_flight_req_id.is_none() && prev_rx_len == 0 {
                    pg.deadline_ms = now_ms.saturating_add(PG_MSG_TIMEOUT_MS);
                }
            }

            if pg.closing {
                if now_ms >= pg.deadline_ms {
                    sock.abort();
                }
            } else if pg.in_flight_req_id.is_some() {
                if now_ms >= pg.deadline_ms {
                    pg.in_flight_req_id = None;
                    let err = pg_fatal_bytes(b"08006", b"query timeout (outcome unknown)");
                    let b = err.as_bytes();
                    if sock.send_slice(b) == Ok(b.len()) {
                        sock.close();
                    } else {
                        sock.abort();
                    }
                    pg.closing = true;
                    pg.deadline_ms = now_ms.saturating_add(CONN_CLOSE_GRACE_MS);
                }
            } else if !pg.started {
                let mut complete_frame = false;
                if pg.rx_len >= 8 {
                    let msg_len = u32::from_be_bytes([
                        pg.rx_buf[0],
                        pg.rx_buf[1],
                        pg.rx_buf[2],
                        pg.rx_buf[3],
                    ]) as usize;
                    let code = u32::from_be_bytes([
                        pg.rx_buf[4],
                        pg.rx_buf[5],
                        pg.rx_buf[6],
                        pg.rx_buf[7],
                    ]);
                    if !(8..=PG_BUF_LEN).contains(&msg_len) {
                        sock.abort();
                    } else if pg.rx_len >= msg_len {
                        complete_frame = true;
                        if msg_len == 8 && code == PG_SSL_REQUEST_CODE {
                            pg.consume(8);
                            if sock.send_slice(b"N") != Ok(1) {
                                sock.abort();
                            }
                        } else if code == PG_PROTO_V3 {
                            let db = parse_pg_startup_database(&pg.rx_buf[8..msg_len])
                                .unwrap_or(b"main");
                            if !is_valid_app_name(db) || db.len() > MAX_PG_BRANCH_LEN {
                                pg.consume(msg_len);
                                let err = pg_fatal_bytes(b"3D000", b"invalid branch name");
                                let b = err.as_bytes();
                                if sock.send_slice(b) == Ok(b.len()) {
                                    sock.close();
                                } else {
                                    sock.abort();
                                }
                                pg.closing = true;
                                pg.deadline_ms = now_ms.saturating_add(CONN_CLOSE_GRACE_MS);
                            } else {
                                pg.branch[..db.len()].copy_from_slice(db);
                                pg.branch_len = db.len();
                                pg.consume(msg_len);
                                pg.started = true;
                                pg.set_next_deadline(now_ms);
                                let ok = pg_startup_ok_bytes();
                                let b = ok.as_bytes();
                                if sock.send_slice(b) != Ok(b.len()) {
                                    sock.abort();
                                }
                            }
                        } else {
                            sock.abort();
                        }
                    }
                }
                if !complete_frame
                    && !pg.closing
                    && (now_ms >= pg.deadline_ms
                        || (sock.state() == TcpState::CloseWait && !sock.can_recv()))
                {
                    sock.abort();
                }
            } else {
                let mut complete_frame = false;
                if pg.rx_len >= 5 {
                    let tag = pg.rx_buf[0];
                    let body_len = u32::from_be_bytes([
                        pg.rx_buf[1],
                        pg.rx_buf[2],
                        pg.rx_buf[3],
                        pg.rx_buf[4],
                    ]) as usize;
                    let total = body_len.saturating_add(1);
                    if body_len < 4 || total > PG_BUF_LEN {
                        sock.abort();
                    } else if pg.rx_len >= total {
                        complete_frame = true;
                        match tag {
                            b'X' => {
                                pg.consume(total);
                                sock.close();
                                pg.closing = true;
                                pg.deadline_ms = now_ms.saturating_add(CONN_CLOSE_GRACE_MS);
                            }
                            b'S' => {
                                pg.consume(total);
                                pg.in_ext_error = false;
                                pg.set_next_deadline(now_ms);
                                if sock.send_slice(&[b'Z', 0, 0, 0, 5, b'I']) != Ok(6) {
                                    sock.abort();
                                }
                            }
                            b'Q' => {
                                pg.in_ext_error = false;
                                let mut sql_end = total;
                                if sql_end > 5 && pg.rx_buf[sql_end - 1] == 0 {
                                    sql_end -= 1;
                                }
                                pg.generation = pg.generation.wrapping_add(1).max(1);
                                let req_id = PG_REQ_ID_BIT
                                    | ((pg_idx as u64) << 32)
                                    | (pg.generation as u64);
                                let encoded = encode_pg_wire(
                                    ipc_buf,
                                    &pg.branch[..pg.branch_len],
                                    &pg.rx_buf[5..sql_end],
                                );
                                pg.consume(total);
                                if let Some(n) = encoded {
                                    match net_sq.try_send(req_id, &ipc_buf[..n]) {
                                        Ok(()) => {
                                            if let Err(e) = user::notify(NETD_CAP_WASM_EP) {
                                                uprintln!("{TAG}: wasm-sys pg notify fatal {e}");
                                                return Err(e);
                                            }
                                            pg.in_flight_req_id = Some(req_id);
                                            pg.deadline_ms =
                                                now_ms.saturating_add(PG_QUERY_TIMEOUT_MS);
                                        }
                                        Err(RingErr::Full) => {
                                            pg.deadline_ms =
                                                now_ms.saturating_add(PG_IDLE_TIMEOUT_MS);
                                            let err = pg_error_ready_bytes(b"53300", b"server busy");
                                            let b = err.as_bytes();
                                            if sock.send_slice(b) != Ok(b.len()) {
                                                sock.abort();
                                            }
                                        }
                                        Err(RingErr::TooLarge) => {
                                            pg.deadline_ms =
                                                now_ms.saturating_add(PG_IDLE_TIMEOUT_MS);
                                            let err =
                                                pg_error_ready_bytes(b"54000", b"query too large");
                                            let b = err.as_bytes();
                                            if sock.send_slice(b) != Ok(b.len()) {
                                                sock.abort();
                                            }
                                        }
                                        Err(RingErr::CorruptPeer) => {
                                            uprintln!("{TAG}: wasm-sys SQ ring corrupt -- exiting loudly");
                                            return Err(SysError::Fault);
                                        }
                                    }
                                } else {
                                    pg.deadline_ms = now_ms.saturating_add(PG_IDLE_TIMEOUT_MS);
                                    let err = pg_error_ready_bytes(b"54000", b"query too large");
                                    let b = err.as_bytes();
                                    if sock.send_slice(b) != Ok(b.len()) {
                                        sock.abort();
                                    }
                                }
                            }
                            b'P' | b'B' | b'D' | b'E' | b'C' | b'H' | b'F' => {
                                pg.consume(total);
                                pg.set_next_deadline(now_ms);
                                if !pg.in_ext_error {
                                    pg.in_ext_error = true;
                                    let err = pg_error_bytes(
                                        b"ERROR",
                                        b"0A000",
                                        b"simple query protocol only",
                                        false,
                                    );
                                    let b = err.as_bytes();
                                    if sock.send_slice(b) != Ok(b.len()) {
                                        sock.abort();
                                    }
                                }
                            }
                            _ => {
                                pg.consume(total);
                                pg.deadline_ms = now_ms.saturating_add(PG_IDLE_TIMEOUT_MS);
                                let err =
                                    pg_error_ready_bytes(b"0A000", b"simple query protocol only");
                                let b = err.as_bytes();
                                if sock.send_slice(b) != Ok(b.len()) {
                                    sock.abort();
                                }
                            }
                        }
                    }
                }
                if !complete_frame
                    && !pg.closing
                    && (now_ms >= pg.deadline_ms
                        || (sock.state() == TcpState::CloseWait && !sock.can_recv()))
                {
                    sock.abort();
                }
            }

            if sock.state() == TcpState::TimeWait {
                sock.abort();
            }
            if !sock.is_open() {
                pg.active = false;
                pg.started = false;
                pg.closing = false;
                pg.in_ext_error = false;
                pg.in_flight_req_id = None;
            }
        }

        stack.poll(Instant::from_millis(user::clock_ms() as u32));

        let shutdown_ready = shutdown_deadline_ms.is_some_and(|deadline| {
            (conns.iter().all(|c| !c.active) && pg_conns.iter().all(|p| !p.active))
                || user::clock_ms() >= deadline
        });
        if shutdown_ready {
            drop(stack);
            // `_pci_guard` drops right after `stack`, quiescing VirtIO-Net DMA cleanly.
            uprintln!("EL0[netd]: shutdown complete");
            return Ok(());
        }

        let end_ms = user::clock_ms();
        let io_after = NET_IO_EVENTS.load(Ordering::Relaxed);
        // Only treat real forward progress (VirtIO RX/TX frames or peer notifications sent) as
        // activity — never spin 100% CPU on a remote TCP ZeroWindow stalled TX stash!
        let did_activity = io_after != io_before || notify_tlsd || notify_ingressd;
        if did_activity {
            last_active_ms = end_ms;
        }
        let has_stalled_tx = tls_socks
            .iter()
            .any(|s| s.tx_stash_off < s.tx_stash_len || s.pending_closed_cid != 0)
            || pub80_socks
                .iter()
                .any(|s| s.tx_stash_off < s.tx_stash_len || s.pending_closed_cid != 0);
        let has_client_io = has_stalled_tx
            || conns.iter().any(|c| c.active)
            || pg_conns.iter().any(|p| p.active)
            || pub80_socks.iter().any(|s| s.busy)
            || dns_slots.iter().any(|d| d.active)
            || tls_socks.iter().any(|s| {
                s.busy
                    && !matches!(
                        s.kind,
                        TlsSockKind::PeerIn | TlsSockKind::PeerOut { .. }
                    )
            });
        let spin_window_ms = if has_client_io {
            CLIENT_SPIN_WINDOW_MS
        } else {
            PEER_IDLE_SPIN_WINDOW_MS
        };

        if did_activity
            || !ip_logged
            || shutdown_deadline_ms.is_some()
            || end_ms.saturating_sub(last_active_ms) < spin_window_ms
        {
            user::yield_now();
        } else {
            let mut sleep_ms = if has_client_io {
                ACTIVE_CLIENT_SLEEP_MS
            } else {
                IDLE_SLEEP_MS
            };
            if cluster_size > 1 {
                let next_tick = last_tick_notify_ms.saturating_add(PEER_TICK_NOTIFY_MS);
                let until_tick = next_tick.saturating_sub(end_ms).max(1);
                sleep_ms = sleep_ms.min(until_tick);
            }
            match user::ipc_recv_timeout(NETD_CAP_EP, sleep_ms) {
                Ok((badge, _)) if badge == NOTIFY_BADGE => {
                    // Do NOT bump `last_active_ms` here: if a stale `notify_word` from the prior
                    // spin window returned immediately with no new ring work, the next iteration
                    // sees `did_activity == false` and sleeps cleanly instead of double-spinning.
                }
                Ok(_) => {
                    let _ = user::ipc_reply([SysError::Perm.to_raw() as u64, 0, 0, 0]);
                }
                Err(SysError::TimedOut) => {}
                Err(e) => return Err(e),
            }
        }
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(arg0: u64) -> ! {
    match run(arg0) {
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
