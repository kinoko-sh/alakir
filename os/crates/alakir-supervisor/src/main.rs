#![no_std]
#![no_main]

use core::panic::PanicInfo;

use alakir_ring::{
    DEPLOY_SHM_PAGES, NET_TLS_PAGES, NET_WASM_PAGES, WASM_BLK_PAGES, WORKER_ACK_PAGES,
};
use alakir_syscall::{
    BLKD_CAP_EP, BLKD_CAP_MMIO, BLKD_CAP_SHM_CLIENT, BLKD_CAP_SHM_WASM, BLKD_CAP_WASM_EP,
    BLKD_WASM_BADGE, CLIENT_BLK_BADGE, CLIENT_CAP_BLK_EP, CLIENT_CAP_SHM, CapSlot, ElfId,
    GrantMode, INGRESS_CAP_EP, INGRESS_CAP_NET_EP, INGRESS_CAP_SHM_NET, INGRESS_CAP_SHM_TLS,
    INGRESS_CAP_SHM_WORKER0, INGRESS_CAP_SHM_WORKER1, INGRESS_CAP_TLS_EP, INGRESS_CAP_WORKER0_EP,
    INGRESS_CAP_WORKER1_EP, INGRESS_NETD_BADGE, INGRESS_TLSD_BADGE, INGRESS_WORKER_BADGE,
    NETD_CAP_EP, NETD_CAP_INGRESS_EP, NETD_CAP_MMIO, NETD_CAP_SHM_INGRESS, NETD_CAP_SHM_TLS,
    NETD_CAP_SHM_WASM, NETD_CAP_SHM_WORKER0, NETD_CAP_SHM_WORKER1, NETD_CAP_TLS_EP,
    NETD_CAP_WASM_EP, NETD_CAP_WORKER0_EP, NETD_CAP_WORKER1_EP, NETD_INGRESS_BADGE,
    NETD_TLSD_BADGE, NETD_WASM_BADGE, NETD_WORKER_BADGE, NOTIFY_BADGE, SUP_CAP_BLK_MMIO,
    SUP_CAP_NET_MMIO, SysError, TLSD_CAP_EP, TLSD_CAP_INGRESS_EP, TLSD_CAP_NET_EP,
    TLSD_CAP_SHM_DEPLOY, TLSD_CAP_SHM_INGRESS, TLSD_CAP_SHM_NET, TLSD_CAP_SHM_WACK0,
    TLSD_CAP_SHM_WACK1, TLSD_CAP_SHM_WASM, TLSD_CAP_SHM_WCAP0, TLSD_CAP_SHM_WCAP1,
    TLSD_CAP_WASM_EP, TLSD_CAP_WORKER0_EP, TLSD_CAP_WORKER1_EP, TLSD_INGRESS_BADGE,
    TLSD_NETD_BADGE, TLSD_WASM_BADGE, TLSD_WORKER_BADGE, WASM_BLK_BADGE, WASM_CAP_BLK_EP,
    WASM_CAP_EP, WASM_CAP_NET_EP, WASM_CAP_SHM_BLK, WASM_CAP_SHM_NET, WASM_CAP_SHM_TLS,
    WASM_CAP_SHM_W0, WASM_CAP_SHM_W1, WASM_CAP_TLS_EP, WASM_CAP_WORKER0_EP, WASM_CAP_WORKER1_EP,
    WASM_NETD_BADGE, WASM_TLSD_BADGE, WASM_WORKER_BADGE, WORKER0_INGRESS_BADGE,
    WORKER0_NETD_BADGE, WORKER0_WASM_BADGE, WORKER1_INGRESS_BADGE, WORKER1_NETD_BADGE,
    WORKER1_WASM_BADGE, WORKER_CAP_EP, WORKER_CAP_INGRESS_EP, WORKER_CAP_NET_EP,
    WORKER_CAP_SHM_ACK, WORKER_CAP_SHM_DEPLOY, WORKER_CAP_SHM_INGRESS, WORKER_CAP_SHM_NET,
    WORKER_CAP_SHM_SYS, WORKER_CAP_SHM_TLS, WORKER_CAP_SYS_EP, WORKER_CAP_TLS_EP,
    WORKER_TLSD_BADGE, uprintln, user,
};

const SUP_CAP_BLK_EP: CapSlot = CapSlot(3);
const SUP_CAP_SHM_CLIENT: CapSlot = CapSlot(4);
const SUP_CAP_SHM_WASM_BLK: CapSlot = CapSlot(5);
const SUP_CAP_WASM_EP: CapSlot = CapSlot(6);
const SUP_CAP_SHM_NET_WASM: CapSlot = CapSlot(7);
const SUP_CAP_TLS_EP: CapSlot = CapSlot(8);
const SUP_CAP_SHM_NET_TLS: CapSlot = CapSlot(9);
const SUP_CAP_SHM_TLS_WASM: CapSlot = CapSlot(10);
const SUP_CAP_SHM_DEPLOY: CapSlot = CapSlot(11);
const SUP_CAP_WORKER0_EP: CapSlot = CapSlot(12);
const SUP_CAP_SHM_NET_WORKER0: CapSlot = CapSlot(13);
const SUP_CAP_SHM_WACK0: CapSlot = CapSlot(14);
const SUP_CAP_WORKER1_EP: CapSlot = CapSlot(15);
const SUP_CAP_SHM_NET_WORKER1: CapSlot = CapSlot(16);
const SUP_CAP_SHM_WACK1: CapSlot = CapSlot(17);
const SUP_CAP_SHM_TLS_WORKER0: CapSlot = CapSlot(18);
const SUP_CAP_SHM_TLS_WORKER1: CapSlot = CapSlot(19);
const SUP_CAP_SHM_SYS_WORKER0: CapSlot = CapSlot(20);
const SUP_CAP_SHM_SYS_WORKER1: CapSlot = CapSlot(21);
const SUP_CAP_INGRESS_EP: CapSlot = CapSlot(22);
const SUP_CAP_SHM_NET_INGRESS: CapSlot = CapSlot(23);
const SUP_CAP_SHM_TLS_INGRESS: CapSlot = CapSlot(24);
const SUP_CAP_SHM_INGRESS_WORKER0: CapSlot = CapSlot(25);
const SUP_CAP_SHM_INGRESS_WORKER1: CapSlot = CapSlot(26);
const SUP_CAP_NET_EP: CapSlot = CapSlot(27);

fn run(boot_cfg: u64) -> Result<(), SysError> {
    uprintln!("EL0[supervisor]: booting isolated EL0 services");

    // 1. Spawn blkd with ONLY virtio-blk-pci BAR, #blk endpoint, and isolated per-client SHM pages.
    let blkd = user::spawn(ElfId::Blkd, 0)?;
    user::grant(blkd, SUP_CAP_BLK_MMIO, BLKD_CAP_MMIO, GrantMode::PassThrough)?;
    user::new_endpoint(blkd, SUP_CAP_BLK_EP, BLKD_CAP_EP)?;
    user::new_shared(1, SUP_CAP_SHM_CLIENT)?;
    user::new_shared(WASM_BLK_PAGES, SUP_CAP_SHM_WASM_BLK)?;
    user::grant(
        blkd,
        SUP_CAP_SHM_CLIENT,
        BLKD_CAP_SHM_CLIENT,
        GrantMode::ReadWrite,
    )?;
    user::grant(
        blkd,
        SUP_CAP_SHM_WASM_BLK,
        BLKD_CAP_SHM_WASM,
        GrantMode::ReadWrite,
    )?;
    user::start(blkd)?;

    // 2. Spawn client (Slice 02 regression) with ZERO MMIO caps: only badged #blk(badge=1) + its SHM.
    let client = user::spawn(ElfId::Client, 0)?;
    user::grant(
        client,
        SUP_CAP_BLK_EP,
        CLIENT_CAP_BLK_EP,
        GrantMode::Badge(CLIENT_BLK_BADGE),
    )?;
    user::grant(
        client,
        SUP_CAP_SHM_CLIENT,
        CLIENT_CAP_SHM,
        GrantMode::ReadWrite,
    )?;
    user::start(client)?;

    let client_code = user::wait_exit(client)?;
    if client_code != 0 {
        uprintln!("EL0[supervisor]: FAIL client exited with code={client_code}");
        return Err(SysError::Fault);
    }
    uprintln!("EL0[supervisor]: client exited cleanly (code=0)");

    // 3. Spawn wasm-sys (Ring 3 Wasmtime Pulley runtime), tlsd (Ring 3 rustls mTLS), and
    //    WORKER_COUNT (2) isolated multi-core EL0 `wasm-worker` processes Suspended so every
    //    service receives its strictly attenuated capabilities before starting.
    //    `tlsd` receives trusted `(node_id, cluster_size)` directly from EL1 -> supervisor via `arg0`.
    let wasm_sys = user::spawn(ElfId::WasmSys, 0)?;
    let tlsd = user::spawn(ElfId::Tlsd, boot_cfg)?;
    let ingressd = user::spawn(ElfId::Ingressd, 0)?;
    let worker0 = user::spawn(ElfId::WasmWorker, 0)?;
    let worker1 = user::spawn(ElfId::WasmWorker, 1)?;
    let netd = user::spawn(ElfId::Netd, boot_cfg)?;

    user::new_endpoint(wasm_sys, SUP_CAP_WASM_EP, WASM_CAP_EP)?;
    user::new_endpoint(tlsd, SUP_CAP_TLS_EP, TLSD_CAP_EP)?;
    user::new_endpoint(ingressd, SUP_CAP_INGRESS_EP, INGRESS_CAP_EP)?;
    user::new_endpoint(worker0, SUP_CAP_WORKER0_EP, WORKER_CAP_EP)?;
    user::new_endpoint(worker1, SUP_CAP_WORKER1_EP, WORKER_CAP_EP)?;
    user::new_endpoint(netd, SUP_CAP_NET_EP, NETD_CAP_EP)?;
    user::new_shared(NET_WASM_PAGES, SUP_CAP_SHM_NET_WASM)?;
    user::new_shared(NET_TLS_PAGES, SUP_CAP_SHM_NET_TLS)?;
    user::new_shared(NET_WASM_PAGES, SUP_CAP_SHM_TLS_WASM)?;
    user::new_shared(DEPLOY_SHM_PAGES, SUP_CAP_SHM_DEPLOY)?;
    user::new_shared(NET_WASM_PAGES, SUP_CAP_SHM_NET_WORKER0)?;
    user::new_shared(WORKER_ACK_PAGES, SUP_CAP_SHM_WACK0)?;
    user::new_shared(NET_WASM_PAGES, SUP_CAP_SHM_NET_WORKER1)?;
    user::new_shared(WORKER_ACK_PAGES, SUP_CAP_SHM_WACK1)?;
    user::new_shared(NET_WASM_PAGES, SUP_CAP_SHM_TLS_WORKER0)?;
    user::new_shared(NET_WASM_PAGES, SUP_CAP_SHM_TLS_WORKER1)?;
    user::new_shared(NET_WASM_PAGES, SUP_CAP_SHM_SYS_WORKER0)?;
    user::new_shared(NET_WASM_PAGES, SUP_CAP_SHM_SYS_WORKER1)?;
    user::new_shared(NET_TLS_PAGES, SUP_CAP_SHM_NET_INGRESS)?;
    user::new_shared(NET_TLS_PAGES, SUP_CAP_SHM_TLS_INGRESS)?;
    user::new_shared(NET_WASM_PAGES, SUP_CAP_SHM_INGRESS_WORKER0)?;
    user::new_shared(NET_WASM_PAGES, SUP_CAP_SHM_INGRESS_WORKER1)?;

    // Grant blkd its badged async completion notify cap BEFORE wasm-sys gets #blk.
    user::grant(
        blkd,
        SUP_CAP_WASM_EP,
        BLKD_CAP_WASM_EP,
        GrantMode::Badge(BLKD_WASM_BADGE),
    )?;
    // Grant wasm-sys: ZERO MMIO/DMA/private-key caps.
    user::grant(
        wasm_sys,
        SUP_CAP_SHM_NET_WASM,
        WASM_CAP_SHM_NET,
        GrantMode::ReadWrite,
    )?;
    user::grant(
        wasm_sys,
        SUP_CAP_BLK_EP,
        WASM_CAP_BLK_EP,
        GrantMode::Badge(WASM_BLK_BADGE),
    )?;
    user::grant(
        wasm_sys,
        SUP_CAP_SHM_WASM_BLK,
        WASM_CAP_SHM_BLK,
        GrantMode::ReadWrite,
    )?;
    user::grant(
        wasm_sys,
        SUP_CAP_TLS_EP,
        WASM_CAP_TLS_EP,
        GrantMode::Badge(WASM_TLSD_BADGE),
    )?;
    user::grant(
        wasm_sys,
        SUP_CAP_SHM_TLS_WASM,
        WASM_CAP_SHM_TLS,
        GrantMode::ReadWrite,
    )?;
    user::grant(
        wasm_sys,
        SUP_CAP_SHM_SYS_WORKER0,
        WASM_CAP_SHM_W0,
        GrantMode::ReadWrite,
    )?;
    user::grant(
        wasm_sys,
        SUP_CAP_SHM_SYS_WORKER1,
        WASM_CAP_SHM_W1,
        GrantMode::ReadWrite,
    )?;
    user::grant(
        wasm_sys,
        SUP_CAP_WORKER0_EP,
        WASM_CAP_WORKER0_EP,
        GrantMode::Badge(WASM_WORKER_BADGE),
    )?;
    user::grant(
        wasm_sys,
        SUP_CAP_WORKER1_EP,
        WASM_CAP_WORKER1_EP,
        GrantMode::Badge(WASM_WORKER_BADGE),
    )?;
    user::grant(
        wasm_sys,
        SUP_CAP_NET_EP,
        WASM_CAP_NET_EP,
        GrantMode::Badge(WASM_NETD_BADGE),
    )?;
    // Grant tlsd: ZERO MMIO/DMA/#blk/Wasm caps (exclusively holds mTLS private keys & DeployShm RW).
    user::grant(
        tlsd,
        SUP_CAP_SHM_NET_TLS,
        TLSD_CAP_SHM_NET,
        GrantMode::ReadWrite,
    )?;
    user::grant(
        tlsd,
        SUP_CAP_WASM_EP,
        TLSD_CAP_WASM_EP,
        GrantMode::Badge(TLSD_WASM_BADGE),
    )?;
    user::grant(
        tlsd,
        SUP_CAP_SHM_TLS_WASM,
        TLSD_CAP_SHM_WASM,
        GrantMode::ReadWrite,
    )?;
    user::grant(
        tlsd,
        SUP_CAP_SHM_DEPLOY,
        TLSD_CAP_SHM_DEPLOY,
        GrantMode::ReadWrite,
    )?;
    user::grant(
        tlsd,
        SUP_CAP_WORKER0_EP,
        TLSD_CAP_WORKER0_EP,
        GrantMode::Badge(TLSD_WORKER_BADGE),
    )?;
    user::grant(
        tlsd,
        SUP_CAP_SHM_WACK0,
        TLSD_CAP_SHM_WACK0,
        GrantMode::ReadOnly,
    )?;
    user::grant(
        tlsd,
        SUP_CAP_WORKER1_EP,
        TLSD_CAP_WORKER1_EP,
        GrantMode::Badge(TLSD_WORKER_BADGE),
    )?;
    user::grant(
        tlsd,
        SUP_CAP_SHM_WACK1,
        TLSD_CAP_SHM_WACK1,
        GrantMode::ReadOnly,
    )?;
    user::grant(
        tlsd,
        SUP_CAP_SHM_TLS_WORKER0,
        TLSD_CAP_SHM_WCAP0,
        GrantMode::ReadWrite,
    )?;
    user::grant(
        tlsd,
        SUP_CAP_SHM_TLS_WORKER1,
        TLSD_CAP_SHM_WCAP1,
        GrantMode::ReadWrite,
    )?;
    user::grant(
        tlsd,
        SUP_CAP_INGRESS_EP,
        TLSD_CAP_INGRESS_EP,
        GrantMode::Badge(TLSD_INGRESS_BADGE),
    )?;
    user::grant(
        tlsd,
        SUP_CAP_SHM_TLS_INGRESS,
        TLSD_CAP_SHM_INGRESS,
        GrantMode::ReadWrite,
    )?;
    user::grant(
        tlsd,
        SUP_CAP_NET_EP,
        TLSD_CAP_NET_EP,
        GrantMode::Badge(TLSD_NETD_BADGE),
    )?;

    // Grant heapless ingressd: ZERO MMIO/DMA/#blk/DeployShm/private-keys/wasm-sys!
    user::grant(
        ingressd,
        SUP_CAP_SHM_NET_INGRESS,
        INGRESS_CAP_SHM_NET,
        GrantMode::ReadWrite,
    )?;
    user::grant(
        ingressd,
        SUP_CAP_TLS_EP,
        INGRESS_CAP_TLS_EP,
        GrantMode::Badge(INGRESS_TLSD_BADGE),
    )?;
    user::grant(
        ingressd,
        SUP_CAP_SHM_TLS_INGRESS,
        INGRESS_CAP_SHM_TLS,
        GrantMode::ReadWrite,
    )?;
    user::grant(
        ingressd,
        SUP_CAP_WORKER0_EP,
        INGRESS_CAP_WORKER0_EP,
        GrantMode::Badge(INGRESS_WORKER_BADGE),
    )?;
    user::grant(
        ingressd,
        SUP_CAP_SHM_INGRESS_WORKER0,
        INGRESS_CAP_SHM_WORKER0,
        GrantMode::ReadWrite,
    )?;
    user::grant(
        ingressd,
        SUP_CAP_WORKER1_EP,
        INGRESS_CAP_WORKER1_EP,
        GrantMode::Badge(INGRESS_WORKER_BADGE),
    )?;
    user::grant(
        ingressd,
        SUP_CAP_SHM_INGRESS_WORKER1,
        INGRESS_CAP_SHM_WORKER1,
        GrantMode::ReadWrite,
    )?;
    user::grant(
        ingressd,
        SUP_CAP_NET_EP,
        INGRESS_CAP_NET_EP,
        GrantMode::Badge(INGRESS_NETD_BADGE),
    )?;

    // Grant wasm-worker-{0,1}: ZERO MMIO, ZERO DMA, ZERO #blk, ZERO private keys;
    // `DeployShm` is mapped strictly `GrantMode::ReadOnly` (`PagePerm::UserRo`)!
    for (worker, shm_net, shm_ack, shm_tls, shm_sys, sys_badge, shm_ingress, ingress_badge, net_badge) in [
        (
            worker0,
            SUP_CAP_SHM_NET_WORKER0,
            SUP_CAP_SHM_WACK0,
            SUP_CAP_SHM_TLS_WORKER0,
            SUP_CAP_SHM_SYS_WORKER0,
            WORKER0_WASM_BADGE,
            SUP_CAP_SHM_INGRESS_WORKER0,
            WORKER0_INGRESS_BADGE,
            WORKER0_NETD_BADGE,
        ),
        (
            worker1,
            SUP_CAP_SHM_NET_WORKER1,
            SUP_CAP_SHM_WACK1,
            SUP_CAP_SHM_TLS_WORKER1,
            SUP_CAP_SHM_SYS_WORKER1,
            WORKER1_WASM_BADGE,
            SUP_CAP_SHM_INGRESS_WORKER1,
            WORKER1_INGRESS_BADGE,
            WORKER1_NETD_BADGE,
        ),
    ] {
        user::grant(worker, shm_net, WORKER_CAP_SHM_NET, GrantMode::ReadWrite)?;
        user::grant(
            worker,
            SUP_CAP_SHM_DEPLOY,
            WORKER_CAP_SHM_DEPLOY,
            GrantMode::ReadOnly,
        )?;
        user::grant(worker, shm_ack, WORKER_CAP_SHM_ACK, GrantMode::ReadWrite)?;
        user::grant(
            worker,
            SUP_CAP_TLS_EP,
            WORKER_CAP_TLS_EP,
            GrantMode::Badge(WORKER_TLSD_BADGE),
        )?;
        user::grant(worker, shm_tls, WORKER_CAP_SHM_TLS, GrantMode::ReadWrite)?;
        user::grant(worker, shm_sys, WORKER_CAP_SHM_SYS, GrantMode::ReadWrite)?;
        user::grant(
            worker,
            SUP_CAP_WASM_EP,
            WORKER_CAP_SYS_EP,
            GrantMode::Badge(sys_badge),
        )?;
        user::grant(
            worker,
            shm_ingress,
            WORKER_CAP_SHM_INGRESS,
            GrantMode::ReadWrite,
        )?;
        user::grant(
            worker,
            SUP_CAP_INGRESS_EP,
            WORKER_CAP_INGRESS_EP,
            GrantMode::Badge(ingress_badge),
        )?;
        user::grant(
            worker,
            SUP_CAP_NET_EP,
            WORKER_CAP_NET_EP,
            GrantMode::Badge(net_badge),
        )?;
    }

    user::start(wasm_sys)?;
    user::start(tlsd)?;
    user::start(ingressd)?;
    user::start(worker0)?;
    user::start(worker1)?;

    // Verify wasm-sys, tlsd, ingressd, and both wasm-workers enforce caller badge attenuation: supervisor's
    // unbadged (Badge(0)) endpoint copies must be rejected on sync ipc_call (Perm) & notify (InvalidArg).
    for (name, ep) in [
        ("wasm-sys", SUP_CAP_WASM_EP),
        ("tlsd", SUP_CAP_TLS_EP),
        ("ingressd", SUP_CAP_INGRESS_EP),
        ("wasm-worker-0", SUP_CAP_WORKER0_EP),
        ("wasm-worker-1", SUP_CAP_WORKER1_EP),
    ] {
        let unbadged_reply = user::ipc_call(ep, [1, 0, 0, 0])?;
        if SysError::from_raw(unbadged_reply[0] as i64) != Err(SysError::Perm) {
            uprintln!("EL0[supervisor]: FAIL {name} accepted unbadged caller");
            return Err(SysError::Fault);
        }
        if user::notify(ep) != Err(SysError::InvalidArg) {
            uprintln!("EL0[supervisor]: FAIL kernel allowed notify with badge=0 on {name}");
            return Err(SysError::Fault);
        }
    }
    if user::notify(SUP_CAP_NET_EP) != Err(SysError::InvalidArg) {
        uprintln!("EL0[supervisor]: FAIL kernel allowed notify with badge=0 on netd");
        return Err(SysError::Fault);
    }
    if user::grant(
        wasm_sys,
        SUP_CAP_WASM_EP,
        CapSlot(11),
        GrantMode::Badge(NOTIFY_BADGE),
    ) != Err(SysError::InvalidArg)
    {
        uprintln!("EL0[supervisor]: FAIL kernel allowed granting reserved NOTIFY_BADGE");
        return Err(SysError::Fault);
    }

    // 4. Grant netd ONLY virtio-net-pci BAR, #wasm + SHM_NET_WASM, #tls + SHM_NET_TLS,
    //    and per-worker #worker{0,1} + SHM_NET_WORKER{0,1}. ZERO #blk, ZERO SHM_TLS_WASM, ZERO DeployShm!
    user::grant(netd, SUP_CAP_NET_MMIO, NETD_CAP_MMIO, GrantMode::PassThrough)?;
    user::grant(
        netd,
        SUP_CAP_WASM_EP,
        NETD_CAP_WASM_EP,
        GrantMode::Badge(NETD_WASM_BADGE),
    )?;
    user::grant(
        netd,
        SUP_CAP_SHM_NET_WASM,
        NETD_CAP_SHM_WASM,
        GrantMode::ReadWrite,
    )?;
    user::grant(
        netd,
        SUP_CAP_TLS_EP,
        NETD_CAP_TLS_EP,
        GrantMode::Badge(NETD_TLSD_BADGE),
    )?;
    user::grant(
        netd,
        SUP_CAP_SHM_NET_TLS,
        NETD_CAP_SHM_TLS,
        GrantMode::ReadWrite,
    )?;
    user::grant(
        netd,
        SUP_CAP_WORKER0_EP,
        NETD_CAP_WORKER0_EP,
        GrantMode::Badge(NETD_WORKER_BADGE),
    )?;
    user::grant(
        netd,
        SUP_CAP_SHM_NET_WORKER0,
        NETD_CAP_SHM_WORKER0,
        GrantMode::ReadWrite,
    )?;
    user::grant(
        netd,
        SUP_CAP_WORKER1_EP,
        NETD_CAP_WORKER1_EP,
        GrantMode::Badge(NETD_WORKER_BADGE),
    )?;
    user::grant(
        netd,
        SUP_CAP_SHM_NET_WORKER1,
        NETD_CAP_SHM_WORKER1,
        GrantMode::ReadWrite,
    )?;
    user::grant(
        netd,
        SUP_CAP_INGRESS_EP,
        NETD_CAP_INGRESS_EP,
        GrantMode::Badge(NETD_INGRESS_BADGE),
    )?;
    user::grant(
        netd,
        SUP_CAP_SHM_NET_INGRESS,
        NETD_CAP_SHM_INGRESS,
        GrantMode::ReadWrite,
    )?;
    user::start(netd)?;

    let netd_code = user::wait_exit(netd)?;
    if netd_code != 0 {
        uprintln!("EL0[supervisor]: FAIL netd exited with code={netd_code}");
        return Err(SysError::Fault);
    }
    uprintln!("EL0[supervisor]: netd exited cleanly (code=0)");
    Ok(())
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(arg0: u64) -> ! {
    match run(arg0) {
        Ok(()) => user::exit(0),
        Err(e) => {
            uprintln!("EL0[supervisor]: FAIL {e}");
            user::exit(1);
        }
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    uprintln!("EL0[supervisor]: panic");
    user::exit(101);
}
