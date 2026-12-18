#![no_std]
#![no_main]

use core::panic::PanicInfo;

use alakir_ring::{NET_TLS_PAGES, NET_WASM_PAGES, WASM_BLK_PAGES};
use alakir_syscall::{
    BLKD_CAP_EP, BLKD_CAP_MMIO, BLKD_CAP_SHM_CLIENT, BLKD_CAP_SHM_WASM, BLKD_CAP_WASM_EP,
    BLKD_WASM_BADGE, CLIENT_BLK_BADGE, CLIENT_CAP_BLK_EP, CLIENT_CAP_SHM, CapSlot, ElfId,
    GrantMode, NETD_CAP_MMIO, NETD_CAP_SHM_TLS, NETD_CAP_SHM_WASM, NETD_CAP_TLS_EP,
    NETD_CAP_WASM_EP, NETD_TLSD_BADGE, NETD_WASM_BADGE, NOTIFY_BADGE, SUP_CAP_BLK_MMIO,
    SUP_CAP_NET_MMIO, SysError, TLSD_CAP_EP, TLSD_CAP_SHM_NET, TLSD_CAP_SHM_WASM,
    TLSD_CAP_WASM_EP, TLSD_WASM_BADGE, WASM_BLK_BADGE, WASM_CAP_BLK_EP, WASM_CAP_EP,
    WASM_CAP_SHM_BLK, WASM_CAP_SHM_NET, WASM_CAP_SHM_TLS, WASM_CAP_TLS_EP, WASM_TLSD_BADGE,
    uprintln, user,
};

const SUP_CAP_BLK_EP: CapSlot = CapSlot(3);
const SUP_CAP_SHM_CLIENT: CapSlot = CapSlot(4);
const SUP_CAP_SHM_WASM_BLK: CapSlot = CapSlot(5);
const SUP_CAP_WASM_EP: CapSlot = CapSlot(6);
const SUP_CAP_SHM_NET_WASM: CapSlot = CapSlot(7);
const SUP_CAP_TLS_EP: CapSlot = CapSlot(8);
const SUP_CAP_SHM_NET_TLS: CapSlot = CapSlot(9);
const SUP_CAP_SHM_TLS_WASM: CapSlot = CapSlot(10);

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

    // 3. Spawn wasm-sys (Ring 3 Wasmtime Pulley runtime) and tlsd (Ring 3 rustls mTLS) Suspended
    //    so both receive their mutual badged endpoints + SHM before either starts executing.
    //    `tlsd` receives trusted `(node_id, cluster_size)` directly from EL1 -> supervisor via `arg0`.
    let wasm_sys = user::spawn(ElfId::WasmSys, 0)?;
    let tlsd = user::spawn(ElfId::Tlsd, boot_cfg)?;

    user::new_endpoint(wasm_sys, SUP_CAP_WASM_EP, WASM_CAP_EP)?;
    user::new_endpoint(tlsd, SUP_CAP_TLS_EP, TLSD_CAP_EP)?;
    user::new_shared(NET_WASM_PAGES, SUP_CAP_SHM_NET_WASM)?;
    user::new_shared(NET_TLS_PAGES, SUP_CAP_SHM_NET_TLS)?;
    user::new_shared(NET_WASM_PAGES, SUP_CAP_SHM_TLS_WASM)?;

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
    // Grant tlsd: ZERO MMIO/DMA/#blk/Wasm caps (exclusively holds mTLS private keys).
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

    user::start(wasm_sys)?;
    user::start(tlsd)?;

    // Verify both wasm-sys and tlsd enforce caller badge attenuation: supervisor's unbadged
    // (Badge(0)) endpoint copies must be rejected on sync ipc_call (Perm) and notify (InvalidArg).
    for (name, ep) in [("wasm-sys", SUP_CAP_WASM_EP), ("tlsd", SUP_CAP_TLS_EP)] {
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
    if user::grant(
        wasm_sys,
        SUP_CAP_WASM_EP,
        CapSlot(10),
        GrantMode::Badge(NOTIFY_BADGE),
    ) != Err(SysError::InvalidArg)
    {
        uprintln!("EL0[supervisor]: FAIL kernel allowed granting reserved NOTIFY_BADGE");
        return Err(SysError::Fault);
    }

    // 4. Spawn netd with ONLY virtio-net-pci BAR, #wasm + SHM_NET_WASM (untrusted HTTP),
    //    and #tls + SHM_NET_TLS (opaque ciphertext). ZERO #blk caps and ZERO SHM_TLS_WASM!
    let netd = user::spawn(ElfId::Netd, 0)?;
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
