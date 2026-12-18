#![no_std]
#![no_main]

use core::panic::PanicInfo;

use alakir_ring::{NET_WASM_PAGES, WASM_BLK_PAGES};
use alakir_syscall::{
    BLKD_CAP_EP, BLKD_CAP_MMIO, BLKD_CAP_SHM_CLIENT, BLKD_CAP_SHM_WASM, BLKD_CAP_WASM_EP,
    BLKD_WASM_BADGE, CLIENT_BLK_BADGE, CLIENT_CAP_BLK_EP, CLIENT_CAP_SHM, CapSlot, ElfId,
    GrantMode, NETD_CAP_MMIO, NETD_CAP_SHM_WASM, NETD_CAP_WASM_EP, NETD_WASM_BADGE, NOTIFY_BADGE,
    SUP_CAP_BLK_MMIO, SUP_CAP_NET_MMIO, SysError, WASM_BLK_BADGE, WASM_CAP_BLK_EP, WASM_CAP_EP,
    WASM_CAP_SHM_BLK, WASM_CAP_SHM_NET, uprintln, user,
};

const SUP_CAP_BLK_EP: CapSlot = CapSlot(3);
const SUP_CAP_SHM_CLIENT: CapSlot = CapSlot(4);
const SUP_CAP_SHM_WASM_BLK: CapSlot = CapSlot(5);
const SUP_CAP_WASM_EP: CapSlot = CapSlot(6);
const SUP_CAP_SHM_NET_WASM: CapSlot = CapSlot(7);

fn run() -> Result<(), SysError> {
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

    // 3. Spawn wasm-sys (Ring 3 Wasmtime Pulley runtime) with ZERO MMIO/DMA/Root caps:
    //    only #wasm recv endpoint, SHM_NET_WASM, badged #blk(badge=2), and SHM_WASM_BLK.
    let wasm_sys = user::spawn(ElfId::WasmSys, 0)?;
    user::new_endpoint(wasm_sys, SUP_CAP_WASM_EP, WASM_CAP_EP)?;
    user::new_shared(NET_WASM_PAGES, SUP_CAP_SHM_NET_WASM)?;
    // Grant blkd its badged async completion notify cap BEFORE wasm-sys gets #blk.
    user::grant(
        blkd,
        SUP_CAP_WASM_EP,
        BLKD_CAP_WASM_EP,
        GrantMode::Badge(BLKD_WASM_BADGE),
    )?;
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
    user::start(wasm_sys)?;

    // Verify wasm-sys enforces caller badge attenuation: supervisor's unbadged (Badge(0))
    // copy of #wasm must be rejected on both sync ipc_call (Perm) and async notify (InvalidArg).
    let unbadged_reply = user::ipc_call(SUP_CAP_WASM_EP, [1, 0, 0, 0])?;
    if SysError::from_raw(unbadged_reply[0] as i64) != Err(SysError::Perm) {
        uprintln!("EL0[supervisor]: FAIL wasm-sys accepted unbadged caller");
        return Err(SysError::Fault);
    }
    if user::notify(SUP_CAP_WASM_EP) != Err(SysError::InvalidArg) {
        uprintln!("EL0[supervisor]: FAIL kernel allowed notify with badge=0");
        return Err(SysError::Fault);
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

    // 4. Spawn netd with ONLY virtio-net-pci BAR + badged #wasm(badge=1) + SHM_NET_WASM.
    //    ZERO #blk / disk capabilities!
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
pub extern "C" fn _start(_arg0: u64) -> ! {
    match run() {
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
