#![no_std]
#![no_main]

use core::panic::PanicInfo;

use alakir_syscall::{
    BLKD_CAP_EP, BLKD_CAP_MMIO, BLKD_CAP_SHM_CLIENT, BLKD_CAP_SHM_NETD, Badge, CLIENT_CAP_BLK_EP,
    CLIENT_CAP_SHM, CapSlot, ElfId, GrantMode, NETD_CAP_BLK_EP, NETD_CAP_MMIO, NETD_CAP_SHM,
    SUP_CAP_BLK_MMIO, SUP_CAP_NET_MMIO, SysError, uprintln, user,
};

const SUP_CAP_BLK_EP: CapSlot = CapSlot(3);
const SUP_CAP_SHM_CLIENT: CapSlot = CapSlot(4);
const SUP_CAP_SHM_NETD: CapSlot = CapSlot(5);
const CLIENT_BADGE: Badge = Badge(1);
const NETD_BADGE: Badge = Badge(2);

fn run() -> Result<(), SysError> {
    uprintln!("EL0[supervisor]: booting isolated EL0 services");

    // 1. Spawn blkd with ONLY virtio-blk-pci BAR, #blk endpoint, and isolated per-client SHM pages.
    let blkd = user::spawn(ElfId::Blkd, 0)?;
    user::grant(blkd, SUP_CAP_BLK_MMIO, BLKD_CAP_MMIO, GrantMode::PassThrough)?;
    user::new_endpoint(blkd, SUP_CAP_BLK_EP, BLKD_CAP_EP)?;
    user::new_shared(1, SUP_CAP_SHM_CLIENT)?;
    user::new_shared(1, SUP_CAP_SHM_NETD)?;
    user::grant(
        blkd,
        SUP_CAP_SHM_CLIENT,
        BLKD_CAP_SHM_CLIENT,
        GrantMode::ReadWrite,
    )?;
    user::grant(
        blkd,
        SUP_CAP_SHM_NETD,
        BLKD_CAP_SHM_NETD,
        GrantMode::ReadWrite,
    )?;

    // 2. Spawn client (Slice 02 regression) with ZERO MMIO caps: only badged #blk(badge=1) + its SHM.
    let client = user::spawn(ElfId::Client, 0)?;
    user::grant(
        client,
        SUP_CAP_BLK_EP,
        CLIENT_CAP_BLK_EP,
        GrantMode::Badge(CLIENT_BADGE),
    )?;
    user::grant(
        client,
        SUP_CAP_SHM_CLIENT,
        CLIENT_CAP_SHM,
        GrantMode::ReadWrite,
    )?;

    let client_code = user::wait_exit(client)?;
    if client_code != 0 {
        uprintln!("EL0[supervisor]: FAIL client exited with code={client_code}");
        return Err(SysError::Fault);
    }
    uprintln!("EL0[supervisor]: client exited cleanly (code=0)");

    // 3. Spawn netd with ONLY virtio-net-pci BAR + badged #blk(badge=2) + its own SHM page.
    let netd = user::spawn(ElfId::Netd, 0)?;
    user::grant(netd, SUP_CAP_NET_MMIO, NETD_CAP_MMIO, GrantMode::PassThrough)?;
    user::grant(
        netd,
        SUP_CAP_BLK_EP,
        NETD_CAP_BLK_EP,
        GrantMode::Badge(NETD_BADGE),
    )?;
    user::grant(netd, SUP_CAP_SHM_NETD, NETD_CAP_SHM, GrantMode::ReadWrite)?;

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
