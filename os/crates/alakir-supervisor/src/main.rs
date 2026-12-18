#![no_std]
#![no_main]

use core::panic::PanicInfo;

use alakir_syscall::{
    BLKD_CAP_EP, BLKD_CAP_MMIO, BLKD_CAP_SHM, Badge, CLIENT_CAP_BLK_EP, CLIENT_CAP_SHM, CapSlot,
    ElfId, GrantMode, SUP_CAP_BLK_MMIO, SysError, uprintln, user,
};

const SUP_CAP_BLK_EP: CapSlot = CapSlot(2);
const SUP_CAP_SHM: CapSlot = CapSlot(3);
const CLIENT_BADGE: Badge = Badge(1);

fn run() -> Result<(), SysError> {
    uprintln!("EL0[supervisor]: booting isolated EL0 services");

    // Spawn blkd with ONLY virtio-blk MMIO, its IPC endpoint, and a 4 KiB shared buffer.
    let blkd = user::spawn(ElfId::Blkd, 0)?;
    user::grant(blkd, SUP_CAP_BLK_MMIO, BLKD_CAP_MMIO, GrantMode::PassThrough)?;
    user::new_endpoint(blkd, SUP_CAP_BLK_EP, BLKD_CAP_EP)?;
    user::new_shared(1, SUP_CAP_SHM)?;
    user::grant(blkd, SUP_CAP_SHM, BLKD_CAP_SHM, GrantMode::ReadWrite)?;

    // Spawn client with ZERO MMIO/Root caps: only badged #blk(badge=1) + shared buffer.
    let client = user::spawn(ElfId::Client, 0)?;
    user::grant(
        client,
        SUP_CAP_BLK_EP,
        CLIENT_CAP_BLK_EP,
        GrantMode::Badge(CLIENT_BADGE),
    )?;
    user::grant(client, SUP_CAP_SHM, CLIENT_CAP_SHM, GrantMode::ReadWrite)?;

    let exit_code = user::wait_exit(client)?;
    if exit_code != 0 {
        uprintln!("EL0[supervisor]: FAIL client exited with code={exit_code}");
        return Err(SysError::Fault);
    }

    uprintln!("EL0[supervisor]: client exited cleanly (code=0)");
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
