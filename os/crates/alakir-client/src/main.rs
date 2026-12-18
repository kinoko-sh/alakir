#![no_std]
#![no_main]

use core::panic::PanicInfo;

use alakir_syscall::{
    BlkReq, CLIENT_CAP_BLK_EP, CLIENT_CAP_SHM, CapSlot, ElfId, SysError, VirtAddr, uprintln, user,
};

const SHM_VA: VirtAddr = VirtAddr(0x0060_0000);
const MAGIC: &[u8; 8] = b"ALKRBLK1";

fn expect_err<T>(res: Result<T, SysError>, expected: SysError, label: &str) -> Result<(), SysError> {
    match res {
        Err(e) if e == expected => Ok(()),
        _ => {
            uprintln!("EL0[client]: FAIL {label} expected {expected}");
            Err(SysError::Fault)
        }
    }
}

fn run() -> Result<(), SysError> {
    // 1. Negative capability checks: client holds ZERO MMIO or Root caps.
    expect_err(
        user::map_mmio(CapSlot(0), VirtAddr(0x0050_0000)),
        SysError::Perm,
        "map_mmio",
    )?;
    expect_err(
        user::alloc_dma(1, VirtAddr(0x0070_0000)),
        SysError::Perm,
        "alloc_dma",
    )?;
    expect_err(user::spawn(ElfId::Init, 0), SysError::Perm, "spawn")?;

    // 2. Map shared IPC buffer.
    let shm_va = user::map_shared(CLIENT_CAP_SHM, SHM_VA)?;
    let shm = unsafe { &mut *(shm_va.as_usize() as *mut [u8; 4096]) };

    // 3. Negative region-bounds check: badge=1 only owns blocks 0..4.
    expect_err(
        user::blk_call(CLIENT_CAP_BLK_EP, BlkReq::Write { lba: 99 }),
        SysError::OutOfBounds,
        "out-of-bounds write",
    )?;

    // 4. Read block 0, increment counter, write + flush, and verify read-back.
    user::blk_call(CLIENT_CAP_BLK_EP, BlkReq::Read { lba: 0 })?;
    let prev_counter = if &shm[0..8] == MAGIC {
        u64::from_le_bytes(shm[8..16].try_into().unwrap())
    } else {
        0
    };
    let next_counter = prev_counter + 1;

    shm.fill(0);
    shm[0..8].copy_from_slice(MAGIC);
    shm[8..16].copy_from_slice(&next_counter.to_le_bytes());

    user::blk_call(CLIENT_CAP_BLK_EP, BlkReq::Write { lba: 0 })?;
    user::blk_call(CLIENT_CAP_BLK_EP, BlkReq::Flush)?;

    shm.fill(0);
    user::blk_call(CLIENT_CAP_BLK_EP, BlkReq::Read { lba: 0 })?;
    let verified = if &shm[0..8] == MAGIC {
        u64::from_le_bytes(shm[8..16].try_into().unwrap())
    } else {
        return Err(SysError::Io);
    };
    if verified != next_counter {
        return Err(SysError::Io);
    }

    uprintln!("EL0[client]: persisted counter={verified} (prev={prev_counter}, cap_checks=ok)");
    Ok(())
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(_arg0: u64) -> ! {
    match run() {
        Ok(()) => user::exit(0),
        Err(e) => {
            uprintln!("EL0[client]: FAIL {e}");
            user::exit(1);
        }
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    uprintln!("EL0[client]: panic");
    user::exit(101);
}
