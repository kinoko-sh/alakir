#![no_std]
#![no_main]

use core::panic::PanicInfo;

use alakir_syscall::{
    BlkReq, CLIENT_CAP_BLK_EP, CLIENT_CAP_SHM, CapSlot, ElfId, Pid, SysError, VirtAddr, uprintln,
    user::{self, SharedPage},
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

fn read_header(shm: SharedPage) -> Option<u64> {
    let mut hdr = [0u8; 16];
    shm.read_into(0, &mut hdr);
    if &hdr[0..8] == MAGIC {
        Some(u64::from_le_bytes(hdr[8..16].try_into().unwrap()))
    } else {
        None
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
    expect_err(
        user::new_shared(1, CapSlot(5)),
        SysError::Perm,
        "new_shared",
    )?;

    // 2. Negative deadlock check: creating a self-endpoint and blocking as the last runnable
    // process must return Err(Fault), never panic EL1.
    user::new_endpoint(Pid(0), CapSlot(6), CapSlot(6))?;
    expect_err(
        user::ipc_recv(CapSlot(6)),
        SysError::Fault,
        "last-runnable self ipc_recv",
    )?;

    // 3. Map shared IPC buffer.
    let shm = user::map_shared(CLIENT_CAP_SHM, SHM_VA)?;

    // 4. Negative region-bounds check: badge=1 only owns blocks 0..4.
    expect_err(
        user::blk_call(CLIENT_CAP_BLK_EP, BlkReq::Write { lba: 99 }),
        SysError::OutOfBounds,
        "out-of-bounds write",
    )?;

    // 5. Read block 0, increment counter, write + flush, and verify read-back.
    user::blk_call(CLIENT_CAP_BLK_EP, BlkReq::Read { lba: 0 })?;
    let prev_counter = read_header(shm).unwrap_or(0);
    let next_counter = prev_counter.saturating_add(1);

    shm.zero();
    shm.write_from(0, MAGIC);
    shm.write_from(8, &next_counter.to_le_bytes());

    user::blk_call(CLIENT_CAP_BLK_EP, BlkReq::Write { lba: 0 })?;
    user::blk_call(CLIENT_CAP_BLK_EP, BlkReq::Flush)?;

    shm.zero();
    user::blk_call(CLIENT_CAP_BLK_EP, BlkReq::Read { lba: 0 })?;
    let verified = read_header(shm).ok_or(SysError::Io)?;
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
