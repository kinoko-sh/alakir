#![no_std]
#![no_main]

use core::panic::PanicInfo;

use alakir_syscall::{
    BLKD_CAP_EP, BLKD_CAP_MMIO, BLKD_CAP_SHM, CLIENT_CAP_BLK_EP, CLIENT_CAP_SHM, ELF_BLKD,
    ELF_CLIENT, SUP_CAP_BLK_MMIO, user,
};

const SUP_CAP_BLK_EP: u64 = 2;
const SUP_CAP_SHM: u64 = 3;
const CLIENT_BADGE: u64 = 1;

fn die(msg: &[u8], code: u64) -> ! {
    user::write(msg);
    user::exit(code);
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(_arg0: u64) -> ! {
    user::write(b"EL0[supervisor]: booting isolated EL0 services\n");

    let blkd_pid = user::spawn(ELF_BLKD, 0);
    if blkd_pid <= 0 {
        die(b"EL0[supervisor]: FAIL spawn blkd\n", 1);
    }

    // Grant blkd ONLY virtio-blk MMIO, its IPC endpoint, and a 4 KiB shared buffer.
    if user::grant(blkd_pid as u64, SUP_CAP_BLK_MMIO, BLKD_CAP_MMIO, 0) != 0 {
        die(b"EL0[supervisor]: FAIL grant blkd mmio\n", 2);
    }
    if user::new_endpoint(blkd_pid as u64, SUP_CAP_BLK_EP, BLKD_CAP_EP) != 0 {
        die(b"EL0[supervisor]: FAIL create blkd endpoint\n", 3);
    }
    if user::new_shared(1, SUP_CAP_SHM) != 0 {
        die(b"EL0[supervisor]: FAIL alloc shared page\n", 4);
    }
    if user::grant(blkd_pid as u64, SUP_CAP_SHM, BLKD_CAP_SHM, 0) != 0 {
        die(b"EL0[supervisor]: FAIL grant blkd shm\n", 5);
    }

    // Spawn client with ZERO MMIO/Root caps: only badged #blk(badge=1) + shared buffer.
    let client_pid = user::spawn(ELF_CLIENT, 0);
    if client_pid <= 0 {
        die(b"EL0[supervisor]: FAIL spawn client\n", 6);
    }
    if user::grant(client_pid as u64, SUP_CAP_BLK_EP, CLIENT_CAP_BLK_EP, CLIENT_BADGE) != 0 {
        die(b"EL0[supervisor]: FAIL grant client blk ep\n", 7);
    }
    if user::grant(client_pid as u64, SUP_CAP_SHM, CLIENT_CAP_SHM, 0) != 0 {
        die(b"EL0[supervisor]: FAIL grant client shm\n", 8);
    }

    let exit_code = user::wait_exit(client_pid as u64);
    if exit_code != 0 {
        die(b"EL0[supervisor]: FAIL client exited non-zero\n", 9);
    }

    user::write(b"EL0[supervisor]: client exited cleanly (code=0)\n");
    user::exit(0);
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    die(b"EL0[supervisor]: panic\n", 101);
}
