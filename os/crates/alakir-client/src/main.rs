#![no_std]
#![no_main]

use core::panic::PanicInfo;

use alakir_syscall::{
    BLKD_OP_FLUSH, BLKD_OP_READ, BLKD_OP_WRITE, CLIENT_CAP_BLK_EP, CLIENT_CAP_SHM, ELF_INIT,
    ERR_OUT_OF_BOUNDS, ERR_PERM, user,
};

const SHM_VA: u64 = 0x0060_0000;
const MAGIC: &[u8; 8] = b"ALKRBLK1";

fn write_u64(mut n: u64) {
    let mut buf = [0u8; 20];
    if n == 0 {
        user::write(b"0");
        return;
    }
    let mut i = buf.len();
    while n > 0 {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    user::write(&buf[i..]);
}

fn die(msg: &[u8], code: u64) -> ! {
    user::write(msg);
    user::exit(code);
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(_arg0: u64) -> ! {
    // 1. Negative capability tests: client holds ZERO MMIO or Root caps.
    if user::map_mmio(0, 0x0050_0000) != ERR_PERM {
        die(b"EL0[client]: FAIL map_mmio was not denied\n", 1);
    }
    if user::alloc_dma(1, 0x0070_0000) != ERR_PERM {
        die(b"EL0[client]: FAIL alloc_dma was not denied\n", 2);
    }
    if user::spawn(ELF_INIT, 0) != ERR_PERM {
        die(b"EL0[client]: FAIL spawn was not denied\n", 3);
    }

    // 2. Map shared IPC buffer.
    let shm_va = user::map_shared(CLIENT_CAP_SHM, SHM_VA);
    if shm_va < 0 {
        die(b"EL0[client]: FAIL map_shared\n", 4);
    }
    let shm = unsafe { core::slice::from_raw_parts_mut(shm_va as *mut u8, 4096) };

    // 3. Negative region-bounds test: badge=1 only owns blocks 0..4.
    let (ipc_st, reply) = user::ipc_call(CLIENT_CAP_BLK_EP, [BLKD_OP_WRITE, 99, 0, 0]);
    if ipc_st != 0 || (reply[0] as i64) != ERR_OUT_OF_BOUNDS {
        die(b"EL0[client]: FAIL out-of-bounds block write not denied\n", 5);
    }

    // 4. Read block 0 from raw virtio-blk via blkd IPC.
    let (ipc_st, reply) = user::ipc_call(CLIENT_CAP_BLK_EP, [BLKD_OP_READ, 0, 0, 0]);
    if ipc_st != 0 || reply[0] != 0 {
        die(b"EL0[client]: FAIL initial block read\n", 6);
    }

    let prev_counter = if &shm[0..8] == MAGIC {
        u64::from_le_bytes(shm[8..16].try_into().unwrap())
    } else {
        0
    };
    let next_counter = prev_counter + 1;

    // 5. Write incremented counter + flush to disk.
    shm.fill(0);
    shm[0..8].copy_from_slice(MAGIC);
    shm[8..16].copy_from_slice(&next_counter.to_le_bytes());

    let (ipc_st, reply) = user::ipc_call(CLIENT_CAP_BLK_EP, [BLKD_OP_WRITE, 0, 0, 0]);
    if ipc_st != 0 || reply[0] != 0 {
        die(b"EL0[client]: FAIL block write\n", 7);
    }
    let (ipc_st, reply) = user::ipc_call(CLIENT_CAP_BLK_EP, [BLKD_OP_FLUSH, 0, 0, 0]);
    if ipc_st != 0 || reply[0] != 0 {
        die(b"EL0[client]: FAIL block flush\n", 8);
    }

    // 6. Zero shared page and read back from disk to verify write landed.
    shm.fill(0);
    let (ipc_st, reply) = user::ipc_call(CLIENT_CAP_BLK_EP, [BLKD_OP_READ, 0, 0, 0]);
    if ipc_st != 0 || reply[0] != 0 {
        die(b"EL0[client]: FAIL read-back\n", 9);
    }
    if &shm[0..8] != MAGIC {
        die(b"EL0[client]: FAIL read-back magic mismatch\n", 10);
    }
    let verified = u64::from_le_bytes(shm[8..16].try_into().unwrap());
    if verified != next_counter {
        die(b"EL0[client]: FAIL read-back counter mismatch\n", 11);
    }

    user::write(b"EL0[client]: persisted counter=");
    write_u64(verified);
    user::write(b" (prev=");
    write_u64(prev_counter);
    user::write(b", cap_checks=ok)\n");
    user::exit(0);
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    die(b"EL0[client]: panic\n", 101);
}
