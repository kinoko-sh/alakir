#![no_std]
#![no_main]

use core::panic::PanicInfo;

use alakir_syscall::{
    ERR_FAULT, INIT_MODE_FAULT_KERNEL_READ, INIT_MODE_FAULT_WX_WRITE, INIT_MODE_HELLO,
    KERNEL_VMA_BASE, user,
};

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

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(mode: u64) -> ! {
    match mode {
        INIT_MODE_HELLO => {
            let ms = user::clock_ms();

            // Verify EL1 rejects a crafted syscall pointer into kernel TTBR1 space.
            let bad_slice = unsafe {
                core::slice::from_raw_parts((KERNEL_VMA_BASE + 0x4008_0000) as *const u8, 16)
            };
            let ret = user::write(bad_slice);
            if ret != ERR_FAULT {
                user::write(b"EL0: FAIL kernel pointer was not rejected!\n");
                user::exit(1);
            }

            user::write(b"EL0: hello from ring 3 (uptime_ms=");
            write_u64(ms);
            user::write(b", bad_ptr_rejected=true)\n");
            user::exit(0);
        }
        INIT_MODE_FAULT_KERNEL_READ => {
            user::write(b"EL0: probing EL1 kernel memory...\n");
            let ptr = (KERNEL_VMA_BASE + 0x4008_0000) as *const u64;
            let _val = unsafe { core::ptr::read_volatile(ptr) };
            // Must never reach here.
            user::write(b"EL0: FAIL read kernel memory!\n");
            user::exit(99);
        }
        INIT_MODE_FAULT_WX_WRITE => {
            user::write(b"EL0: probing W^X violation (writing own .text)...\n");
            let ptr = _start as *const () as *mut u32;
            unsafe { core::ptr::write_volatile(ptr, 0xD503_201F) };
            // Must never reach here.
            user::write(b"EL0: FAIL wrote RX .text page!\n");
            user::exit(99);
        }
        _ => {
            user::write(b"EL0: unknown mode\n");
            user::exit(2);
        }
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    user::write(b"EL0: panic\n");
    user::exit(101);
}
