#![no_std]
#![no_main]

use core::panic::PanicInfo;

use alakir_syscall::{
    INIT_MODE_FAULT_KERNEL_READ, INIT_MODE_FAULT_WX_WRITE, INIT_MODE_HELLO, KERNEL_VMA_BASE,
    SysError, uprintln, user,
};

fn run(mode: u64) -> Result<(), SysError> {
    match mode {
        INIT_MODE_HELLO => {
            let ms = user::clock_ms();

            // Verify EL1 rejects a crafted syscall pointer into kernel TTBR1 space.
            let bad_slice = unsafe {
                core::slice::from_raw_parts((KERNEL_VMA_BASE + 0x4008_0000) as *const u8, 16)
            };
            if user::write(bad_slice) != Err(SysError::Fault) {
                uprintln!("EL0: FAIL kernel pointer was not rejected!");
                return Err(SysError::Fault);
            }

            uprintln!("EL0: hello from ring 3 (uptime_ms={ms}, bad_ptr_rejected=true)");
            Ok(())
        }
        INIT_MODE_FAULT_KERNEL_READ => {
            uprintln!("EL0: probing EL1 kernel memory...");
            let ptr = (KERNEL_VMA_BASE + 0x4008_0000) as *const u64;
            let _val = unsafe { core::ptr::read_volatile(ptr) };
            uprintln!("EL0: FAIL read kernel memory!");
            Err(SysError::Fault)
        }
        INIT_MODE_FAULT_WX_WRITE => {
            uprintln!("EL0: probing W^X violation (writing own .text)...");
            let ptr = _start as *const () as *mut u32;
            unsafe { core::ptr::write_volatile(ptr, 0xD503_201F) };
            uprintln!("EL0: FAIL wrote RX .text page!");
            Err(SysError::Fault)
        }
        _ => Err(SysError::InvalidArg),
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(mode: u64) -> ! {
    match run(mode) {
        Ok(()) => user::exit(0),
        Err(e) => {
            uprintln!("EL0: error={e}");
            user::exit(1);
        }
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    uprintln!("EL0: panic");
    user::exit(101);
}
