#![no_std]
#![no_main]

use core::panic::PanicInfo;

use alakir_syscall::{
    INIT_MODE_EXIT_SILENT, INIT_MODE_FAULT_KERNEL_READ, INIT_MODE_FAULT_WX_WRITE, INIT_MODE_HELLO,
    INIT_MODE_PREEMPT_SPIN, KERNEL_VMA_BASE, SysError, VirtAddr, uprintln, user,
};

fn run(mode: u64) -> Result<(), SysError> {
    match mode {
        INIT_MODE_HELLO => {
            let ms = user::clock_ms();

            // Verify EL1 rejects a crafted syscall pointer into kernel TTBR1 space
            // without constructing an invalid Rust slice.
            if user::write_raw(VirtAddr(KERNEL_VMA_BASE + 0x4008_0000), 16) != Err(SysError::Fault)
            {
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
        INIT_MODE_PREEMPT_SPIN => {
            // Pure CPU-bound zero-syscall loop: proves hardware GICv2 timer IRQs preempt EL0
            // without corrupting GPRs, NZCV flags, or FP/SIMD registers.
            let mut acc: u64 = 0x1234_5678_9ABC_DEF0;
            let mut fp_acc: f64 = 1.0;
            for i in 1..=15_000_000u64 {
                acc = acc.wrapping_mul(6364136223846793005).wrapping_add(i);
                if i & 0xFFFF == 0 {
                    fp_acc += 0.5;
                }
            }
            const EXPECTED_ACC: u64 = 0x64fa_9db5_56d3_9150;
            if core::hint::black_box(acc) != EXPECTED_ACC {
                uprintln!("EL0: FAIL GPR/NZCV state corrupted across timer IRQ preemption");
                return Err(SysError::Fault);
            }
            // 15_000_000 >> 16 == 228 increments of 0.5 -> exact 115.0 in IEEE-754 f64.
            if fp_acc != 115.0 {
                uprintln!("EL0: FAIL FP state corrupted across timer IRQ preemption");
                return Err(SysError::Fault);
            }
            Ok(())
        }
        INIT_MODE_EXIT_SILENT => Ok(()),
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
