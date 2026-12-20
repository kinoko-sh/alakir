#![no_std]
#![no_main]

use core::panic::PanicInfo;

use alakir_syscall::{
    ANON_PROT_RO, ANON_PROT_RW, CapSlot, INIT_MODE_ANON_MEM_TEST, INIT_MODE_EXIT_SILENT,
    INIT_MODE_FAULT_KERNEL_READ, INIT_MODE_FAULT_WX_WRITE, INIT_MODE_HELLO, INIT_MODE_PREEMPT_SPIN,
    KERNEL_VMA_BASE, MAX_IPC_RECV_TIMEOUT_MS, Pid, SysError, USER_ANON_HEAP_BASE,
    USER_ANON_HEAP_END, USER_ANON_LARGE_BASE, USER_STACK_BASE, VirtAddr, uprintln, user,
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

            // Slice 29: verify `SYS_IPC_RECV_TIMEOUT` bounds checks & hardware `wfi` timer wakeup.
            user::new_endpoint(Pid(0), CapSlot(0), CapSlot(0))?;
            if user::ipc_recv_timeout(CapSlot(0), 0) != Err(SysError::InvalidArg)
                || user::ipc_recv_timeout(CapSlot(0), MAX_IPC_RECV_TIMEOUT_MS + 1)
                    != Err(SysError::InvalidArg)
            {
                uprintln!("EL0: FAIL ipc_recv_timeout invalid bounds not rejected!");
                return Err(SysError::Fault);
            }
            let t0 = user::clock_ms();
            if user::ipc_recv_timeout(CapSlot(0), 10) != Err(SysError::TimedOut) {
                uprintln!("EL0: FAIL ipc_recv_timeout did not return TimedOut!");
                return Err(SysError::Fault);
            }
            let elapsed = user::clock_ms().saturating_sub(t0);
            if elapsed < 8 {
                uprintln!("EL0: FAIL ipc_recv_timeout woke early ({elapsed}ms < 8ms)!");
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
        INIT_MODE_ANON_MEM_TEST => {
            // 1. Negative bounds, W^X, and overlap checks.
            user::expect_err(
                user::map_anon(VirtAddr(0), 0, ANON_PROT_RW),
                SysError::InvalidArg,
                "EL0",
                "map_anon zero pages",
            )?;
            user::expect_err(
                user::map_anon(VirtAddr(0), 1, 0),
                SysError::InvalidArg,
                "EL0",
                "map_anon invalid prot 0",
            )?;
            user::expect_err(
                user::map_anon(VirtAddr(0), 1, 4),
                SysError::InvalidArg,
                "EL0",
                "map_anon invalid prot exec",
            )?;
            user::expect_err(
                user::map_anon(VirtAddr(USER_STACK_BASE), 1, ANON_PROT_RW),
                SysError::InvalidArg,
                "EL0",
                "map_anon outside window (stack)",
            )?;
            user::expect_err(
                user::map_anon(VirtAddr(USER_ANON_HEAP_END), 1, ANON_PROT_RW),
                SysError::InvalidArg,
                "EL0",
                "map_anon at window end",
            )?;
            user::expect_err(
                user::unmap_anon(VirtAddr(USER_STACK_BASE), 1),
                SysError::InvalidArg,
                "EL0",
                "unmap_anon stack rejected",
            )?;

            // 2. Contiguous explicit-VA mapping at `USER_ANON_HEAP_BASE` + zero-init check + double-map rejection.
            let base = user::map_anon(VirtAddr(USER_ANON_HEAP_BASE), 16, ANON_PROT_RW)?;
            if base.as_u64() != USER_ANON_HEAP_BASE {
                return Err(SysError::Fault);
            }
            user::expect_err(
                user::map_anon(VirtAddr(USER_ANON_HEAP_BASE), 1, ANON_PROT_RW),
                SysError::InvalidArg,
                "EL0",
                "map_anon double-map",
            )?;
            let slice = unsafe { core::slice::from_raw_parts_mut(base.as_usize() as *mut u8, 16 * 4096) };
            if slice.iter().any(|&b| b != 0) {
                return Err(SysError::Fault);
            }
            slice[0] = 0x5A;
            slice[16 * 4096 - 1] = 0xA5;

            // 3. Auto-VA (`va_hint == 0`) lands inside `USER_ANON_LARGE_BASE..USER_ANON_HEAP_END`.
            let auto_va = user::map_anon(VirtAddr(0), 32, ANON_PROT_RW)?;
            if auto_va.as_u64() < USER_ANON_LARGE_BASE || auto_va.as_u64() >= USER_ANON_HEAP_END {
                return Err(SysError::Fault);
            }
            let ro_va = user::map_anon(VirtAddr(0), 1, ANON_PROT_RO)?;
            user::verify_ro_shm("EL0", ro_va, "map_anon UserRo check")?;

            // 4. Committed quota check (`ElfId::Init` quota = 512 pages = 2 MiB; 49 pages mapped so far).
            user::expect_err(
                user::map_anon(VirtAddr(0), 464, ANON_PROT_RW),
                SysError::NoMem,
                "EL0",
                "map_anon over quota",
            )?;
            // Exact remaining quota (463 pages) must succeed!
            let fill_va = user::map_anon(VirtAddr(0), 463, ANON_PROT_RW)?;
            // 1 more page must fail with NoMem.
            user::expect_err(
                user::map_anon(VirtAddr(0), 1, ANON_PROT_RW),
                SysError::NoMem,
                "EL0",
                "map_anon quota full",
            )?;

            // 5. Unmap credits quota back & rejects double-unmap.
            user::unmap_anon(fill_va, 463)?;
            user::expect_err(
                user::unmap_anon(fill_va, 463),
                SysError::InvalidArg,
                "EL0",
                "unmap_anon double-unmap",
            )?;
            let reuse_va = user::map_anon(VirtAddr(0), 64, ANON_PROT_RW)?;
            user::unmap_anon(reuse_va, 64)?;
            user::unmap_anon(ro_va, 1)?;
            user::unmap_anon(auto_va, 32)?;

            // 6. Adversarial L3 page-table spray: mapping+unmapping 1 page every 2 MiB across
            //    64 distinct L3 slots must hit `ElfId::Init`'s 32-frame PT quota with `NoMem`
            //    instead of pinning unbounded uncharged L3 tables in PMM!
            let mut hit_pt_cap = false;
            for k in 1..64u64 {
                let va = VirtAddr(USER_ANON_HEAP_BASE + k * (2 * 1024 * 1024));
                match user::map_anon(va, 1, ANON_PROT_RW) {
                    Ok(_) => user::unmap_anon(va, 1)?,
                    Err(SysError::NoMem) => {
                        hit_pt_cap = true;
                        break;
                    }
                    Err(e) => return Err(e),
                }
            }
            if !hit_pt_cap {
                uprintln!("EL0: FAIL L3 page-table spray was not capped by PT quota!");
                return Err(SysError::Fault);
            }
            // Leave `base` (16 pages) intentionally mapped on exit to prove exit reclamation frees it!
            Ok(())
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
