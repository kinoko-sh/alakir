use core::arch::asm;

use alakir_syscall::{ERR_FAULT, ERR_INVALID_ARG, ERR_UNKNOWN_SYSCALL, SYS_CLOCK_MS, SYS_EXIT, SYS_WRITE};

use crate::elf;
use crate::mmu::{self, PagePerm, PageTable};
use crate::pmm::{self, PAGE_SIZE, phys_to_virt};
use crate::timer;
use crate::uart::Uart;

const USER_STACK_BASE: u64 = 0x0000_0000_0080_0000;
const USER_STACK_PAGES: u64 = 4; // 16 KiB EL0 stack
const MAX_WRITE_LEN: usize = 4096;

/// ESR_EL1 Exception Class (bits [31:26]).
const EC_SVC_AARCH64: u64 = 0x15;

/// Matches `vectors.S` TrapFrame layout (272 bytes).
#[repr(C)]
pub struct TrapFrame {
    pub x: [u64; 31],
    pub sp_el0: u64,
    pub elr_el1: u64,
    pub spsr_el1: u64,
}

#[derive(Clone, Copy, Debug)]
pub enum ProcessOutcome {
    Exited(u64),
    Fault { ec: u64, esr: u64, far: u64, elr: u64 },
}

pub struct Process {
    pub pid: u64,
    pub page_table: PageTable,
    pub frame: TrapFrame,
}

static mut ACTIVE_PT: Option<PageTable> = None;
static mut LAST_OUTCOME: Option<ProcessOutcome> = None;

unsafe extern "C" {
    fn enter_el0(frame: &TrapFrame) -> u64;
}

impl Process {
    pub fn from_elf(pid: u64, elf_bytes: &[u8], arg0: u64) -> Self {
        let mut pt = PageTable::new();
        let entry = elf::load_elf_into_user_pt(elf_bytes, &mut pt)
            .expect("failed to load EL0 ELF");

        // Map a 16 KiB RW (non-executable) user stack.
        for i in 0..USER_STACK_PAGES {
            let pa = pmm::alloc_zeroed().expect("OOM allocating user stack");
            pt.map_page(USER_STACK_BASE + i * PAGE_SIZE, pa, PagePerm::UserRw);
        }

        let mut frame = TrapFrame {
            x: [0; 31],
            sp_el0: USER_STACK_BASE + USER_STACK_PAGES * PAGE_SIZE,
            elr_el1: entry,
            // EL0t (M[3:0] = 0b0000), interrupts enabled at EL0 (DAIF = 0).
            spsr_el1: 0,
        };
        frame.x[0] = arg0;

        Self {
            pid,
            page_table: pt,
            frame,
        }
    }

    pub fn run(&mut self) -> ProcessOutcome {
        unsafe {
            ACTIVE_PT = Some(self.page_table);
            LAST_OUTCOME = None;
        }
        mmu::switch_user_ttbr0(self.page_table.root_paddr());
        let _ = unsafe { enter_el0(&self.frame) };
        mmu::switch_user_ttbr0(0);

        unsafe {
            ACTIVE_PT = None;
            LAST_OUTCOME.expect("EL0 returned without outcome")
        }
    }
}

fn handle_sys_write(pt: &PageTable, user_ptr: u64, len: u64) -> i64 {
    let len = len as usize;
    if len == 0 {
        return 0;
    }
    if len > MAX_WRITE_LEN {
        return ERR_INVALID_ARG;
    }
    if user_ptr.checked_add(len as u64).is_none() {
        return ERR_FAULT;
    }

    // Translate every page through the caller's TTBR0 so EL0 can never read EL1 memory.
    let mut remaining = len;
    let mut va = user_ptr;
    while remaining > 0 {
        let Some(pa) = pt.translate_user(va) else {
            return ERR_FAULT;
        };
        let page_rem = (PAGE_SIZE - (va & (PAGE_SIZE - 1))) as usize;
        let chunk = remaining.min(page_rem);
        let slice = unsafe { core::slice::from_raw_parts(phys_to_virt(pa), chunk) };
        Uart::write_bytes(slice);
        va += chunk as u64;
        remaining -= chunk;
    }
    len as i64
}

/// Called from `vectors.S` on any synchronous exception from EL0.
/// Returns `0` to resume EL0, or `1` to terminate the process and unwind back to `Process::run`.
#[unsafe(no_mangle)]
extern "C" fn el0_sync_handler(frame: &mut TrapFrame) -> u64 {
    let esr: u64;
    let far: u64;
    unsafe {
        asm!("mrs {}, esr_el1", out(reg) esr, options(nomem, nostack));
        asm!("mrs {}, far_el1", out(reg) far, options(nomem, nostack));
    }

    let ec = (esr >> 26) & 0x3F;
    if ec != EC_SVC_AARCH64 {
        unsafe {
            LAST_OUTCOME = Some(ProcessOutcome::Fault {
                ec,
                esr,
                far,
                elr: frame.elr_el1,
            });
        }
        return 1;
    }

    let pt = unsafe { ACTIVE_PT.expect("no active user page table") };
    let nr = frame.x[8];
    match nr {
        SYS_WRITE => {
            frame.x[0] = handle_sys_write(&pt, frame.x[0], frame.x[1]) as u64;
            0
        }
        SYS_CLOCK_MS => {
            frame.x[0] = timer::uptime_ms();
            0
        }
        SYS_EXIT => {
            unsafe {
                LAST_OUTCOME = Some(ProcessOutcome::Exited(frame.x[0]));
            }
            1
        }
        _ => {
            frame.x[0] = ERR_UNKNOWN_SYSCALL as u64;
            0
        }
    }
}
