use crate::mmu::{self, PagePerm, PageTable};
use crate::pmm::{self, PAGE_SIZE, align_down, align_up, phys_to_virt};

const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];
const ELFCLASS64: u8 = 2;
const EM_AARCH64: u16 = 183;
const PT_LOAD: u32 = 1;

const PF_X: u32 = 1;
const PF_W: u32 = 2;
const PF_R: u32 = 4;

fn read_u16(buf: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(buf.get(off..off + 2)?.try_into().ok()?))
}

fn read_u32(buf: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(buf.get(off..off + 4)?.try_into().ok()?))
}

fn read_u64(buf: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes(buf.get(off..off + 8)?.try_into().ok()?))
}

#[derive(Debug)]
pub enum ElfError {
    Truncated,
    BadHeader,
    WxViolation,
    OutOfMemory,
}

/// Load a static AArch64 ELF64 binary into a fresh EL0 `PageTable`, enforcing strict W^X.
/// Returns the EL0 entry virtual address.
pub fn load_elf_into_user_pt(bytes: &[u8], pt: &mut PageTable) -> Result<u64, ElfError> {
    if bytes.len() < 64 {
        return Err(ElfError::Truncated);
    }
    if bytes[0..4] != ELF_MAGIC || bytes[4] != ELFCLASS64 {
        return Err(ElfError::BadHeader);
    }
    if read_u16(bytes, 18) != Some(EM_AARCH64) {
        return Err(ElfError::BadHeader);
    }

    let entry = read_u64(bytes, 24).ok_or(ElfError::Truncated)?;
    let phoff = read_u64(bytes, 32).ok_or(ElfError::Truncated)? as usize;
    let phentsize = read_u16(bytes, 54).ok_or(ElfError::Truncated)? as usize;
    let phnum = read_u16(bytes, 56).ok_or(ElfError::Truncated)? as usize;

    for i in 0..phnum {
        let off = phoff + i * phentsize;
        let p_type = read_u32(bytes, off).ok_or(ElfError::Truncated)?;
        if p_type != PT_LOAD {
            continue;
        }
        let p_flags = read_u32(bytes, off + 4).ok_or(ElfError::Truncated)?;
        let p_offset = read_u64(bytes, off + 8).ok_or(ElfError::Truncated)?;
        let p_vaddr = read_u64(bytes, off + 16).ok_or(ElfError::Truncated)?;
        let p_filesz = read_u64(bytes, off + 32).ok_or(ElfError::Truncated)?;
        let p_memsz = read_u64(bytes, off + 40).ok_or(ElfError::Truncated)?;

        // Reject any segment that is both writable and executable (strict W^X).
        if (p_flags & PF_W != 0) && (p_flags & PF_X != 0) {
            return Err(ElfError::WxViolation);
        }
        let perm = if p_flags & PF_X != 0 {
            PagePerm::UserRx
        } else if p_flags & PF_W != 0 {
            PagePerm::UserRw
        } else if p_flags & PF_R != 0 {
            PagePerm::UserRo
        } else {
            continue;
        };

        let seg_start = align_down(p_vaddr, PAGE_SIZE);
        let seg_end = align_up(p_vaddr + p_memsz, PAGE_SIZE);

        let mut va = seg_start;
        while va < seg_end {
            let pa = pmm::alloc_zeroed().ok_or(ElfError::OutOfMemory)?;
            let dst_page = phys_to_virt(pa);

            // Copy overlapping portion of file bytes into this zeroed physical page.
            let page_end = va + PAGE_SIZE;
            let file_start = p_vaddr;
            let file_end = p_vaddr + p_filesz;

            let copy_start = va.max(file_start);
            let copy_end = page_end.min(file_end);
            if copy_start < copy_end {
                let len = (copy_end - copy_start) as usize;
                let src_off = (p_offset + (copy_start - p_vaddr)) as usize;
                let dst_off = (copy_start - va) as usize;
                let src = bytes
                    .get(src_off..src_off + len)
                    .ok_or(ElfError::Truncated)?;
                unsafe {
                    core::ptr::copy_nonoverlapping(src.as_ptr(), dst_page.add(dst_off), len);
                }
            }

            if perm == PagePerm::UserRx {
                mmu::sync_icache_for_range(dst_page, PAGE_SIZE as usize);
            }
            pt.map_page(va, pa, perm);
            va += PAGE_SIZE;
        }
    }

    Ok(entry)
}
