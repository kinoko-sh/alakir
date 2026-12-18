use alakir_syscall::{USER_ANON_HEAP_BASE, USER_ANON_HEAP_END, VirtAddr};

use crate::mmu::{self, PagePerm, PageTable};
use crate::pmm::{self, PAGE_SIZE, align_down, checked_align_up, phys_to_virt};

const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const ET_EXEC: u16 = 2;
const EM_AARCH64: u16 = 183;
const PT_LOAD: u32 = 1;
const MIN_PHENTSIZE: usize = 56;

const PF_X: u32 = 1;
const PF_W: u32 = 2;
const PF_R: u32 = 4;

fn read_u16(buf: &[u8], off: usize) -> Option<u16> {
    let end = off.checked_add(2)?;
    Some(u16::from_le_bytes(buf.get(off..end)?.try_into().ok()?))
}

fn read_u32(buf: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    Some(u32::from_le_bytes(buf.get(off..end)?.try_into().ok()?))
}

fn read_u64(buf: &[u8], off: usize) -> Option<u64> {
    let end = off.checked_add(8)?;
    Some(u64::from_le_bytes(buf.get(off..end)?.try_into().ok()?))
}

#[derive(Debug)]
pub enum ElfError {
    Truncated,
    BadHeader,
    BadBounds,
    WxViolation,
    OverlappingSegment,
    OutOfMemory,
}

/// Load a static AArch64 ELF64 binary into a fresh EL0 `PageTable`, enforcing strict W^X,
/// checked arithmetic, user-VA bounds, and non-overlapping segments.
pub fn load_elf_into_user_pt(
    bytes: &[u8],
    pt: &mut PageTable,
    user_va_min: u64,
    user_va_max: u64,
    stack_start: u64,
    stack_end: u64,
    max_pages: u64,
) -> Result<(VirtAddr, u64), ElfError> {
    if bytes.len() < 64 {
        return Err(ElfError::Truncated);
    }
    if bytes[0..4] != ELF_MAGIC || bytes[4] != ELFCLASS64 || bytes[5] != ELFDATA2LSB {
        return Err(ElfError::BadHeader);
    }
    if read_u16(bytes, 16) != Some(ET_EXEC) || read_u16(bytes, 18) != Some(EM_AARCH64) {
        return Err(ElfError::BadHeader);
    }

    let entry = read_u64(bytes, 24).ok_or(ElfError::Truncated)?;
    if entry < user_va_min || entry >= user_va_max {
        return Err(ElfError::BadBounds);
    }
    let phoff = usize::try_from(read_u64(bytes, 32).ok_or(ElfError::Truncated)?)
        .map_err(|_| ElfError::Truncated)?;
    let phentsize = read_u16(bytes, 54).ok_or(ElfError::Truncated)? as usize;
    let phnum = read_u16(bytes, 56).ok_or(ElfError::Truncated)? as usize;
    if phentsize < MIN_PHENTSIZE {
        return Err(ElfError::BadHeader);
    }

    let owner_pid = pt.owner_pid();
    assert!(owner_pid != 0, "load_elf_into_user_pt requires a user PageTable");
    let mut mapped_pages = 0u64;

    for i in 0..phnum {
        let off = phoff
            .checked_add(i.checked_mul(phentsize).ok_or(ElfError::Truncated)?)
            .ok_or(ElfError::Truncated)?;
        let p_type = read_u32(bytes, off).ok_or(ElfError::Truncated)?;
        if p_type != PT_LOAD {
            continue;
        }
        let p_flags = read_u32(bytes, off + 4).ok_or(ElfError::Truncated)?;
        let p_offset = read_u64(bytes, off + 8).ok_or(ElfError::Truncated)?;
        let p_vaddr = read_u64(bytes, off + 16).ok_or(ElfError::Truncated)?;
        let p_filesz = read_u64(bytes, off + 32).ok_or(ElfError::Truncated)?;
        let p_memsz = read_u64(bytes, off + 40).ok_or(ElfError::Truncated)?;

        if p_memsz == 0 {
            continue;
        }
        if p_filesz > p_memsz {
            return Err(ElfError::BadHeader);
        }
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
        let mem_end = p_vaddr.checked_add(p_memsz).ok_or(ElfError::BadBounds)?;
        let seg_end = checked_align_up(mem_end, PAGE_SIZE).ok_or(ElfError::BadBounds)?;
        let file_end = p_vaddr.checked_add(p_filesz).ok_or(ElfError::BadBounds)?;

        if seg_start < user_va_min || seg_end > user_va_max {
            return Err(ElfError::BadBounds);
        }
        if seg_start < stack_end && seg_end > stack_start {
            return Err(ElfError::OverlappingSegment);
        }
        if seg_start < USER_ANON_HEAP_END && seg_end > USER_ANON_HEAP_BASE {
            return Err(ElfError::OverlappingSegment);
        }

        let mut raw_va = seg_start;
        while raw_va < seg_end {
            if mapped_pages >= max_pages {
                return Err(ElfError::OutOfMemory);
            }
            let va = VirtAddr(raw_va);
            if pt.is_user_mapped(va) {
                return Err(ElfError::OverlappingSegment);
            }

            let page_end = raw_va + PAGE_SIZE;
            let copy_start = raw_va.max(p_vaddr);
            let copy_end = page_end.min(file_end);
            let copy_slice: Option<(usize, &[u8])> = if copy_start < copy_end {
                let len = (copy_end - copy_start) as usize;
                let src_off = usize::try_from(
                    p_offset
                        .checked_add(copy_start - p_vaddr)
                        .ok_or(ElfError::Truncated)?,
                )
                .map_err(|_| ElfError::Truncated)?;
                let src_end = src_off.checked_add(len).ok_or(ElfError::Truncated)?;
                let dst_off = (copy_start - raw_va) as usize;
                let src = bytes.get(src_off..src_end).ok_or(ElfError::Truncated)?;
                Some((dst_off, src))
            } else {
                None
            };

            let pa = pmm::alloc_owned_zeroed(owner_pid).ok_or(ElfError::OutOfMemory)?;
            let dst_page = phys_to_virt(pa);

            if let Some((dst_off, src)) = copy_slice {
                unsafe {
                    core::ptr::copy_nonoverlapping(src.as_ptr(), dst_page.add(dst_off), src.len());
                }
            }

            if perm == PagePerm::UserRx {
                mmu::sync_icache_for_range(dst_page, PAGE_SIZE as usize);
            }
            if pt.map_owned_page(va, pa, perm).is_err() {
                pmm::free_owned_or_pt(pa, owner_pid);
                return Err(ElfError::OutOfMemory);
            }
            mapped_pages += 1;
            raw_va += PAGE_SIZE;
        }
    }

    Ok((VirtAddr(entry), mapped_pages))
}
