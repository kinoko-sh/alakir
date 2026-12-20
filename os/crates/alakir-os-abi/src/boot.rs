//! Zero-`alloc` UEFI / bootloader handoff ABI (`AlakirBootInfo`) shared between
//! `BOOTAA64.EFI` (UEFI boot stub) and `alakir-kernel` (EL1).
//!
//! Passed in `x0` on entry to `_start`: if `x0` points to a valid 64-byte CRC32C-authenticated
//! `AlakirBootInfo` structure, `alakir-kernel` extracts physical RAM geometry and optional DTB
//! pointer from it; otherwise `x0` is interpreted as a raw Flattened Device Tree (DTB) pointer
//! (standard QEMU `virt` / ARM64 Linux boot protocol).

use crate::crc32c;

/// ASCII `"ALKRBOOT"` little-endian magic identifying an `AlakirBootInfo` handoff struct.
pub const ALAKIR_BOOT_INFO_MAGIC: u64 = 0x544F_4F42_524B_4C41;
pub const ALAKIR_BOOT_INFO_VERSION: u32 = 1;

/// Flag bit indicating the kernel was handed off by AlakirOS's UEFI stub (`BOOTAA64.EFI`).
pub const BOOT_FLAG_UEFI: u32 = 1 << 0;

/// Fixed 64-byte cache-line-aligned boot handoff structure.
#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AlakirBootInfo {
    pub magic: u64,
    pub version: u32,
    pub flags: u32,
    pub ram_base: u64,
    pub ram_size: u64,
    pub dtb_paddr: u64,
    pub dtb_size: u64,
    /// Optional UTC Unix timestamp (seconds) sampled from UEFI `RuntimeServices->GetTime()`
    /// before `ExitBootServices` (`0` if unavailable; used when PL031 RTC is absent in ACPI).
    pub boot_unix_secs: u64,
    pub crc32c: u32,
    pub _pad: u32,
}

const _: () = assert!(core::mem::size_of::<AlakirBootInfo>() == 64);

impl AlakirBootInfo {
    /// Construct and CRC32C-seal a new `AlakirBootInfo` without a firmware timestamp.
    pub fn new(ram_base: u64, ram_size: u64, dtb_paddr: u64, dtb_size: u64, flags: u32) -> Self {
        Self::new_with_time(ram_base, ram_size, dtb_paddr, dtb_size, flags, 0)
    }

    /// Construct and CRC32C-seal a new `AlakirBootInfo` with an optional UTC timestamp (`boot_unix_secs`).
    pub fn new_with_time(
        ram_base: u64,
        ram_size: u64,
        dtb_paddr: u64,
        dtb_size: u64,
        flags: u32,
        boot_unix_secs: u64,
    ) -> Self {
        let mut info = Self {
            magic: ALAKIR_BOOT_INFO_MAGIC,
            version: ALAKIR_BOOT_INFO_VERSION,
            flags,
            ram_base,
            ram_size,
            dtb_paddr,
            dtb_size,
            boot_unix_secs,
            crc32c: 0,
            _pad: 0,
        };
        let raw = info.to_bytes();
        info.crc32c = crc32c(&raw[..56]);
        info
    }

    /// Encode to deterministic 64-byte little-endian representation.
    pub fn to_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        out[0..8].copy_from_slice(&self.magic.to_le_bytes());
        out[8..12].copy_from_slice(&self.version.to_le_bytes());
        out[12..16].copy_from_slice(&self.flags.to_le_bytes());
        out[16..24].copy_from_slice(&self.ram_base.to_le_bytes());
        out[24..32].copy_from_slice(&self.ram_size.to_le_bytes());
        out[32..40].copy_from_slice(&self.dtb_paddr.to_le_bytes());
        out[40..48].copy_from_slice(&self.dtb_size.to_le_bytes());
        out[48..56].copy_from_slice(&self.boot_unix_secs.to_le_bytes());
        out[56..60].copy_from_slice(&self.crc32c.to_le_bytes());
        out[60..64].copy_from_slice(&self._pad.to_le_bytes());
        out
    }

    /// Decode and strictly authenticate magic, version, padding, and CRC32C.
    pub fn from_bytes(raw: &[u8; 64]) -> Option<Self> {
        let magic = u64::from_le_bytes(raw[0..8].try_into().ok()?);
        if magic != ALAKIR_BOOT_INFO_MAGIC {
            return None;
        }
        let version = u32::from_le_bytes(raw[8..12].try_into().ok()?);
        if version != ALAKIR_BOOT_INFO_VERSION {
            return None;
        }
        let flags = u32::from_le_bytes(raw[12..16].try_into().ok()?);
        let ram_base = u64::from_le_bytes(raw[16..24].try_into().ok()?);
        let ram_size = u64::from_le_bytes(raw[24..32].try_into().ok()?);
        let dtb_paddr = u64::from_le_bytes(raw[32..40].try_into().ok()?);
        let dtb_size = u64::from_le_bytes(raw[40..48].try_into().ok()?);
        let boot_unix_secs = u64::from_le_bytes(raw[48..56].try_into().ok()?);
        let stored_crc = u32::from_le_bytes(raw[56..60].try_into().ok()?);
        let pad = u32::from_le_bytes(raw[60..64].try_into().ok()?);
        if pad != 0 {
            return None;
        }
        if crc32c(&raw[..56]) != stored_crc {
            return None;
        }
        Some(Self {
            magic,
            version,
            flags,
            ram_base,
            ram_size,
            dtb_paddr,
            dtb_size,
            boot_unix_secs,
            crc32c: stored_crc,
            _pad: pad,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boot_info_roundtrip_and_tamper_reject() {
        let info = AlakirBootInfo::new_with_time(
            0x4000_0000,
            512 * 1024 * 1024,
            0x4000_0000,
            65536,
            BOOT_FLAG_UEFI,
            1_797_786_239,
        );
        let mut bytes = info.to_bytes();
        assert_eq!(AlakirBootInfo::from_bytes(&bytes), Some(info));
        assert_eq!(info.boot_unix_secs, 1_797_786_239);

        // 1-bit tamper on ram_size or boot_unix_secs must fail CRC32C check.
        bytes[25] ^= 0x01;
        assert_eq!(AlakirBootInfo::from_bytes(&bytes), None);
        bytes[25] ^= 0x01;
        bytes[50] ^= 0x80;
        assert_eq!(AlakirBootInfo::from_bytes(&bytes), None);
    }
}
