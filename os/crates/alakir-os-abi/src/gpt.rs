//! Zero-`alloc` UEFI GUID Partition Table (GPT) parser and IEEE 802.3 CRC32 verification.
//!
//! Used by Ring-3 `alakir-blkd` to safely locate the AlakirOS raw data partition on GPT VPS
//! disk images (containing an EFI System Partition + AlakirOS Data Partition) while remaining
//! 100% compatible with raw unpartitioned QEMU VirtIO-Blk disks.
//!
//! Security property (fail-closed against MBR/GPT/ESP clobbering):
//! - `probe_gpt_header` inspects BOTH sector 0 (MBR signature `0x55AA` / Protective MBR `0xEE`)
//!   AND sector 1 (`EFI PART` signature) and returns a tri-state `GptProbe`.
//! - Any partitioned disk with a corrupt, truncated, or unsupported GPT header returns
//!   `GptProbe::InvalidOrUnsupported` so `alakir-blkd` NEVER falls back to raw LBA 0!
//! - `find_alakir_data_partition` scans ALL entries, rejects duplicate `ALAKIR_DATA_PART_GUID`
//!   entries, and verifies strict non-overlap with every sibling partition (including the ESP).

/// Standard UEFI EFI System Partition Type GUID (`C12A7328-F81F-11D2-BA4B-00A0C93EC93B`).
pub const EFI_SYSTEM_PART_GUID: [u8; 16] = [
    0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B,
];

/// Dedicated AlakirOS Data Partition Type GUID (`414C414B-4952-4F53-8441-544150415254`,
/// RFC 4122 v4/variant-1 bytes encoding `"ALAKIROSDATAPART"` in mixed-endian UEFI layout).
pub const ALAKIR_DATA_PART_GUID: [u8; 16] = [
    0x4B, 0x41, 0x4C, 0x41, 0x52, 0x49, 0x53, 0x4F, 0x84, 0x41, 0x54, 0x41, 0x50, 0x41, 0x52, 0x54,
];

pub const GPT_SIGNATURE: &[u8; 8] = b"EFI PART";
pub const GPT_REVISION_1_0: u32 = 0x0001_0000;
pub const GPT_MAX_ENTRIES_SUPPORTED: usize = 128;
pub const GPT_ENTRY_SIZE_STANDARD: usize = 128;
pub const SECTORS_PER_4K_BLOCK: u64 = 8;

/// Standard IEEE 802.3 CRC32 (polynomial `0xEDB8_8320`, required by UEFI GPT specification §5.3).
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GptHeader {
    pub header_size: u32,
    pub my_lba: u64,
    pub alternate_lba: u64,
    pub first_usable_lba: u64,
    pub last_usable_lba: u64,
    pub part_entries_lba: u64,
    pub num_part_entries: u32,
    pub part_entry_size: u32,
    pub part_entries_crc32: u32,
}

/// Tri-state GPT disk probe result preventing fail-open fallback on damaged/unsupported GPTs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GptProbe {
    /// Neither an MBR (`0x55AA`) nor a GPT (`EFI PART`) signature is present -> raw disk.
    NotPartitioned,
    /// Valid CRC32-authenticated primary UEFI GPT header.
    Valid(GptHeader),
    /// Disk carries an MBR or `EFI PART` signature but header is corrupt, shrunk, or unsupported.
    /// Callers MUST fail closed and NEVER fall back to raw LBA 0!
    InvalidOrUnsupported,
}

fn has_mbr_signature(sector0: &[u8; 512]) -> bool {
    if sector0[510] == 0x55 && sector0[511] == 0xAA {
        return true;
    }
    // Check 4 MBR partition entries for Protective MBR OSType 0xEE even if boot sig damaged.
    for i in 0..4 {
        let off = 446 + i * 16;
        if sector0[off + 4] == 0xEE {
            return true;
        }
    }
    false
}

/// Strictly probe sectors 0 and 1 for MBR/GPT partitioning and authenticate the primary GPT header.
pub fn probe_gpt_header(
    sector0: &[u8; 512],
    sector1: &[u8; 512],
    total_sectors: u64,
) -> GptProbe {
    let saw_efi_sig = &sector1[0..8] == GPT_SIGNATURE;
    let saw_mbr = has_mbr_signature(sector0);
    if !saw_efi_sig && !saw_mbr {
        return GptProbe::NotPartitioned;
    }
    if !saw_efi_sig {
        // Legacy MBR or damaged Protective MBR without EFI PART -> fail closed!
        return GptProbe::InvalidOrUnsupported;
    }
    let Some(hdr) = parse_gpt_header_inner(sector1, total_sectors) else {
        return GptProbe::InvalidOrUnsupported;
    };
    GptProbe::Valid(hdr)
}

fn parse_gpt_header_inner(sector1: &[u8; 512], total_sectors: u64) -> Option<GptHeader> {
    if &sector1[0..8] != GPT_SIGNATURE {
        return None;
    }
    let revision = u32::from_le_bytes(sector1[8..12].try_into().ok()?);
    if revision != GPT_REVISION_1_0 {
        return None;
    }
    let header_size = u32::from_le_bytes(sector1[12..16].try_into().ok()?);
    if !(92..=512).contains(&header_size) {
        return None;
    }
    // UEFI §5.3.2: bytes 20..24 (`Reserved`) must be zero.
    if sector1[20..24] != [0, 0, 0, 0] {
        return None;
    }
    let stored_crc = u32::from_le_bytes(sector1[16..20].try_into().ok()?);
    let mut copy = *sector1;
    copy[16..20].fill(0);
    if crc32_ieee(&copy[..header_size as usize]) != stored_crc {
        return None;
    }

    let my_lba = u64::from_le_bytes(sector1[24..32].try_into().ok()?);
    let alternate_lba = u64::from_le_bytes(sector1[32..40].try_into().ok()?);
    let first_usable_lba = u64::from_le_bytes(sector1[40..48].try_into().ok()?);
    let last_usable_lba = u64::from_le_bytes(sector1[48..56].try_into().ok()?);
    let part_entries_lba = u64::from_le_bytes(sector1[72..80].try_into().ok()?);
    let num_part_entries = u32::from_le_bytes(sector1[80..84].try_into().ok()?);
    let part_entry_size = u32::from_le_bytes(sector1[84..88].try_into().ok()?);
    let part_entries_crc32 = u32::from_le_bytes(sector1[88..92].try_into().ok()?);

    // UEFI §5.3.2: `SizeOfPartitionEntry` must be `128 * 2^n` (128, 256, or 512 supported).
    if my_lba != 1
        || num_part_entries == 0
        || (num_part_entries as usize) > GPT_MAX_ENTRIES_SUPPORTED
        || !matches!(part_entry_size, 128 | 256 | 512)
        || part_entries_lba < 2
    {
        return None;
    }
    let table_bytes = u64::from(num_part_entries).checked_mul(u64::from(part_entry_size))?;
    let table_sectors = table_bytes.div_ceil(512);
    let entries_end_lba = part_entries_lba.checked_add(table_sectors)?;
    if entries_end_lba > total_sectors
        || last_usable_lba < first_usable_lba
        || last_usable_lba >= total_sectors
        || alternate_lba <= last_usable_lba
        || alternate_lba >= total_sectors
    {
        return None;
    }
    // Primary partition entry array must not overlap usable partition data range.
    let entries_before_usable = entries_end_lba <= first_usable_lba;
    let entries_after_usable = part_entries_lba > last_usable_lba;
    if !entries_before_usable && !entries_after_usable {
        return None;
    }

    Some(GptHeader {
        header_size,
        my_lba,
        alternate_lba,
        first_usable_lba,
        last_usable_lba,
        part_entries_lba,
        num_part_entries,
        part_entry_size,
        part_entries_crc32,
    })
}

/// Locate the unique AlakirOS Data Partition (`ALAKIR_DATA_PART_GUID`) inside a verified GPT
/// partition entry array (`entries_bytes` starting at `hdr.part_entries_lba`).
///
/// Enforces:
/// - Exact `hdr.part_entries_crc32` over the full entry array
/// - All non-empty partition entries have valid bounds within `[first_usable_lba..=last_usable_lba]`
/// - Exactly ONE `ALAKIR_DATA_PART_GUID` entry exists (rejects ambiguous duplicates)
/// - The AlakirOS Data Partition is strictly disjoint from every other non-empty partition (e.g. ESP)
/// - 4 KiB block alignment (`first_lba % 8 == 0`)
pub fn find_alakir_data_partition(
    hdr: &GptHeader,
    entries_bytes: &[u8],
    total_sectors: u64,
) -> Option<(u64, u64)> {
    let table_len = (hdr.num_part_entries as usize).checked_mul(hdr.part_entry_size as usize)?;
    let table = entries_bytes.get(..table_len)?;
    if crc32_ieee(table) != hdr.part_entries_crc32 {
        return None;
    }

    let stride = hdr.part_entry_size as usize;
    let count = hdr.num_part_entries as usize;

    // Pass 1: validate every non-empty partition entry and locate unique AlakirOS Data Partition.
    let mut found: Option<(usize, u64, u64)> = None;
    for i in 0..count {
        let entry = &table[i * stride..(i + 1) * stride];
        if entry[0..16] == [0u8; 16] {
            continue;
        }
        let first_lba = u64::from_le_bytes(entry[32..40].try_into().ok()?);
        let last_lba = u64::from_le_bytes(entry[40..48].try_into().ok()?);
        if first_lba < hdr.first_usable_lba
            || last_lba < first_lba
            || last_lba > hdr.last_usable_lba
            || last_lba >= total_sectors
        {
            return None;
        }
        if entry[0..16] == ALAKIR_DATA_PART_GUID {
            if found.is_some() {
                return None; // Reject ambiguous duplicate AlakirOS data partitions!
            }
            found = Some((i, first_lba, last_lba));
        }
    }

    let (data_idx, data_first, data_last) = found?;
    if !data_first.is_multiple_of(SECTORS_PER_4K_BLOCK) {
        return None;
    }

    // Pass 2: verify strict non-overlap against every sibling partition (ESP, etc.).
    for i in 0..count {
        if i == data_idx {
            continue;
        }
        let entry = &table[i * stride..(i + 1) * stride];
        if entry[0..16] == [0u8; 16] {
            continue;
        }
        let first_lba = u64::from_le_bytes(entry[32..40].try_into().ok()?);
        let last_lba = u64::from_le_bytes(entry[40..48].try_into().ok()?);
        let disjoint = data_last < first_lba || data_first > last_lba;
        if !disjoint {
            return None;
        }
    }

    let sectors = data_last.checked_sub(data_first)?.checked_add(1)?;
    let blocks = sectors / SECTORS_PER_4K_BLOCK;
    if blocks == 0 {
        return None;
    }
    Some((data_first / SECTORS_PER_4K_BLOCK, blocks))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_pmbr() -> [u8; 512] {
        let mut mbr = [0u8; 512];
        mbr[446 + 4] = 0xEE;
        mbr[510] = 0x55;
        mbr[511] = 0xAA;
        mbr
    }

    fn make_gpt_hdr(
        total_sectors: u64,
        first_usable: u64,
        num_entries: u32,
        entries_crc: u32,
    ) -> [u8; 512] {
        let mut hdr = [0u8; 512];
        hdr[0..8].copy_from_slice(GPT_SIGNATURE);
        hdr[8..12].copy_from_slice(&GPT_REVISION_1_0.to_le_bytes());
        hdr[12..16].copy_from_slice(&92u32.to_le_bytes());
        hdr[24..32].copy_from_slice(&1u64.to_le_bytes());
        hdr[32..40].copy_from_slice(&(total_sectors - 1).to_le_bytes());
        hdr[40..48].copy_from_slice(&first_usable.to_le_bytes());
        hdr[48..56].copy_from_slice(&(total_sectors - 34).to_le_bytes());
        hdr[72..80].copy_from_slice(&2u64.to_le_bytes());
        hdr[80..84].copy_from_slice(&num_entries.to_le_bytes());
        hdr[84..88].copy_from_slice(&128u32.to_le_bytes());
        hdr[88..92].copy_from_slice(&entries_crc.to_le_bytes());
        let hdr_crc = crc32_ieee(&hdr[..92]);
        hdr[16..20].copy_from_slice(&hdr_crc.to_le_bytes());
        hdr
    }

    #[test]
    fn crc32_ieee_standard_check_value() {
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn gpt_header_and_alakir_partition_parse_and_tamper_reject() {
        let total_sectors = 131_072u64; // 64 MiB
        let zero_s0 = [0u8; 512];
        let zero_s1 = [0u8; 512];
        assert_eq!(
            probe_gpt_header(&zero_s0, &zero_s1, total_sectors),
            GptProbe::NotPartitioned
        );

        let pmbr = make_pmbr();
        let mut entries = [0u8; 128 * 128];
        // Partition 0: EFI System Partition (sectors 2048..67583)
        entries[0..16].copy_from_slice(&EFI_SYSTEM_PART_GUID);
        entries[32..40].copy_from_slice(&2048u64.to_le_bytes());
        entries[40..48].copy_from_slice(&67583u64.to_le_bytes());
        // Partition 1: AlakirOS Data Partition (sectors 67584..131031 = 7931 4K blocks)
        let p1 = &mut entries[128..256];
        p1[0..16].copy_from_slice(&ALAKIR_DATA_PART_GUID);
        p1[32..40].copy_from_slice(&67584u64.to_le_bytes());
        p1[40..48].copy_from_slice(&131031u64.to_le_bytes());

        let entries_crc = crc32_ieee(&entries);
        let hdr = make_gpt_hdr(total_sectors, 34, 128, entries_crc);

        let GptProbe::Valid(parsed) = probe_gpt_header(&pmbr, &hdr, total_sectors) else {
            panic!("expected Valid GPT header");
        };
        assert_eq!(
            find_alakir_data_partition(&parsed, &entries, total_sectors),
            Some((67584 / 8, (131031 - 67584 + 1) / 8))
        );

        // Compact 16-entry GPT (first_usable_lba = 6 < 34) MUST be accepted per UEFI §5.3.2!
        let compact_crc = crc32_ieee(&entries[..16 * 128]);
        let compact_hdr = make_gpt_hdr(total_sectors, 6, 16, compact_crc);
        assert!(matches!(
            probe_gpt_header(&pmbr, &compact_hdr, total_sectors),
            GptProbe::Valid(_)
        ));

        // Tamper primary header -> MUST return InvalidOrUnsupported (NEVER NotPartitioned!).
        let mut bad_hdr = hdr;
        bad_hdr[40] ^= 1;
        assert_eq!(
            probe_gpt_header(&pmbr, &bad_hdr, total_sectors),
            GptProbe::InvalidOrUnsupported
        );
        // Protective MBR with wiped sector 1 -> MUST also return InvalidOrUnsupported!
        assert_eq!(
            probe_gpt_header(&pmbr, &zero_s1, total_sectors),
            GptProbe::InvalidOrUnsupported
        );

        // Overlapping ESP + AlakirOS Data Partition -> MUST fail closed!
        let mut overlap = entries;
        overlap[128 + 32..128 + 40].copy_from_slice(&67576u64.to_le_bytes()); // overlaps 67583!
        let ov_hdr_raw = make_gpt_hdr(total_sectors, 34, 128, crc32_ieee(&overlap));
        let GptProbe::Valid(ov_hdr) = probe_gpt_header(&pmbr, &ov_hdr_raw, total_sectors) else {
            panic!("header valid");
        };
        assert_eq!(
            find_alakir_data_partition(&ov_hdr, &overlap, total_sectors),
            None
        );

        // Duplicate AlakirOS Data Partition -> MUST fail closed!
        let mut dup = entries;
        dup[256..272].copy_from_slice(&ALAKIR_DATA_PART_GUID);
        dup[256 + 32..256 + 40].copy_from_slice(&131032u64.to_le_bytes());
        dup[256 + 40..256 + 48].copy_from_slice(&131038u64.to_le_bytes());
        let dup_hdr_raw = make_gpt_hdr(total_sectors, 34, 128, crc32_ieee(&dup));
        let GptProbe::Valid(dup_hdr) = probe_gpt_header(&pmbr, &dup_hdr_raw, total_sectors) else {
            panic!("header valid");
        };
        assert_eq!(
            find_alakir_data_partition(&dup_hdr, &dup, total_sectors),
            None
        );

        // Tamper entry array -> CRC mismatch must fail closed.
        let mut bad_entries = entries;
        bad_entries[128] ^= 0xFF;
        assert_eq!(
            find_alakir_data_partition(&parsed, &bad_entries, total_sectors),
            None
        );
    }
}
