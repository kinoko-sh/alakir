//! Castagnoli CRC32C, generic ping-pong A/B superblock helpers, and `ReleaseSuperblock`.

use crate::BLOCK_SIZE;

/// A/B Release Superblock persisted in `wasm-sys`'s `blkd` relative LBAs 4 & 5.
pub const SUPERBLOCK_MAGIC: &[u8; 8] = b"ALKRAB01";
pub const SUPERBLOCK_LBA_A: u64 = 4;
pub const SUPERBLOCK_LBA_B: u64 = 5;

/// Compile-time Castagnoli CRC32C lookup table (polynomial `0x82F63B78`, 1 KiB `.rodata`).
/// ~8x faster (and ~8x lower Wasmtime fuel) than bit-by-bit loops on 4 KiB blocks & 24 KiB deltas.
const CRC32C_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0x82F6_3B78 & mask);
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

/// Pure `no_std` Castagnoli CRC32C step over `bytes` starting from an inverted running state
/// (`init = !0u32`; finalize with `!crc`). Allows streaming over non-contiguous slices with zero copies.
#[inline]
pub fn crc32c_update(mut crc: u32, bytes: &[u8]) -> u32 {
    for &b in bytes {
        crc = (crc >> 8) ^ CRC32C_TABLE[((crc ^ b as u32) & 0xFF) as usize];
    }
    crc
}

/// Pure `no_std` Castagnoli CRC32C (polynomial `0x82F63B78`, check value `0xE3069283`).
pub fn crc32c(bytes: &[u8]) -> u32 {
    !crc32c_update(!0u32, bytes)
}

/// Alternate A/B ping-pong target LBA (`odd -> lba_a`, `even -> lba_b`) so a torn write never
/// overwrites the previously committed superblock slot.
#[inline]
pub const fn ab_lba_for_seq(lba_a: u64, lba_b: u64, seq: u64) -> u64 {
    if seq & 1 == 1 { lba_a } else { lba_b }
}

/// Pick the newer valid commit across ping-pong superblock slots A and B using `seq_fn`.
#[inline]
pub fn pick_latest_ab<T>(slot_a: Option<T>, slot_b: Option<T>, seq_fn: impl Fn(&T) -> u64) -> Option<T> {
    match (slot_a, slot_b) {
        (Some(a), Some(b)) => Some(if seq_fn(&b) > seq_fn(&a) { b } else { a }),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReleaseSuperblock {
    pub seq: u64,
    pub release_id: u32, // 1 = v1 (genesis), 2 = v2
    pub hot_swaps: u32,
}

impl ReleaseSuperblock {
    /// Encode superblock into a zeroed 4 KiB block with trailing CRC32C over bytes `[0..24]`.
    pub fn encode(&self, block: &mut [u8; BLOCK_SIZE]) {
        block.fill(0);
        block[0..8].copy_from_slice(SUPERBLOCK_MAGIC);
        block[8..16].copy_from_slice(&self.seq.to_le_bytes());
        block[16..20].copy_from_slice(&self.release_id.to_le_bytes());
        block[20..24].copy_from_slice(&self.hot_swaps.to_le_bytes());
        let crc = crc32c(&block[0..24]);
        block[24..28].copy_from_slice(&crc.to_le_bytes());
    }

    /// Decode and verify magic + CRC32C. Returns `None` on fresh/corrupt/torn blocks.
    pub fn decode(block: &[u8; BLOCK_SIZE]) -> Option<Self> {
        if &block[0..8] != SUPERBLOCK_MAGIC {
            return None;
        }
        let expected_crc = u32::from_le_bytes(block[24..28].try_into().ok()?);
        if crc32c(&block[0..24]) != expected_crc {
            return None;
        }
        let seq = u64::from_le_bytes(block[8..16].try_into().ok()?);
        let release_id = u32::from_le_bytes(block[16..20].try_into().ok()?);
        let hot_swaps = u32::from_le_bytes(block[20..24].try_into().ok()?);
        if seq == 0 || release_id == 0 {
            return None;
        }
        Some(Self {
            seq,
            release_id,
            hot_swaps,
        })
    }

    /// Pick the newest valid commit across ping-pong slots A and B.
    pub fn pick_latest(slot_a: Option<Self>, slot_b: Option<Self>) -> Option<Self> {
        pick_latest_ab(slot_a, slot_b, |sb| sb.seq)
    }

    /// Target LBA for the next commit (strictly alternates A -> B -> A).
    pub const fn target_lba_for_seq(seq: u64) -> u64 {
        ab_lba_for_seq(SUPERBLOCK_LBA_A, SUPERBLOCK_LBA_B, seq)
    }
}
