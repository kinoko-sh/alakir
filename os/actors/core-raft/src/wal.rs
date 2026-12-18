//! Crash-safe 4 KiB raw-block WAL codec for `core-raft` (zero filesystem, CRC32C-verified).
//!
//! Actor-relative LBA layout (64 blocks = 256 KiB):
//! - LBA `0`, `1`: ping-pong A/B `HardState` superblock (`ALKRRF01`)
//! - LBA `2..64`: append-only Raft `LogEntry<Command>` blocks (`ALKRLE01`, 1 entry per 4 KiB block)

use alakir_core::raft::{ConfigChange, HardState, LogEntry, LogPayload};
use alakir_core::state::Command;
use alakir_core::types::NodeId;
use alakir_os_abi::{BLOCK_SIZE, crc32c, crc32c_update};

pub const HARD_STATE_LBA_A: u64 = 0;
pub const HARD_STATE_LBA_B: u64 = 1;
pub const LOG_BASE_LBA: u64 = 2;
pub const MAX_WAL_ENTRIES: u64 = 62; // LBAs 2..64

const HARD_STATE_MAGIC: &[u8; 8] = b"ALKRRF01";
const LOG_ENTRY_MAGIC: &[u8; 8] = b"ALKRLE01";

const PAYLOAD_NOOP: u8 = 0;
const PAYLOAD_CONFIG: u8 = 1;
const PAYLOAD_KV_CAS: u8 = 2;
const PAYLOAD_KV_DELETE: u8 = 3;
const PAYLOAD_ACQUIRE_LEASE: u8 = 4;
const PAYLOAD_RENEW_LEASE: u8 = 5;
const PAYLOAD_RELEASE_LEASE: u8 = 6;

pub const MAX_STR_LEN: usize = 128;
pub const MAX_VAL_LEN: usize = 512;

/// Validate that `cmd` is supported by the WAL codec, has non-empty identifiers, and fits
/// strictly inside both the 4 KiB WAL block and `MAX_HTTP_BODY_LEN` (768 B) formatted replies.
pub fn validate_command(cmd: &Command) -> bool {
    match cmd {
        Command::KvCas { key, value, .. } => {
            !key.is_empty() && key.len() <= MAX_STR_LEN && value.len() <= MAX_VAL_LEN
        }
        Command::KvDelete { key, .. } => !key.is_empty() && key.len() <= MAX_STR_LEN,
        Command::AcquireLease {
            name,
            holder,
            ttl_ms,
            ..
        }
        | Command::RenewLease {
            name,
            holder,
            ttl_ms,
            ..
        } => {
            !name.is_empty()
                && !holder.is_empty()
                && name.len() <= MAX_STR_LEN
                && holder.len() <= MAX_STR_LEN
                && *ttl_ms > 0
        }
        Command::ReleaseLease { name, holder, .. } => {
            !name.is_empty()
                && !holder.is_empty()
                && name.len() <= MAX_STR_LEN
                && holder.len() <= MAX_STR_LEN
        }
        _ => false,
    }
}

pub const fn hard_state_lba_for_seq(seq: u64) -> u64 {
    if seq & 1 == 1 {
        HARD_STATE_LBA_A
    } else {
        HARD_STATE_LBA_B
    }
}

pub const fn entry_lba(index: u64) -> Option<u64> {
    if index == 0 || index > MAX_WAL_ENTRIES {
        return None;
    }
    Some(LOG_BASE_LBA + (index - 1))
}

/// Encode Raft `HardState` + monotonic A/B `seq` into a zeroed 4 KiB block with trailing CRC32C.
pub fn encode_hard_state(seq: u64, hs: &HardState, block: &mut [u8; BLOCK_SIZE]) {
    block.fill(0);
    block[0..8].copy_from_slice(HARD_STATE_MAGIC);
    block[8..16].copy_from_slice(&seq.to_le_bytes());
    block[16..24].copy_from_slice(&hs.current_term.to_le_bytes());
    match hs.voted_for {
        Some(NodeId(id)) => {
            block[24] = 1;
            block[32..40].copy_from_slice(&id.to_le_bytes());
        }
        None => {
            block[24] = 0;
        }
    }
    let crc = crc32c(&block[0..40]);
    block[40..44].copy_from_slice(&crc.to_le_bytes());
}

/// Decode and CRC32C-verify a `HardState` superblock. Returns `None` on fresh/corrupt/torn blocks.
pub fn decode_hard_state(block: &[u8; BLOCK_SIZE]) -> Option<(u64, HardState)> {
    if &block[0..8] != HARD_STATE_MAGIC {
        return None;
    }
    let expected_crc = u32::from_le_bytes(block[40..44].try_into().ok()?);
    if crc32c(&block[0..40]) != expected_crc {
        return None;
    }
    let seq = u64::from_le_bytes(block[8..16].try_into().ok()?);
    if seq == 0 {
        return None;
    }
    let current_term = u64::from_le_bytes(block[16..24].try_into().ok()?);
    let voted_for = match block[24] {
        0 => None,
        1 => Some(NodeId(u64::from_le_bytes(block[32..40].try_into().ok()?))),
        _ => return None,
    };
    Some((
        seq,
        HardState {
            current_term,
            voted_for,
        },
    ))
}

pub fn pick_latest_hard_state(
    a: Option<(u64, HardState)>,
    b: Option<(u64, HardState)>,
) -> (u64, HardState) {
    match (a, b) {
        (Some(xa), Some(xb)) => {
            if xb.0 > xa.0 {
                xb
            } else {
                xa
            }
        }
        (Some(xa), None) => xa,
        (None, Some(xb)) => xb,
        (None, None) => (0, HardState::default()),
    }
}

struct Enc<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> Enc<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn put_u8(&mut self, v: u8) -> Option<()> {
        *self.buf.get_mut(self.pos)? = v;
        self.pos += 1;
        Some(())
    }

    fn put_u16(&mut self, v: u16) -> Option<()> {
        let end = self.pos.checked_add(2)?;
        self.buf.get_mut(self.pos..end)?.copy_from_slice(&v.to_le_bytes());
        self.pos = end;
        Some(())
    }

    fn put_u64(&mut self, v: u64) -> Option<()> {
        let end = self.pos.checked_add(8)?;
        self.buf.get_mut(self.pos..end)?.copy_from_slice(&v.to_le_bytes());
        self.pos = end;
        Some(())
    }

    fn put_opt_u64(&mut self, v: Option<u64>) -> Option<()> {
        match v {
            None => self.put_u8(0),
            Some(x) => {
                self.put_u8(1)?;
                self.put_u64(x)
            }
        }
    }

    fn put_bytes(&mut self, bytes: &[u8], max: usize) -> Option<()> {
        if bytes.len() > max {
            return None;
        }
        let len = u16::try_from(bytes.len()).ok()?;
        self.put_u16(len)?;
        let end = self.pos.checked_add(bytes.len())?;
        self.buf.get_mut(self.pos..end)?.copy_from_slice(bytes);
        self.pos = end;
        Some(())
    }
}

struct Dec<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Dec<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn get_u8(&mut self) -> Option<u8> {
        let v = *self.buf.get(self.pos)?;
        self.pos += 1;
        Some(v)
    }

    fn get_u16(&mut self) -> Option<u16> {
        let end = self.pos.checked_add(2)?;
        let v = u16::from_le_bytes(self.buf.get(self.pos..end)?.try_into().ok()?);
        self.pos = end;
        Some(v)
    }

    fn get_u64(&mut self) -> Option<u64> {
        let end = self.pos.checked_add(8)?;
        let v = u64::from_le_bytes(self.buf.get(self.pos..end)?.try_into().ok()?);
        self.pos = end;
        Some(v)
    }

    fn get_opt_u64(&mut self) -> Option<Option<u64>> {
        match self.get_u8()? {
            0 => Some(None),
            1 => Some(Some(self.get_u64()?)),
            _ => None,
        }
    }

    fn get_bytes(&mut self, max: usize) -> Option<Vec<u8>> {
        let len = self.get_u16()? as usize;
        if len > max {
            return None;
        }
        let end = self.pos.checked_add(len)?;
        let slice = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some(slice.to_vec())
    }

    fn get_string(&mut self, max: usize) -> Option<String> {
        let bytes = self.get_bytes(max)?;
        String::from_utf8(bytes).ok()
    }

    fn finish(self) -> Option<()> {
        (self.pos == self.buf.len()).then_some(())
    }
}

/// Encode a `LogPayload<Command>` into `buf`, returning bytes written.
pub fn encode_payload(payload: &LogPayload<Command>, buf: &mut [u8]) -> Option<usize> {
    let mut enc = Enc::new(buf);
    match payload {
        LogPayload::Noop => {
            enc.put_u8(PAYLOAD_NOOP)?;
        }
        LogPayload::Config(cfg) => {
            enc.put_u8(PAYLOAD_CONFIG)?;
            match *cfg {
                ConfigChange::AddVoter(NodeId(id)) => {
                    enc.put_u8(1)?;
                    enc.put_u64(id)?;
                }
                ConfigChange::AddLearner(NodeId(id)) => {
                    enc.put_u8(2)?;
                    enc.put_u64(id)?;
                }
                ConfigChange::RemoveMember(NodeId(id)) => {
                    enc.put_u8(3)?;
                    enc.put_u64(id)?;
                }
            }
        }
        LogPayload::Command(cmd) => match cmd {
            Command::KvCas {
                key,
                expected_version,
                value,
                now_ms,
            } => {
                enc.put_u8(PAYLOAD_KV_CAS)?;
                enc.put_bytes(key.as_bytes(), MAX_STR_LEN)?;
                enc.put_opt_u64(*expected_version)?;
                enc.put_bytes(value, MAX_VAL_LEN)?;
                enc.put_u64(*now_ms)?;
            }
            Command::KvDelete {
                key,
                expected_version,
            } => {
                enc.put_u8(PAYLOAD_KV_DELETE)?;
                enc.put_bytes(key.as_bytes(), MAX_STR_LEN)?;
                enc.put_opt_u64(*expected_version)?;
            }
            Command::AcquireLease {
                name,
                holder,
                ttl_ms,
                now_ms,
                generation,
            } => {
                enc.put_u8(PAYLOAD_ACQUIRE_LEASE)?;
                enc.put_bytes(name.as_bytes(), MAX_STR_LEN)?;
                enc.put_bytes(holder.as_bytes(), MAX_STR_LEN)?;
                enc.put_u64(*ttl_ms)?;
                enc.put_u64(*now_ms)?;
                enc.put_opt_u64(*generation)?;
            }
            Command::RenewLease {
                name,
                holder,
                fence_token,
                ttl_ms,
                now_ms,
            } => {
                enc.put_u8(PAYLOAD_RENEW_LEASE)?;
                enc.put_bytes(name.as_bytes(), MAX_STR_LEN)?;
                enc.put_bytes(holder.as_bytes(), MAX_STR_LEN)?;
                enc.put_u64(*fence_token)?;
                enc.put_u64(*ttl_ms)?;
                enc.put_u64(*now_ms)?;
            }
            Command::ReleaseLease {
                name,
                holder,
                fence_token,
            } => {
                enc.put_u8(PAYLOAD_RELEASE_LEASE)?;
                enc.put_bytes(name.as_bytes(), MAX_STR_LEN)?;
                enc.put_bytes(holder.as_bytes(), MAX_STR_LEN)?;
                enc.put_u64(*fence_token)?;
            }
            _ => return None,
        },
    }
    Some(enc.pos)
}

/// Decode a `LogPayload<Command>` from an exact byte slice.
pub fn decode_payload(buf: &[u8]) -> Option<LogPayload<Command>> {
    let mut dec = Dec::new(buf);
    let tag = dec.get_u8()?;
    let payload = match tag {
        PAYLOAD_NOOP => LogPayload::Noop,
        PAYLOAD_CONFIG => {
            let kind = dec.get_u8()?;
            let id = NodeId(dec.get_u64()?);
            let change = match kind {
                1 => ConfigChange::AddVoter(id),
                2 => ConfigChange::AddLearner(id),
                3 => ConfigChange::RemoveMember(id),
                _ => return None,
            };
            LogPayload::Config(change)
        }
        PAYLOAD_KV_CAS => {
            let key = dec.get_string(MAX_STR_LEN)?;
            let expected_version = dec.get_opt_u64()?;
            let value = dec.get_bytes(MAX_VAL_LEN)?;
            let now_ms = dec.get_u64()?;
            LogPayload::Command(Command::KvCas {
                key,
                expected_version,
                value,
                now_ms,
            })
        }
        PAYLOAD_KV_DELETE => {
            let key = dec.get_string(MAX_STR_LEN)?;
            let expected_version = dec.get_opt_u64()?;
            LogPayload::Command(Command::KvDelete {
                key,
                expected_version,
            })
        }
        PAYLOAD_ACQUIRE_LEASE => {
            let name = dec.get_string(MAX_STR_LEN)?;
            let holder = dec.get_string(MAX_STR_LEN)?;
            let ttl_ms = dec.get_u64()?;
            let now_ms = dec.get_u64()?;
            let generation = dec.get_opt_u64()?;
            LogPayload::Command(Command::AcquireLease {
                name,
                holder,
                ttl_ms,
                now_ms,
                generation,
            })
        }
        PAYLOAD_RENEW_LEASE => {
            let name = dec.get_string(MAX_STR_LEN)?;
            let holder = dec.get_string(MAX_STR_LEN)?;
            let fence_token = dec.get_u64()?;
            let ttl_ms = dec.get_u64()?;
            let now_ms = dec.get_u64()?;
            LogPayload::Command(Command::RenewLease {
                name,
                holder,
                fence_token,
                ttl_ms,
                now_ms,
            })
        }
        PAYLOAD_RELEASE_LEASE => {
            let name = dec.get_string(MAX_STR_LEN)?;
            let holder = dec.get_string(MAX_STR_LEN)?;
            let fence_token = dec.get_u64()?;
            LogPayload::Command(Command::ReleaseLease {
                name,
                holder,
                fence_token,
            })
        }
        _ => return None,
    };
    dec.finish()?;
    Some(payload)
}

/// Encode one Raft `LogEntry<Command>` into a zeroed 4 KiB block with CRC32C integrity.
pub fn encode_entry(entry: &LogEntry<Command>, block: &mut [u8; BLOCK_SIZE]) -> Option<()> {
    block.fill(0);
    block[0..8].copy_from_slice(LOG_ENTRY_MAGIC);
    block[8..16].copy_from_slice(&entry.index.to_le_bytes());
    block[16..24].copy_from_slice(&entry.term.to_le_bytes());

    let payload_len = encode_payload(&entry.payload, &mut block[32..])?;
    let len_u16 = u16::try_from(payload_len).ok()?;
    block[24..26].copy_from_slice(&len_u16.to_le_bytes());
    // CRC32C covers contiguous [0..32+payload_len] with zeroed CRC slot [28..32].
    block[28..32].fill(0);
    let crc = crc32c(&block[0..32 + payload_len]);
    block[28..32].copy_from_slice(&crc.to_le_bytes());
    Some(())
}

/// Decode and CRC32C-verify one Raft `LogEntry<Command>` block.
pub fn decode_entry(block: &[u8; BLOCK_SIZE]) -> Option<LogEntry<Command>> {
    if &block[0..8] != LOG_ENTRY_MAGIC {
        return None;
    }
    let index = u64::from_le_bytes(block[8..16].try_into().ok()?);
    let term = u64::from_le_bytes(block[16..24].try_into().ok()?);
    let payload_len = u16::from_le_bytes(block[24..26].try_into().ok()?) as usize;
    let end = 32usize.checked_add(payload_len)?;
    if index == 0 || term == 0 || end > BLOCK_SIZE {
        return None;
    }
    let expected_crc = u32::from_le_bytes(block[28..32].try_into().ok()?);

    // Streaming CRC32C over [0..28] + zeroed CRC slot [28..32] + payload [32..end] (zero 4 KiB stack copy).
    let mut crc = !0u32;
    crc = crc32c_update(crc, &block[..28]);
    crc = crc32c_update(crc, &[0u8; 4]);
    crc = crc32c_update(crc, &block[32..end]);
    if !crc != expected_crc {
        return None;
    }

    let payload = decode_payload(&block[32..end])?;
    Some(LogEntry {
        index,
        term,
        payload,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hard_state_ab_roundtrip_and_torn_write_recovery() {
        let mut a = [0u8; BLOCK_SIZE];
        let mut b = [0u8; BLOCK_SIZE];
        let hs1 = HardState {
            current_term: 1,
            voted_for: Some(NodeId(1)),
        };
        let hs2 = HardState {
            current_term: 2,
            voted_for: None,
        };
        encode_hard_state(1, &hs1, &mut a);
        encode_hard_state(2, &hs2, &mut b);
        assert_eq!(
            pick_latest_hard_state(decode_hard_state(&a), decode_hard_state(&b)),
            (2, hs2)
        );
        b[19] ^= 0x55; // corrupt slot B
        assert_eq!(decode_hard_state(&b), None);
        assert_eq!(
            pick_latest_hard_state(decode_hard_state(&a), decode_hard_state(&b)),
            (1, hs1)
        );
    }

    #[test]
    fn log_entry_variants_roundtrip_and_crc_tamper_rejected() {
        let entries = [
            LogEntry {
                index: 1,
                term: 1,
                payload: LogPayload::Noop,
            },
            LogEntry {
                index: 2,
                term: 1,
                payload: LogPayload::Command(Command::KvCas {
                    key: "hello".into(),
                    expected_version: Some(0),
                    value: b"world".to_vec(),
                    now_ms: 42,
                }),
            },
            LogEntry {
                index: 3,
                term: 2,
                payload: LogPayload::Command(Command::AcquireLease {
                    name: "pg/main".into(),
                    holder: "node-1".into(),
                    ttl_ms: 5000,
                    now_ms: 100,
                    generation: Some(7),
                }),
            },
            LogEntry {
                index: 4,
                term: 2,
                payload: LogPayload::Command(Command::ReleaseLease {
                    name: "pg/main".into(),
                    holder: "node-1".into(),
                    fence_token: 1,
                }),
            },
            LogEntry {
                index: 5,
                term: 2,
                payload: LogPayload::Command(Command::RenewLease {
                    name: "pg/main".into(),
                    holder: "node-1".into(),
                    fence_token: 1,
                    ttl_ms: 8000,
                    now_ms: 200,
                }),
            },
            LogEntry {
                index: 6,
                term: 2,
                payload: LogPayload::Command(Command::KvDelete {
                    key: "hello".into(),
                    expected_version: Some(1),
                }),
            },
            LogEntry {
                index: 7,
                term: 3,
                payload: LogPayload::Config(ConfigChange::AddVoter(NodeId(2))),
            },
        ];

        for e in entries {
            let mut blk = [0u8; BLOCK_SIZE];
            encode_entry(&e, &mut blk).unwrap();
            assert_eq!(decode_entry(&blk), Some(e));
            blk[32] ^= 0xFF;
            assert_eq!(decode_entry(&blk), None);
        }

        // term == 0 must be rejected.
        let mut bad = [0u8; BLOCK_SIZE];
        encode_entry(
            &LogEntry {
                index: 1,
                term: 0,
                payload: LogPayload::Noop,
            },
            &mut bad,
        )
        .unwrap();
        assert_eq!(decode_entry(&bad), None);
    }
}
