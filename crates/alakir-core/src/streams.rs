//! Pure sans-IO Alakir Streams core (`ALST\x01` segment codec, key bloom filter, and
//! `PartitionManifest` state machine).
//!
//! Zero I/O, zero clocks, zero external dependencies.
//!
//! Two write modes share the exact same immutable S3 segment format, header index, and reader:
//! - [`StreamMode::Local`]: 1 implicit partition per node (`_telemetry`, audit logs), zero Raft/Leases.
//! - [`StreamMode::Durable`]: `partitions` (default 1, key-hashed), fenced by an existing Chubby
//!   Lease (`stream/<name>/<p>`) and S3 `If-Match` / `If-None-Match` on `manifest.cbor`.

use std::collections::{BTreeMap, BTreeSet};

use crate::types::StreamName;

/// Reserved built-in `Local` system stream carrying cluster logs and distributed trace spans.
pub const TELEMETRY_STREAM: &str = "_telemetry";

/// Binary magic header (`ALST` + format version `1`) for immutable stream segments.
pub const STREAM_SEGMENT_MAGIC: &[u8; 5] = b"ALST\x01";

/// Fixed prefix size: 5-byte magic + 4-byte little-endian header byte length.
pub const STREAM_SEGMENT_PREFIX_LEN: usize = 9;

/// Byte size of the per-segment key bloom filter (16,384 bits, k = 4 hashes).
pub const STREAM_BLOOM_BYTES: usize = 2048;

/// Default stream retention window (7 days).
pub const DEFAULT_STREAM_RETENTION_MS: u64 = 7 * 24 * 60 * 60 * 1000;

/// Maximum explicit partition count permitted for a `Durable` stream.
pub const MAX_STREAM_PARTITIONS: u32 = 256;

/// Maximum distinct values tracked per tag key inside a segment header before collapsing to `"*"`.
const MAX_TAG_CARDINALITY: usize = 256;
const TAG_WILDCARD: &str = "*";

/// Stream write/durability mode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "lowercase"))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub enum StreamMode {
    /// Best-effort node-local partitions (`1` partition per `node_id`), non-blocking RAM ring → S3.
    /// Zero Raft/Lease writes; remains available even during consensus or S3 outages.
    Local,
    /// WarpStream-style S3-batched partitions (`hash(key) % partitions`) fenced by Chubby Lease
    /// + S3 conditional `If-Match` manifest updates (0 Raft payload bytes, strictly at-least-once).
    #[default]
    Durable,
}

#[cfg(feature = "serde")]
fn default_partitions() -> u32 {
    1
}

#[cfg(feature = "serde")]
fn default_retention_ms() -> u64 {
    DEFAULT_STREAM_RETENTION_MS
}

/// Declarative stream specification stored in `ClusterState.streams`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct StreamSpec {
    pub name: StreamName,
    #[cfg_attr(feature = "serde", serde(default))]
    pub mode: StreamMode,
    /// Partition count for `Durable` streams (default `1`, `1..=256`). Ignored for `Local` streams.
    #[cfg_attr(feature = "serde", serde(default = "default_partitions"))]
    pub partitions: u32,
    /// Retention window in milliseconds (default 7 days; `0` = retain indefinitely).
    #[cfg_attr(feature = "serde", serde(default = "default_retention_ms"))]
    pub retention_ms: u64,
}

impl StreamSpec {
    pub fn durable(name: impl Into<String>, partitions: u32) -> Self {
        Self {
            name: StreamName(name.into()),
            mode: StreamMode::Durable,
            partitions: partitions.max(1),
            retention_ms: DEFAULT_STREAM_RETENTION_MS,
        }
    }

    pub fn local(name: impl Into<String>) -> Self {
        Self {
            name: StreamName(name.into()),
            mode: StreamMode::Local,
            partitions: 0,
            retention_ms: DEFAULT_STREAM_RETENTION_MS,
        }
    }

    /// Built-in `_telemetry` system stream definition.
    pub fn telemetry() -> Self {
        Self::local(TELEMETRY_STREAM)
    }

    pub fn is_valid(&self) -> bool {
        if !self.name.is_valid() {
            return false;
        }
        match self.mode {
            StreamMode::Local => true,
            StreamMode::Durable => self.partitions >= 1 && self.partitions <= MAX_STREAM_PARTITIONS,
        }
    }
}

/// Uncommitted record submitted by a producer before offset assignment.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct NewStreamRecord {
    pub ts_ns: u64,
    #[cfg_attr(feature = "serde", serde(default, with = "crate::types::bytes_serde"))]
    pub key: Vec<u8>,
    #[cfg_attr(feature = "serde", serde(default))]
    pub tags: BTreeMap<String, String>,
    #[cfg_attr(feature = "serde", serde(with = "crate::types::bytes_serde"))]
    pub payload: Vec<u8>,
}

/// Committed immutable stream record carrying its assigned monotonic partition `offset`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct StreamRecord {
    pub offset: u64,
    pub ts_ns: u64,
    #[cfg_attr(feature = "serde", serde(default, with = "crate::types::bytes_serde"))]
    pub key: Vec<u8>,
    #[cfg_attr(feature = "serde", serde(default))]
    pub tags: BTreeMap<String, String>,
    #[cfg_attr(feature = "serde", serde(with = "crate::types::bytes_serde"))]
    pub payload: Vec<u8>,
}

/// Fixed-size 2 KiB bloom filter over non-empty record keys inside a segment (zero false negatives).
#[derive(Clone, PartialEq, Eq)]
pub struct KeyBloom {
    pub bits: [u8; STREAM_BLOOM_BYTES],
}

impl Default for KeyBloom {
    fn default() -> Self {
        Self {
            bits: [0u8; STREAM_BLOOM_BYTES],
        }
    }
}

impl std::fmt::Debug for KeyBloom {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let ones: u32 = self.bits.iter().map(|b| b.count_ones()).sum();
        f.debug_struct("KeyBloom")
            .field("set_bits", &ones)
            .field("total_bits", &(STREAM_BLOOM_BYTES * 8))
            .finish()
    }
}

impl KeyBloom {
    const NUM_BITS: u64 = (STREAM_BLOOM_BYTES * 8) as u64;
    const NUM_HASHES: u64 = 4;

    pub fn insert(&mut self, key: &[u8]) {
        let (h1, h2) = bloom_hashes(key);
        for i in 0..Self::NUM_HASHES {
            let bit = (h1.wrapping_add(i.wrapping_mul(h2)) % Self::NUM_BITS) as usize;
            self.bits[bit / 8] |= 1u8 << (bit % 8);
        }
    }

    pub fn may_contain(&self, key: &[u8]) -> bool {
        let (h1, h2) = bloom_hashes(key);
        for i in 0..Self::NUM_HASHES {
            let bit = (h1.wrapping_add(i.wrapping_mul(h2)) % Self::NUM_BITS) as usize;
            if (self.bits[bit / 8] & (1u8 << (bit % 8))) == 0 {
                return false;
            }
        }
        true
    }

    pub fn merge(&mut self, other: &Self) {
        for (dst, src) in self.bits.iter_mut().zip(other.bits.iter()) {
            *dst |= *src;
        }
    }
}

fn fnv1a64(seed: u64, bytes: &[u8]) -> u64 {
    let mut h = seed;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x1000_0000_01b3);
    }
    h
}

fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

fn bloom_hashes(key: &[u8]) -> (u64, u64) {
    let h1 = splitmix64(fnv1a64(0xcbf2_9ce4_8422_2325, key));
    let h2 = splitmix64(fnv1a64(0x8422_2325_cbf2_9ce4, key) ^ 0x517c_c1b7_2722_0a95) | 1;
    (h1, h2)
}

/// Deterministic partition routing (`hash(key) % partitions`).
pub fn route_partition(key: &[u8], partitions: u32) -> u32 {
    if partitions <= 1 {
        return 0;
    }
    (fnv1a64(0xcbf2_9ce4_8422_2325, key) % (partitions as u64)) as u32
}

/// Canonical Chubby lease name electing the single batching writer for a `Durable` partition.
pub fn stream_lease_name(stream: &StreamName, partition: u32) -> String {
    format!("stream/{}/{partition}", stream.0)
}

/// Canonical Chubby lease name for competing consumer-group partition ownership.
pub fn consumer_group_lease_name(stream: &StreamName, group: &str, partition: u32) -> String {
    format!("stream-cg/{}/{group}/{partition}", stream.0)
}

/// Compact metadata + bloom/tag index stored at the head of every immutable `ALST\x01` segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentHeader {
    pub min_offset: u64,
    pub max_offset: u64,
    pub min_ts_ns: u64,
    pub max_ts_ns: u64,
    pub record_count: u32,
    pub tag_index: BTreeMap<String, BTreeSet<String>>,
    pub key_bloom: KeyBloom,
}

impl SegmentHeader {
    /// Returns `false` if `key` is guaranteed absent from this segment.
    pub fn may_match_key(&self, key: &[u8]) -> bool {
        if key.is_empty() {
            return true;
        }
        self.key_bloom.may_contain(key)
    }

    /// Returns `false` if no record in this segment can satisfy all required `filters`.
    pub fn may_match_tags(&self, filters: &BTreeMap<String, String>) -> bool {
        for (k, v) in filters {
            let Some(vals) = self.tag_index.get(k) else {
                return false;
            };
            if !vals.contains(TAG_WILDCARD) && !vals.contains(v) {
                return false;
            }
        }
        true
    }

    /// Returns `true` if this segment's timestamp range overlaps `[since_ns, until_ns]`.
    pub fn overlaps_time(&self, since_ns: Option<u64>, until_ns: Option<u64>) -> bool {
        if let Some(since) = since_ns
            && self.max_ts_ns < since
        {
            return false;
        }
        if let Some(until) = until_ns
            && self.min_ts_ns > until
        {
            return false;
        }
        true
    }
}

/// Encode a non-empty slice of ordered records into an immutable `ALST\x01` binary segment.
pub fn encode_segment(records: &[StreamRecord]) -> Result<(SegmentHeader, Vec<u8>), String> {
    if records.is_empty() {
        return Err("cannot encode empty stream segment".to_string());
    }
    let record_count =
        u32::try_from(records.len()).map_err(|_| "segment record count exceeds u32".to_string())?;
    let mut min_offset = u64::MAX;
    let mut max_offset = 0u64;
    let mut min_ts_ns = u64::MAX;
    let mut max_ts_ns = 0u64;
    let mut key_bloom = KeyBloom::default();
    let mut tag_index: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for rec in records {
        min_offset = min_offset.min(rec.offset);
        max_offset = max_offset.max(rec.offset);
        min_ts_ns = min_ts_ns.min(rec.ts_ns);
        max_ts_ns = max_ts_ns.max(rec.ts_ns);
        if !rec.key.is_empty() {
            key_bloom.insert(&rec.key);
        }
        for (tk, tv) in &rec.tags {
            let entry = tag_index.entry(tk.clone()).or_default();
            if !entry.contains(TAG_WILDCARD) {
                if entry.len() >= MAX_TAG_CARDINALITY && !entry.contains(tv) {
                    entry.clear();
                    entry.insert(TAG_WILDCARD.to_string());
                } else {
                    entry.insert(tv.clone());
                }
            }
        }
    }

    let header = SegmentHeader {
        min_offset,
        max_offset,
        min_ts_ns,
        max_ts_ns,
        record_count,
        tag_index,
        key_bloom,
    };

    let mut hdr_bytes = Vec::with_capacity(STREAM_BLOOM_BYTES + 128);
    hdr_bytes.extend_from_slice(&header.min_offset.to_le_bytes());
    hdr_bytes.extend_from_slice(&header.max_offset.to_le_bytes());
    hdr_bytes.extend_from_slice(&header.min_ts_ns.to_le_bytes());
    hdr_bytes.extend_from_slice(&header.max_ts_ns.to_le_bytes());
    hdr_bytes.extend_from_slice(&header.record_count.to_le_bytes());
    hdr_bytes.extend_from_slice(&header.key_bloom.bits);
    write_u32(&mut hdr_bytes, header.tag_index.len())?;
    for (tk, vals) in &header.tag_index {
        write_bytes(&mut hdr_bytes, tk.as_bytes())?;
        write_u32(&mut hdr_bytes, vals.len())?;
        for v in vals {
            write_bytes(&mut hdr_bytes, v.as_bytes())?;
        }
    }

    let hdr_len =
        u32::try_from(hdr_bytes.len()).map_err(|_| "segment header exceeds u32".to_string())?;
    let mut out =
        Vec::with_capacity(STREAM_SEGMENT_PREFIX_LEN + hdr_bytes.len() + records.len() * 64);
    out.extend_from_slice(STREAM_SEGMENT_MAGIC);
    out.extend_from_slice(&hdr_len.to_le_bytes());
    out.extend_from_slice(&hdr_bytes);

    for rec in records {
        out.extend_from_slice(&rec.offset.to_le_bytes());
        out.extend_from_slice(&rec.ts_ns.to_le_bytes());
        write_bytes(&mut out, &rec.key)?;
        write_u32(&mut out, rec.tags.len())?;
        for (tk, tv) in &rec.tags {
            write_bytes(&mut out, tk.as_bytes())?;
            write_bytes(&mut out, tv.as_bytes())?;
        }
        write_bytes(&mut out, &rec.payload)?;
    }

    Ok((header, out))
}

/// Decode only the [`SegmentHeader`] from a prefix buffer (e.g. an S3 Range GET of the first few KiB).
///
/// Returns `Ok(None)` if `bytes` is valid so far but shorter than the complete header.
/// Returns `Ok(Some((body_offset, header)))` when the complete header has been decoded.
pub fn decode_segment_header_prefix(
    bytes: &[u8],
) -> Result<Option<(usize, SegmentHeader)>, String> {
    if bytes.len() < STREAM_SEGMENT_PREFIX_LEN {
        if !STREAM_SEGMENT_MAGIC.starts_with(&bytes[..bytes.len().min(STREAM_SEGMENT_MAGIC.len())])
        {
            return Err("invalid ALST segment magic".to_string());
        }
        return Ok(None);
    }
    if &bytes[..STREAM_SEGMENT_MAGIC.len()] != STREAM_SEGMENT_MAGIC {
        return Err("invalid ALST segment magic".to_string());
    }
    let hdr_len = u32::from_le_bytes(bytes[5..9].try_into().unwrap()) as usize;
    let body_offset = STREAM_SEGMENT_PREFIX_LEN
        .checked_add(hdr_len)
        .ok_or_else(|| "ALST header length overflow".to_string())?;
    if bytes.len() < body_offset {
        return Ok(None);
    }
    let mut cur = &bytes[STREAM_SEGMENT_PREFIX_LEN..body_offset];
    let min_offset = read_u64(&mut cur)?;
    let max_offset = read_u64(&mut cur)?;
    let min_ts_ns = read_u64(&mut cur)?;
    let max_ts_ns = read_u64(&mut cur)?;
    let record_count = read_u32(&mut cur)?;
    if cur.len() < STREAM_BLOOM_BYTES {
        return Err("truncated ALST key bloom".to_string());
    }
    let mut bits = [0u8; STREAM_BLOOM_BYTES];
    bits.copy_from_slice(&cur[..STREAM_BLOOM_BYTES]);
    cur = &cur[STREAM_BLOOM_BYTES..];

    let tag_key_count = read_u32(&mut cur)? as usize;
    let mut tag_index = BTreeMap::new();
    for _ in 0..tag_key_count {
        let tk = read_string(&mut cur)?;
        let val_count = read_u32(&mut cur)? as usize;
        let mut vals = BTreeSet::new();
        for _ in 0..val_count {
            vals.insert(read_string(&mut cur)?);
        }
        tag_index.insert(tk, vals);
    }
    if !cur.is_empty() {
        return Err("trailing bytes in ALST segment header".to_string());
    }
    Ok(Some((
        body_offset,
        SegmentHeader {
            min_offset,
            max_offset,
            min_ts_ns,
            max_ts_ns,
            record_count,
            tag_index,
            key_bloom: KeyBloom { bits },
        },
    )))
}

/// Decode a complete `ALST\x01` segment into its header and ordered records.
pub fn decode_segment(bytes: &[u8]) -> Result<(SegmentHeader, Vec<StreamRecord>), String> {
    let (body_offset, header) = decode_segment_header_prefix(bytes)?
        .ok_or_else(|| "truncated ALST segment header".to_string())?;
    let mut cur = &bytes[body_offset..];
    let mut records = Vec::with_capacity(header.record_count as usize);
    for _ in 0..header.record_count {
        records.push(read_record(&mut cur)?);
    }
    if !cur.is_empty() {
        return Err("trailing bytes in ALST segment body".to_string());
    }
    Ok((header, records))
}

/// Decode only records matching `(min_offset, key, tags)`, skipping the body entirely whenever the
/// segment header's offset range, bloom filter, or tag index proves no record can match.
pub fn decode_segment_filtered(
    bytes: &[u8],
    min_offset: u64,
    key: Option<&[u8]>,
    tags: &BTreeMap<String, String>,
) -> Result<(SegmentHeader, Vec<StreamRecord>), String> {
    let (body_offset, header) = decode_segment_header_prefix(bytes)?
        .ok_or_else(|| "truncated ALST segment header".to_string())?;
    if header.max_offset < min_offset
        || key.is_some_and(|k| !header.may_match_key(k))
        || !header.may_match_tags(tags)
    {
        return Ok((header, Vec::new()));
    }
    let mut cur = &bytes[body_offset..];
    let mut matched = Vec::new();
    for _ in 0..header.record_count {
        let rec = read_record(&mut cur)?;
        if rec.offset >= min_offset
            && key.is_none_or(|k| rec.key.as_slice() == k)
            && tags
                .iter()
                .all(|(tk, tv)| rec.tags.get(tk).is_some_and(|v| v == tv))
        {
            matched.push(rec);
        }
    }
    if !cur.is_empty() {
        return Err("trailing bytes in ALST segment body".to_string());
    }
    Ok((header, matched))
}

fn read_record(cur: &mut &[u8]) -> Result<StreamRecord, String> {
    let offset = read_u64(cur)?;
    let ts_ns = read_u64(cur)?;
    let key = read_bytes(cur)?;
    let tag_count = read_u32(cur)? as usize;
    let mut tags = BTreeMap::new();
    for _ in 0..tag_count {
        let k = read_string(cur)?;
        let v = read_string(cur)?;
        tags.insert(k, v);
    }
    let payload = read_bytes(cur)?;
    Ok(StreamRecord {
        offset,
        ts_ns,
        key,
        tags,
        payload,
    })
}

fn write_u32(buf: &mut Vec<u8>, v: usize) -> Result<(), String> {
    let n = u32::try_from(v).map_err(|_| "length exceeds u32".to_string())?;
    buf.extend_from_slice(&n.to_le_bytes());
    Ok(())
}

fn write_bytes(buf: &mut Vec<u8>, data: &[u8]) -> Result<(), String> {
    write_u32(buf, data.len())?;
    buf.extend_from_slice(data);
    Ok(())
}

fn read_u32(cur: &mut &[u8]) -> Result<u32, String> {
    if cur.len() < 4 {
        return Err("unexpected EOF reading u32".to_string());
    }
    let v = u32::from_le_bytes(cur[..4].try_into().unwrap());
    *cur = &cur[4..];
    Ok(v)
}

fn read_u64(cur: &mut &[u8]) -> Result<u64, String> {
    if cur.len() < 8 {
        return Err("unexpected EOF reading u64".to_string());
    }
    let v = u64::from_le_bytes(cur[..8].try_into().unwrap());
    *cur = &cur[8..];
    Ok(v)
}

fn read_bytes(cur: &mut &[u8]) -> Result<Vec<u8>, String> {
    let len = read_u32(cur)? as usize;
    if cur.len() < len {
        return Err("unexpected EOF reading byte slice".to_string());
    }
    let out = cur[..len].to_vec();
    *cur = &cur[len..];
    Ok(out)
}

fn read_string(cur: &mut &[u8]) -> Result<String, String> {
    let raw = read_bytes(cur)?;
    String::from_utf8(raw).map_err(|e| format!("invalid utf-8 in ALST segment: {e}"))
}

/// Immutable S3 segment descriptor tracked inside a `Durable` [`PartitionManifest`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct SegmentRef {
    pub key: String,
    pub min_offset: u64,
    pub max_offset: u64,
    pub min_ts_ns: u64,
    pub max_ts_ns: u64,
    pub record_count: u32,
    pub bytes: u64,
}

/// Pure, fenced manifest for one `Durable` stream partition persisted via S3 `If-Match`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct PartitionManifest {
    /// Highest Chubby Lease `fence_token` that has committed to this partition.
    #[cfg_attr(feature = "serde", serde(default))]
    pub fence_token: u64,
    /// Next offset to assign (equals `last_segment.max_offset + 1`; never regresses on GC).
    #[cfg_attr(feature = "serde", serde(default))]
    pub next_offset: u64,
    /// Ordered, contiguous list of live immutable `ALST\x01` segments in S3.
    #[cfg_attr(feature = "serde", serde(default))]
    pub segments: Vec<SegmentRef>,
    /// Durable consumer-group committed cursors (`group_name -> next_offset_to_read`).
    #[cfg_attr(feature = "serde", serde(default))]
    pub groups: BTreeMap<String, u64>,
}

/// Error returned by pure [`PartitionManifest`] transitions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamManifestError {
    StaleFence { current: u64, provided: u64 },
    EmptyBatch,
    OffsetOutOfBounds { requested: u64, next_offset: u64 },
    EncodeFailed(String),
}

impl std::fmt::Display for StreamManifestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::StaleFence { current, provided } => {
                write!(f, "stale fence token {provided} < manifest fence {current}")
            }
            Self::EmptyBatch => write!(f, "cannot flush an empty record batch"),
            Self::OffsetOutOfBounds {
                requested,
                next_offset,
            } => write!(
                f,
                "consumer group offset {requested} exceeds partition next_offset {next_offset}"
            ),
            Self::EncodeFailed(e) => write!(f, "segment encode failed: {e}"),
        }
    }
}

impl std::error::Error for StreamManifestError {}

impl PartitionManifest {
    /// Pure transition: validate `fence_token`, assign strictly contiguous offsets starting at
    /// `self.next_offset`, encode the immutable `ALST\x01` segment, and return the successor
    /// manifest ready for S3 `If-Match` commit.
    pub fn prepare_flush<F>(
        &self,
        fence_token: u64,
        batch: Vec<NewStreamRecord>,
        seg_key_fn: F,
    ) -> Result<(PartitionManifest, SegmentHeader, Vec<u8>, Vec<u64>), StreamManifestError>
    where
        F: FnOnce(u64, u64) -> String,
    {
        if fence_token < self.fence_token {
            return Err(StreamManifestError::StaleFence {
                current: self.fence_token,
                provided: fence_token,
            });
        }
        if batch.is_empty() {
            return Err(StreamManifestError::EmptyBatch);
        }
        let base_offset = self.next_offset;
        let mut records = Vec::with_capacity(batch.len());
        let mut offsets = Vec::with_capacity(batch.len());
        for (i, rec) in batch.into_iter().enumerate() {
            let offset = base_offset + i as u64;
            offsets.push(offset);
            records.push(StreamRecord {
                offset,
                ts_ns: rec.ts_ns,
                key: rec.key,
                tags: rec.tags,
                payload: rec.payload,
            });
        }
        let (header, seg_bytes) =
            encode_segment(&records).map_err(StreamManifestError::EncodeFailed)?;
        let seg_key = seg_key_fn(base_offset, fence_token);
        let mut next = self.clone();
        next.fence_token = fence_token;
        next.next_offset = header.max_offset + 1;
        next.segments.push(SegmentRef {
            key: seg_key,
            min_offset: header.min_offset,
            max_offset: header.max_offset,
            min_ts_ns: header.min_ts_ns,
            max_ts_ns: header.max_ts_ns,
            record_count: header.record_count,
            bytes: seg_bytes.len() as u64,
        });
        Ok((next, header, seg_bytes, offsets))
    }

    /// Pure transition: monotonically advance a consumer group's committed offset (never regresses).
    pub fn commit_group_offset(
        &self,
        fence_token: u64,
        group: &str,
        next_offset: u64,
    ) -> Result<PartitionManifest, StreamManifestError> {
        if fence_token < self.fence_token {
            return Err(StreamManifestError::StaleFence {
                current: self.fence_token,
                provided: fence_token,
            });
        }
        if next_offset > self.next_offset {
            return Err(StreamManifestError::OffsetOutOfBounds {
                requested: next_offset,
                next_offset: self.next_offset,
            });
        }
        let mut next = self.clone();
        next.fence_token = fence_token;
        let cur = next.groups.get(group).copied().unwrap_or(0);
        next.groups.insert(group.to_string(), cur.max(next_offset));
        Ok(next)
    }

    /// Pure transition: drop leading segments whose `max_ts_ns < cutoff_ts_ns`, returning the
    /// successor manifest (preserving `next_offset`) and the S3 keys safe to delete *after*
    /// publishing the updated manifest.
    pub fn apply_retention(
        &self,
        fence_token: u64,
        cutoff_ts_ns: u64,
    ) -> Result<(PartitionManifest, Vec<String>), StreamManifestError> {
        if fence_token < self.fence_token {
            return Err(StreamManifestError::StaleFence {
                current: self.fence_token,
                provided: fence_token,
            });
        }
        let mut drop_count = 0usize;
        while drop_count < self.segments.len() && self.segments[drop_count].max_ts_ns < cutoff_ts_ns
        {
            drop_count += 1;
        }
        if drop_count == 0 {
            return Ok((self.clone(), Vec::new()));
        }
        let mut next = self.clone();
        next.fence_token = fence_token;
        let deleted = next.segments.drain(..drop_count).map(|s| s.key).collect();
        Ok((next, deleted))
    }
}
