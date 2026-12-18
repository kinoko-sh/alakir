#![no_std]

//! Compact, zero-dependency binary ABI shared between:
//!   1. `alakir-wasm-sys` (EL0 Wasmtime host) and `wasm32-unknown-unknown` System Wasm actors
//!   2. `alakir-netd` and `alakir-wasm-sys` over `NetWasmChannel`
//!
//! Security boundary: untrusted Wasm guests have ZERO machine-control commands (no shutdown,
//! no MMIO, no ambient I/O). Every frame decoder enforces exact byte length (no trailing bytes)
//! and every encoder uses checked arithmetic.
//!
//! Async concurrency (Slice 05b):
//! - Every `ActorInput` carries its correlation ID (`req_id` or `io_id`).
//! - `alakir_step` returns a framed batch of 0..N `ActorCmd`s (`CmdBatchWriter` / `CmdBatchIter`),
//!   allowing concurrent requests and group-commit multi-reply batches in one step.

#[cfg(any(feature = "alloc", test))]
extern crate alloc;

#[cfg(any(feature = "alloc", test))]
pub mod manifest;

use core::fmt;

pub const BLOCK_SIZE: usize = 4096;

/// Shared limits for `netd` <-> `wasm-sys` HTTP/peer IPC and Wasm guest linear-memory I/O.
pub const MAX_NET_IPC_REQ_LEN: usize = 1024;
pub const MAX_HTTP_BODY_LEN: usize = 768;
pub const MAX_HTTP_REQ_BODY_LEN: usize = 512;
pub const MAX_PEER_MSG_LEN: usize = 960;
pub const MAX_EGRESS_PATH_LEN: usize = 256;
pub const MAX_EGRESS_BODY_LEN: usize = 512;
pub const MAX_PG_BRANCH_LEN: usize = 32;
pub const MAX_PG_QUERY_LEN: usize = 512;
pub const MAX_ACTOR_IO_LEN: usize = 8192;

/// Signed Pulley64 `.cwasm` user-workload deploy bundle format (`ALKRWM01`).
pub const DEPLOY_BUNDLE_MAGIC: &[u8; 8] = b"ALKRWM01";
pub const DEPLOY_HEADER_LEN: usize = 8 + 4 + 4 + 64; // magic + version + cwasm_len + ed25519_sig
pub const MAX_DEPLOY_APP_NAME_LEN: usize = 32;
pub const MAX_DEPLOY_CWASM_BYTES: usize = 240 * 1024;
pub const MAX_DEPLOY_BUNDLE_BYTES: usize = DEPLOY_HEADER_LEN + MAX_DEPLOY_CWASM_BYTES;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeployBundle<'a> {
    pub version: u32,
    pub sig: &'a [u8; 64],
    pub cwasm: &'a [u8],
}

/// Canonical Wasmtime Pulley64 ABI specification string and its SHA-256 digest.
/// Must stay in lockstep with `alakir_pulley_cfg::build_pulley_config()`.
pub const PULLEY_ABI_SPEC: &[u8] = b"wasmtime=42.0.2;target=pulley64;fuel=1;signals=0;mem_res=0;mem_grow_res=0;mem_guard=0;mem_cow=0;mem_move=1;multi_mem=0;stack=65536";
pub const PULLEY_ABI_HASH: [u8; 32] = [
    0x63, 0x29, 0xf0, 0x64, 0x01, 0x6f, 0x38, 0xfb, 0xf7, 0x43, 0x9c, 0x62, 0x70, 0x46, 0x45, 0x10,
    0xce, 0x03, 0xef, 0x09, 0x3d, 0x7e, 0xa1, 0xd9, 0xc3, 0x7d, 0xd0, 0x86, 0x68, 0xf2, 0x7a, 0x84,
];

/// Declarative multi-object signed app bundle format (`ALKRAP01`).
pub const APP_BUNDLE_MAGIC: &[u8; 8] = b"ALKRAP01";
pub const APP_SIGN_DOMAIN: &[u8] = b"ALAKIR-OS-APP-V1\0";
pub const APP_ENVELOPE_HEADER_LEN: usize = 8 + 4 + 64; // magic + manifest_len + ed25519_sig
pub const MAX_APP_MANIFEST_BYTES: usize = 8 * 1024;
pub const MAX_APP_MODULES: usize = 4;
pub const MAX_APP_TOTAL_CWASM_BYTES: usize = 232 * 1024;
pub const MAX_APP_BUNDLE_BYTES: usize = 248 * 1024; // == DEPLOY_SHM_MAX_BUNDLE (<= 64 pages!)
pub const MAX_OBJECTS_PER_APP: usize = 4;
pub const MAX_DATABASES_PER_APP: usize = 4;
pub const MAX_STREAMS_PER_APP: usize = 4;
pub const MAX_SECRETS_PER_APP: usize = 16;
pub const MAX_ROUTES_PER_OBJECT: usize = 4;
pub const MAX_CRONS_PER_OBJECT: usize = 4;
pub const MAX_CAP_ENTRIES: usize = 16;

/// OS-enforced resource defaults & hard ceilings for `ALKRAP01` compute objects.
pub const OS_DEFAULT_FUEL: u64 = 2_000_000;
pub const OS_MAX_FUEL: u64 = 4_000_000;
pub const OS_DEFAULT_OBJECT_MEM_KIB: u32 = 128;
pub const OS_MAX_OBJECT_MEM_KIB: u32 = 512;
pub const OS_MAX_APP_TOTAL_MEM_KIB: u32 = 512;
pub const OS_DEFAULT_TURNS: u16 = 8;
pub const OS_MAX_TURNS: u16 = 16;
pub const OS_DEFAULT_REPLY_TIMEOUT_MS: u32 = 2_000;
pub const OS_MAX_REPLY_TIMEOUT_MS: u32 = 3_500;

/// Deployed app bundle format discriminators stored in `AppFloor` and `WorkerAckShm`.
pub const APP_FORMAT_WM01: u8 = 1;
pub const APP_FORMAT_AP01: u8 = 2;

/// Capability operation bitmasks (`ObjectCaps`).
pub const CAP_DO_CALL: u8 = 0x01;
pub const CAP_DO_CAST: u8 = 0x02;
pub const CAP_DB_RO: u8 = 0x01;
pub const CAP_DB_RW: u8 = 0x02;
pub const CAP_DB_BRANCH: u8 = 0x04;
pub const CAP_STREAM_PRODUCE: u8 = 0x01;
pub const CAP_STREAM_CONSUME: u8 = 0x02;
pub const CAP_CAS_READ: u8 = 0x01;
pub const CAP_CAS_WRITE: u8 = 0x02;

/// User-capability command target & payload limits (`TAG_CMD_CALL_DO..=TAG_CMD_USER_EGRESS`).
pub const MAX_USER_CMD_TARGET_LEN: usize = 128;
pub const MAX_USER_CMD_PAYLOAD_LEN: usize = 512;

/// Error codes returned via `ActorInput::CmdErr` (`TAG_IN_CMD_ERR = 16`).
pub const CMD_ERR_CAP_DENIED: u8 = 1;
pub const CMD_ERR_NOT_IMPLEMENTED: u8 = 2;

/// Strict user-app / object / db / stream identifier validation:
/// length `1..=32`, first byte `[a-z0-9]` (rejecting leading `_` and `-`),
/// remaining bytes `[a-z0-9_-]`.
pub fn is_valid_app_name(name: &[u8]) -> bool {
    if name.is_empty() || name.len() > MAX_DEPLOY_APP_NAME_LEN {
        return false;
    }
    let first = name[0];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    name[1..]
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
}

/// Strict export suffix grammar (`[a-z0-9][a-z0-9_]{0,31}`) for `alakir_step_<export>`.
pub fn is_valid_export_name(name: &[u8]) -> bool {
    if name.is_empty() || name.len() > MAX_DEPLOY_APP_NAME_LEN {
        return false;
    }
    let first = name[0];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    name[1..]
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
}

/// Strict secret identifier grammar (`[A-Z][A-Z0-9_]{0,31}`), forbidding reserved `ALAKIR_` prefix.
pub fn is_valid_secret_name(name: &[u8]) -> bool {
    if name.is_empty() || name.len() > MAX_DEPLOY_APP_NAME_LEN || name.starts_with(b"ALAKIR_") {
        return false;
    }
    name[0].is_ascii_uppercase()
        && name[1..]
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
}

/// Validate a concrete lease key (`1..=64`, `[a-z0-9_-/]`, no leading/trailing `/`, no leading `_`,
/// no `//`, no `..`, no `*`).
pub fn is_valid_lease_key(key: &[u8]) -> bool {
    if key.is_empty() || key.len() > 64 {
        return false;
    }
    if key[0] == b'/' || key[0] == b'_' || key[key.len() - 1] == b'/' {
        return false;
    }
    if !key
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'/'))
    {
        return false;
    }
    for w in key.windows(2) {
        if w == b"//" {
            return false;
        }
    }
    true
}

/// Validate a `caps.leases` pattern: concrete lease key OR `<valid-prefix>/*` (rejects bare `"*"`).
pub fn is_valid_lease_pattern(pat: &[u8]) -> bool {
    if pat.is_empty() || pat.len() > 64 || pat == b"*" {
        return false;
    }
    if let Some(prefix) = pat.strip_suffix(b"/*") {
        is_valid_lease_key(prefix)
    } else {
        is_valid_lease_key(pat)
    }
}

/// Match a concrete lease key against a validated `caps.leases` pattern.
pub fn lease_key_matches(pat: &[u8], key: &[u8]) -> bool {
    if !is_valid_lease_pattern(pat) || !is_valid_lease_key(key) {
        return false;
    }
    if let Some(prefix) = pat.strip_suffix(b"/*") {
        key.len() > prefix.len() + 1
            && key.starts_with(prefix)
            && key[prefix.len()] == b'/'
    } else {
        pat == key
    }
}

/// Strict lowercase ASCII LDH hostname validator (for routes and egress targets):
/// `1..=128` bytes, >= 2 labels, no IP literals / numeric TLD, no `localhost` / `*.local` /
/// `*.internal` / `*.alakir`, no trailing `.`, ports, schemes, or paths.
pub fn is_valid_hostname(host: &[u8]) -> bool {
    if host.is_empty() || host.len() > 128 || host[0] == b'.' || host[host.len() - 1] == b'.' {
        return false;
    }
    let mut label_count = 0usize;
    let mut last_label: &[u8] = b"";
    for label in host.split(|&b| b == b'.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        let first = label[0];
        let last = label[label.len() - 1];
        if !(first.is_ascii_lowercase() || first.is_ascii_digit())
            || !(last.is_ascii_lowercase() || last.is_ascii_digit())
        {
            return false;
        }
        if !label
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        {
            return false;
        }
        label_count += 1;
        last_label = label;
    }
    if label_count < 2 {
        return false;
    }
    // Reject IPv4 dotted-quads and numeric TLDs (RFC 1123 / SSRF hardening).
    if last_label.iter().all(u8::is_ascii_digit) {
        return false;
    }
    if matches!(
        last_label,
        b"local" | b"internal" | b"alakir" | b"localhost"
    ) {
        return false;
    }
    true
}

/// Validate a `caps.egress` pattern: exact hostname OR `*.<valid-hostname>` (>= 2 labels after `*.`).
pub fn is_valid_egress_pattern(pat: &[u8]) -> bool {
    if pat.is_empty() || pat.len() > 128 || pat == b"*" {
        return false;
    }
    if let Some(suffix) = pat.strip_prefix(b"*.") {
        is_valid_hostname(suffix)
    } else {
        is_valid_hostname(pat)
    }
}

/// Match a concrete hostname against a validated `caps.egress` pattern.
pub fn egress_host_matches(pat: &[u8], host: &[u8]) -> bool {
    if !is_valid_egress_pattern(pat) || !is_valid_hostname(host) {
        return false;
    }
    if let Some(suffix) = pat.strip_prefix(b"*.") {
        host.len() > suffix.len() + 1
            && host.ends_with(suffix)
            && host[host.len() - suffix.len() - 1] == b'.'
    } else {
        pat == host
    }
}

/// Validate a `RouteSpec::path_prefix` (`1..=128`, starts with `/`, printable ASCII without
/// `..`/`//`/`\`/`%`/`?`/`#`, no trailing `/` except `"/"`, and outside reserved system prefixes).
pub fn is_valid_route_path_prefix(path: &[u8]) -> bool {
    if path.is_empty() || path.len() > 128 || path[0] != b'/' {
        return false;
    }
    if path.len() > 1 && path[path.len() - 1] == b'/' {
        return false;
    }
    if !path
        .iter()
        .all(|&b| (0x21..=0x7E).contains(&b) && !matches!(b, b'\\' | b'%' | b'?' | b'#'))
    {
        return false;
    }
    for w in path.windows(2) {
        if w == b"//" || w == b".." {
            return false;
        }
    }
    for reserved in [
        b"/raft".as_slice(),
        b"/admin".as_slice(),
        b"/w".as_slice(),
        b"/__alakir".as_slice(),
    ] {
        if path == reserved || (path.starts_with(reserved) && path[reserved.len()] == b'/') {
            return false;
        }
    }
    true
}

/// Strictly parse an Ed25519-signed Pulley64 `.cwasm` deploy bundle (exact length, non-empty).
pub fn parse_deploy_bundle(buf: &[u8]) -> Option<DeployBundle<'_>> {
    if buf.len() <= DEPLOY_HEADER_LEN || &buf[0..8] != DEPLOY_BUNDLE_MAGIC {
        return None;
    }
    let version = u32::from_le_bytes(buf[8..12].try_into().ok()?);
    let cwasm_len = u32::from_le_bytes(buf[12..16].try_into().ok()?) as usize;
    if version == 0 || cwasm_len == 0 || cwasm_len > MAX_DEPLOY_CWASM_BYTES {
        return None;
    }
    let expected = DEPLOY_HEADER_LEN.checked_add(cwasm_len)?;
    if buf.len() != expected {
        return None;
    }
    let sig: &[u8; 64] = buf[16..80].try_into().ok()?;
    Some(DeployBundle {
        version,
        sig,
        cwasm: &buf[80..expected],
    })
}

/// Capability handle identifying the configured S3 object-storage egress target (zero raw IPs in Wasm).
pub const EGRESS_TARGET_S3: u16 = 1;

/// A/B Release Superblock persisted in `wasm-sys`'s `blkd` relative LBAs 4 & 5.
pub const SUPERBLOCK_MAGIC: &[u8; 8] = b"ALKRAB01";
pub const SUPERBLOCK_LBA_A: u64 = 4;
pub const SUPERBLOCK_LBA_B: u64 = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReleaseSuperblock {
    pub seq: u64,
    pub release_id: u32, // 1 = v1 (genesis), 2 = v2
    pub hot_swaps: u32,
}

/// Pure `no_std` Castagnoli CRC32C step over `bytes` starting from an inverted running state
/// (`init = !0u32`; finalize with `!crc`). Allows streaming over non-contiguous slices with zero copies.
pub fn crc32c_update(mut crc: u32, bytes: &[u8]) -> u32 {
    for &b in bytes {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0x82F6_3B78 & mask);
        }
    }
    crc
}

/// Pure `no_std` Castagnoli CRC32C (polynomial `0x82F63B78`, check value `0xE3069283`).
pub fn crc32c(bytes: &[u8]) -> u32 {
    !crc32c_update(!0u32, bytes)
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
        match (slot_a, slot_b) {
            (Some(a), Some(b)) => Some(if b.seq > a.seq { b } else { a }),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    /// Target LBA for the next commit (strictly alternates A -> B -> A so torn writes never
    /// overwrite the last committed superblock).
    pub const fn target_lba_for_seq(seq: u64) -> u64 {
        if seq & 1 == 1 {
            SUPERBLOCK_LBA_A
        } else {
            SUPERBLOCK_LBA_B
        }
    }
}

/// Tags for `ActorInput` encoded into Wasm linear memory (and `NetSqe::data[0]`).
pub const TAG_IN_HTTP_REQ: u8 = 1;
pub const TAG_IN_BLK_READ_DONE: u8 = 2;
pub const TAG_IN_BLK_WRITE_DONE: u8 = 3;
pub const TAG_IN_BLK_FLUSH_DONE: u8 = 4;
pub const TAG_IN_TICK: u8 = 5;
pub const TAG_IN_CLUSTER_CFG: u8 = 6;
pub const TAG_IN_PEER_MSG: u8 = 7;
pub const TAG_IN_EGRESS_DONE: u8 = 8;
pub const TAG_IN_PG_QUERY: u8 = 9;
pub const TAG_IN_CMD_ERR: u8 = 16;

/// Tags for `ActorCmd` entries inside a step's output batch.
pub const TAG_CMD_BLK_READ: u8 = 1;
pub const TAG_CMD_BLK_WRITE: u8 = 2;
pub const TAG_CMD_BLK_FLUSH: u8 = 3;
pub const TAG_CMD_REPLY_HTTP: u8 = 4;
pub const TAG_CMD_SEND_PEER: u8 = 5;
pub const TAG_CMD_EGRESS_HTTP: u8 = 6;
pub const TAG_CMD_CALL_DO: u8 = 16;
pub const TAG_CMD_CAST_DO: u8 = 17;
pub const TAG_CMD_QUERY_DB: u8 = 18;
pub const TAG_CMD_STREAM_APPEND: u8 = 19;
pub const TAG_CMD_CAS_OP: u8 = 20;
pub const TAG_CMD_LEASE_OP: u8 = 21;
pub const TAG_CMD_USER_EGRESS: u8 = 22;

/// Returns `true` if `tag` is one of the 7 user-capability command tags (`16..=22`).
pub const fn is_user_cap_cmd_tag(tag: u8) -> bool {
    matches!(
        tag,
        TAG_CMD_CALL_DO
            | TAG_CMD_CAST_DO
            | TAG_CMD_QUERY_DB
            | TAG_CMD_STREAM_APPEND
            | TAG_CMD_CAS_OP
            | TAG_CMD_LEASE_OP
            | TAG_CMD_USER_EGRESS
    )
}

/// Decoded input event delivered to a Wasm actor's `alakir_step`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActorInput<'a> {
    HttpReq {
        req_id: u64,
        method: &'a [u8],
        path: &'a [u8],
        body: &'a [u8],
    },
    BlockReadDone {
        io_id: u64,
        ok: bool,
        data: &'a [u8; BLOCK_SIZE],
    },
    BlockWriteDone {
        io_id: u64,
        ok: bool,
    },
    BlockFlushDone {
        io_id: u64,
        ok: bool,
    },
    Tick {
        now_ms: u64,
    },
    ClusterCfg {
        node_id: u64,
        cluster_size: u8,
    },
    PeerMsg {
        from: u64,
        payload: &'a [u8],
    },
    EgressDone {
        io_id: u64,
        status: u16,
        body: &'a [u8],
    },
    PgQuery {
        req_id: u64,
        branch: &'a [u8],
        sql: &'a [u8],
    },
    CmdErr {
        io_id: u64,
        code: u8,
    },
}

/// Decoded command emitted by a Wasm actor's `alakir_step`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActorCmd<'a> {
    BlockRead {
        io_id: u64,
        lba: u64,
    },
    BlockWrite {
        io_id: u64,
        lba: u64,
        data: &'a [u8; BLOCK_SIZE],
    },
    BlockFlush {
        io_id: u64,
    },
    ReplyHttp {
        req_id: u64,
        status: u16,
        body: &'a [u8],
    },
    SendPeer {
        to: u64,
        payload: &'a [u8],
    },
    EgressHttp {
        io_id: u64,
        target_id: u16,
        method: &'a [u8],
        path: &'a [u8],
        body: &'a [u8],
    },
    UserCap {
        tag: u8,
        io_id: u64,
        op: u8,
        target: &'a [u8],
        payload: &'a [u8],
    },
}

/// Wire encoding used by `netd`/`tlsd` inside `NetSqe::data`:
/// `[TAG_IN_HTTP_REQ | mlen:u16 | plen:u16 | blen:u16 | m | p | b]`.
pub fn encode_http_wire(buf: &mut [u8], method: &[u8], path: &[u8], body: &[u8]) -> Option<usize> {
    if body.len() > MAX_HTTP_REQ_BODY_LEN {
        return None;
    }
    let mlen = u16::try_from(method.len()).ok()?;
    let plen = u16::try_from(path.len()).ok()?;
    let blen = u16::try_from(body.len()).ok()?;
    let need = 7usize
        .checked_add(method.len())?
        .checked_add(path.len())?
        .checked_add(body.len())?;
    if buf.len() < need {
        return None;
    }
    buf[0] = TAG_IN_HTTP_REQ;
    buf[1..3].copy_from_slice(&mlen.to_le_bytes());
    buf[3..5].copy_from_slice(&plen.to_le_bytes());
    buf[5..7].copy_from_slice(&blen.to_le_bytes());
    let p_start = 7 + method.len();
    let b_start = p_start + path.len();
    buf[7..p_start].copy_from_slice(method);
    buf[p_start..b_start].copy_from_slice(path);
    buf[b_start..need].copy_from_slice(body);
    Some(need)
}

pub fn decode_http_wire(buf: &[u8]) -> Option<(&[u8], &[u8], &[u8])> {
    if buf.len() < 7 || buf[0] != TAG_IN_HTTP_REQ {
        return None;
    }
    let mlen = u16::from_le_bytes([buf[1], buf[2]]) as usize;
    let plen = u16::from_le_bytes([buf[3], buf[4]]) as usize;
    let blen = u16::from_le_bytes([buf[5], buf[6]]) as usize;
    if blen > MAX_HTTP_REQ_BODY_LEN {
        return None;
    }
    let expected = 7usize.checked_add(mlen)?.checked_add(plen)?.checked_add(blen)?;
    if buf.len() != expected {
        return None;
    }
    let p_start = 7 + mlen;
    let b_start = p_start + plen;
    Some((&buf[7..p_start], &buf[p_start..b_start], &buf[b_start..expected]))
}

/// Wire encoding used by `netd` inside `NetSqe::data` for Postgres v3 Simple Query (`:5432`):
/// `[TAG_IN_PG_QUERY | blen:u16 | qlen:u16 | branch | sql]`.
pub fn encode_pg_wire(buf: &mut [u8], branch: &[u8], sql: &[u8]) -> Option<usize> {
    if branch.is_empty() || branch.len() > MAX_PG_BRANCH_LEN || sql.len() > MAX_PG_QUERY_LEN {
        return None;
    }
    let blen = u16::try_from(branch.len()).ok()?;
    let qlen = u16::try_from(sql.len()).ok()?;
    let need = 5usize.checked_add(branch.len())?.checked_add(sql.len())?;
    if buf.len() < need {
        return None;
    }
    buf[0] = TAG_IN_PG_QUERY;
    buf[1..3].copy_from_slice(&blen.to_le_bytes());
    buf[3..5].copy_from_slice(&qlen.to_le_bytes());
    let q_start = 5 + branch.len();
    buf[5..q_start].copy_from_slice(branch);
    buf[q_start..need].copy_from_slice(sql);
    Some(need)
}

pub fn decode_pg_wire(buf: &[u8]) -> Option<(&[u8], &[u8])> {
    if buf.len() < 5 || buf[0] != TAG_IN_PG_QUERY {
        return None;
    }
    let blen = u16::from_le_bytes([buf[1], buf[2]]) as usize;
    let qlen = u16::from_le_bytes([buf[3], buf[4]]) as usize;
    if blen == 0 || blen > MAX_PG_BRANCH_LEN || qlen > MAX_PG_QUERY_LEN {
        return None;
    }
    let expected = 5usize.checked_add(blen)?.checked_add(qlen)?;
    if buf.len() != expected {
        return None;
    }
    let q_start = 5 + blen;
    Some((&buf[5..q_start], &buf[q_start..expected]))
}

/// Wire encoding used by `wasm-sys` -> `tlsd` over `SHM_TLS_WASM` CQ (`status == TLS_WASM_CQE_EGRESS`):
/// `[target_id:u16 | mlen:u16 | plen:u16 | blen:u16 | method | path | body]`.
pub fn encode_egress_wire(
    buf: &mut [u8],
    target_id: u16,
    method: &[u8],
    path: &[u8],
    body: &[u8],
) -> Option<usize> {
    if path.len() > MAX_EGRESS_PATH_LEN || body.len() > MAX_EGRESS_BODY_LEN {
        return None;
    }
    let mlen = u16::try_from(method.len()).ok()?;
    let plen = u16::try_from(path.len()).ok()?;
    let blen = u16::try_from(body.len()).ok()?;
    let need = 8usize
        .checked_add(method.len())?
        .checked_add(path.len())?
        .checked_add(body.len())?;
    if buf.len() < need {
        return None;
    }
    buf[0..2].copy_from_slice(&target_id.to_le_bytes());
    buf[2..4].copy_from_slice(&mlen.to_le_bytes());
    buf[4..6].copy_from_slice(&plen.to_le_bytes());
    buf[6..8].copy_from_slice(&blen.to_le_bytes());
    let p_start = 8 + method.len();
    let b_start = p_start + path.len();
    buf[8..p_start].copy_from_slice(method);
    buf[p_start..b_start].copy_from_slice(path);
    buf[b_start..need].copy_from_slice(body);
    Some(need)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedEgress<'a> {
    pub target_id: u16,
    pub method: &'a [u8],
    pub path: &'a [u8],
    pub body: &'a [u8],
}

pub fn decode_egress_wire(buf: &[u8]) -> Option<DecodedEgress<'_>> {
    if buf.len() < 8 {
        return None;
    }
    let target_id = u16::from_le_bytes([buf[0], buf[1]]);
    let mlen = u16::from_le_bytes([buf[2], buf[3]]) as usize;
    let plen = u16::from_le_bytes([buf[4], buf[5]]) as usize;
    let blen = u16::from_le_bytes([buf[6], buf[7]]) as usize;
    if plen > MAX_EGRESS_PATH_LEN || blen > MAX_EGRESS_BODY_LEN {
        return None;
    }
    let expected = 8usize.checked_add(mlen)?.checked_add(plen)?.checked_add(blen)?;
    if buf.len() != expected {
        return None;
    }
    let p_start = 8 + mlen;
    let b_start = p_start + plen;
    Some(DecodedEgress {
        target_id,
        method: &buf[8..p_start],
        path: &buf[p_start..b_start],
        body: &buf[b_start..expected],
    })
}

/// Encode `ActorInput::HttpReq` (`[TAG | req_id:u64 | mlen:u16 | plen:u16 | blen:u16 | method | path | body]`).
pub fn encode_http_input(
    buf: &mut [u8],
    req_id: u64,
    method: &[u8],
    path: &[u8],
    body: &[u8],
) -> Option<usize> {
    if body.len() > MAX_HTTP_REQ_BODY_LEN {
        return None;
    }
    let mlen = u16::try_from(method.len()).ok()?;
    let plen = u16::try_from(path.len()).ok()?;
    let blen = u16::try_from(body.len()).ok()?;
    let need = 15usize
        .checked_add(method.len())?
        .checked_add(path.len())?
        .checked_add(body.len())?;
    if buf.len() < need {
        return None;
    }
    buf[0] = TAG_IN_HTTP_REQ;
    buf[1..9].copy_from_slice(&req_id.to_le_bytes());
    buf[9..11].copy_from_slice(&mlen.to_le_bytes());
    buf[11..13].copy_from_slice(&plen.to_le_bytes());
    buf[13..15].copy_from_slice(&blen.to_le_bytes());
    let p_start = 15 + method.len();
    let b_start = p_start + path.len();
    buf[15..p_start].copy_from_slice(method);
    buf[p_start..b_start].copy_from_slice(path);
    buf[b_start..need].copy_from_slice(body);
    Some(need)
}

/// Encode `ActorInput::EgressDone` (`[TAG_IN_EGRESS_DONE | io_id:u64 | status:u16 | blen:u16 | body]`).
pub fn encode_egress_done(buf: &mut [u8], io_id: u64, status: u16, body: &[u8]) -> Option<usize> {
    if body.len() > MAX_EGRESS_BODY_LEN {
        return None;
    }
    let blen = u16::try_from(body.len()).ok()?;
    let need = 13usize.checked_add(body.len())?;
    if buf.len() < need {
        return None;
    }
    buf[0] = TAG_IN_EGRESS_DONE;
    buf[1..9].copy_from_slice(&io_id.to_le_bytes());
    buf[9..11].copy_from_slice(&status.to_le_bytes());
    buf[11..13].copy_from_slice(&blen.to_le_bytes());
    buf[13..need].copy_from_slice(body);
    Some(need)
}

/// Encode `ActorInput::PgQuery` (`[TAG_IN_PG_QUERY | req_id:u64 | blen:u16 | qlen:u16 | branch | sql]`).
pub fn encode_pg_input(buf: &mut [u8], req_id: u64, branch: &[u8], sql: &[u8]) -> Option<usize> {
    if branch.is_empty() || branch.len() > MAX_PG_BRANCH_LEN || sql.len() > MAX_PG_QUERY_LEN {
        return None;
    }
    let blen = u16::try_from(branch.len()).ok()?;
    let qlen = u16::try_from(sql.len()).ok()?;
    let need = 13usize.checked_add(branch.len())?.checked_add(sql.len())?;
    if buf.len() < need {
        return None;
    }
    buf[0] = TAG_IN_PG_QUERY;
    buf[1..9].copy_from_slice(&req_id.to_le_bytes());
    buf[9..11].copy_from_slice(&blen.to_le_bytes());
    buf[11..13].copy_from_slice(&qlen.to_le_bytes());
    let q_start = 13 + branch.len();
    buf[13..q_start].copy_from_slice(branch);
    buf[q_start..need].copy_from_slice(sql);
    Some(need)
}

pub fn encode_blk_read_done(
    buf: &mut [u8],
    io_id: u64,
    ok: bool,
    data: &[u8; BLOCK_SIZE],
) -> Option<usize> {
    let need = 10usize.checked_add(BLOCK_SIZE)?;
    if buf.len() < need {
        return None;
    }
    buf[0] = TAG_IN_BLK_READ_DONE;
    buf[1..9].copy_from_slice(&io_id.to_le_bytes());
    buf[9] = ok as u8;
    buf[10..need].copy_from_slice(data);
    Some(need)
}

pub fn encode_blk_status_done(buf: &mut [u8], tag: u8, io_id: u64, ok: bool) -> Option<usize> {
    if buf.len() < 10 || (tag != TAG_IN_BLK_WRITE_DONE && tag != TAG_IN_BLK_FLUSH_DONE) {
        return None;
    }
    buf[0] = tag;
    buf[1..9].copy_from_slice(&io_id.to_le_bytes());
    buf[9] = ok as u8;
    Some(10)
}

pub fn encode_tick_input(buf: &mut [u8], now_ms: u64) -> Option<usize> {
    if buf.len() < 9 {
        return None;
    }
    buf[0] = TAG_IN_TICK;
    buf[1..9].copy_from_slice(&now_ms.to_le_bytes());
    Some(9)
}

pub fn encode_cluster_cfg(buf: &mut [u8], node_id: u64, cluster_size: u8) -> Option<usize> {
    if buf.len() < 10 || node_id == 0 || cluster_size == 0 {
        return None;
    }
    buf[0] = TAG_IN_CLUSTER_CFG;
    buf[1..9].copy_from_slice(&node_id.to_le_bytes());
    buf[9] = cluster_size;
    Some(10)
}

pub fn encode_peer_msg(buf: &mut [u8], from: u64, payload: &[u8]) -> Option<usize> {
    if payload.len() > MAX_PEER_MSG_LEN {
        return None;
    }
    let plen = u16::try_from(payload.len()).ok()?;
    let need = 11usize.checked_add(payload.len())?;
    if buf.len() < need {
        return None;
    }
    buf[0] = TAG_IN_PEER_MSG;
    buf[1..9].copy_from_slice(&from.to_le_bytes());
    buf[9..11].copy_from_slice(&plen.to_le_bytes());
    buf[11..need].copy_from_slice(payload);
    Some(need)
}

pub fn encode_cmd_err_input(buf: &mut [u8], io_id: u64, code: u8) -> Option<usize> {
    if buf.len() < 10 || !matches!(code, CMD_ERR_CAP_DENIED | CMD_ERR_NOT_IMPLEMENTED) {
        return None;
    }
    buf[0] = TAG_IN_CMD_ERR;
    buf[1..9].copy_from_slice(&io_id.to_le_bytes());
    buf[9] = code;
    Some(10)
}

pub fn decode_input(buf: &[u8]) -> Option<ActorInput<'_>> {
    let &tag = buf.first()?;
    match tag {
        TAG_IN_HTTP_REQ => {
            if buf.len() < 15 {
                return None;
            }
            let req_id = u64::from_le_bytes(buf[1..9].try_into().ok()?);
            let mlen = u16::from_le_bytes([buf[9], buf[10]]) as usize;
            let plen = u16::from_le_bytes([buf[11], buf[12]]) as usize;
            let blen = u16::from_le_bytes([buf[13], buf[14]]) as usize;
            if blen > MAX_HTTP_REQ_BODY_LEN {
                return None;
            }
            let expected = 15usize
                .checked_add(mlen)?
                .checked_add(plen)?
                .checked_add(blen)?;
            if buf.len() != expected {
                return None;
            }
            let p_start = 15 + mlen;
            let b_start = p_start + plen;
            Some(ActorInput::HttpReq {
                req_id,
                method: &buf[15..p_start],
                path: &buf[p_start..b_start],
                body: &buf[b_start..expected],
            })
        }
        TAG_IN_BLK_READ_DONE => {
            if buf.len() != 10 + BLOCK_SIZE {
                return None;
            }
            let io_id = u64::from_le_bytes(buf[1..9].try_into().ok()?);
            let ok = match buf[9] {
                0 => false,
                1 => true,
                _ => return None,
            };
            let data: &[u8; BLOCK_SIZE] = buf[10..10 + BLOCK_SIZE].try_into().ok()?;
            Some(ActorInput::BlockReadDone { io_id, ok, data })
        }
        TAG_IN_BLK_WRITE_DONE | TAG_IN_BLK_FLUSH_DONE => {
            if buf.len() != 10 {
                return None;
            }
            let io_id = u64::from_le_bytes(buf[1..9].try_into().ok()?);
            let ok = match buf[9] {
                0 => false,
                1 => true,
                _ => return None,
            };
            if tag == TAG_IN_BLK_WRITE_DONE {
                Some(ActorInput::BlockWriteDone { io_id, ok })
            } else {
                Some(ActorInput::BlockFlushDone { io_id, ok })
            }
        }
        TAG_IN_TICK => {
            if buf.len() != 9 {
                return None;
            }
            let now_ms = u64::from_le_bytes(buf[1..9].try_into().ok()?);
            Some(ActorInput::Tick { now_ms })
        }
        TAG_IN_CLUSTER_CFG => {
            if buf.len() != 10 {
                return None;
            }
            let node_id = u64::from_le_bytes(buf[1..9].try_into().ok()?);
            let cluster_size = buf[9];
            if node_id == 0 || cluster_size == 0 {
                return None;
            }
            Some(ActorInput::ClusterCfg {
                node_id,
                cluster_size,
            })
        }
        TAG_IN_PEER_MSG => {
            if buf.len() < 11 {
                return None;
            }
            let from = u64::from_le_bytes(buf[1..9].try_into().ok()?);
            let plen = u16::from_le_bytes([buf[9], buf[10]]) as usize;
            let expected = 11usize.checked_add(plen)?;
            if plen > MAX_PEER_MSG_LEN || buf.len() != expected {
                return None;
            }
            Some(ActorInput::PeerMsg {
                from,
                payload: &buf[11..expected],
            })
        }
        TAG_IN_EGRESS_DONE => {
            if buf.len() < 13 {
                return None;
            }
            let io_id = u64::from_le_bytes(buf[1..9].try_into().ok()?);
            let status = u16::from_le_bytes([buf[9], buf[10]]);
            let blen = u16::from_le_bytes([buf[11], buf[12]]) as usize;
            let expected = 13usize.checked_add(blen)?;
            if blen > MAX_EGRESS_BODY_LEN || buf.len() != expected {
                return None;
            }
            Some(ActorInput::EgressDone {
                io_id,
                status,
                body: &buf[13..expected],
            })
        }
        TAG_IN_PG_QUERY => {
            if buf.len() < 13 {
                return None;
            }
            let req_id = u64::from_le_bytes(buf[1..9].try_into().ok()?);
            let blen = u16::from_le_bytes([buf[9], buf[10]]) as usize;
            let qlen = u16::from_le_bytes([buf[11], buf[12]]) as usize;
            if blen == 0 || blen > MAX_PG_BRANCH_LEN || qlen > MAX_PG_QUERY_LEN {
                return None;
            }
            let expected = 13usize.checked_add(blen)?.checked_add(qlen)?;
            if buf.len() != expected {
                return None;
            }
            let q_start = 13 + blen;
            Some(ActorInput::PgQuery {
                req_id,
                branch: &buf[13..q_start],
                sql: &buf[q_start..expected],
            })
        }
        TAG_IN_CMD_ERR => {
            if buf.len() != 10 {
                return None;
            }
            let io_id = u64::from_le_bytes(buf[1..9].try_into().ok()?);
            let code = buf[9];
            if !matches!(code, CMD_ERR_CAP_DENIED | CMD_ERR_NOT_IMPLEMENTED) {
                return None;
            }
            Some(ActorInput::CmdErr { io_id, code })
        }
        _ => None,
    }
}

pub fn encode_cmd_blk_read(buf: &mut [u8], io_id: u64, lba: u64) -> Option<usize> {
    if buf.len() < 17 {
        return None;
    }
    buf[0] = TAG_CMD_BLK_READ;
    buf[1..9].copy_from_slice(&io_id.to_le_bytes());
    buf[9..17].copy_from_slice(&lba.to_le_bytes());
    Some(17)
}

pub fn encode_cmd_blk_write(
    buf: &mut [u8],
    io_id: u64,
    lba: u64,
    data: &[u8; BLOCK_SIZE],
) -> Option<usize> {
    let need = 17usize.checked_add(BLOCK_SIZE)?;
    if buf.len() < need {
        return None;
    }
    buf[0] = TAG_CMD_BLK_WRITE;
    buf[1..9].copy_from_slice(&io_id.to_le_bytes());
    buf[9..17].copy_from_slice(&lba.to_le_bytes());
    buf[17..need].copy_from_slice(data);
    Some(need)
}

pub fn encode_cmd_blk_flush(buf: &mut [u8], io_id: u64) -> Option<usize> {
    if buf.len() < 9 {
        return None;
    }
    buf[0] = TAG_CMD_BLK_FLUSH;
    buf[1..9].copy_from_slice(&io_id.to_le_bytes());
    Some(9)
}

pub fn encode_cmd_reply_http(
    buf: &mut [u8],
    req_id: u64,
    status: u16,
    body: &[u8],
) -> Option<usize> {
    let blen = u16::try_from(body.len()).ok()?;
    let need = 13usize.checked_add(body.len())?;
    if buf.len() < need {
        return None;
    }
    buf[0] = TAG_CMD_REPLY_HTTP;
    buf[1..9].copy_from_slice(&req_id.to_le_bytes());
    buf[9..11].copy_from_slice(&status.to_le_bytes());
    buf[11..13].copy_from_slice(&blen.to_le_bytes());
    buf[13..need].copy_from_slice(body);
    Some(need)
}

pub fn encode_cmd_send_peer(buf: &mut [u8], to: u64, payload: &[u8]) -> Option<usize> {
    if payload.len() > MAX_PEER_MSG_LEN {
        return None;
    }
    let plen = u16::try_from(payload.len()).ok()?;
    let need = 11usize.checked_add(payload.len())?;
    if buf.len() < need {
        return None;
    }
    buf[0] = TAG_CMD_SEND_PEER;
    buf[1..9].copy_from_slice(&to.to_le_bytes());
    buf[9..11].copy_from_slice(&plen.to_le_bytes());
    buf[11..need].copy_from_slice(payload);
    Some(need)
}

pub fn encode_cmd_egress_http(
    buf: &mut [u8],
    io_id: u64,
    target_id: u16,
    method: &[u8],
    path: &[u8],
    body: &[u8],
) -> Option<usize> {
    if path.len() > MAX_EGRESS_PATH_LEN || body.len() > MAX_EGRESS_BODY_LEN {
        return None;
    }
    let mlen = u16::try_from(method.len()).ok()?;
    let plen = u16::try_from(path.len()).ok()?;
    let blen = u16::try_from(body.len()).ok()?;
    let need = 17usize
        .checked_add(method.len())?
        .checked_add(path.len())?
        .checked_add(body.len())?;
    if buf.len() < need {
        return None;
    }
    buf[0] = TAG_CMD_EGRESS_HTTP;
    buf[1..9].copy_from_slice(&io_id.to_le_bytes());
    buf[9..11].copy_from_slice(&target_id.to_le_bytes());
    buf[11..13].copy_from_slice(&mlen.to_le_bytes());
    buf[13..15].copy_from_slice(&plen.to_le_bytes());
    buf[15..17].copy_from_slice(&blen.to_le_bytes());
    let p_start = 17 + method.len();
    let b_start = p_start + path.len();
    buf[17..p_start].copy_from_slice(method);
    buf[p_start..b_start].copy_from_slice(path);
    buf[b_start..need].copy_from_slice(body);
    Some(need)
}

pub fn encode_cmd_user_cap(
    buf: &mut [u8],
    tag: u8,
    io_id: u64,
    op: u8,
    target: &[u8],
    payload: &[u8],
) -> Option<usize> {
    if !is_user_cap_cmd_tag(tag)
        || target.len() > MAX_USER_CMD_TARGET_LEN
        || payload.len() > MAX_USER_CMD_PAYLOAD_LEN
    {
        return None;
    }
    let tlen = u8::try_from(target.len()).ok()?;
    let plen = u16::try_from(payload.len()).ok()?;
    let need = 13usize
        .checked_add(target.len())?
        .checked_add(payload.len())?;
    if buf.len() < need {
        return None;
    }
    buf[0] = tag;
    buf[1..9].copy_from_slice(&io_id.to_le_bytes());
    buf[9] = op;
    buf[10] = tlen;
    let p_start = 11 + target.len();
    buf[11..p_start].copy_from_slice(target);
    buf[p_start..p_start + 2].copy_from_slice(&plen.to_le_bytes());
    buf[p_start + 2..need].copy_from_slice(payload);
    Some(need)
}

pub fn decode_cmd(buf: &[u8]) -> Option<ActorCmd<'_>> {
    let &tag = buf.first()?;
    match tag {
        TAG_CMD_BLK_READ => {
            if buf.len() != 17 {
                return None;
            }
            let io_id = u64::from_le_bytes(buf[1..9].try_into().ok()?);
            let lba = u64::from_le_bytes(buf[9..17].try_into().ok()?);
            Some(ActorCmd::BlockRead { io_id, lba })
        }
        TAG_CMD_BLK_WRITE => {
            if buf.len() != 17 + BLOCK_SIZE {
                return None;
            }
            let io_id = u64::from_le_bytes(buf[1..9].try_into().ok()?);
            let lba = u64::from_le_bytes(buf[9..17].try_into().ok()?);
            let data: &[u8; BLOCK_SIZE] = buf[17..17 + BLOCK_SIZE].try_into().ok()?;
            Some(ActorCmd::BlockWrite { io_id, lba, data })
        }
        TAG_CMD_BLK_FLUSH => {
            if buf.len() != 9 {
                return None;
            }
            let io_id = u64::from_le_bytes(buf[1..9].try_into().ok()?);
            Some(ActorCmd::BlockFlush { io_id })
        }
        TAG_CMD_REPLY_HTTP => {
            if buf.len() < 13 {
                return None;
            }
            let req_id = u64::from_le_bytes(buf[1..9].try_into().ok()?);
            let status = u16::from_le_bytes([buf[9], buf[10]]);
            let blen = u16::from_le_bytes([buf[11], buf[12]]) as usize;
            let expected = 13usize.checked_add(blen)?;
            if buf.len() != expected {
                return None;
            }
            Some(ActorCmd::ReplyHttp {
                req_id,
                status,
                body: &buf[13..expected],
            })
        }
        TAG_CMD_SEND_PEER => {
            if buf.len() < 11 {
                return None;
            }
            let to = u64::from_le_bytes(buf[1..9].try_into().ok()?);
            let plen = u16::from_le_bytes([buf[9], buf[10]]) as usize;
            let expected = 11usize.checked_add(plen)?;
            if plen > MAX_PEER_MSG_LEN || buf.len() != expected {
                return None;
            }
            Some(ActorCmd::SendPeer {
                to,
                payload: &buf[11..expected],
            })
        }
        TAG_CMD_EGRESS_HTTP => {
            if buf.len() < 17 {
                return None;
            }
            let io_id = u64::from_le_bytes(buf[1..9].try_into().ok()?);
            let target_id = u16::from_le_bytes([buf[9], buf[10]]);
            let mlen = u16::from_le_bytes([buf[11], buf[12]]) as usize;
            let plen = u16::from_le_bytes([buf[13], buf[14]]) as usize;
            let blen = u16::from_le_bytes([buf[15], buf[16]]) as usize;
            if plen > MAX_EGRESS_PATH_LEN || blen > MAX_EGRESS_BODY_LEN {
                return None;
            }
            let expected = 17usize
                .checked_add(mlen)?
                .checked_add(plen)?
                .checked_add(blen)?;
            if buf.len() != expected {
                return None;
            }
            let p_start = 17 + mlen;
            let b_start = p_start + plen;
            Some(ActorCmd::EgressHttp {
                io_id,
                target_id,
                method: &buf[17..p_start],
                path: &buf[p_start..b_start],
                body: &buf[b_start..expected],
            })
        }
        t if is_user_cap_cmd_tag(t) => {
            if buf.len() < 13 {
                return None;
            }
            let io_id = u64::from_le_bytes(buf[1..9].try_into().ok()?);
            let op = buf[9];
            let tlen = buf[10] as usize;
            if tlen > MAX_USER_CMD_TARGET_LEN {
                return None;
            }
            let p_len_off = 11usize.checked_add(tlen)?;
            let p_start = p_len_off.checked_add(2)?;
            if p_start > buf.len() {
                return None;
            }
            let plen = u16::from_le_bytes([buf[p_len_off], buf[p_len_off + 1]]) as usize;
            if plen > MAX_USER_CMD_PAYLOAD_LEN {
                return None;
            }
            let expected = p_start.checked_add(plen)?;
            if buf.len() != expected {
                return None;
            }
            Some(ActorCmd::UserCap {
                tag: t,
                io_id,
                op,
                target: &buf[11..p_len_off],
                payload: &buf[p_start..expected],
            })
        }
        _ => None,
    }
}

/// Framed batch encoder for `alakir_step` output: `[count: u16 | (cmd_len: u16 | cmd_bytes)*]`.
pub struct CmdBatchWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
    count: u16,
    overflowed: bool,
}

impl<'a> CmdBatchWriter<'a> {
    pub fn new(buf: &'a mut [u8]) -> Self {
        let overflowed = buf.len() < 2;
        if !overflowed {
            buf[0] = 0;
            buf[1] = 0;
        }
        Self {
            buf,
            pos: 2,
            count: 0,
            overflowed,
        }
    }

    /// Transactionally append one command; returns `false` without corrupting prior commands
    /// if the command does not fit in the remaining buffer.
    pub fn push_with(&mut self, f: impl FnOnce(&mut [u8]) -> Option<usize>) -> bool {
        if self.overflowed {
            return false;
        }
        let Some(start) = self.pos.checked_add(2) else {
            return false;
        };
        if start > self.buf.len() {
            return false;
        }
        let Some(written) = f(&mut self.buf[start..]) else {
            return false;
        };
        if written > self.buf.len() - start {
            return false;
        }
        let Ok(len_u16) = u16::try_from(written) else {
            return false;
        };
        let Some(next_count) = self.count.checked_add(1) else {
            return false;
        };
        self.buf[self.pos..start].copy_from_slice(&len_u16.to_le_bytes());
        self.pos = start + written;
        self.count = next_count;
        true
    }

    #[must_use]
    pub fn push_blk_read(&mut self, io_id: u64, lba: u64) -> bool {
        self.push_with(|b| encode_cmd_blk_read(b, io_id, lba))
    }

    #[must_use]
    pub fn push_blk_write(&mut self, io_id: u64, lba: u64, data: &[u8; BLOCK_SIZE]) -> bool {
        self.push_with(|b| encode_cmd_blk_write(b, io_id, lba, data))
    }

    #[must_use]
    pub fn push_blk_flush(&mut self, io_id: u64) -> bool {
        self.push_with(|b| encode_cmd_blk_flush(b, io_id))
    }

    #[must_use]
    pub fn push_reply_http(&mut self, req_id: u64, status: u16, body: &[u8]) -> bool {
        self.push_with(|b| encode_cmd_reply_http(b, req_id, status, body))
    }

    #[must_use]
    pub fn push_send_peer(&mut self, to: u64, payload: &[u8]) -> bool {
        self.push_with(|b| encode_cmd_send_peer(b, to, payload))
    }

    #[must_use]
    pub fn push_egress_http(
        &mut self,
        io_id: u64,
        target_id: u16,
        method: &[u8],
        path: &[u8],
        body: &[u8],
    ) -> bool {
        self.push_with(|b| encode_cmd_egress_http(b, io_id, target_id, method, path, body))
    }

    #[must_use]
    pub fn push_user_cap(
        &mut self,
        tag: u8,
        io_id: u64,
        op: u8,
        target: &[u8],
        payload: &[u8],
    ) -> bool {
        self.push_with(|b| encode_cmd_user_cap(b, tag, io_id, op, target, payload))
    }

    pub fn remaining_bytes(&self) -> usize {
        if self.overflowed {
            0
        } else {
            self.buf.len().saturating_sub(self.pos)
        }
    }

    pub fn finish(self) -> Option<usize> {
        if self.overflowed {
            return None;
        }
        self.buf[0..2].copy_from_slice(&self.count.to_le_bytes());
        Some(self.pos)
    }
}

/// Validate an entire command batch buffer (exact framing, exact total length, every entry decodes)
/// before iterating commands.
pub fn validate_cmd_batch(buf: &[u8]) -> Option<u16> {
    if buf.len() < 2 {
        return None;
    }
    let count = u16::from_le_bytes([buf[0], buf[1]]);
    let mut pos = 2usize;
    for _ in 0..count {
        let len_end = pos.checked_add(2)?;
        if len_end > buf.len() {
            return None;
        }
        let clen = u16::from_le_bytes([buf[pos], buf[pos + 1]]) as usize;
        let cmd_end = len_end.checked_add(clen)?;
        if cmd_end > buf.len() {
            return None;
        }
        decode_cmd(&buf[len_end..cmd_end])?;
        pos = cmd_end;
    }
    if pos != buf.len() {
        return None;
    }
    Some(count)
}

/// Zero-allocation iterator over a pre-validated command batch.
pub struct CmdBatchIter<'a> {
    buf: &'a [u8],
    pos: usize,
    remaining: u16,
}

impl<'a> CmdBatchIter<'a> {
    pub fn new(buf: &'a [u8]) -> Option<Self> {
        let count = validate_cmd_batch(buf)?;
        Some(Self {
            buf,
            pos: 2,
            remaining: count,
        })
    }
}

impl<'a> Iterator for CmdBatchIter<'a> {
    type Item = ActorCmd<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let clen = u16::from_le_bytes([self.buf[self.pos], self.buf[self.pos + 1]]) as usize;
        let start = self.pos + 2;
        let end = start + clen;
        self.pos = end;
        self.remaining -= 1;
        decode_cmd(&self.buf[start..end])
    }
}

/// Shared strict RFC 9112 HTTP/1.x request-head parser used by BOTH `netd` (`:8080`) and
/// `tlsd` (`:8443` Admin mTLS) so control-plane endpoints enforce identical anti-smuggling rules.
pub fn find_http_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

fn is_http_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn is_valid_http_path_byte(b: u8) -> bool {
    (0x21..=0x7E).contains(&b)
}

fn trim_http_ows(mut s: &[u8]) -> &[u8] {
    while let Some(&b) = s.first() {
        if b == b' ' || b == b'\t' {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&b) = s.last() {
        if b == b' ' || b == b'\t' {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

pub fn parse_http_content_length(val: &[u8]) -> Option<usize> {
    if val.is_empty() || !val.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut acc = 0usize;
    for &b in val {
        acc = acc.checked_mul(10)?.checked_add((b - b'0') as usize)?;
    }
    Some(acc)
}

/// Strictly validate RFC 9112 §5.1 headers and parse request line (`\r\n` delimiters, exact
/// `HTTP/1.0` or `HTTP/1.1`, mandatory single `Host` on HTTP/1.1, no `Transfer-Encoding`, no
/// duplicate `Content-Length`, body allowed only on `POST`/`PUT` up to `MAX_HTTP_REQ_BODY_LEN`).
pub fn parse_http_request_head(head: &[u8]) -> Result<(&[u8], &[u8], usize), u16> {
    parse_http_request_head_with_max_body(head, MAX_HTTP_REQ_BODY_LEN)
}

/// Same strict RFC 9112 §5.1 request head parser as [`parse_http_request_head`], with a caller-specified
/// maximum `Content-Length` (e.g. `MAX_DEPLOY_BUNDLE_BYTES` for mTLS `:8443 POST /admin/deploy/<app>`).
pub fn parse_http_request_head_with_max_body(
    head: &[u8],
    max_body: usize,
) -> Result<(&[u8], &[u8], usize), u16> {
    let crlf = head.windows(2).position(|w| w == b"\r\n").ok_or(400u16)?;
    let first_line = &head[..crlf];
    let headers_raw = &head[crlf + 2..];

    let mut parts = first_line.split(|&b| b == b' ');
    let method = parts.next().ok_or(400u16)?;
    let path = parts.next().ok_or(400u16)?;
    let version = parts.next().ok_or(400u16)?;
    if parts.next().is_some()
        || method.is_empty()
        || path.is_empty()
        || !method.iter().all(|&b| is_http_token_byte(b))
        || path[0] != b'/'
        || !path.iter().all(|&b| is_valid_http_path_byte(b))
        || (version != b"HTTP/1.1" && version != b"HTTP/1.0")
    {
        return Err(400);
    }

    let is_http11 = version == b"HTTP/1.1";
    let allow_body = method == b"POST" || method == b"PUT";
    let mut content_len: Option<usize> = None;
    let mut seen_host = false;
    let mut rest = headers_raw;
    while let Some(pos) = rest.windows(2).position(|w| w == b"\r\n") {
        let line = &rest[..pos];
        rest = &rest[pos + 2..];
        if line.is_empty() {
            if is_http11 && !seen_host {
                return Err(400);
            }
            return Ok((method, path, content_len.unwrap_or(0)));
        }
        if line.iter().any(|&b| b == b'\r' || b == b'\n') {
            return Err(400);
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            return Err(400);
        };
        let name = &line[..colon];
        if name.is_empty() || !name.iter().all(|&b| is_http_token_byte(b)) {
            return Err(400);
        }
        let val = trim_http_ows(&line[colon + 1..]);
        if name.eq_ignore_ascii_case(b"host") {
            if seen_host || val.is_empty() {
                return Err(400);
            }
            seen_host = true;
        }
        if name.eq_ignore_ascii_case(b"transfer-encoding") {
            return Err(400);
        }
        if name.eq_ignore_ascii_case(b"content-length") {
            if content_len.is_some() {
                return Err(400);
            }
            let n = parse_http_content_length(val).ok_or(400u16)?;
            if n > 0 && !allow_body {
                return Err(400);
            }
            if n > max_body {
                return Err(413);
            }
            content_len = Some(n);
        }
    }
    Err(400)
}

/// Fixed-capacity stack-allocated `fmt::Write` buffer shared by EL0 services and Wasm actors.
pub struct FmtBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> Default for FmtBuf<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> FmtBuf<N> {
    pub const fn new() -> Self {
        Self {
            buf: [0; N],
            len: 0,
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    /// Append `bytes`, returning `false` without mutating if capacity would be exceeded.
    pub fn push_bytes(&mut self, bytes: &[u8]) -> bool {
        let Some(end) = self.len.checked_add(bytes.len()) else {
            return false;
        };
        if end > N {
            return false;
        }
        self.buf[self.len..end].copy_from_slice(bytes);
        self.len = end;
        true
    }
}

impl<const N: usize> fmt::Write for FmtBuf<N> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        if self.push_bytes(s.as_bytes()) {
            Ok(())
        } else {
            Err(fmt::Error)
        }
    }
}

/// Result of strictly parsing an outbound HTTP/1.x response (e.g. S3 egress in `tlsd`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HttpRespParse<'a> {
    Incomplete,
    Complete { status: u16, body: &'a [u8] },
    Invalid,
}

/// Strictly parse an HTTP/1.x response from outbound S3 egress:
/// - Skips `1xx` interim responses (e.g. `100 Continue`, bounded to 4 blocks).
/// - Requires HTTP/1.0 or HTTP/1.1 and a 3-digit final status in `200..=599`.
/// - Rejects `Transfer-Encoding` (chunked framing is unsupported -> fail closed).
/// - Rejects duplicate/invalid `Content-Length` or `Content-Length > MAX_EGRESS_BODY_LEN`.
/// - Rejects EOF-truncated bodies (`body.len() < Content-Length`) instead of returning 200.
pub fn parse_http_response(mut buf: &[u8], eof: bool) -> HttpRespParse<'_> {
    for _ in 0..4 {
        let Some(hdr_end) = find_http_header_end(buf) else {
            return if eof && !buf.is_empty() {
                HttpRespParse::Invalid
            } else {
                HttpRespParse::Incomplete
            };
        };
        let head = &buf[..hdr_end];
        let Some(crlf) = head.windows(2).position(|w| w == b"\r\n") else {
            return HttpRespParse::Invalid;
        };
        let status_line = &head[..crlf];
        if status_line.contains(&b'\r') || status_line.contains(&b'\n') {
            return HttpRespParse::Invalid;
        }
        let mut parts = status_line.split(|&b| b == b' ');
        let Some(ver) = parts.next() else {
            return HttpRespParse::Invalid;
        };
        if ver != b"HTTP/1.1" && ver != b"HTTP/1.0" {
            return HttpRespParse::Invalid;
        }
        let Some(code_bytes) = parts.next() else {
            return HttpRespParse::Invalid;
        };
        if code_bytes.len() != 3 || !code_bytes.iter().all(u8::is_ascii_digit) {
            return HttpRespParse::Invalid;
        }
        let Ok(code_str) = core::str::from_utf8(code_bytes) else {
            return HttpRespParse::Invalid;
        };
        let Ok(status) = code_str.parse::<u16>() else {
            return HttpRespParse::Invalid;
        };

        // Skip 1xx interim informational responses (RFC 9110 §15.2, e.g. `100 Continue`).
        if (100..200).contains(&status) {
            buf = &buf[hdr_end..];
            continue;
        }
        if !(200..=599).contains(&status) {
            return HttpRespParse::Invalid;
        }

        let mut content_len: Option<usize> = None;
        let mut rest = &head[crlf + 2..];
        while let Some(pos) = rest.windows(2).position(|w| w == b"\r\n") {
            let line = &rest[..pos];
            rest = &rest[pos + 2..];
            if line.is_empty() {
                break;
            }
            if line[0] == b' ' || line[0] == b'\t' || line.contains(&b'\r') || line.contains(&b'\n') {
                return HttpRespParse::Invalid;
            }
            let Some(colon) = line.iter().position(|&b| b == b':') else {
                return HttpRespParse::Invalid;
            };
            let name = &line[..colon];
            if name.is_empty() || !name.iter().all(|&b| is_http_token_byte(b)) {
                return HttpRespParse::Invalid;
            }
            let val = trim_http_ows(&line[colon + 1..]);
            if name.eq_ignore_ascii_case(b"transfer-encoding") {
                return HttpRespParse::Invalid;
            }
            if name.eq_ignore_ascii_case(b"content-length") {
                if content_len.is_some() {
                    return HttpRespParse::Invalid;
                }
                let Some(n) = parse_http_content_length(val) else {
                    return HttpRespParse::Invalid;
                };
                if n > MAX_EGRESS_BODY_LEN {
                    return HttpRespParse::Invalid;
                }
                content_len = Some(n);
            }
        }

        let body_slice = &buf[hdr_end..];
        if status == 204 || status == 304 {
            return HttpRespParse::Complete { status, body: &[] };
        }
        if let Some(cl) = content_len {
            if body_slice.len() < cl {
                return if eof {
                    HttpRespParse::Invalid
                } else {
                    HttpRespParse::Incomplete
                };
            }
            return HttpRespParse::Complete {
                status,
                body: &body_slice[..cl],
            };
        }
        if eof {
            if body_slice.len() > MAX_EGRESS_BODY_LEN {
                return HttpRespParse::Invalid;
            }
            return HttpRespParse::Complete {
                status,
                body: body_slice,
            };
        }
        return HttpRespParse::Incomplete;
    }
    HttpRespParse::Invalid
}

#[cfg(test)]
mod tests {
    use core::fmt::Write;

    use super::*;

    #[test]
    fn http_wire_and_input_roundtrip_and_strict_length() {
        let mut buf = [0u8; 128];
        let w = encode_http_wire(&mut buf, b"POST", b"/raft/kv/k", b"hello-body").unwrap();
        assert_eq!(
            decode_http_wire(&buf[..w]),
            Some((&b"POST"[..], &b"/raft/kv/k"[..], &b"hello-body"[..]))
        );
        assert_eq!(decode_http_wire(&buf[..w + 1]), None);

        let n = encode_http_input(&mut buf, 42, b"POST", b"/hello", b"payload").unwrap();
        assert_eq!(
            decode_input(&buf[..n]),
            Some(ActorInput::HttpReq {
                req_id: 42,
                method: b"POST",
                path: b"/hello",
                body: b"payload",
            })
        );
        assert_eq!(decode_input(&buf[..n + 1]), None);
        assert_eq!(decode_input(&buf[..n - 1]), None);

        let ew = encode_egress_wire(&mut buf, EGRESS_TARGET_S3, b"PUT", b"/b/k", b"obj").unwrap();
        assert_eq!(
            decode_egress_wire(&buf[..ew]),
            Some(DecodedEgress {
                target_id: EGRESS_TARGET_S3,
                method: b"PUT",
                path: b"/b/k",
                body: b"obj",
            })
        );
        assert_eq!(decode_egress_wire(&buf[..ew + 1]), None);

        let ed = encode_egress_done(&mut buf, 99, 200, b"ok").unwrap();
        assert_eq!(
            decode_input(&buf[..ed]),
            Some(ActorInput::EgressDone {
                io_id: 99,
                status: 200,
                body: b"ok",
            })
        );
        assert_eq!(decode_input(&buf[..ed + 1]), None);
    }

    #[test]
    fn blk_input_roundtrip_and_invalid_bool_rejected() {
        let mut buf = [0u8; 16 + BLOCK_SIZE];
        let block = [0xA5u8; BLOCK_SIZE];
        let n = encode_blk_read_done(&mut buf, 7, true, &block).unwrap();
        assert_eq!(
            decode_input(&buf[..n]),
            Some(ActorInput::BlockReadDone {
                io_id: 7,
                ok: true,
                data: &block
            })
        );
        assert_eq!(decode_input(&buf[..n + 1]), None);
        buf[9] = 2;
        assert_eq!(decode_input(&buf[..n]), None);

        let w = encode_blk_status_done(&mut buf, TAG_IN_BLK_WRITE_DONE, 8, false).unwrap();
        assert_eq!(
            decode_input(&buf[..w]),
            Some(ActorInput::BlockWriteDone { io_id: 8, ok: false })
        );
        assert_eq!(decode_input(&buf[..w + 1]), None);

        let f = encode_blk_status_done(&mut buf, TAG_IN_BLK_FLUSH_DONE, 9, true).unwrap();
        assert_eq!(
            decode_input(&buf[..f]),
            Some(ActorInput::BlockFlushDone { io_id: 9, ok: true })
        );

        let t = encode_tick_input(&mut buf, 12345).unwrap();
        assert_eq!(decode_input(&buf[..t]), Some(ActorInput::Tick { now_ms: 12345 }));
        assert_eq!(decode_input(&buf[..t + 1]), None);
        assert_eq!(decode_input(&buf[..t - 1]), None);

        let c = encode_cluster_cfg(&mut buf, 2, 3).unwrap();
        assert_eq!(
            decode_input(&buf[..c]),
            Some(ActorInput::ClusterCfg {
                node_id: 2,
                cluster_size: 3
            })
        );
        assert_eq!(decode_input(&buf[..c + 1]), None);

        let p = encode_peer_msg(&mut buf, 3, b"raft-rpc").unwrap();
        assert_eq!(
            decode_input(&buf[..p]),
            Some(ActorInput::PeerMsg {
                from: 3,
                payload: b"raft-rpc"
            })
        );
        assert_eq!(decode_input(&buf[..p + 1]), None);
    }

    #[test]
    fn cmd_batch_roundtrip_and_trailing_bytes_rejected() {
        let mut buf = [0u8; 256 + BLOCK_SIZE];
        let data = [0x5Au8; BLOCK_SIZE];
        let mut w = CmdBatchWriter::new(&mut buf);
        assert!(w.push_blk_read(1, 3));
        assert!(w.push_blk_write(2, 2, &data));
        assert!(w.push_blk_flush(3));
        assert!(w.push_reply_http(99, 200, b"ok\n"));
        let n = w.finish().unwrap();

        assert!(CmdBatchIter::new(&buf[..n + 1]).is_none());
        assert!(CmdBatchIter::new(&buf[..n - 1]).is_none());

        let mut iter = CmdBatchIter::new(&buf[..n]).unwrap();
        assert_eq!(iter.next(), Some(ActorCmd::BlockRead { io_id: 1, lba: 3 }));
        assert_eq!(
            iter.next(),
            Some(ActorCmd::BlockWrite {
                io_id: 2,
                lba: 2,
                data: &data
            })
        );
        assert_eq!(iter.next(), Some(ActorCmd::BlockFlush { io_id: 3 }));
        assert_eq!(
            iter.next(),
            Some(ActorCmd::ReplyHttp {
                req_id: 99,
                status: 200,
                body: b"ok\n"
            })
        );
        assert_eq!(iter.next(), None);
    }

    #[test]
    fn fmt_buf_bounds() {
        let mut f = FmtBuf::<8>::new();
        assert!(write!(f, "hi {}", 42).is_ok());
        assert_eq!(f.as_bytes(), b"hi 42");
        assert!(!f.push_bytes(b"1234"));
        assert_eq!(f.as_bytes(), b"hi 42");
    }

    #[test]
    fn superblock_ab_crc32c_and_torn_write_recovery() {
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
        let mut a = [0u8; BLOCK_SIZE];
        let mut b = [0u8; BLOCK_SIZE];
        assert_eq!(ReleaseSuperblock::decode(&a), None);

        let sb1 = ReleaseSuperblock {
            seq: 1,
            release_id: 2,
            hot_swaps: 1,
        };
        sb1.encode(&mut a);
        assert_eq!(ReleaseSuperblock::decode(&a), Some(sb1));

        let sb2 = ReleaseSuperblock {
            seq: 2,
            release_id: 2,
            hot_swaps: 2,
        };
        sb2.encode(&mut b);
        assert_eq!(
            ReleaseSuperblock::pick_latest(
                ReleaseSuperblock::decode(&a),
                ReleaseSuperblock::decode(&b),
            ),
            Some(sb2)
        );

        // Simulate torn write corrupting slot B -> must fall back cleanly to committed slot A!
        b[12] ^= 0xFF;
        assert_eq!(ReleaseSuperblock::decode(&b), None);
        assert_eq!(
            ReleaseSuperblock::pick_latest(
                ReleaseSuperblock::decode(&a),
                ReleaseSuperblock::decode(&b),
            ),
            Some(sb1)
        );
        assert_eq!(ReleaseSuperblock::target_lba_for_seq(1), SUPERBLOCK_LBA_A);
        assert_eq!(ReleaseSuperblock::target_lba_for_seq(2), SUPERBLOCK_LBA_B);
    }

    #[test]
    fn http_response_parser_strict_s3_edge_cases() {
        let r100 = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        assert_eq!(
            parse_http_response(r100, false),
            HttpRespParse::Complete {
                status: 200,
                body: b"ok"
            }
        );
        let trunc = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort";
        assert_eq!(parse_http_response(trunc, false), HttpRespParse::Incomplete);
        assert_eq!(parse_http_response(trunc, true), HttpRespParse::Invalid);
        let big = b"HTTP/1.1 200 OK\r\nContent-Length: 513\r\n\r\n";
        assert_eq!(parse_http_response(big, false), HttpRespParse::Invalid);
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n";
        assert_eq!(parse_http_response(chunked, true), HttpRespParse::Invalid);
        let bad_st = b"HTTP/1.1 600 Weird\r\nContent-Length: 0\r\n\r\n";
        assert_eq!(parse_http_response(bad_st, true), HttpRespParse::Invalid);
        let dup_cl = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nok";
        assert_eq!(parse_http_response(dup_cl, true), HttpRespParse::Invalid);
    }

    #[test]
    fn cmd_batch_writer_is_transactional_on_overflow() {
        let mut buf = [0u8; 64];
        let mut w = CmdBatchWriter::new(&mut buf);
        assert!(w.push_reply_http(1, 200, b"first"));
        // Oversize write fails cleanly WITHOUT poisoning earlier commands.
        let big = [0xABu8; BLOCK_SIZE];
        assert!(!w.push_blk_write(2, 0, &big));
        assert!(w.push_reply_http(3, 200, b"second"));
        let n = w.finish().expect("batch must remain valid after failed push");
        let mut it = CmdBatchIter::new(&buf[..n]).unwrap();
        assert_eq!(
            it.next(),
            Some(ActorCmd::ReplyHttp {
                req_id: 1,
                status: 200,
                body: b"first"
            })
        );
        assert_eq!(
            it.next(),
            Some(ActorCmd::ReplyHttp {
                req_id: 3,
                status: 200,
                body: b"second"
            })
        );
        assert_eq!(it.next(), None);
    }

    #[test]
    fn seeded_fuzz_abi_decoders_and_sector_torn_superblocks() {
        let mut rng = 0x5EED_AB10_1234_5678u64;
        let next_u64 = |s: &mut u64| {
            *s = s.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = *s;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        };

        // 1. Fuzz all wire decoders & HTTP response parser across 10,000 arbitrary/mutated inputs.
        let mut scratch = [0u8; 600];
        for i in 0..10_000u64 {
            let len = (next_u64(&mut rng) as usize) % scratch.len();
            for b in &mut scratch[..len] {
                *b = (next_u64(&mut rng) & 0xFF) as u8;
            }
            let slice = &scratch[..len];
            let _ = decode_http_wire(slice);
            let _ = decode_egress_wire(slice);
            let _ = decode_input(slice);
            let _ = decode_cmd(slice);
            let _ = validate_cmd_batch(slice);
            let _ = parse_http_response(slice, (i & 1) == 1);
        }

        // 2. Mutate valid HTTP responses (truncation, single-byte flip, header injection).
        let templates: &[&[u8]] = &[
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 3\r\n\r\nerr",
        ];
        for _ in 0..2_000 {
            let tpl = templates[(next_u64(&mut rng) as usize) % templates.len()];
            let mut mutated = [0u8; 128];
            mutated[..tpl.len()].copy_from_slice(tpl);
            let mut len = tpl.len();
            match next_u64(&mut rng) % 3 {
                0 => {
                    let pos = (next_u64(&mut rng) as usize) % len;
                    mutated[pos] ^= (1 + (next_u64(&mut rng) % 255)) as u8;
                }
                1 => {
                    len = (next_u64(&mut rng) as usize) % (len + 1);
                }
                _ => {
                    let pos = (next_u64(&mut rng) as usize) % len;
                    mutated[pos] = b'\n';
                }
            }
            if let HttpRespParse::Complete { status, body } =
                parse_http_response(&mutated[..len], true)
            {
                assert!((200..=599).contains(&status));
                assert!(body.len() <= MAX_EGRESS_BODY_LEN);
            }
        }

        // 3. 512 B sector-granular torn writes across A/B ReleaseSuperblock.
        let mut slot_a = [0u8; BLOCK_SIZE];
        let mut slot_b = [0u8; BLOCK_SIZE];
        let mut committed = ReleaseSuperblock {
            seq: 1,
            release_id: 1,
            hot_swaps: 0,
        };
        committed.encode(&mut slot_a);
        for seq in 2..=200u64 {
            let next_sb = ReleaseSuperblock {
                seq,
                release_id: if seq & 1 == 0 { 2 } else { 1 },
                hot_swaps: (seq - 1) as u32,
            };
            let mut full_new = [0u8; BLOCK_SIZE];
            next_sb.encode(&mut full_new);
            let target = if ReleaseSuperblock::target_lba_for_seq(seq) == SUPERBLOCK_LBA_A {
                &mut slot_a
            } else {
                &mut slot_b
            };
            let prev_target = *target;
            // Tear random subset of 8x512B sectors into `target` and verify pick_latest NEVER
            // returns garbage or regresses before `committed`.
            let sector_mask = (next_u64(&mut rng) & 0xFF) as u8;
            for sec in 0..8usize {
                if (sector_mask & (1 << sec)) != 0 {
                    target[sec * 512..(sec + 1) * 512]
                        .copy_from_slice(&full_new[sec * 512..(sec + 1) * 512]);
                }
            }
            let picked = ReleaseSuperblock::pick_latest(
                ReleaseSuperblock::decode(&slot_a),
                ReleaseSuperblock::decode(&slot_b),
            )
            .expect("A/B superblock must always have >=1 intact slot");
            assert!(
                picked == committed || picked == next_sb,
                "unexpected torn superblock: {picked:?}"
            );
            // Finish write cleanly before next round.
            let target = if ReleaseSuperblock::target_lba_for_seq(seq) == SUPERBLOCK_LBA_A {
                &mut slot_a
            } else {
                &mut slot_b
            };
            let _ = prev_target;
            *target = full_new;
            committed = next_sb;
        }
    }

    #[test]
    fn deploy_bundle_parser_and_app_name_validation() {
        assert!(is_valid_app_name(b"demo"));
        assert!(is_valid_app_name(b"user_app-01"));
        assert!(!is_valid_app_name(b""));
        assert!(!is_valid_app_name(b"Demo"));
        assert!(!is_valid_app_name(b"a/b"));
        assert!(!is_valid_app_name(b"../etc"));
        assert!(!is_valid_app_name(&[b'a'; MAX_DEPLOY_APP_NAME_LEN + 1]));

        let payload = b"cwasm-bytes";
        let mut raw = [0u8; DEPLOY_HEADER_LEN + 11];
        raw[0..8].copy_from_slice(DEPLOY_BUNDLE_MAGIC);
        raw[8..12].copy_from_slice(&7u32.to_le_bytes());
        raw[12..16].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        raw[16..80].copy_from_slice(&[0x5Au8; 64]);
        raw[80..].copy_from_slice(payload);

        let parsed = parse_deploy_bundle(&raw).expect("valid bundle");
        assert_eq!(parsed.version, 7);
        assert_eq!(parsed.sig, &[0x5Au8; 64]);
        assert_eq!(parsed.cwasm, payload);

        // Trailing/truncated/bad-magic/zero-version bundles must all be rejected.
        assert_eq!(parse_deploy_bundle(&raw[..raw.len() - 1]), None);
        let mut bad_magic = raw;
        bad_magic[0] = b'X';
        assert_eq!(parse_deploy_bundle(&bad_magic), None);
        let mut zero_ver = raw;
        zero_ver[8..12].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(parse_deploy_bundle(&zero_ver), None);

        // Custom body cap works for deploy uploads while default parser rejects >512 B.
        let req = b"POST /admin/deploy/demo HTTP/1.1\r\nHost: node1\r\nContent-Length: 4096\r\n\r\n";
        assert_eq!(parse_http_request_head(req), Err(413));
        assert_eq!(
            parse_http_request_head_with_max_body(req, MAX_DEPLOY_BUNDLE_BYTES),
            Ok((&b"POST"[..], &b"/admin/deploy/demo"[..], 4096))
        );
    }

    #[test]
    fn pg_wire_and_input_roundtrip() {
        let mut wire = [0u8; 64];
        let wlen = encode_pg_wire(&mut wire, b"main", b"SELECT 1").unwrap();
        assert_eq!(
            decode_pg_wire(&wire[..wlen]),
            Some((b"main".as_slice(), b"SELECT 1".as_slice()))
        );
        assert_eq!(decode_pg_wire(&wire[..wlen + 1]), None);
        assert_eq!(encode_pg_wire(&mut wire, b"", b"SELECT 1"), None);

        let mut inp = [0u8; 64];
        let ilen = encode_pg_input(&mut inp, 42, b"dev", b"SELECT * FROM t").unwrap();
        assert_eq!(
            decode_input(&inp[..ilen]),
            Some(ActorInput::PgQuery {
                req_id: 42,
                branch: b"dev",
                sql: b"SELECT * FROM t",
            })
        );
    }

    #[test]
    fn user_cap_cmd_and_cmd_err_roundtrip() {
        let mut inp = [0u8; 32];
        let ilen = encode_cmd_err_input(&mut inp, 77, CMD_ERR_CAP_DENIED).unwrap();
        assert_eq!(
            decode_input(&inp[..ilen]),
            Some(ActorInput::CmdErr {
                io_id: 77,
                code: CMD_ERR_CAP_DENIED,
            })
        );
        assert_eq!(encode_cmd_err_input(&mut inp, 77, 0), None);
        assert_eq!(encode_cmd_err_input(&mut inp, 77, 3), None);

        let mut out = [0u8; 256];
        let mut w = CmdBatchWriter::new(&mut out);
        assert!(w.push_user_cap(TAG_CMD_QUERY_DB, 9, CAP_DB_RO, b"main", b"SELECT 1"));
        assert!(w.push_user_cap(TAG_CMD_USER_EGRESS, 10, 1, b"api.stripe.com", b"GET /v1"));
        let blen = w.finish().unwrap();
        let cmds: alloc::vec::Vec<_> = CmdBatchIter::new(&out[..blen]).unwrap().collect();
        assert_eq!(
            cmds,
            alloc::vec![
                ActorCmd::UserCap {
                    tag: TAG_CMD_QUERY_DB,
                    io_id: 9,
                    op: CAP_DB_RO,
                    target: b"main",
                    payload: b"SELECT 1",
                },
                ActorCmd::UserCap {
                    tag: TAG_CMD_USER_EGRESS,
                    io_id: 10,
                    op: 1,
                    target: b"api.stripe.com",
                    payload: b"GET /v1",
                },
            ]
        );
    }

    #[test]
    fn tightened_grammars_and_matchers() {
        // App names forbid leading `_` and `-`!
        assert!(is_valid_app_name(b"demo"));
        assert!(is_valid_app_name(b"0app_1-2"));
        assert!(!is_valid_app_name(b"_sys"));
        assert!(!is_valid_app_name(b"-bad"));
        assert!(!is_valid_app_name(b""));

        // Export names forbid `-` and leading `_`.
        assert!(is_valid_export_name(b"edge_v1"));
        assert!(!is_valid_export_name(b"edge-v1"));
        assert!(!is_valid_export_name(b"_edge"));

        // Secrets forbid lowercase, leading `_`, and reserved `ALAKIR_`.
        assert!(is_valid_secret_name(b"STRIPE_KEY"));
        assert!(!is_valid_secret_name(b"stripe_key"));
        assert!(!is_valid_secret_name(b"_SECRET"));
        assert!(!is_valid_secret_name(b"ALAKIR_INTERNAL"));

        // Leases reject bare `*`, leading `/` or `_`, `..`, `//`.
        assert!(is_valid_lease_pattern(b"billing/*"));
        assert!(is_valid_lease_pattern(b"singleton"));
        assert!(!is_valid_lease_pattern(b"*"));
        assert!(!is_valid_lease_pattern(b"/*"));
        assert!(!is_valid_lease_pattern(b"_sys/*"));
        assert!(!is_valid_lease_pattern(b"a//b"));
        assert!(!is_valid_lease_pattern(b"a/../b"));
        assert!(lease_key_matches(b"billing/*", b"billing/acct-1"));
        assert!(!lease_key_matches(b"billing/*", b"billing"));
        assert!(!lease_key_matches(b"billing/*", b"billing2/acct-1"));

        // Egress rejects bare `*`, IP literals, localhost, *.local, *.internal, *.alakir, ports, trailing dot.
        assert!(is_valid_egress_pattern(b"api.stripe.com"));
        assert!(is_valid_egress_pattern(b"*.openai.com"));
        assert!(!is_valid_egress_pattern(b"*"));
        assert!(!is_valid_egress_pattern(b"*.com"));
        assert!(!is_valid_egress_pattern(b"127.0.0.1"));
        assert!(!is_valid_egress_pattern(b"10.0.0.1"));
        assert!(!is_valid_egress_pattern(b"[::1]"));
        assert!(!is_valid_egress_pattern(b"localhost"));
        assert!(!is_valid_egress_pattern(b"foo.localhost"));
        assert!(!is_valid_egress_pattern(b"s3.alakir.internal"));
        assert!(!is_valid_egress_pattern(b"node.local"));
        assert!(!is_valid_egress_pattern(b"db.alakir"));
        assert!(!is_valid_egress_pattern(b"api.stripe.com:443"));
        assert!(!is_valid_egress_pattern(b"api.stripe.com."));
        assert!(!is_valid_egress_pattern(b"API.stripe.com"));
        assert!(egress_host_matches(b"*.openai.com", b"api.openai.com"));
        assert!(egress_host_matches(b"*.openai.com", b"a.b.openai.com"));
        assert!(!egress_host_matches(b"*.openai.com", b"openai.com"));
        assert!(!egress_host_matches(b"*.openai.com", b"evilopenai.com"));

        // Routes reject reserved prefixes and path traversal.
        assert!(is_valid_route_path_prefix(b"/"));
        assert!(is_valid_route_path_prefix(b"/api/v1"));
        assert!(!is_valid_route_path_prefix(b"/api/"));
        assert!(!is_valid_route_path_prefix(b"/raft"));
        assert!(!is_valid_route_path_prefix(b"/raft/kv"));
        assert!(!is_valid_route_path_prefix(b"/admin"));
        assert!(!is_valid_route_path_prefix(b"/admin/deploy"));
        assert!(!is_valid_route_path_prefix(b"/w"));
        assert!(!is_valid_route_path_prefix(b"/w/demo"));
        assert!(!is_valid_route_path_prefix(b"/__alakir"));
        assert!(!is_valid_route_path_prefix(b"/a/../b"));
        assert!(!is_valid_route_path_prefix(b"/a%2fb"));
    }

    #[test]
    fn alkrap01_manifest_codec_validation_caps_and_fuzzer() {
        use crate::manifest::*;
        use alloc::string::String;
        use alloc::vec;

        let make_valid = || ManifestBody {
            format_version: APP_MANIFEST_FORMAT_V1,
            flags: 0,
            app_name: String::from("katarineko"),
            version: 1,
            pulley_abi_hash: PULLEY_ABI_HASH,
            modules: vec![
                ModuleMeta {
                    cwasm_sha256: [0x11; 32],
                    cwasm_len: 12,
                    wasm_sha256: [0xAA; 32],
                },
                ModuleMeta {
                    cwasm_sha256: [0x22; 32],
                    cwasm_len: 8,
                    wasm_sha256: [0xBB; 32],
                },
            ],
            databases: vec![DbSpec {
                name: String::from("main"),
                idle_suspend_ms: 60_000,
            }],
            streams: vec![StreamSpec {
                name: String::from("events"),
                retention_ms: 86_400_000,
            }],
            secrets: vec![String::from("STRIPE_KEY")],
            objects: vec![
                ObjectSpec {
                    name: String::from("billing"),
                    kind: ObjectKind::Do,
                    module_idx: 1,
                    export: String::from("billing"),
                    idle_hibernate_ms: 30_000,
                    limits: ObjectLimits {
                        max_fuel: 2_000_000,
                        max_memory_kib: 128,
                        max_turns: 8,
                        reply_timeout_ms: 2_000,
                    },
                    routes: vec![],
                    crons: vec![],
                    caps: ObjectCaps {
                        cas_ops: CAP_CAS_READ,
                        dos: vec![],
                        dbs: vec![TargetOps {
                            target: String::from("main"),
                            ops: CAP_DB_RO | CAP_DB_RW,
                        }],
                        streams: vec![TargetOps {
                            target: String::from("events"),
                            ops: CAP_STREAM_PRODUCE,
                        }],
                        leases: vec![String::from("billing/*")],
                        secrets: vec![String::from("STRIPE_KEY")],
                        egress: vec![String::from("api.stripe.com")],
                    },
                },
                ObjectSpec {
                    name: String::from("edge"),
                    kind: ObjectKind::Worker,
                    module_idx: 0,
                    export: String::new(),
                    idle_hibernate_ms: 0,
                    limits: ObjectLimits {
                        max_fuel: 2_000_000,
                        max_memory_kib: 256,
                        max_turns: 8,
                        reply_timeout_ms: 2_000,
                    },
                    routes: vec![RouteSpec {
                        host: String::from("app.example.com"),
                        path_prefix: String::from("/api"),
                    }],
                    crons: vec![],
                    caps: ObjectCaps {
                        cas_ops: CAP_CAS_READ,
                        dos: vec![TargetOps {
                            target: String::from("billing"),
                            ops: CAP_DO_CALL,
                        }],
                        dbs: vec![TargetOps {
                            target: String::from("main"),
                            ops: CAP_DB_RO,
                        }],
                        streams: vec![],
                        leases: vec![],
                        secrets: vec![],
                        egress: vec![],
                    },
                },
            ],
        };

        let m = make_valid();
        validate_manifest(&m).expect("valid manifest");
        let mbytes = encode_manifest_body(&m).expect("encode");
        assert_eq!(decode_manifest_body(&mbytes).unwrap(), m);

        let sig = [0x42u8; 64];
        let mod0 = [0xA1u8; 12];
        let mod1 = [0xB2u8; 8];
        let bundle = assemble_app_bundle(&mbytes, &sig, &[&mod0, &mod1]).expect("assemble");
        let parsed = parse_app_bundle(&bundle).expect("parse bundle");
        assert_eq!(parsed.sig, &sig);
        assert_eq!(parsed.manifest, m);
        assert_eq!(parsed.modules, vec![&mod0[..], &mod1[..]]);

        // Capability authorization checks (deny-by-default).
        let edge_caps = &m.objects[1].caps;
        assert!(edge_caps.authorize(TAG_CMD_CALL_DO, CAP_DO_CALL, b"billing"));
        assert!(!edge_caps.authorize(TAG_CMD_CAST_DO, CAP_DO_CAST, b"billing"));
        assert!(edge_caps.authorize(TAG_CMD_QUERY_DB, CAP_DB_RO, b"main"));
        assert!(!edge_caps.authorize(TAG_CMD_QUERY_DB, CAP_DB_RW, b"main"));
        assert!(!edge_caps.authorize(TAG_CMD_QUERY_DB, CAP_DB_RO, b"other"));
        let billing_caps = &m.objects[0].caps;
        assert!(billing_caps.authorize(TAG_CMD_LEASE_OP, 1, b"billing/acct1"));
        assert!(!billing_caps.authorize(TAG_CMD_LEASE_OP, 1, b"other/acct1"));
        assert!(billing_caps.authorize(TAG_CMD_USER_EGRESS, 1, b"api.stripe.com"));
        assert!(!billing_caps.authorize(TAG_CMD_USER_EGRESS, 1, b"evil.com"));

        // Semantic rejection matrix.
        let mut bad = make_valid();
        bad.objects[0].caps.dbs[0].ops = CAP_DB_RW; // RW without RO
        assert_eq!(validate_manifest(&bad), Err(ManifestError::InvalidCapOps));

        let mut bad = make_valid();
        bad.objects[0].limits.max_memory_kib = 320; // 320 + 256 = 576 > 512
        assert_eq!(validate_manifest(&bad), Err(ManifestError::TotalMemoryExceeded));

        let mut bad = make_valid();
        bad.objects[0].routes.push(RouteSpec {
            host: String::from("a.example.com"),
            path_prefix: String::from("/"),
        });
        assert_eq!(validate_manifest(&bad), Err(ManifestError::RouteOnNonWorker));

        let mut bad = make_valid();
        bad.objects[1].caps.dos[0].target = String::from("edge"); // targeting Worker
        assert_eq!(validate_manifest(&bad), Err(ManifestError::DoTargetIsWorker));

        let mut bad = make_valid();
        bad.objects[1].crons.push(String::from("* * * * *"));
        assert_eq!(validate_manifest(&bad), Err(ManifestError::CronsNotImplemented));

        let mut bad = make_valid();
        bad.modules[1].cwasm_sha256 = bad.modules[0].cwasm_sha256;
        assert_eq!(validate_manifest(&bad), Err(ManifestError::DuplicateModuleDigest));

        let mut bad = make_valid();
        bad.objects[0].module_idx = 0; // module 1 now unreferenced
        assert_eq!(validate_manifest(&bad), Err(ManifestError::UnreferencedModule));

        let mut bad = make_valid();
        bad.pulley_abi_hash[0] ^= 1;
        assert_eq!(validate_manifest(&bad), Err(ManifestError::AbiMismatch));

        let mut bad = make_valid();
        bad.objects.reverse(); // unsorted objects
        assert_eq!(encode_manifest_body(&bad), Err(ManifestError::UnsortedOrDuplicate));

        // Trailing byte in bundle rejected.
        let mut trailing = bundle.clone();
        trailing.push(0);
        assert_eq!(parse_app_bundle(&trailing), Err(ManifestError::TrailingBytes));

        // 10,000-case deterministic seeded fuzzer on `parse_app_bundle` & `decode_manifest_body`.
        let mut state = 0xD1CE_5EED_4242_9001u64;
        let mut next_u64 = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for i in 0..10_000usize {
            let mut mutated = if i % 2 == 0 {
                bundle.clone()
            } else {
                let len = (next_u64() as usize) % 256;
                let mut v = alloc::vec![0u8; len];
                for b in &mut v {
                    *b = (next_u64() & 0xFF) as u8;
                }
                v
            };
            if i % 2 == 0 {
                let flips = 1 + ((next_u64() as usize) % 4);
                for _ in 0..flips {
                    let idx = (next_u64() as usize) % mutated.len();
                    mutated[idx] ^= (1u8 << ((next_u64() as usize) % 8)).max(1);
                }
                if i % 10 == 0 && mutated.len() > 1 {
                    let new_len = (next_u64() as usize) % mutated.len();
                    mutated.truncate(new_len);
                }
            }
            if let Ok(parsed) = parse_app_bundle(&mutated) {
                // Any successfully parsed bundle MUST re-encode to identical manifest bytes!
                let reenc = encode_manifest_body(&parsed.manifest).unwrap();
                assert_eq!(reenc.as_slice(), parsed.manifest_bytes);
            }
            let _ = decode_manifest_body(&mutated);
        }
    }
}
