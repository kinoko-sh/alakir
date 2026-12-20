//! Signed deploy bundle formats (`ALKRWM01`, `ALKRAP01`), Pulley ABI digest, resource ceilings,
//! capability bitmasks, and replicated `AppFloorWire` codec.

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
/// Slice 17b-2: Multi-MiB signed app bundles (transferred over the 256 KiB `DeployShm` in
/// 248 KiB `DEPLOY_OP_CHUNK` frames and persisted in S3 CAS for verified cold-reboot reload).
pub const MAX_APP_TOTAL_CWASM_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_APP_BUNDLE_BYTES: usize = MAX_APP_TOTAL_CWASM_BYTES + 16 * 1024;
pub const MAX_OBJECTS_PER_APP: usize = 4;
pub const MAX_DATABASES_PER_APP: usize = 4;
pub const MAX_STREAMS_PER_APP: usize = 4;
pub const MAX_SECRETS_PER_APP: usize = 16;
pub const MAX_ROUTES_PER_OBJECT: usize = 4;
pub const MAX_CRONS_PER_OBJECT: usize = 4;
pub const MAX_CAP_ENTRIES: usize = 16;

/// OS-enforced resource defaults & hard ceilings for `ALKRAP01` compute objects.
pub const OS_DEFAULT_FUEL: u64 = 2_000_000;
pub const OS_MAX_FUEL: u64 = 16_000_000;
pub const OS_DEFAULT_OBJECT_MEM_KIB: u32 = 128;
pub const OS_MAX_OBJECT_MEM_KIB: u32 = 4096;
pub const OS_MAX_APP_TOTAL_MEM_KIB: u32 = 8192;
pub const OS_DEFAULT_TURNS: u16 = 8;
pub const OS_MAX_TURNS: u16 = 16;
pub const OS_DEFAULT_REPLY_TIMEOUT_MS: u32 = 2_000;
pub const OS_MAX_REPLY_TIMEOUT_MS: u32 = 3_500;

/// Deployed app bundle format discriminators stored in `AppFloor` and `WorkerAckShm`.
/// Strictly monotonic across upgrades: `WM01 (1) -> AP01 (2) -> AP02 (3)` (downgrades rejected).
pub const APP_FORMAT_WM01: u8 = 1;
pub const APP_FORMAT_AP01: u8 = 2;
pub const APP_FORMAT_AP02: u8 = 3;

/// Capability operation bitmasks (`ObjectCaps` v1 legacy).
pub const CAP_DO_CALL: u8 = 0x01;
pub const CAP_DO_CAST: u8 = 0x02;
pub const CAP_DB_RO: u8 = 0x01;
pub const CAP_DB_RW: u8 = 0x02;
pub const CAP_DB_BRANCH: u8 = 0x04;
pub const CAP_STREAM_PRODUCE: u8 = 0x01;
pub const CAP_STREAM_CONSUME: u8 = 0x02;
pub const CAP_CAS_READ: u8 = 0x01;
pub const CAP_CAS_WRITE: u8 = 0x02;

/// Granular `ALKRAP01` v2 capability operation bitmasks (fail-closed: `0` = zero access).
pub const DB_OP_SELECT: u8 = 0x01;
pub const DB_OP_INSERT: u8 = 0x02;
pub const DB_OP_UPDATE: u8 = 0x04;
pub const DB_OP_DELETE: u8 = 0x08;
pub const DB_OP_DDL: u8 = 0x10;
pub const DB_OP_BRANCH: u8 = 0x20;
pub const DB_OP_TIME_TRAVEL: u8 = 0x40;
pub const DB_OP_ALL_MASK: u8 =
    DB_OP_SELECT | DB_OP_INSERT | DB_OP_UPDATE | DB_OP_DELETE | DB_OP_DDL | DB_OP_BRANCH | DB_OP_TIME_TRAVEL;

pub const DO_MODE_RO: u8 = 0x01;
pub const DO_MODE_RW: u8 = 0x02;
pub const DO_MODE_CAST: u8 = 0x04;
pub const DO_MODE_ALL_MASK: u8 = DO_MODE_RO | DO_MODE_RW | DO_MODE_CAST;
/// Optional request flag bit in `ActorCmd::UserCap.op` for `TAG_CMD_CALL_DO`/`CAST_DO` indicating
/// the caller may instantiate a new DO instance if it does not yet exist.
pub const DO_REQ_FLAG_CREATE: u8 = 0x08;

pub const EGRESS_METHOD_GET: u8 = 0x01;
pub const EGRESS_METHOD_POST: u8 = 0x02;
pub const EGRESS_METHOD_PUT: u8 = 0x04;
pub const EGRESS_METHOD_DELETE: u8 = 0x08;
pub const EGRESS_METHOD_PATCH: u8 = 0x10;
pub const EGRESS_METHOD_HEAD: u8 = 0x20;
pub const EGRESS_METHOD_ALL_MASK: u8 =
    EGRESS_METHOD_GET | EGRESS_METHOD_POST | EGRESS_METHOD_PUT | EGRESS_METHOD_DELETE | EGRESS_METHOD_PATCH | EGRESS_METHOD_HEAD;

pub const CAS_OP_READ: u8 = 0x01;
pub const CAS_OP_WRITE: u8 = 0x02;
pub const CAS_OP_DELETE: u8 = 0x04;
pub const CAS_OP_ALL_MASK: u8 = CAS_OP_READ | CAS_OP_WRITE | CAS_OP_DELETE;

pub const STREAM_OP_PRODUCE: u8 = 0x01;
pub const STREAM_OP_CONSUME: u8 = 0x02;
pub const STREAM_OP_ALL_MASK: u8 = STREAM_OP_PRODUCE | STREAM_OP_CONSUME;

pub const LEASE_OP_ACQUIRE: u8 = 0x01;
pub const LEASE_OP_READ: u8 = 0x02;
pub const LEASE_OP_RELEASE: u8 = 0x04;
pub const LEASE_OP_ALL_MASK: u8 = LEASE_OP_ACQUIRE | LEASE_OP_READ | LEASE_OP_RELEASE;

pub const SECRET_OP_READ: u8 = 0x01;

/// Granular `ALKRAP01` v2 hard limits (bounds memory & validation cost inside EL0).
pub const MAX_SUB_CAP_ITEMS: usize = 16;
pub const OS_DEFAULT_DB_MAX_ROWS: u32 = 1_000;
pub const OS_MAX_DB_MAX_ROWS: u32 = 100_000;
pub const OS_DEFAULT_DO_MAX_PAYLOAD_BYTES: u32 = 16 * 1024;
pub const OS_MAX_DO_MAX_PAYLOAD_BYTES: u32 = 256 * 1024;
pub const OS_DEFAULT_DO_MAX_CALLS_PER_REQ: u16 = 16;
pub const OS_MAX_DO_MAX_CALLS_PER_REQ: u16 = 64;
pub const OS_DEFAULT_EGRESS_MAX_BYTES: u32 = 64 * 1024;
pub const OS_MAX_EGRESS_MAX_BYTES: u32 = 256 * 1024;
pub const OS_DEFAULT_CAS_MAX_OBJECT_BYTES: u32 = 256 * 1024;
pub const OS_MAX_CAS_MAX_OBJECT_BYTES: u32 = 4 * 1024 * 1024;
pub const OS_DEFAULT_STREAM_MAX_EVENT_BYTES: u32 = 16 * 1024;
pub const OS_MAX_STREAM_MAX_EVENT_BYTES: u32 = 64 * 1024;
pub const OS_DEFAULT_LEASE_MAX_TTL_MS: u32 = 60_000;
pub const OS_MAX_LEASE_MAX_TTL_MS: u32 = 300_000;

/// User-capability command target & payload limits (`TAG_CMD_CALL_DO..=TAG_CMD_READ_SECRET`).
pub const MAX_USER_CMD_TARGET_LEN: usize = 128;
pub const MAX_USER_CMD_PAYLOAD_LEN: usize = 16 * 1024;
/// Maximum secret byte length stored in `tlsd` and returned via `ReadSecret` / `inject_secret`.
pub const MAX_USER_SECRET_BYTES: usize = 4 * 1024;
/// Maximum user outbound HTTPS egress / DB / DO response body delivered back to a worker.
pub const MAX_USER_EGRESS_RESP_BYTES: usize = 24 * 1024;
/// Maximum persisted Durable Object state blob size (`<= 2048 B` -> `<= 2732 B` base64 in Mini-Neon).
pub const MAX_DO_STATE_BYTES: usize = 2048;
/// Maximum Durable Object instance key length (aligned with `is_valid_lease_key` 64-byte cap).
pub const MAX_DO_KEY_LEN: usize = 64;
/// Maximum per-app isolated Mini-Neon user DB timeline identifier length (`u/<32>/<32>/<32>` = 100B).
pub const MAX_USER_DB_TIMELINE_LEN: usize = 104;
/// Maximum per-app SQL statement length sent to Mini-Neon over `SHM_SYS_WORKER`.
pub const MAX_USER_DB_SQL_LEN: usize = 8 * 1024;

/// Opcodes for `ActorInput::DoStateOp` (`wasm-sys` -> `mini-neon`).
pub const DO_STATE_OP_GET: u8 = 1;
pub const DO_STATE_OP_PUT: u8 = 2;

/// Error codes returned via `ActorInput::CmdErr` (`TAG_IN_CMD_ERR = 16`).
pub const CMD_ERR_CAP_DENIED: u8 = 1;
pub const CMD_ERR_NOT_IMPLEMENTED: u8 = 2;
pub const CMD_ERR_NOT_FOUND: u8 = 3;
pub const CMD_ERR_IO: u8 = 4;
pub const CMD_ERR_TIMEOUT: u8 = 5;

#[inline]
pub const fn is_valid_cmd_err_code(code: u8) -> bool {
    matches!(
        code,
        CMD_ERR_CAP_DENIED
            | CMD_ERR_NOT_IMPLEMENTED
            | CMD_ERR_NOT_FOUND
            | CMD_ERR_IO
            | CMD_ERR_TIMEOUT
    )
}

/// Fixed wire size for replicated `AppFloorWire` (`version: u64 + format: u8 + body_sha256: [u8; 32]`).
pub const APP_FLOOR_WIRE_LEN: usize = 8 + 1 + 32;

/// Replicated monotonic per-app deployment version floor exchanged between `tlsd` and `core-raft`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppFloorWire {
    pub version: u64,
    pub format: u8,
    pub body_sha256: [u8; 32],
}

impl AppFloorWire {
    pub fn encode(&self) -> [u8; APP_FLOOR_WIRE_LEN] {
        let mut out = [0u8; APP_FLOOR_WIRE_LEN];
        out[0..8].copy_from_slice(&self.version.to_le_bytes());
        out[8] = self.format;
        out[9..41].copy_from_slice(&self.body_sha256);
        out
    }

    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() != APP_FLOOR_WIRE_LEN {
            return None;
        }
        let version = u64::from_le_bytes(buf[0..8].try_into().ok()?);
        let format = buf[8];
        if version == 0
            || version > u64::from(u32::MAX)
            || !matches!(format, APP_FORMAT_WM01 | APP_FORMAT_AP01 | APP_FORMAT_AP02)
        {
            return None;
        }
        let body_sha256: [u8; 32] = buf[9..41].try_into().ok()?;
        Some(Self {
            version,
            format,
            body_sha256,
        })
    }
}

/// Format the deterministic S3 CAS object path for a deployed app bundle:
/// `/alakir-os/apps/<app>/<version>-<body_sha256_hex>.bundle`.
pub fn format_s3_app_bundle_path(
    app: &[u8],
    version: u64,
    body_sha256: &[u8; 32],
) -> Option<crate::FmtBuf<160>> {
    use core::fmt::Write as _;
    if !crate::is_valid_app_name(app) || version == 0 {
        return None;
    }
    let app_str = core::str::from_utf8(app).ok()?;
    let mut out = crate::FmtBuf::<160>::new();
    write!(out, "/alakir-os/apps/{app_str}/{version}-").ok()?;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut hex_buf = [0u8; 64];
    for (i, &b) in body_sha256.iter().enumerate() {
        hex_buf[i * 2] = HEX[(b >> 4) as usize];
        hex_buf[i * 2 + 1] = HEX[(b & 0x0F) as usize];
    }
    if !out.push_bytes(&hex_buf) || !out.push_bytes(b".bundle") {
        return None;
    }
    Some(out)
}

/// Maximum number of durable `AppFloor` entries returned by `GET /_internal/app-floors`.
pub const MAX_APP_FLOOR_LIST_ENTRIES: usize = 16;

/// Zero-`alloc` validated iterator over a `GET /_internal/app-floors` binary payload:
/// `[count:u16 | (alen:u8 | app_name | AppFloorWire(41B))*]`.
pub struct AppFloorListIter<'a> {
    buf: &'a [u8],
    pos: usize,
    remaining: u16,
}

impl<'a> AppFloorListIter<'a> {
    pub fn new(buf: &'a [u8]) -> Option<Self> {
        if buf.len() < 2 {
            return None;
        }
        let count = u16::from_le_bytes([buf[0], buf[1]]);
        if usize::from(count) > MAX_APP_FLOOR_LIST_ENTRIES {
            return None;
        }
        let mut scan = 2usize;
        for _ in 0..count {
            let alen = *buf.get(scan)? as usize;
            scan += 1;
            let aend = scan.checked_add(alen)?;
            let name = buf.get(scan..aend)?;
            if !crate::is_valid_app_name(name) {
                return None;
            }
            let fend = aend.checked_add(APP_FLOOR_WIRE_LEN)?;
            AppFloorWire::decode(buf.get(aend..fend)?)?;
            scan = fend;
        }
        if scan != buf.len() {
            return None;
        }
        Some(Self {
            buf,
            pos: 2,
            remaining: count,
        })
    }
}

impl<'a> Iterator for AppFloorListIter<'a> {
    type Item = (&'a [u8], AppFloorWire);

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let alen = self.buf[self.pos] as usize;
        let astart = self.pos + 1;
        let aend = astart + alen;
        let fend = aend + APP_FLOOR_WIRE_LEN;
        let name = &self.buf[astart..aend];
        let floor = AppFloorWire::decode(&self.buf[aend..fend])?;
        self.pos = fend;
        self.remaining -= 1;
        Some((name, floor))
    }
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
