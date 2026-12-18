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
            || !matches!(format, APP_FORMAT_WM01 | APP_FORMAT_AP01)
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
