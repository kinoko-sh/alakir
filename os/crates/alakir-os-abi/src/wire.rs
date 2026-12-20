//! Binary wire codecs for `ActorInput`, `ActorCmd`, `CmdBatchWriter` / `CmdBatchIter`,
//! and `netd` / `tlsd` <-> `wasm-sys` IPC payloads.
//!
//! Every decoder enforces exact byte length (zero trailing bytes) and checked arithmetic.

use crate::{
    BLOCK_SIZE, DO_MODE_ALL_MASK, DO_STATE_OP_GET, DO_STATE_OP_PUT, EGRESS_METHOD_ALL_MASK,
    EGRESS_METHOD_GET, EGRESS_METHOD_HEAD, MAX_DEPLOY_APP_NAME_LEN, MAX_DO_KEY_LEN,
    MAX_DO_STATE_BYTES, MAX_EGRESS_BODY_LEN, MAX_EGRESS_PATH_LEN, MAX_HTTP_HEADER_BYTES,
    MAX_HTTP_REQ_BODY_LEN, MAX_HTTP_REQ_BODY_LEN_V2, MAX_HTTP_RESP_BODY_LEN_V2, MAX_PEER_MSG_LEN,
    MAX_PG_BRANCH_LEN, MAX_PG_QUERY_LEN, MAX_USER_ACTOR_IO_LEN, MAX_USER_CMD_PAYLOAD_LEN,
    MAX_USER_CMD_TARGET_LEN, MAX_USER_DB_SQL_LEN, MAX_USER_DB_TIMELINE_LEN,
    MAX_USER_EGRESS_RESP_BYTES, OS_MAX_DB_MAX_ROWS, OS_MAX_REPLY_TIMEOUT_MS, is_valid_app_name,
    is_valid_cmd_err_code, is_valid_egress_request_path, is_valid_hostname, is_valid_lease_key,
    is_valid_method_name, is_valid_secret_name, is_valid_sql_ident, validate_http_headers_wire,
};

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
pub const TAG_IN_HTTP_REQ_V2: u8 = 10;
pub const TAG_IN_CMD_ERR: u8 = 16;
pub const TAG_IN_USER_CAP_DONE: u8 = 17;
pub const TAG_IN_DO_CALL: u8 = 18;
pub const TAG_IN_USER_DB_QUERY: u8 = 19;
pub const TAG_IN_DO_STATE_OP: u8 = 20;
pub const TAG_IN_DISK_CFG: u8 = 21;

/// Tags for `ActorCmd` entries inside a step's output batch.
pub const TAG_CMD_BLK_READ: u8 = 1;
pub const TAG_CMD_BLK_WRITE: u8 = 2;
pub const TAG_CMD_BLK_FLUSH: u8 = 3;
pub const TAG_CMD_REPLY_HTTP: u8 = 4;
pub const TAG_CMD_SEND_PEER: u8 = 5;
pub const TAG_CMD_EGRESS_HTTP: u8 = 6;
pub const TAG_CMD_REPLY_HTTP_V2: u8 = 7;
pub const TAG_CMD_REPLY_DO: u8 = 8;
pub const TAG_CMD_CALL_DO: u8 = 16;
pub const TAG_CMD_CAST_DO: u8 = 17;
pub const TAG_CMD_QUERY_DB: u8 = 18;
pub const TAG_CMD_STREAM_APPEND: u8 = 19;
pub const TAG_CMD_CAS_OP: u8 = 20;
pub const TAG_CMD_LEASE_OP: u8 = 21;
pub const TAG_CMD_USER_EGRESS: u8 = 22;
pub const TAG_CMD_READ_SECRET: u8 = 23;

/// Returns `true` if `tag` is one of the user-capability command tags (`16..=23`).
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
            | TAG_CMD_READ_SECRET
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
    HttpReqV2 {
        req_id: u64,
        /// Real UTC wall-clock timestamp (ms since Unix epoch) stamped by `wasm-worker` from EL1 PL031 RTC.
        now_unix_ms: u64,
        /// 256-bit per-request CSPRNG seed stamped by `wasm-worker` from EL1 VirtIO-RNG (`SYS_GETRANDOM`).
        rand_seed: [u8; 32],
        method: &'a [u8],
        path: &'a [u8],
        headers: &'a [u8],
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
    UserCapDone {
        io_id: u64,
        status: u16,
        payload: &'a [u8],
    },
    /// Intra-app Durable Object invocation delivered to `[do.<name>]` in `wasm-worker`.
    DoCall {
        call_id: u64,
        mode: u8,
        now_unix_ms: u64,
        rand_seed: [u8; 32],
        key: &'a [u8],
        method: &'a [u8],
        state: &'a [u8],
        payload: &'a [u8],
    },
    /// Capability-authorized per-app SQL query delivered by `wasm-sys` into `mini-neon`.
    UserDbQuery {
        req_id: u64,
        timeline: &'a [u8],
        sql: &'a [u8],
        max_rows: u32,
        scope_col: &'a [u8],
        scope_val: &'a [u8],
    },
    /// Durable Object state load/CAS-store delivered by `wasm-sys` into `mini-neon`.
    DoStateOp {
        req_id: u64,
        op: u8,
        key: &'a [u8],
        expected_ver: u64,
        state: &'a [u8],
    },
    /// Host-probed 4 KiB block region capacity delivered by `wasm-sys` before boot recovery.
    DiskCfg {
        total_blocks: u64,
    },
}

/// Unified borrowed HTTP request view returned by [`ActorInput::as_http_req`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HttpReqView<'a> {
    pub req_id: u64,
    /// Real UTC epoch ms stamped by EL1 PL031 RTC (`Some` on `HttpReqV2`, `None` on legacy v1 `HttpReq`).
    pub now_unix_ms: Option<u64>,
    /// Per-request 256-bit hardware VirtIO-RNG CSPRNG seed (`Some` on `HttpReqV2`, `None` on legacy v1).
    pub rand_seed: Option<[u8; 32]>,
    pub method: &'a [u8],
    pub path: &'a [u8],
    pub headers: &'a [u8],
    pub body: &'a [u8],
    pub is_v2: bool,
}

impl<'a> ActorInput<'a> {
    /// Extract a uniform HTTP request view from either `HttpReq` (legacy v1, empty headers,
    /// `now_unix_ms = None`, `rand_seed = None`) or `HttpReqV2` (full headers + up to 256 KiB body +
    /// real UTC wall-clock + hardware CSPRNG seed).
    #[inline]
    pub const fn as_http_req(&self) -> Option<HttpReqView<'a>> {
        match *self {
            Self::HttpReq {
                req_id,
                method,
                path,
                body,
            } => Some(HttpReqView {
                req_id,
                now_unix_ms: None,
                rand_seed: None,
                method,
                path,
                headers: &[],
                body,
                is_v2: false,
            }),
            Self::HttpReqV2 {
                req_id,
                now_unix_ms,
                rand_seed,
                method,
                path,
                headers,
                body,
            } => Some(HttpReqView {
                req_id,
                now_unix_ms: Some(now_unix_ms),
                rand_seed: Some(rand_seed),
                method,
                path,
                headers,
                body,
                is_v2: true,
            }),
            _ => None,
        }
    }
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
    ReplyHttpV2 {
        req_id: u64,
        status: u16,
        headers: &'a [u8],
        body: &'a [u8],
    },
    /// Durable Object reply emitted by `[do.<name>]` for an active `ActorInput::DoCall`.
    ReplyDo {
        call_id: u64,
        status: u16,
        save_state: bool,
        state: &'a [u8],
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedEgress<'a> {
    pub target_id: u16,
    pub method: &'a [u8],
    pub path: &'a [u8],
    pub body: &'a [u8],
}

/// Decoded HTTP v2 request carried over `NetWasmChannel` (`TAG_IN_HTTP_REQ_V2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedHttpReqV2<'a> {
    pub method: &'a [u8],
    pub path: &'a [u8],
    pub headers: &'a [u8],
    pub body: &'a [u8],
}

/// Zero-`alloc` checked little-endian writer over a caller-provided slice.
struct WireWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> WireWriter<'a> {
    #[inline]
    fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    #[inline]
    fn bytes(&mut self, src: &[u8]) -> Option<()> {
        let end = self.pos.checked_add(src.len())?;
        if end > self.buf.len() {
            return None;
        }
        self.buf[self.pos..end].copy_from_slice(src);
        self.pos = end;
        Some(())
    }

    #[inline]
    fn u8(&mut self, v: u8) -> Option<()> {
        self.bytes(&[v])
    }

    #[inline]
    fn u16(&mut self, v: u16) -> Option<()> {
        self.bytes(&v.to_le_bytes())
    }

    #[inline]
    fn u32(&mut self, v: u32) -> Option<()> {
        self.bytes(&v.to_le_bytes())
    }

    #[inline]
    fn u64(&mut self, v: u64) -> Option<()> {
        self.bytes(&v.to_le_bytes())
    }

    #[inline]
    fn finish(self) -> usize {
        self.pos
    }
}

/// Zero-`alloc` checked little-endian reader enforcing exact EOF consumption.
struct WireReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> WireReader<'a> {
    #[inline]
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    #[inline]
    fn bytes(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(len)?;
        if end > self.buf.len() {
            return None;
        }
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Some(s)
    }

    #[inline]
    fn u8(&mut self) -> Option<u8> {
        Some(self.bytes(1)?[0])
    }

    #[inline]
    fn bool_u8(&mut self) -> Option<bool> {
        match self.u8()? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }

    #[inline]
    fn u16(&mut self) -> Option<u16> {
        let s = self.bytes(2)?;
        Some(u16::from_le_bytes([s[0], s[1]]))
    }

    #[inline]
    fn u32(&mut self) -> Option<u32> {
        let s = self.bytes(4)?;
        Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    #[inline]
    fn u64(&mut self) -> Option<u64> {
        let s = self.bytes(8)?;
        Some(u64::from_le_bytes(s.try_into().ok()?))
    }

    #[inline]
    fn block(&mut self) -> Option<&'a [u8; BLOCK_SIZE]> {
        self.bytes(BLOCK_SIZE)?.try_into().ok()
    }

    #[inline]
    fn finish_exact(self) -> Option<()> {
        (self.pos == self.buf.len()).then_some(())
    }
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
    let mut w = WireWriter::new(buf);
    w.u8(TAG_IN_HTTP_REQ)?;
    w.u16(mlen)?;
    w.u16(plen)?;
    w.u16(blen)?;
    w.bytes(method)?;
    w.bytes(path)?;
    w.bytes(body)?;
    Some(w.finish())
}

pub fn decode_http_wire(buf: &[u8]) -> Option<(&[u8], &[u8], &[u8])> {
    let mut r = WireReader::new(buf);
    if r.u8()? != TAG_IN_HTTP_REQ {
        return None;
    }
    let mlen = r.u16()? as usize;
    let plen = r.u16()? as usize;
    let blen = r.u16()? as usize;
    if blen > MAX_HTTP_REQ_BODY_LEN {
        return None;
    }
    let method = r.bytes(mlen)?;
    let path = r.bytes(plen)?;
    let body = r.bytes(blen)?;
    r.finish_exact()?;
    Some((method, path, body))
}

/// Wire encoding used by `netd` -> `wasm-worker` over `NetWasmChannel` for full HTTP v2 envelopes
/// (up to 4 KiB canonical headers + 256 KiB request body):
/// `[TAG_IN_HTTP_REQ_V2(10) | mlen:u16 | plen:u16 | hlen:u16 | blen:u32 | method | path | headers | body]`.
pub fn encode_http_wire_v2(
    buf: &mut [u8],
    method: &[u8],
    path: &[u8],
    headers: &[u8],
    body: &[u8],
) -> Option<usize> {
    if headers.len() > MAX_HTTP_HEADER_BYTES
        || body.len() > MAX_HTTP_REQ_BODY_LEN_V2
        || !validate_http_headers_wire(headers, false)
    {
        return None;
    }
    let mlen = u16::try_from(method.len()).ok()?;
    let plen = u16::try_from(path.len()).ok()?;
    let hlen = u16::try_from(headers.len()).ok()?;
    let blen = u32::try_from(body.len()).ok()?;
    let mut w = WireWriter::new(buf);
    w.u8(TAG_IN_HTTP_REQ_V2)?;
    w.u16(mlen)?;
    w.u16(plen)?;
    w.u16(hlen)?;
    w.u32(blen)?;
    w.bytes(method)?;
    w.bytes(path)?;
    w.bytes(headers)?;
    w.bytes(body)?;
    Some(w.finish())
}

pub fn decode_http_wire_v2(buf: &[u8]) -> Option<DecodedHttpReqV2<'_>> {
    let mut r = WireReader::new(buf);
    if r.u8()? != TAG_IN_HTTP_REQ_V2 {
        return None;
    }
    let mlen = r.u16()? as usize;
    let plen = r.u16()? as usize;
    let hlen = r.u16()? as usize;
    let blen = r.u32()? as usize;
    if hlen > MAX_HTTP_HEADER_BYTES || blen > MAX_HTTP_REQ_BODY_LEN_V2 {
        return None;
    }
    let method = r.bytes(mlen)?;
    let path = r.bytes(plen)?;
    let headers = r.bytes(hlen)?;
    let body = r.bytes(blen)?;
    r.finish_exact()?;
    if !validate_http_headers_wire(headers, false) {
        return None;
    }
    Some(DecodedHttpReqV2 {
        method,
        path,
        headers,
        body,
    })
}

/// Encode `NetCqe` HTTP v2 payload (`[hlen:u16 | headers | body]`) carried with `RING_FLAG_HTTP_V2`.
pub fn encode_cqe_http_v2(buf: &mut [u8], headers: &[u8], body: &[u8]) -> Option<usize> {
    if headers.len() > MAX_HTTP_HEADER_BYTES
        || body.len() > MAX_HTTP_RESP_BODY_LEN_V2
        || !validate_http_headers_wire(headers, true)
    {
        return None;
    }
    let hlen = u16::try_from(headers.len()).ok()?;
    let mut w = WireWriter::new(buf);
    w.u16(hlen)?;
    w.bytes(headers)?;
    w.bytes(body)?;
    Some(w.finish())
}

/// Decode `NetCqe` HTTP v2 payload (`[hlen:u16 | headers | body]`), validating all response headers.
pub fn decode_cqe_http_v2(buf: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut r = WireReader::new(buf);
    let hlen = r.u16()? as usize;
    if hlen > MAX_HTTP_HEADER_BYTES {
        return None;
    }
    let headers = r.bytes(hlen)?;
    let body = &buf[r.pos..];
    if body.len() > MAX_HTTP_RESP_BODY_LEN_V2 || !validate_http_headers_wire(headers, true) {
        return None;
    }
    Some((headers, body))
}

/// Wire encoding used by `netd` inside `NetSqe::data` for Postgres v3 Simple Query (`:5432`):
/// `[TAG_IN_PG_QUERY | blen:u16 | qlen:u16 | branch | sql]`.
pub fn encode_pg_wire(buf: &mut [u8], branch: &[u8], sql: &[u8]) -> Option<usize> {
    if branch.is_empty() || branch.len() > MAX_PG_BRANCH_LEN || sql.len() > MAX_PG_QUERY_LEN {
        return None;
    }
    let blen = u16::try_from(branch.len()).ok()?;
    let qlen = u16::try_from(sql.len()).ok()?;
    let mut w = WireWriter::new(buf);
    w.u8(TAG_IN_PG_QUERY)?;
    w.u16(blen)?;
    w.u16(qlen)?;
    w.bytes(branch)?;
    w.bytes(sql)?;
    Some(w.finish())
}

pub fn decode_pg_wire(buf: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut r = WireReader::new(buf);
    if r.u8()? != TAG_IN_PG_QUERY {
        return None;
    }
    let blen = r.u16()? as usize;
    let qlen = r.u16()? as usize;
    if blen == 0 || blen > MAX_PG_BRANCH_LEN || qlen > MAX_PG_QUERY_LEN {
        return None;
    }
    let branch = r.bytes(blen)?;
    let sql = r.bytes(qlen)?;
    r.finish_exact()?;
    Some((branch, sql))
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
    let mut w = WireWriter::new(buf);
    w.u16(target_id)?;
    w.u16(mlen)?;
    w.u16(plen)?;
    w.u16(blen)?;
    w.bytes(method)?;
    w.bytes(path)?;
    w.bytes(body)?;
    Some(w.finish())
}

pub fn decode_egress_wire(buf: &[u8]) -> Option<DecodedEgress<'_>> {
    let mut r = WireReader::new(buf);
    let target_id = r.u16()?;
    let mlen = r.u16()? as usize;
    let plen = r.u16()? as usize;
    let blen = r.u16()? as usize;
    if plen > MAX_EGRESS_PATH_LEN || blen > MAX_EGRESS_BODY_LEN {
        return None;
    }
    let method = r.bytes(mlen)?;
    let path = r.bytes(plen)?;
    let body = r.bytes(blen)?;
    r.finish_exact()?;
    Some(DecodedEgress {
        target_id,
        method,
        path,
        body,
    })
}

/// Wire opcodes spoken between `wasm-worker-{0,1}` (client) and `tlsd` (server) over `SHM_TLS_WORKER{0,1}`.
pub const WORKER_CAP_OP_READ_SECRET: u8 = 1;
pub const WORKER_CAP_OP_USER_EGRESS: u8 = 2;

/// Decoded capability IPC request sent by `wasm-worker` to `tlsd` after passing `CapGate`.
/// `tlsd` independently re-verifies `(app, app_version, obj)` against its own Ed25519-verified
/// manifest policy!
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkerCapReq<'a> {
    ReadSecret {
        app: &'a [u8],
        app_version: u64,
        obj: &'a [u8],
        secret: &'a [u8],
    },
    UserEgress {
        app: &'a [u8],
        app_version: u64,
        obj: &'a [u8],
        host: &'a [u8],
        method_bit: u8,
        max_resp_bytes: u32,
        timeout_ms: u32,
        path: &'a [u8],
        body: &'a [u8],
    },
}

pub fn encode_worker_cap_read_secret(
    buf: &mut [u8],
    app: &[u8],
    app_version: u64,
    obj: &[u8],
    secret: &[u8],
) -> Option<usize> {
    if app_version == 0
        || !is_valid_app_name(app)
        || !is_valid_app_name(obj)
        || !is_valid_secret_name(secret)
    {
        return None;
    }
    let mut w = WireWriter::new(buf);
    w.u8(WORKER_CAP_OP_READ_SECRET)?;
    w.u64(app_version)?;
    w.u8(u8::try_from(app.len()).ok()?)?;
    w.bytes(app)?;
    w.u8(u8::try_from(obj.len()).ok()?)?;
    w.bytes(obj)?;
    w.u8(u8::try_from(secret.len()).ok()?)?;
    w.bytes(secret)?;
    Some(w.finish())
}

#[allow(clippy::too_many_arguments)]
pub fn encode_worker_cap_user_egress(
    buf: &mut [u8],
    app: &[u8],
    app_version: u64,
    obj: &[u8],
    host: &[u8],
    method_bit: u8,
    max_resp_bytes: u32,
    timeout_ms: u32,
    path: &[u8],
    body: &[u8],
) -> Option<usize> {
    if app_version == 0
        || !is_valid_app_name(app)
        || !is_valid_app_name(obj)
        || !is_valid_hostname(host)
        || method_bit.count_ones() != 1
        || (method_bit & !EGRESS_METHOD_ALL_MASK) != 0
        || ((method_bit == EGRESS_METHOD_GET || method_bit == EGRESS_METHOD_HEAD)
            && !body.is_empty())
        || !is_valid_egress_request_path(path)
        || path.len() > MAX_EGRESS_PATH_LEN
        || body.len() > MAX_USER_CMD_PAYLOAD_LEN
        || max_resp_bytes == 0
        || timeout_ms == 0
        || timeout_ms > OS_MAX_REPLY_TIMEOUT_MS
    {
        return None;
    }
    let mut w = WireWriter::new(buf);
    w.u8(WORKER_CAP_OP_USER_EGRESS)?;
    w.u64(app_version)?;
    w.u8(u8::try_from(app.len()).ok()?)?;
    w.bytes(app)?;
    w.u8(u8::try_from(obj.len()).ok()?)?;
    w.bytes(obj)?;
    w.u8(u8::try_from(host.len()).ok()?)?;
    w.bytes(host)?;
    w.u8(method_bit)?;
    w.u32(max_resp_bytes)?;
    w.u32(timeout_ms)?;
    w.u16(u16::try_from(path.len()).ok()?)?;
    w.bytes(path)?;
    w.u16(u16::try_from(body.len()).ok()?)?;
    w.bytes(body)?;
    Some(w.finish())
}

pub fn decode_worker_cap_req(buf: &[u8]) -> Option<WorkerCapReq<'_>> {
    let mut r = WireReader::new(buf);
    let op = r.u8()?;
    let app_version = r.u64()?;
    if app_version == 0 {
        return None;
    }
    let alen = r.u8()? as usize;
    let app = r.bytes(alen)?;
    if alen > MAX_DEPLOY_APP_NAME_LEN || !is_valid_app_name(app) {
        return None;
    }
    let olen = r.u8()? as usize;
    let obj = r.bytes(olen)?;
    if olen > MAX_DEPLOY_APP_NAME_LEN || !is_valid_app_name(obj) {
        return None;
    }
    let req = match op {
        WORKER_CAP_OP_READ_SECRET => {
            let slen = r.u8()? as usize;
            let secret = r.bytes(slen)?;
            if !is_valid_secret_name(secret) {
                return None;
            }
            WorkerCapReq::ReadSecret {
                app,
                app_version,
                obj,
                secret,
            }
        }
        WORKER_CAP_OP_USER_EGRESS => {
            let hlen = r.u8()? as usize;
            let host = r.bytes(hlen)?;
            if !is_valid_hostname(host) {
                return None;
            }
            let method_bit = r.u8()?;
            if method_bit.count_ones() != 1 || (method_bit & !EGRESS_METHOD_ALL_MASK) != 0 {
                return None;
            }
            let max_resp_bytes = r.u32()?;
            if max_resp_bytes == 0 {
                return None;
            }
            let timeout_ms = r.u32()?;
            if timeout_ms == 0 || timeout_ms > OS_MAX_REPLY_TIMEOUT_MS {
                return None;
            }
            let plen = r.u16()? as usize;
            if plen > MAX_EGRESS_PATH_LEN {
                return None;
            }
            let path = r.bytes(plen)?;
            if !is_valid_egress_request_path(path) {
                return None;
            }
            let blen = r.u16()? as usize;
            if blen > MAX_USER_CMD_PAYLOAD_LEN {
                return None;
            }
            let body = r.bytes(blen)?;
            if (method_bit == EGRESS_METHOD_GET || method_bit == EGRESS_METHOD_HEAD)
                && !body.is_empty()
            {
                return None;
            }
            WorkerCapReq::UserEgress {
                app,
                app_version,
                obj,
                host,
                method_bit,
                max_resp_bytes,
                timeout_ms,
                path,
                body,
            }
        }
        _ => return None,
    };
    r.finish_exact()?;
    Some(req)
}

/// Wire opcodes spoken between `wasm-worker-{0,1}` (client) and `wasm-sys` (server) over `SHM_SYS_WORKER{0,1}`.
pub const WORKER_SYS_OP_QUERY_DB: u8 = 1;
pub const WORKER_SYS_OP_DO_GET: u8 = 2;
pub const WORKER_SYS_OP_DO_PUT: u8 = 3;
pub const WORKER_SYS_OP_DO_UNLOCK: u8 = 4;

/// Decoded capability IPC request sent by `wasm-worker` to `wasm-sys` (`mini-neon`) after `CapGate`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkerSysReq<'a> {
    QueryDb {
        timeline: &'a [u8],
        sql: &'a [u8],
        max_rows: u32,
        scope_col: &'a [u8],
        scope_val: &'a [u8],
    },
    DoGet {
        full_key: &'a [u8],
        lock_rw: bool,
    },
    DoPut {
        full_key: &'a [u8],
        expected_ver: u64,
        state: &'a [u8],
    },
    DoUnlock {
        full_key: &'a [u8],
    },
}

/// Validate a user DB timeline identifier (`u/<app>/<db>/<branch>`, supporting hierarchical
/// branches like `pr/42`, strictly disjoint from `:5432` system branch names which never contain `/`).
pub fn is_valid_user_db_timeline(tl: &[u8]) -> bool {
    if tl.len() < 7 || tl.len() > MAX_USER_DB_TIMELINE_LEN || !tl.starts_with(b"u/") {
        return false;
    }
    let rest = &tl[2..];
    let mut parts = rest.splitn(3, |&b| b == b'/');
    let (Some(app), Some(db), Some(br)) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    is_valid_app_name(app) && is_valid_app_name(db) && is_valid_lease_key(br) && br.len() <= 32
}

/// Validate a composite Durable Object storage key (`<app>:<obj>:<instance_key>`).
pub fn is_valid_do_full_key(k: &[u8]) -> bool {
    if k.len() < 5 || k.len() > MAX_DO_KEY_LEN + 68 {
        return false;
    }
    let Some(c1) = k.iter().position(|&b| b == b':') else {
        return false;
    };
    let app = &k[..c1];
    let rest = &k[c1 + 1..];
    let Some(c2) = rest.iter().position(|&b| b == b':') else {
        return false;
    };
    let obj = &rest[..c2];
    let inst = &rest[c2 + 1..];
    is_valid_app_name(app)
        && is_valid_app_name(obj)
        && !inst.is_empty()
        && inst.len() <= MAX_DO_KEY_LEN
        && is_valid_lease_key(inst)
}

pub fn encode_worker_sys_query_db(
    buf: &mut [u8],
    timeline: &[u8],
    sql: &[u8],
    max_rows: u32,
    scope_col: &[u8],
    scope_val: &[u8],
) -> Option<usize> {
    if !is_valid_user_db_timeline(timeline)
        || sql.is_empty()
        || sql.len() > MAX_USER_DB_SQL_LEN
        || max_rows == 0
        || max_rows > OS_MAX_DB_MAX_ROWS
    {
        return None;
    }
    if scope_col.is_empty() != scope_val.is_empty() {
        return None;
    }
    if !scope_col.is_empty()
        && (!is_valid_sql_ident(scope_col)
            || scope_val.len() > MAX_DO_KEY_LEN
            || scope_val.iter().any(|&b| b < 0x20 || b == 0x7F))
    {
        return None;
    }
    let mut w = WireWriter::new(buf);
    w.u8(WORKER_SYS_OP_QUERY_DB)?;
    w.u8(u8::try_from(timeline.len()).ok()?)?;
    w.bytes(timeline)?;
    w.u32(max_rows)?;
    w.u8(u8::try_from(scope_col.len()).ok()?)?;
    w.bytes(scope_col)?;
    w.u8(u8::try_from(scope_val.len()).ok()?)?;
    w.bytes(scope_val)?;
    w.u16(u16::try_from(sql.len()).ok()?)?;
    w.bytes(sql)?;
    Some(w.finish())
}

pub fn encode_worker_sys_do_get(buf: &mut [u8], full_key: &[u8], lock_rw: bool) -> Option<usize> {
    if !is_valid_do_full_key(full_key) {
        return None;
    }
    let mut w = WireWriter::new(buf);
    w.u8(WORKER_SYS_OP_DO_GET)?;
    w.u8(u8::from(lock_rw))?;
    w.u16(u16::try_from(full_key.len()).ok()?)?;
    w.bytes(full_key)?;
    Some(w.finish())
}

pub fn encode_worker_sys_do_unlock(buf: &mut [u8], full_key: &[u8]) -> Option<usize> {
    if !is_valid_do_full_key(full_key) {
        return None;
    }
    let mut w = WireWriter::new(buf);
    w.u8(WORKER_SYS_OP_DO_UNLOCK)?;
    w.u16(u16::try_from(full_key.len()).ok()?)?;
    w.bytes(full_key)?;
    Some(w.finish())
}

pub fn encode_worker_sys_do_put(
    buf: &mut [u8],
    full_key: &[u8],
    expected_ver: u64,
    state: &[u8],
) -> Option<usize> {
    if !is_valid_do_full_key(full_key) || state.len() > MAX_DO_STATE_BYTES {
        return None;
    }
    let mut w = WireWriter::new(buf);
    w.u8(WORKER_SYS_OP_DO_PUT)?;
    w.u16(u16::try_from(full_key.len()).ok()?)?;
    w.bytes(full_key)?;
    w.u64(expected_ver)?;
    w.u16(u16::try_from(state.len()).ok()?)?;
    w.bytes(state)?;
    Some(w.finish())
}

pub fn decode_worker_sys_req(buf: &[u8]) -> Option<WorkerSysReq<'_>> {
    let mut r = WireReader::new(buf);
    let op = r.u8()?;
    let req = match op {
        WORKER_SYS_OP_QUERY_DB => {
            let tlen = r.u8()? as usize;
            let timeline = r.bytes(tlen)?;
            if !is_valid_user_db_timeline(timeline) {
                return None;
            }
            let max_rows = r.u32()?;
            if max_rows == 0 || max_rows > OS_MAX_DB_MAX_ROWS {
                return None;
            }
            let sclen = r.u8()? as usize;
            let scope_col = r.bytes(sclen)?;
            let svlen = r.u8()? as usize;
            let scope_val = r.bytes(svlen)?;
            if scope_col.is_empty() != scope_val.is_empty() {
                return None;
            }
            if !scope_col.is_empty()
                && (!is_valid_sql_ident(scope_col)
                    || scope_val.len() > MAX_DO_KEY_LEN
                    || scope_val.iter().any(|&b| b < 0x20 || b == 0x7F))
            {
                return None;
            }
            let qlen = r.u16()? as usize;
            if qlen == 0 || qlen > MAX_USER_DB_SQL_LEN {
                return None;
            }
            let sql = r.bytes(qlen)?;
            WorkerSysReq::QueryDb {
                timeline,
                sql,
                max_rows,
                scope_col,
                scope_val,
            }
        }
        WORKER_SYS_OP_DO_GET => {
            let lock_rw = match r.u8()? {
                0 => false,
                1 => true,
                _ => return None,
            };
            let klen = r.u16()? as usize;
            let full_key = r.bytes(klen)?;
            if !is_valid_do_full_key(full_key) {
                return None;
            }
            WorkerSysReq::DoGet { full_key, lock_rw }
        }
        WORKER_SYS_OP_DO_UNLOCK => {
            let klen = r.u16()? as usize;
            let full_key = r.bytes(klen)?;
            if !is_valid_do_full_key(full_key) {
                return None;
            }
            WorkerSysReq::DoUnlock { full_key }
        }
        WORKER_SYS_OP_DO_PUT => {
            let klen = r.u16()? as usize;
            let full_key = r.bytes(klen)?;
            if !is_valid_do_full_key(full_key) {
                return None;
            }
            let expected_ver = r.u64()?;
            let slen = r.u16()? as usize;
            if slen > MAX_DO_STATE_BYTES {
                return None;
            }
            let state = r.bytes(slen)?;
            WorkerSysReq::DoPut {
                full_key,
                expected_ver,
                state,
            }
        }
        _ => return None,
    };
    r.finish_exact()?;
    Some(req)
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
    let mut w = WireWriter::new(buf);
    w.u8(TAG_IN_HTTP_REQ)?;
    w.u64(req_id)?;
    w.u16(mlen)?;
    w.u16(plen)?;
    w.u16(blen)?;
    w.bytes(method)?;
    w.bytes(path)?;
    w.bytes(body)?;
    Some(w.finish())
}

/// Encode `ActorInput::HttpReqV2`
/// (`[TAG=10 | req_id:u64 | now_unix_ms:u64 | rand_seed:32B | mlen:u16 | plen:u16 | hlen:u16 | blen:u32 | m | p | h | b]`).
#[allow(clippy::too_many_arguments)]
pub fn encode_http_input_v2(
    buf: &mut [u8],
    req_id: u64,
    now_unix_ms: u64,
    rand_seed: &[u8; 32],
    method: &[u8],
    path: &[u8],
    headers: &[u8],
    body: &[u8],
) -> Option<usize> {
    if headers.len() > MAX_HTTP_HEADER_BYTES
        || body.len() > MAX_HTTP_REQ_BODY_LEN_V2
        || !validate_http_headers_wire(headers, false)
    {
        return None;
    }
    let mlen = u16::try_from(method.len()).ok()?;
    let plen = u16::try_from(path.len()).ok()?;
    let hlen = u16::try_from(headers.len()).ok()?;
    let blen = u32::try_from(body.len()).ok()?;
    let mut w = WireWriter::new(buf);
    w.u8(TAG_IN_HTTP_REQ_V2)?;
    w.u64(req_id)?;
    w.u64(now_unix_ms)?;
    w.bytes(rand_seed)?;
    w.u16(mlen)?;
    w.u16(plen)?;
    w.u16(hlen)?;
    w.u32(blen)?;
    w.bytes(method)?;
    w.bytes(path)?;
    w.bytes(headers)?;
    w.bytes(body)?;
    Some(w.finish())
}

/// Encode `ActorInput::EgressDone` (`[TAG_IN_EGRESS_DONE | io_id:u64 | status:u16 | blen:u16 | body]`).
pub fn encode_egress_done(buf: &mut [u8], io_id: u64, status: u16, body: &[u8]) -> Option<usize> {
    if body.len() > MAX_EGRESS_BODY_LEN {
        return None;
    }
    let blen = u16::try_from(body.len()).ok()?;
    let mut w = WireWriter::new(buf);
    w.u8(TAG_IN_EGRESS_DONE)?;
    w.u64(io_id)?;
    w.u16(status)?;
    w.u16(blen)?;
    w.bytes(body)?;
    Some(w.finish())
}

/// Encode `ActorInput::PgQuery` (`[TAG_IN_PG_QUERY | req_id:u64 | blen:u16 | qlen:u16 | branch | sql]`).
pub fn encode_pg_input(buf: &mut [u8], req_id: u64, branch: &[u8], sql: &[u8]) -> Option<usize> {
    if branch.is_empty() || branch.len() > MAX_PG_BRANCH_LEN || sql.len() > MAX_PG_QUERY_LEN {
        return None;
    }
    let blen = u16::try_from(branch.len()).ok()?;
    let qlen = u16::try_from(sql.len()).ok()?;
    let mut w = WireWriter::new(buf);
    w.u8(TAG_IN_PG_QUERY)?;
    w.u64(req_id)?;
    w.u16(blen)?;
    w.u16(qlen)?;
    w.bytes(branch)?;
    w.bytes(sql)?;
    Some(w.finish())
}

pub fn encode_blk_read_done(
    buf: &mut [u8],
    io_id: u64,
    ok: bool,
    data: &[u8; BLOCK_SIZE],
) -> Option<usize> {
    let mut w = WireWriter::new(buf);
    w.u8(TAG_IN_BLK_READ_DONE)?;
    w.u64(io_id)?;
    w.u8(ok as u8)?;
    w.bytes(data)?;
    Some(w.finish())
}

pub fn encode_blk_status_done(buf: &mut [u8], tag: u8, io_id: u64, ok: bool) -> Option<usize> {
    if tag != TAG_IN_BLK_WRITE_DONE && tag != TAG_IN_BLK_FLUSH_DONE {
        return None;
    }
    let mut w = WireWriter::new(buf);
    w.u8(tag)?;
    w.u64(io_id)?;
    w.u8(ok as u8)?;
    Some(w.finish())
}

pub fn encode_tick_input(buf: &mut [u8], now_ms: u64) -> Option<usize> {
    let mut w = WireWriter::new(buf);
    w.u8(TAG_IN_TICK)?;
    w.u64(now_ms)?;
    Some(w.finish())
}

pub fn encode_cluster_cfg(buf: &mut [u8], node_id: u64, cluster_size: u8) -> Option<usize> {
    if node_id == 0 || cluster_size == 0 {
        return None;
    }
    let mut w = WireWriter::new(buf);
    w.u8(TAG_IN_CLUSTER_CFG)?;
    w.u64(node_id)?;
    w.u8(cluster_size)?;
    Some(w.finish())
}

pub fn encode_peer_msg(buf: &mut [u8], from: u64, payload: &[u8]) -> Option<usize> {
    if payload.len() > MAX_PEER_MSG_LEN {
        return None;
    }
    let plen = u16::try_from(payload.len()).ok()?;
    let mut w = WireWriter::new(buf);
    w.u8(TAG_IN_PEER_MSG)?;
    w.u64(from)?;
    w.u16(plen)?;
    w.bytes(payload)?;
    Some(w.finish())
}

pub fn encode_cmd_err_input(buf: &mut [u8], io_id: u64, code: u8) -> Option<usize> {
    if !is_valid_cmd_err_code(code) {
        return None;
    }
    let mut w = WireWriter::new(buf);
    w.u8(TAG_IN_CMD_ERR)?;
    w.u64(io_id)?;
    w.u8(code)?;
    Some(w.finish())
}

/// Encode `ActorInput::UserCapDone` (`[TAG=17 | io_id:u64 | status:u16 | len:u32 | payload]`).
pub fn encode_user_cap_done(
    buf: &mut [u8],
    io_id: u64,
    status: u16,
    payload: &[u8],
) -> Option<usize> {
    if payload.len() > MAX_USER_EGRESS_RESP_BYTES {
        return None;
    }
    let len = u32::try_from(payload.len()).ok()?;
    let mut w = WireWriter::new(buf);
    w.u8(TAG_IN_USER_CAP_DONE)?;
    w.u64(io_id)?;
    w.u16(status)?;
    w.u32(len)?;
    w.bytes(payload)?;
    Some(w.finish())
}

/// Encode `ActorInput::DoCall` (`TAG_IN_DO_CALL = 18`).
#[allow(clippy::too_many_arguments)]
pub fn encode_do_call_input(
    buf: &mut [u8],
    call_id: u64,
    mode: u8,
    now_unix_ms: u64,
    rand_seed: &[u8; 32],
    key: &[u8],
    method: &[u8],
    state: &[u8],
    payload: &[u8],
) -> Option<usize> {
    if mode.count_ones() != 1
        || (mode & !DO_MODE_ALL_MASK) != 0
        || key.is_empty()
        || key.len() > MAX_DO_KEY_LEN
        || !is_valid_lease_key(key)
        || !is_valid_method_name(method)
        || state.len() > MAX_DO_STATE_BYTES
        || payload.len() > MAX_USER_CMD_PAYLOAD_LEN
    {
        return None;
    }
    let mut w = WireWriter::new(buf);
    w.u8(TAG_IN_DO_CALL)?;
    w.u64(call_id)?;
    w.u8(mode)?;
    w.u64(now_unix_ms)?;
    w.bytes(rand_seed)?;
    w.u8(u8::try_from(key.len()).ok()?)?;
    w.bytes(key)?;
    w.u8(u8::try_from(method.len()).ok()?)?;
    w.bytes(method)?;
    w.u16(u16::try_from(state.len()).ok()?)?;
    w.bytes(state)?;
    w.u32(u32::try_from(payload.len()).ok()?)?;
    w.bytes(payload)?;
    Some(w.finish())
}

/// Encode `ActorInput::UserDbQuery` (`TAG_IN_USER_DB_QUERY = 19`).
pub fn encode_user_db_query_input(
    buf: &mut [u8],
    req_id: u64,
    timeline: &[u8],
    sql: &[u8],
    max_rows: u32,
    scope_col: &[u8],
    scope_val: &[u8],
) -> Option<usize> {
    if !is_valid_user_db_timeline(timeline)
        || sql.is_empty()
        || sql.len() > MAX_USER_DB_SQL_LEN
        || max_rows == 0
        || max_rows > OS_MAX_DB_MAX_ROWS
        || scope_col.is_empty() != scope_val.is_empty()
    {
        return None;
    }
    if !scope_col.is_empty()
        && (!is_valid_sql_ident(scope_col)
            || scope_val.len() > MAX_DO_KEY_LEN
            || scope_val.iter().any(|&b| b < 0x20 || b == 0x7F))
    {
        return None;
    }
    let mut w = WireWriter::new(buf);
    w.u8(TAG_IN_USER_DB_QUERY)?;
    w.u64(req_id)?;
    w.u8(u8::try_from(timeline.len()).ok()?)?;
    w.bytes(timeline)?;
    w.u32(max_rows)?;
    w.u8(u8::try_from(scope_col.len()).ok()?)?;
    w.bytes(scope_col)?;
    w.u8(u8::try_from(scope_val.len()).ok()?)?;
    w.bytes(scope_val)?;
    w.u16(u16::try_from(sql.len()).ok()?)?;
    w.bytes(sql)?;
    Some(w.finish())
}

/// Encode `ActorInput::DoStateOp` (`TAG_IN_DO_STATE_OP = 20`).
pub fn encode_do_state_op_input(
    buf: &mut [u8],
    req_id: u64,
    op: u8,
    key: &[u8],
    expected_ver: u64,
    state: &[u8],
) -> Option<usize> {
    if !matches!(op, DO_STATE_OP_GET | DO_STATE_OP_PUT)
        || !is_valid_do_full_key(key)
        || state.len() > MAX_DO_STATE_BYTES
        || (op == DO_STATE_OP_GET && !state.is_empty())
    {
        return None;
    }
    let mut w = WireWriter::new(buf);
    w.u8(TAG_IN_DO_STATE_OP)?;
    w.u64(req_id)?;
    w.u8(op)?;
    w.u16(u16::try_from(key.len()).ok()?)?;
    w.bytes(key)?;
    w.u64(expected_ver)?;
    w.u16(u16::try_from(state.len()).ok()?)?;
    w.bytes(state)?;
    Some(w.finish())
}

/// Encode `ActorInput::DiskCfg` (`TAG_IN_DISK_CFG = 21`).
pub fn encode_disk_cfg(buf: &mut [u8], total_blocks: u64) -> Option<usize> {
    if total_blocks == 0 {
        return None;
    }
    let mut w = WireWriter::new(buf);
    w.u8(TAG_IN_DISK_CFG)?;
    w.u64(total_blocks)?;
    Some(w.finish())
}

pub fn decode_input(buf: &[u8]) -> Option<ActorInput<'_>> {
    let mut r = WireReader::new(buf);
    let tag = r.u8()?;
    let out = match tag {
        TAG_IN_HTTP_REQ => {
            let req_id = r.u64()?;
            let mlen = r.u16()? as usize;
            let plen = r.u16()? as usize;
            let blen = r.u16()? as usize;
            if blen > MAX_HTTP_REQ_BODY_LEN {
                return None;
            }
            ActorInput::HttpReq {
                req_id,
                method: r.bytes(mlen)?,
                path: r.bytes(plen)?,
                body: r.bytes(blen)?,
            }
        }
        TAG_IN_HTTP_REQ_V2 => {
            let req_id = r.u64()?;
            let now_unix_ms = r.u64()?;
            let seed_slice = r.bytes(32)?;
            let mut rand_seed = [0u8; 32];
            rand_seed.copy_from_slice(seed_slice);
            let mlen = r.u16()? as usize;
            let plen = r.u16()? as usize;
            let hlen = r.u16()? as usize;
            let blen = r.u32()? as usize;
            if hlen > MAX_HTTP_HEADER_BYTES || blen > MAX_HTTP_REQ_BODY_LEN_V2 {
                return None;
            }
            let method = r.bytes(mlen)?;
            let path = r.bytes(plen)?;
            let headers = r.bytes(hlen)?;
            let body = r.bytes(blen)?;
            if !validate_http_headers_wire(headers, false) {
                return None;
            }
            ActorInput::HttpReqV2 {
                req_id,
                now_unix_ms,
                rand_seed,
                method,
                path,
                headers,
                body,
            }
        }
        TAG_IN_BLK_READ_DONE => ActorInput::BlockReadDone {
            io_id: r.u64()?,
            ok: r.bool_u8()?,
            data: r.block()?,
        },
        TAG_IN_BLK_WRITE_DONE => ActorInput::BlockWriteDone {
            io_id: r.u64()?,
            ok: r.bool_u8()?,
        },
        TAG_IN_BLK_FLUSH_DONE => ActorInput::BlockFlushDone {
            io_id: r.u64()?,
            ok: r.bool_u8()?,
        },
        TAG_IN_TICK => ActorInput::Tick { now_ms: r.u64()? },
        TAG_IN_CLUSTER_CFG => {
            let node_id = r.u64()?;
            let cluster_size = r.u8()?;
            if node_id == 0 || cluster_size == 0 {
                return None;
            }
            ActorInput::ClusterCfg {
                node_id,
                cluster_size,
            }
        }
        TAG_IN_DISK_CFG => {
            let total_blocks = r.u64()?;
            if total_blocks == 0 {
                return None;
            }
            ActorInput::DiskCfg { total_blocks }
        }
        TAG_IN_PEER_MSG => {
            let from = r.u64()?;
            let plen = r.u16()? as usize;
            if plen > MAX_PEER_MSG_LEN {
                return None;
            }
            ActorInput::PeerMsg {
                from,
                payload: r.bytes(plen)?,
            }
        }
        TAG_IN_EGRESS_DONE => {
            let io_id = r.u64()?;
            let status = r.u16()?;
            let blen = r.u16()? as usize;
            if blen > MAX_EGRESS_BODY_LEN {
                return None;
            }
            ActorInput::EgressDone {
                io_id,
                status,
                body: r.bytes(blen)?,
            }
        }
        TAG_IN_PG_QUERY => {
            let req_id = r.u64()?;
            let blen = r.u16()? as usize;
            let qlen = r.u16()? as usize;
            if blen == 0 || blen > MAX_PG_BRANCH_LEN || qlen > MAX_PG_QUERY_LEN {
                return None;
            }
            ActorInput::PgQuery {
                req_id,
                branch: r.bytes(blen)?,
                sql: r.bytes(qlen)?,
            }
        }
        TAG_IN_CMD_ERR => {
            let io_id = r.u64()?;
            let code = r.u8()?;
            if !is_valid_cmd_err_code(code) {
                return None;
            }
            ActorInput::CmdErr { io_id, code }
        }
        TAG_IN_USER_CAP_DONE => {
            let io_id = r.u64()?;
            let status = r.u16()?;
            let len = r.u32()? as usize;
            if len > MAX_USER_EGRESS_RESP_BYTES {
                return None;
            }
            ActorInput::UserCapDone {
                io_id,
                status,
                payload: r.bytes(len)?,
            }
        }
        TAG_IN_DO_CALL => {
            let call_id = r.u64()?;
            let mode = r.u8()?;
            if mode.count_ones() != 1 || (mode & !DO_MODE_ALL_MASK) != 0 {
                return None;
            }
            let now_unix_ms = r.u64()?;
            let seed_slice = r.bytes(32)?;
            let mut rand_seed = [0u8; 32];
            rand_seed.copy_from_slice(seed_slice);
            let klen = r.u8()? as usize;
            let key = r.bytes(klen)?;
            if key.is_empty() || key.len() > MAX_DO_KEY_LEN || !is_valid_lease_key(key) {
                return None;
            }
            let mlen = r.u8()? as usize;
            let method = r.bytes(mlen)?;
            if !is_valid_method_name(method) {
                return None;
            }
            let slen = r.u16()? as usize;
            if slen > MAX_DO_STATE_BYTES {
                return None;
            }
            let state = r.bytes(slen)?;
            let plen = r.u32()? as usize;
            if plen > MAX_USER_CMD_PAYLOAD_LEN {
                return None;
            }
            let payload = r.bytes(plen)?;
            ActorInput::DoCall {
                call_id,
                mode,
                now_unix_ms,
                rand_seed,
                key,
                method,
                state,
                payload,
            }
        }
        TAG_IN_USER_DB_QUERY => {
            let req_id = r.u64()?;
            let tlen = r.u8()? as usize;
            let timeline = r.bytes(tlen)?;
            if !is_valid_user_db_timeline(timeline) {
                return None;
            }
            let max_rows = r.u32()?;
            if max_rows == 0 || max_rows > OS_MAX_DB_MAX_ROWS {
                return None;
            }
            let sclen = r.u8()? as usize;
            let scope_col = r.bytes(sclen)?;
            let svlen = r.u8()? as usize;
            let scope_val = r.bytes(svlen)?;
            if scope_col.is_empty() != scope_val.is_empty() {
                return None;
            }
            if !scope_col.is_empty()
                && (!is_valid_sql_ident(scope_col)
                    || scope_val.len() > MAX_DO_KEY_LEN
                    || scope_val.iter().any(|&b| b < 0x20 || b == 0x7F))
            {
                return None;
            }
            let qlen = r.u16()? as usize;
            if qlen == 0 || qlen > MAX_USER_DB_SQL_LEN {
                return None;
            }
            let sql = r.bytes(qlen)?;
            ActorInput::UserDbQuery {
                req_id,
                timeline,
                sql,
                max_rows,
                scope_col,
                scope_val,
            }
        }
        TAG_IN_DO_STATE_OP => {
            let req_id = r.u64()?;
            let op = r.u8()?;
            if !matches!(op, DO_STATE_OP_GET | DO_STATE_OP_PUT) {
                return None;
            }
            let klen = r.u16()? as usize;
            let key = r.bytes(klen)?;
            if !is_valid_do_full_key(key) {
                return None;
            }
            let expected_ver = r.u64()?;
            let slen = r.u16()? as usize;
            if slen > MAX_DO_STATE_BYTES || (op == DO_STATE_OP_GET && slen != 0) {
                return None;
            }
            let state = r.bytes(slen)?;
            ActorInput::DoStateOp {
                req_id,
                op,
                key,
                expected_ver,
                state,
            }
        }
        _ => return None,
    };
    r.finish_exact()?;
    Some(out)
}

pub fn encode_cmd_blk_read(buf: &mut [u8], io_id: u64, lba: u64) -> Option<usize> {
    let mut w = WireWriter::new(buf);
    w.u8(TAG_CMD_BLK_READ)?;
    w.u64(io_id)?;
    w.u64(lba)?;
    Some(w.finish())
}

pub fn encode_cmd_blk_write(
    buf: &mut [u8],
    io_id: u64,
    lba: u64,
    data: &[u8; BLOCK_SIZE],
) -> Option<usize> {
    let mut w = WireWriter::new(buf);
    w.u8(TAG_CMD_BLK_WRITE)?;
    w.u64(io_id)?;
    w.u64(lba)?;
    w.bytes(data)?;
    Some(w.finish())
}

pub fn encode_cmd_blk_flush(buf: &mut [u8], io_id: u64) -> Option<usize> {
    let mut w = WireWriter::new(buf);
    w.u8(TAG_CMD_BLK_FLUSH)?;
    w.u64(io_id)?;
    Some(w.finish())
}

pub fn encode_cmd_reply_http(
    buf: &mut [u8],
    req_id: u64,
    status: u16,
    body: &[u8],
) -> Option<usize> {
    let blen = u16::try_from(body.len()).ok()?;
    let mut w = WireWriter::new(buf);
    w.u8(TAG_CMD_REPLY_HTTP)?;
    w.u64(req_id)?;
    w.u16(status)?;
    w.u16(blen)?;
    w.bytes(body)?;
    Some(w.finish())
}

pub fn encode_cmd_reply_http_v2(
    buf: &mut [u8],
    req_id: u64,
    status: u16,
    headers: &[u8],
    body: &[u8],
) -> Option<usize> {
    if headers.len() > MAX_HTTP_HEADER_BYTES
        || body.len() > MAX_HTTP_RESP_BODY_LEN_V2
        || !validate_http_headers_wire(headers, true)
    {
        return None;
    }
    let hlen = u16::try_from(headers.len()).ok()?;
    let blen = u32::try_from(body.len()).ok()?;
    let mut w = WireWriter::new(buf);
    w.u8(TAG_CMD_REPLY_HTTP_V2)?;
    w.u64(req_id)?;
    w.u16(status)?;
    w.u16(hlen)?;
    w.u32(blen)?;
    w.bytes(headers)?;
    w.bytes(body)?;
    Some(w.finish())
}

pub fn encode_cmd_reply_do(
    buf: &mut [u8],
    call_id: u64,
    status: u16,
    save_state: bool,
    state: &[u8],
    body: &[u8],
) -> Option<usize> {
    if state.len() > MAX_DO_STATE_BYTES || body.len() > MAX_USER_EGRESS_RESP_BYTES {
        return None;
    }
    if !save_state && !state.is_empty() {
        return None;
    }
    let mut w = WireWriter::new(buf);
    w.u8(TAG_CMD_REPLY_DO)?;
    w.u64(call_id)?;
    w.u16(status)?;
    w.u8(u8::from(save_state))?;
    w.u16(u16::try_from(state.len()).ok()?)?;
    w.u32(u32::try_from(body.len()).ok()?)?;
    w.bytes(state)?;
    w.bytes(body)?;
    Some(w.finish())
}

pub fn encode_cmd_send_peer(buf: &mut [u8], to: u64, payload: &[u8]) -> Option<usize> {
    if payload.len() > MAX_PEER_MSG_LEN {
        return None;
    }
    let plen = u16::try_from(payload.len()).ok()?;
    let mut w = WireWriter::new(buf);
    w.u8(TAG_CMD_SEND_PEER)?;
    w.u64(to)?;
    w.u16(plen)?;
    w.bytes(payload)?;
    Some(w.finish())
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
    let mut w = WireWriter::new(buf);
    w.u8(TAG_CMD_EGRESS_HTTP)?;
    w.u64(io_id)?;
    w.u16(target_id)?;
    w.u16(mlen)?;
    w.u16(plen)?;
    w.u16(blen)?;
    w.bytes(method)?;
    w.bytes(path)?;
    w.bytes(body)?;
    Some(w.finish())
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
    let mut w = WireWriter::new(buf);
    w.u8(tag)?;
    w.u64(io_id)?;
    w.u8(op)?;
    w.u8(tlen)?;
    w.bytes(target)?;
    w.u16(plen)?;
    w.bytes(payload)?;
    Some(w.finish())
}

pub fn decode_cmd(buf: &[u8]) -> Option<ActorCmd<'_>> {
    let mut r = WireReader::new(buf);
    let tag = r.u8()?;
    let out = match tag {
        TAG_CMD_BLK_READ => ActorCmd::BlockRead {
            io_id: r.u64()?,
            lba: r.u64()?,
        },
        TAG_CMD_BLK_WRITE => ActorCmd::BlockWrite {
            io_id: r.u64()?,
            lba: r.u64()?,
            data: r.block()?,
        },
        TAG_CMD_BLK_FLUSH => ActorCmd::BlockFlush { io_id: r.u64()? },
        TAG_CMD_REPLY_HTTP => {
            let req_id = r.u64()?;
            let status = r.u16()?;
            let blen = r.u16()? as usize;
            ActorCmd::ReplyHttp {
                req_id,
                status,
                body: r.bytes(blen)?,
            }
        }
        TAG_CMD_REPLY_HTTP_V2 => {
            let req_id = r.u64()?;
            let status = r.u16()?;
            let hlen = r.u16()? as usize;
            let blen = r.u32()? as usize;
            if hlen > MAX_HTTP_HEADER_BYTES || blen > MAX_HTTP_RESP_BODY_LEN_V2 {
                return None;
            }
            let headers = r.bytes(hlen)?;
            let body = r.bytes(blen)?;
            if !validate_http_headers_wire(headers, true) {
                return None;
            }
            ActorCmd::ReplyHttpV2 {
                req_id,
                status,
                headers,
                body,
            }
        }
        TAG_CMD_REPLY_DO => {
            let call_id = r.u64()?;
            let status = r.u16()?;
            let save_state = r.bool_u8()?;
            let slen = r.u16()? as usize;
            let blen = r.u32()? as usize;
            if slen > MAX_DO_STATE_BYTES
                || blen > MAX_USER_EGRESS_RESP_BYTES
                || (!save_state && slen != 0)
            {
                return None;
            }
            let state = r.bytes(slen)?;
            let body = r.bytes(blen)?;
            ActorCmd::ReplyDo {
                call_id,
                status,
                save_state,
                state,
                body,
            }
        }
        TAG_CMD_SEND_PEER => {
            let to = r.u64()?;
            let plen = r.u16()? as usize;
            if plen > MAX_PEER_MSG_LEN {
                return None;
            }
            ActorCmd::SendPeer {
                to,
                payload: r.bytes(plen)?,
            }
        }
        TAG_CMD_EGRESS_HTTP => {
            let io_id = r.u64()?;
            let target_id = r.u16()?;
            let mlen = r.u16()? as usize;
            let plen = r.u16()? as usize;
            let blen = r.u16()? as usize;
            if plen > MAX_EGRESS_PATH_LEN || blen > MAX_EGRESS_BODY_LEN {
                return None;
            }
            ActorCmd::EgressHttp {
                io_id,
                target_id,
                method: r.bytes(mlen)?,
                path: r.bytes(plen)?,
                body: r.bytes(blen)?,
            }
        }
        t if is_user_cap_cmd_tag(t) => {
            let io_id = r.u64()?;
            let op = r.u8()?;
            let tlen = r.u8()? as usize;
            if tlen > MAX_USER_CMD_TARGET_LEN {
                return None;
            }
            let target = r.bytes(tlen)?;
            let plen = r.u16()? as usize;
            if plen > MAX_USER_CMD_PAYLOAD_LEN {
                return None;
            }
            ActorCmd::UserCap {
                tag: t,
                io_id,
                op,
                target,
                payload: r.bytes(plen)?,
            }
        }
        _ => return None,
    };
    r.finish_exact()?;
    Some(out)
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
    /// Commands `< 65535` bytes use a 2-byte LE length prefix; commands `>= 65535` bytes
    /// (up to `MAX_USER_ACTOR_IO_LEN`) use the canonical `0xFFFF` escape + 4-byte LE length.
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
        if written > self.buf.len() - start || written > MAX_USER_ACTOR_IO_LEN {
            return false;
        }
        let Some(next_count) = self.count.checked_add(1) else {
            return false;
        };
        if written < usize::from(u16::MAX) {
            let len_u16 = written as u16;
            self.buf[self.pos..start].copy_from_slice(&len_u16.to_le_bytes());
            self.pos = start + written;
            self.count = next_count;
            true
        } else {
            // Shift payload right by 4 bytes to insert the canonical `[0xFFFF | len: u32 LE]` header.
            let Some(ext_start) = self.pos.checked_add(6) else {
                return false;
            };
            let Some(ext_end) = ext_start.checked_add(written) else {
                return false;
            };
            if ext_end > self.buf.len() {
                return false;
            }
            self.buf.copy_within(start..start + written, ext_start);
            self.buf[self.pos..self.pos + 2].copy_from_slice(&u16::MAX.to_le_bytes());
            self.buf[self.pos + 2..ext_start].copy_from_slice(&(written as u32).to_le_bytes());
            self.pos = ext_end;
            self.count = next_count;
            true
        }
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
    pub fn push_reply_http_v2(
        &mut self,
        req_id: u64,
        status: u16,
        headers: &[u8],
        body: &[u8],
    ) -> bool {
        if self.overflowed {
            return false;
        }
        // Fast direct-write path when the exact ReplyHttpV2 length (`17 + hlen + blen`) is >= 65535:
        // avoids a 266 KiB `copy_within` inside Wasm linear memory.
        let Some(exact_len) = 17usize
            .checked_add(headers.len())
            .and_then(|n| n.checked_add(body.len()))
        else {
            return false;
        };
        if exact_len >= usize::from(u16::MAX) {
            if exact_len > MAX_USER_ACTOR_IO_LEN {
                return false;
            }
            let Some(ext_start) = self.pos.checked_add(6) else {
                return false;
            };
            let Some(ext_end) = ext_start.checked_add(exact_len) else {
                return false;
            };
            if ext_end > self.buf.len() {
                return false;
            }
            let Some(next_count) = self.count.checked_add(1) else {
                return false;
            };
            let Some(written) =
                encode_cmd_reply_http_v2(&mut self.buf[ext_start..ext_end], req_id, status, headers, body)
            else {
                return false;
            };
            if written != exact_len {
                return false;
            }
            self.buf[self.pos..self.pos + 2].copy_from_slice(&u16::MAX.to_le_bytes());
            self.buf[self.pos + 2..ext_start].copy_from_slice(&(written as u32).to_le_bytes());
            self.pos = ext_end;
            self.count = next_count;
            true
        } else {
            self.push_with(|b| encode_cmd_reply_http_v2(b, req_id, status, headers, body))
        }
    }

    #[must_use]
    pub fn push_reply_do(
        &mut self,
        call_id: u64,
        status: u16,
        save_state: bool,
        state: &[u8],
        body: &[u8],
    ) -> bool {
        self.push_with(|b| encode_cmd_reply_do(b, call_id, status, save_state, state, body))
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

/// Parse the byte range `(cmd_range, next_pos)` of a single framed command entry starting at `pos`
/// inside a command batch buffer. Handles both 2-byte (`< 65535`) and canonical `0xFFFF + u32 LE`
/// (`65535..=MAX_USER_ACTOR_IO_LEN`) length prefixes with checked arithmetic.
pub fn next_cmd_batch_range(
    buf: &[u8],
    pos: usize,
) -> Option<(core::ops::Range<usize>, usize)> {
    let len_end = pos.checked_add(2)?;
    if len_end > buf.len() {
        return None;
    }
    let raw_len = u16::from_le_bytes([buf[pos], buf[pos + 1]]);
    let (start, clen) = if raw_len == u16::MAX {
        let ext_end = len_end.checked_add(4)?;
        if ext_end > buf.len() {
            return None;
        }
        let ext = u32::from_le_bytes([
            buf[len_end],
            buf[len_end + 1],
            buf[len_end + 2],
            buf[len_end + 3],
        ]) as usize;
        if ext < usize::from(u16::MAX) || ext > MAX_USER_ACTOR_IO_LEN {
            return None;
        }
        (ext_end, ext)
    } else {
        (len_end, raw_len as usize)
    };
    let end = start.checked_add(clen)?;
    if end > buf.len() {
        return None;
    }
    Some((start..end, end))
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
        let (range, next_pos) = next_cmd_batch_range(buf, pos)?;
        decode_cmd(&buf[range])?;
        pos = next_pos;
    }
    (pos == buf.len()).then_some(count)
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
        let (range, next_pos) = next_cmd_batch_range(self.buf, self.pos)?;
        self.pos = next_pos;
        self.remaining -= 1;
        decode_cmd(&self.buf[range])
    }
}

/// Maximum ACME HTTP-01 challenge token length (RFC 8555 base64url token).
pub const MAX_ACME_TOKEN_LEN: usize = 128;
/// Maximum ACME HTTP-01 key authorization length (`<token>.<thumbprint>`).
pub const MAX_ACME_KEY_AUTH_LEN: usize = 256;

/// Validate an ACME HTTP-01 challenge token (1..=128 URL-safe RFC 8555 characters).
pub fn is_valid_acme_token(tok: &[u8]) -> bool {
    !tok.is_empty()
        && tok.len() <= MAX_ACME_TOKEN_LEN
        && tok
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// Validate an ACME HTTP-01 key authorization value (`1..=256`, base64url + `.`).
pub fn is_valid_acme_key_auth(val: &[u8]) -> bool {
    !val.is_empty()
        && val.len() <= MAX_ACME_KEY_AUTH_LEN
        && val
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Decoded `INGRESS_CTL_APP_SYNC_ROUTE` payload sent from `tlsd` -> `ingressd`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedIngressRoute<'a> {
    pub app: &'a [u8],
    pub object: &'a [u8],
    pub host: &'a [u8],
    pub path_prefix: &'a [u8],
}

/// Encode `INGRESS_CTL_APP_SYNC_ROUTE` payload (`[app_len:u8 | obj_len:u8 | host_len:u8 | path_len:u8 | app | obj | host | path]`).
pub fn encode_ingress_route_ctl(
    buf: &mut [u8],
    app: &[u8],
    object: &[u8],
    host: &[u8],
    path_prefix: &[u8],
) -> Option<usize> {
    if !is_valid_app_name(app)
        || !is_valid_app_name(object)
        || !crate::is_valid_hostname(host)
        || !crate::is_valid_route_path_prefix(path_prefix)
    {
        return None;
    }
    let mut w = WireWriter::new(buf);
    w.u8(u8::try_from(app.len()).ok()?)?;
    w.u8(u8::try_from(object.len()).ok()?)?;
    w.u8(u8::try_from(host.len()).ok()?)?;
    w.u8(u8::try_from(path_prefix.len()).ok()?)?;
    w.bytes(app)?;
    w.bytes(object)?;
    w.bytes(host)?;
    w.bytes(path_prefix)?;
    Some(w.finish())
}

/// Decode `INGRESS_CTL_APP_SYNC_ROUTE` payload with exact length & canonical route grammar checks.
pub fn decode_ingress_route_ctl(buf: &[u8]) -> Option<DecodedIngressRoute<'_>> {
    let mut r = WireReader::new(buf);
    let alen = r.u8()? as usize;
    let olen = r.u8()? as usize;
    let hlen = r.u8()? as usize;
    let plen = r.u8()? as usize;
    if hlen == 0 || hlen > 253 || plen == 0 || plen > 128 {
        return None;
    }
    let app = r.bytes(alen)?;
    let object = r.bytes(olen)?;
    let host = r.bytes(hlen)?;
    let path_prefix = r.bytes(plen)?;
    r.finish_exact()?;
    if !is_valid_app_name(app)
        || !is_valid_app_name(object)
        || !crate::is_valid_hostname(host)
        || !crate::is_valid_route_path_prefix(path_prefix)
    {
        return None;
    }
    Some(DecodedIngressRoute {
        app,
        object,
        host,
        path_prefix,
    })
}

/// Encode `INGRESS_CTL_SET_ACME` payload (`[tok_len:u8 | val_len:u16 | tok | val]`).
/// When `key_auth` is empty, represents deletion (`arg == 0`).
pub fn encode_ingress_acme_ctl(buf: &mut [u8], token: &[u8], key_auth: &[u8]) -> Option<usize> {
    if !is_valid_acme_token(token) || (!key_auth.is_empty() && !is_valid_acme_key_auth(key_auth)) {
        return None;
    }
    let mut w = WireWriter::new(buf);
    w.u8(u8::try_from(token.len()).ok()?)?;
    w.u16(u16::try_from(key_auth.len()).ok()?)?;
    w.bytes(token)?;
    w.bytes(key_auth)?;
    Some(w.finish())
}

/// Decode `INGRESS_CTL_SET_ACME` payload with exact length & character validation.
pub fn decode_ingress_acme_ctl(buf: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut r = WireReader::new(buf);
    let tlen = r.u8()? as usize;
    let vlen = r.u16()? as usize;
    let token = r.bytes(tlen)?;
    let key_auth = r.bytes(vlen)?;
    r.finish_exact()?;
    if !is_valid_acme_token(token) || (!key_auth.is_empty() && !is_valid_acme_key_auth(key_auth)) {
        return None;
    }
    Some((token, key_auth))
}
