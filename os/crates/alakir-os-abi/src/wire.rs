//! Binary wire codecs for `ActorInput`, `ActorCmd`, `CmdBatchWriter` / `CmdBatchIter`,
//! and `netd` / `tlsd` <-> `wasm-sys` IPC payloads.
//!
//! Every decoder enforces exact byte length (zero trailing bytes) and checked arithmetic.

use crate::{
    BLOCK_SIZE, CMD_ERR_CAP_DENIED, CMD_ERR_NOT_IMPLEMENTED, MAX_EGRESS_BODY_LEN,
    MAX_EGRESS_PATH_LEN, MAX_HTTP_REQ_BODY_LEN, MAX_PEER_MSG_LEN, MAX_PG_BRANCH_LEN,
    MAX_PG_QUERY_LEN, MAX_USER_CMD_PAYLOAD_LEN, MAX_USER_CMD_TARGET_LEN,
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedEgress<'a> {
    pub target_id: u16,
    pub method: &'a [u8],
    pub path: &'a [u8],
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
    if !matches!(code, CMD_ERR_CAP_DENIED | CMD_ERR_NOT_IMPLEMENTED) {
        return None;
    }
    let mut w = WireWriter::new(buf);
    w.u8(TAG_IN_CMD_ERR)?;
    w.u64(io_id)?;
    w.u8(code)?;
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
            if !matches!(code, CMD_ERR_CAP_DENIED | CMD_ERR_NOT_IMPLEMENTED) {
                return None;
            }
            ActorInput::CmdErr { io_id, code }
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
    let mut r = WireReader::new(buf);
    let count = r.u16()?;
    for _ in 0..count {
        let clen = r.u16()? as usize;
        decode_cmd(r.bytes(clen)?)?;
    }
    r.finish_exact()?;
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
