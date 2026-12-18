#![no_std]

//! Compact, zero-dependency binary ABI shared between:
//!   1. `alakir-wasm-sys` (EL0 Wasmtime host) and `wasm32-unknown-unknown` System Wasm actors
//!   2. `alakir-netd` and `alakir-wasm-sys` over their dedicated 4 KiB `SharedPage`

pub const BLOCK_SIZE: usize = 4096;

/// Tags for `ActorInput` encoded into Wasm linear memory.
pub const TAG_IN_HTTP_REQ: u8 = 1;
pub const TAG_IN_BLK_READ_DONE: u8 = 2;
pub const TAG_IN_BLK_WRITE_DONE: u8 = 3;
pub const TAG_IN_BLK_FLUSH_DONE: u8 = 4;

/// Tags for `ActorCmd` returned from `alakir_step`.
pub const TAG_CMD_BLK_READ: u8 = 1;
pub const TAG_CMD_BLK_WRITE: u8 = 2;
pub const TAG_CMD_BLK_FLUSH: u8 = 3;
pub const TAG_CMD_REPLY_HTTP: u8 = 4;
pub const TAG_CMD_SHUTDOWN: u8 = 5;

/// IPC opcode from `netd` -> `wasm-sys` over `#wasm`.
/// Request payload sits in `SHM_NET_WASM`: `[method_len: u16 | path_len: u16 | method | path]`.
/// Reply words: `[http_status: u64, body_len: u64, shutdown_flag: u64, 0]`, body in `SHM_NET_WASM[0..body_len]`.
pub const WASM_OP_HTTP: u64 = 1;

pub fn encode_http_input(buf: &mut [u8], method: &[u8], path: &[u8]) -> Option<usize> {
    let need = 1 + 2 + 2 + method.len() + path.len();
    if buf.len() < need || method.len() > u16::MAX as usize || path.len() > u16::MAX as usize {
        return None;
    }
    buf[0] = TAG_IN_HTTP_REQ;
    buf[1..3].copy_from_slice(&(method.len() as u16).to_le_bytes());
    buf[3..5].copy_from_slice(&(path.len() as u16).to_le_bytes());
    buf[5..5 + method.len()].copy_from_slice(method);
    buf[5 + method.len()..need].copy_from_slice(path);
    Some(need)
}

pub fn decode_http_input(buf: &[u8]) -> Option<(&[u8], &[u8])> {
    if buf.len() < 5 || buf[0] != TAG_IN_HTTP_REQ {
        return None;
    }
    let mlen = u16::from_le_bytes([buf[1], buf[2]]) as usize;
    let plen = u16::from_le_bytes([buf[3], buf[4]]) as usize;
    let end = 5usize.checked_add(mlen)?.checked_add(plen)?;
    if buf.len() < end {
        return None;
    }
    Some((&buf[5..5 + mlen], &buf[5 + mlen..end]))
}

pub fn encode_blk_read_done(buf: &mut [u8], ok: bool, data: &[u8]) -> Option<usize> {
    let need = 2 + data.len();
    if buf.len() < need {
        return None;
    }
    buf[0] = TAG_IN_BLK_READ_DONE;
    buf[1] = ok as u8;
    buf[2..need].copy_from_slice(data);
    Some(need)
}

pub fn encode_blk_status_done(buf: &mut [u8], tag: u8, ok: bool) -> Option<usize> {
    if buf.len() < 2 {
        return None;
    }
    buf[0] = tag;
    buf[1] = ok as u8;
    Some(2)
}

pub fn encode_cmd_blk_read(buf: &mut [u8], lba: u64) -> Option<usize> {
    if buf.len() < 9 {
        return None;
    }
    buf[0] = TAG_CMD_BLK_READ;
    buf[1..9].copy_from_slice(&lba.to_le_bytes());
    Some(9)
}

pub fn encode_cmd_blk_write(buf: &mut [u8], lba: u64, data: &[u8; BLOCK_SIZE]) -> Option<usize> {
    if buf.len() < 9 + BLOCK_SIZE {
        return None;
    }
    buf[0] = TAG_CMD_BLK_WRITE;
    buf[1..9].copy_from_slice(&lba.to_le_bytes());
    buf[9..9 + BLOCK_SIZE].copy_from_slice(data);
    Some(9 + BLOCK_SIZE)
}

pub fn encode_cmd_blk_flush(buf: &mut [u8]) -> Option<usize> {
    if buf.is_empty() {
        return None;
    }
    buf[0] = TAG_CMD_BLK_FLUSH;
    Some(1)
}

pub fn encode_cmd_reply_http(
    buf: &mut [u8],
    status: u16,
    shutdown: bool,
    body: &[u8],
) -> Option<usize> {
    let need = 1 + 2 + 1 + 2 + body.len();
    if buf.len() < need || body.len() > u16::MAX as usize {
        return None;
    }
    buf[0] = if shutdown {
        TAG_CMD_SHUTDOWN
    } else {
        TAG_CMD_REPLY_HTTP
    };
    buf[1..3].copy_from_slice(&status.to_le_bytes());
    buf[3] = shutdown as u8;
    buf[4..6].copy_from_slice(&(body.len() as u16).to_le_bytes());
    buf[6..need].copy_from_slice(body);
    Some(need)
}

/// Decoded command emitted by a Wasm actor's `alakir_step`.
pub enum ActorCmd<'a> {
    BlockRead { lba: u64 },
    BlockWrite { lba: u64, data: &'a [u8] },
    BlockFlush,
    ReplyHttp { status: u16, shutdown: bool, body: &'a [u8] },
}

pub fn decode_cmd(buf: &[u8]) -> Option<ActorCmd<'_>> {
    let &tag = buf.first()?;
    match tag {
        TAG_CMD_BLK_READ => {
            let lba = u64::from_le_bytes(buf.get(1..9)?.try_into().ok()?);
            Some(ActorCmd::BlockRead { lba })
        }
        TAG_CMD_BLK_WRITE => {
            let lba = u64::from_le_bytes(buf.get(1..9)?.try_into().ok()?);
            let data = buf.get(9..9 + BLOCK_SIZE)?;
            Some(ActorCmd::BlockWrite { lba, data })
        }
        TAG_CMD_BLK_FLUSH => Some(ActorCmd::BlockFlush),
        TAG_CMD_REPLY_HTTP | TAG_CMD_SHUTDOWN => {
            let status = u16::from_le_bytes([*buf.get(1)?, *buf.get(2)?]);
            let shutdown = *buf.get(3)? != 0 || tag == TAG_CMD_SHUTDOWN;
            let blen = u16::from_le_bytes([*buf.get(4)?, *buf.get(5)?]) as usize;
            let body = buf.get(6..6 + blen)?;
            Some(ActorCmd::ReplyHttp {
                status,
                shutdown,
                body,
            })
        }
        _ => None,
    }
}
