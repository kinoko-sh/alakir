#![no_std]

//! Compact, zero-dependency binary ABI shared between:
//!   1. `alakir-wasm-sys` (EL0 Wasmtime host) and `wasm32-unknown-unknown` System Wasm actors
//!   2. `alakir-netd` and `alakir-wasm-sys` over their dedicated 4 KiB `SharedPage`
//!
//! Security boundary: untrusted Wasm guests have ZERO machine-control commands (no shutdown,
//! no MMIO, no ambient I/O). Every frame decoder enforces exact byte length (no trailing bytes)
//! and every encoder uses checked arithmetic.

use core::fmt;

pub const BLOCK_SIZE: usize = 4096;

/// Shared limits for `netd` <-> `wasm-sys` HTTP IPC and Wasm guest linear-memory I/O.
pub const MAX_NET_IPC_REQ_LEN: usize = 1024;
pub const MAX_HTTP_BODY_LEN: usize = 768;
pub const MAX_ACTOR_IO_LEN: usize = 8192;

/// Tags for `ActorInput` encoded into Wasm linear memory (and `SHM_NET_WASM` for HTTP requests).
pub const TAG_IN_HTTP_REQ: u8 = 1;
pub const TAG_IN_BLK_READ_DONE: u8 = 2;
pub const TAG_IN_BLK_WRITE_DONE: u8 = 3;
pub const TAG_IN_BLK_FLUSH_DONE: u8 = 4;

/// Tags for `ActorCmd` returned from `alakir_step`.
pub const TAG_CMD_BLK_READ: u8 = 1;
pub const TAG_CMD_BLK_WRITE: u8 = 2;
pub const TAG_CMD_BLK_FLUSH: u8 = 3;
pub const TAG_CMD_REPLY_HTTP: u8 = 4;

/// IPC opcode from `netd` -> `wasm-sys` over `#wasm`.
/// Request payload in `SHM_NET_WASM[0..len]` is an `encode_http_input` frame.
/// Reply words: `[http_status: u64, body_len: u64, 0, 0]`, body in `SHM_NET_WASM[0..body_len]`.
pub const WASM_OP_HTTP: u64 = 1;

/// Decoded input event delivered to a Wasm actor's `alakir_step`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActorInput<'a> {
    HttpReq { method: &'a [u8], path: &'a [u8] },
    BlockReadDone { ok: bool, data: &'a [u8; BLOCK_SIZE] },
    BlockWriteDone { ok: bool },
    BlockFlushDone { ok: bool },
}

/// Decoded command emitted by a Wasm actor's `alakir_step`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActorCmd<'a> {
    BlockRead { lba: u64 },
    BlockWrite { lba: u64, data: &'a [u8; BLOCK_SIZE] },
    BlockFlush,
    ReplyHttp { status: u16, body: &'a [u8] },
}

pub fn encode_http_input(buf: &mut [u8], method: &[u8], path: &[u8]) -> Option<usize> {
    let mlen = u16::try_from(method.len()).ok()?;
    let plen = u16::try_from(path.len()).ok()?;
    let need = 5usize
        .checked_add(method.len())?
        .checked_add(path.len())?;
    if buf.len() < need {
        return None;
    }
    buf[0] = TAG_IN_HTTP_REQ;
    buf[1..3].copy_from_slice(&mlen.to_le_bytes());
    buf[3..5].copy_from_slice(&plen.to_le_bytes());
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
    let expected = 5usize.checked_add(mlen)?.checked_add(plen)?;
    if buf.len() != expected {
        return None;
    }
    Some((&buf[5..5 + mlen], &buf[5 + mlen..expected]))
}

pub fn encode_blk_read_done(buf: &mut [u8], ok: bool, data: &[u8; BLOCK_SIZE]) -> Option<usize> {
    let need = 2usize.checked_add(BLOCK_SIZE)?;
    if buf.len() < need {
        return None;
    }
    buf[0] = TAG_IN_BLK_READ_DONE;
    buf[1] = ok as u8;
    buf[2..need].copy_from_slice(data);
    Some(need)
}

pub fn encode_blk_status_done(buf: &mut [u8], tag: u8, ok: bool) -> Option<usize> {
    if buf.len() < 2 || (tag != TAG_IN_BLK_WRITE_DONE && tag != TAG_IN_BLK_FLUSH_DONE) {
        return None;
    }
    buf[0] = tag;
    buf[1] = ok as u8;
    Some(2)
}

pub fn decode_input(buf: &[u8]) -> Option<ActorInput<'_>> {
    let &tag = buf.first()?;
    match tag {
        TAG_IN_HTTP_REQ => {
            let (method, path) = decode_http_input(buf)?;
            Some(ActorInput::HttpReq { method, path })
        }
        TAG_IN_BLK_READ_DONE => {
            if buf.len() != 2 + BLOCK_SIZE {
                return None;
            }
            let ok = match buf[1] {
                0 => false,
                1 => true,
                _ => return None,
            };
            let data: &[u8; BLOCK_SIZE] = buf[2..2 + BLOCK_SIZE].try_into().ok()?;
            Some(ActorInput::BlockReadDone { ok, data })
        }
        TAG_IN_BLK_WRITE_DONE | TAG_IN_BLK_FLUSH_DONE => {
            if buf.len() != 2 {
                return None;
            }
            let ok = match buf[1] {
                0 => false,
                1 => true,
                _ => return None,
            };
            if tag == TAG_IN_BLK_WRITE_DONE {
                Some(ActorInput::BlockWriteDone { ok })
            } else {
                Some(ActorInput::BlockFlushDone { ok })
            }
        }
        _ => None,
    }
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
    let need = 9usize.checked_add(BLOCK_SIZE)?;
    if buf.len() < need {
        return None;
    }
    buf[0] = TAG_CMD_BLK_WRITE;
    buf[1..9].copy_from_slice(&lba.to_le_bytes());
    buf[9..need].copy_from_slice(data);
    Some(need)
}

pub fn encode_cmd_blk_flush(buf: &mut [u8]) -> Option<usize> {
    if buf.is_empty() {
        return None;
    }
    buf[0] = TAG_CMD_BLK_FLUSH;
    Some(1)
}

pub fn encode_cmd_reply_http(buf: &mut [u8], status: u16, body: &[u8]) -> Option<usize> {
    let blen = u16::try_from(body.len()).ok()?;
    let need = 5usize.checked_add(body.len())?;
    if buf.len() < need {
        return None;
    }
    buf[0] = TAG_CMD_REPLY_HTTP;
    buf[1..3].copy_from_slice(&status.to_le_bytes());
    buf[3..5].copy_from_slice(&blen.to_le_bytes());
    buf[5..need].copy_from_slice(body);
    Some(need)
}

pub fn decode_cmd(buf: &[u8]) -> Option<ActorCmd<'_>> {
    let &tag = buf.first()?;
    match tag {
        TAG_CMD_BLK_READ => {
            if buf.len() != 9 {
                return None;
            }
            let lba = u64::from_le_bytes(buf[1..9].try_into().ok()?);
            Some(ActorCmd::BlockRead { lba })
        }
        TAG_CMD_BLK_WRITE => {
            if buf.len() != 9 + BLOCK_SIZE {
                return None;
            }
            let lba = u64::from_le_bytes(buf[1..9].try_into().ok()?);
            let data: &[u8; BLOCK_SIZE] = buf[9..9 + BLOCK_SIZE].try_into().ok()?;
            Some(ActorCmd::BlockWrite { lba, data })
        }
        TAG_CMD_BLK_FLUSH => {
            if buf.len() != 1 {
                return None;
            }
            Some(ActorCmd::BlockFlush)
        }
        TAG_CMD_REPLY_HTTP => {
            if buf.len() < 5 {
                return None;
            }
            let status = u16::from_le_bytes([buf[1], buf[2]]);
            let blen = u16::from_le_bytes([buf[3], buf[4]]) as usize;
            let expected = 5usize.checked_add(blen)?;
            if buf.len() != expected {
                return None;
            }
            Some(ActorCmd::ReplyHttp {
                status,
                body: &buf[5..expected],
            })
        }
        _ => None,
    }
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

#[cfg(test)]
mod tests {
    use core::fmt::Write;

    use super::*;

    #[test]
    fn http_input_roundtrip_and_strict_length() {
        let mut buf = [0u8; 64];
        let n = encode_http_input(&mut buf, b"GET", b"/hello").unwrap();
        assert_eq!(
            decode_input(&buf[..n]),
            Some(ActorInput::HttpReq {
                method: b"GET",
                path: b"/hello"
            })
        );
        // Trailing byte must be rejected.
        assert_eq!(decode_input(&buf[..n + 1]), None);
        // Truncated frame must be rejected.
        assert_eq!(decode_input(&buf[..n - 1]), None);
    }

    #[test]
    fn blk_input_roundtrip_and_invalid_bool_rejected() {
        let mut buf = [0u8; 2 + BLOCK_SIZE + 4];
        let block = [0xA5u8; BLOCK_SIZE];
        let n = encode_blk_read_done(&mut buf, true, &block).unwrap();
        assert_eq!(
            decode_input(&buf[..n]),
            Some(ActorInput::BlockReadDone {
                ok: true,
                data: &block
            })
        );
        // Trailing byte rejected.
        assert_eq!(decode_input(&buf[..n + 1]), None);
        // Non-boolean byte rejected.
        buf[1] = 2;
        assert_eq!(decode_input(&buf[..n]), None);

        let w = encode_blk_status_done(&mut buf, TAG_IN_BLK_WRITE_DONE, false).unwrap();
        assert_eq!(decode_input(&buf[..w]), Some(ActorInput::BlockWriteDone { ok: false }));
        assert_eq!(decode_input(&buf[..w + 1]), None);

        let f = encode_blk_status_done(&mut buf, TAG_IN_BLK_FLUSH_DONE, true).unwrap();
        assert_eq!(decode_input(&buf[..f]), Some(ActorInput::BlockFlushDone { ok: true }));
    }

    #[test]
    fn cmd_roundtrip_and_trailing_bytes_rejected() {
        let mut buf = [0u8; 16 + BLOCK_SIZE];

        let n = encode_cmd_blk_read(&mut buf, 3).unwrap();
        assert_eq!(decode_cmd(&buf[..n]), Some(ActorCmd::BlockRead { lba: 3 }));
        assert_eq!(decode_cmd(&buf[..n + 1]), None);

        let data = [0x5Au8; BLOCK_SIZE];
        let n = encode_cmd_blk_write(&mut buf, 2, &data).unwrap();
        assert_eq!(
            decode_cmd(&buf[..n]),
            Some(ActorCmd::BlockWrite { lba: 2, data: &data })
        );
        assert_eq!(decode_cmd(&buf[..n + 1]), None);

        let n = encode_cmd_blk_flush(&mut buf).unwrap();
        assert_eq!(decode_cmd(&buf[..n]), Some(ActorCmd::BlockFlush));
        assert_eq!(decode_cmd(&buf[..n + 1]), None);

        let n = encode_cmd_reply_http(&mut buf, 200, b"ok\n").unwrap();
        assert_eq!(
            decode_cmd(&buf[..n]),
            Some(ActorCmd::ReplyHttp {
                status: 200,
                body: b"ok\n"
            })
        );
        assert_eq!(decode_cmd(&buf[..n + 1]), None);
        assert_eq!(decode_cmd(&buf[..n - 1]), None);
    }

    #[test]
    fn fmt_buf_bounds() {
        let mut f = FmtBuf::<8>::new();
        assert!(write!(f, "hi {}", 42).is_ok());
        assert_eq!(f.as_bytes(), b"hi 42");
        assert!(!f.push_bytes(b"1234"));
        assert_eq!(f.as_bytes(), b"hi 42");
    }
}
