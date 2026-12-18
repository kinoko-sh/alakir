//! PostgreSQL v3 wire protocol response framing inside Ring-3 Wasm (`mini-neon`).
//!
//! Emits standard PG v3 backend messages (`RowDescription` `'T'`, `DataRow` `'D'`,
//! `CommandComplete` `'C'`, `EmptyQueryResponse` `'I'`, `ErrorResponse` `'E'`,
//! `ReadyForQuery` `'Z'`) bounded strictly to `MAX_PG_WIRE_BYTES`.

use alakir_os_abi::{MAX_ACTOR_IO_LEN, MAX_HTTP_BODY_LEN};

/// Maximum serialized PG v3 wire response emitted in a single actor step.
/// Bounded by `MAX_HTTP_BODY_LEN` and the current guest `OUT_BUF` capacity.
pub const MAX_PG_WIRE_BYTES: usize = if MAX_HTTP_BODY_LEN < MAX_ACTOR_IO_LEN - 1024 {
    MAX_HTTP_BODY_LEN
} else {
    MAX_ACTOR_IO_LEN - 1024
};

const TEXT_OID: u32 = 25;

pub struct PgWireBuf {
    buf: Vec<u8>,
}

impl PgWireBuf {
    pub fn new() -> Self {
        Self {
            buf: Vec::with_capacity(256),
        }
    }

    pub fn push_msg(&mut self, tag: u8, payload: &[u8]) -> bool {
        let Some(total_len) = payload.len().checked_add(4) else {
            return false;
        };
        let Ok(len_u32) = u32::try_from(total_len) else {
            return false;
        };
        if self.buf.len().saturating_add(1).saturating_add(total_len) > MAX_PG_WIRE_BYTES {
            return false;
        }
        self.buf.push(tag);
        self.buf.extend_from_slice(&len_u32.to_be_bytes());
        self.buf.extend_from_slice(payload);
        true
    }

    pub fn push_row_desc(&mut self, cols: &[&str]) -> bool {
        let Ok(n) = i16::try_from(cols.len()) else {
            return false;
        };
        let mut p = Vec::with_capacity(2 + cols.len() * 28);
        p.extend_from_slice(&n.to_be_bytes());
        for col in cols {
            p.extend_from_slice(col.as_bytes());
            p.push(0);
            p.extend_from_slice(&0u32.to_be_bytes()); // table OID
            p.extend_from_slice(&0i16.to_be_bytes()); // attr num
            p.extend_from_slice(&TEXT_OID.to_be_bytes()); // type OID (text)
            p.extend_from_slice(&(-1i16).to_be_bytes()); // type size
            p.extend_from_slice(&(-1i32).to_be_bytes()); // type mod
            p.extend_from_slice(&0i16.to_be_bytes()); // text format
        }
        self.push_msg(b'T', &p)
    }

    pub fn push_data_row(&mut self, values: &[&str]) -> bool {
        let Ok(n) = i16::try_from(values.len()) else {
            return false;
        };
        let mut p = Vec::with_capacity(2 + values.len() * 16);
        p.extend_from_slice(&n.to_be_bytes());
        for v in values {
            let Ok(vlen) = i32::try_from(v.len()) else {
                return false;
            };
            p.extend_from_slice(&vlen.to_be_bytes());
            p.extend_from_slice(v.as_bytes());
        }
        self.push_msg(b'D', &p)
    }

    pub fn push_data_row_opt(&mut self, values: &[Option<&str>]) -> bool {
        let Ok(n) = i16::try_from(values.len()) else {
            return false;
        };
        let mut p = Vec::with_capacity(2 + values.len() * 16);
        p.extend_from_slice(&n.to_be_bytes());
        for opt in values {
            match opt {
                Some(v) => {
                    let Ok(vlen) = i32::try_from(v.len()) else {
                        return false;
                    };
                    p.extend_from_slice(&vlen.to_be_bytes());
                    p.extend_from_slice(v.as_bytes());
                }
                None => {
                    p.extend_from_slice(&(-1i32).to_be_bytes());
                }
            }
        }
        self.push_msg(b'D', &p)
    }

    pub fn push_cmd_complete(&mut self, tag: &str) -> bool {
        let mut p = Vec::with_capacity(tag.len() + 1);
        p.extend_from_slice(tag.as_bytes());
        p.push(0);
        self.push_msg(b'C', &p)
    }

    pub fn push_empty_query(&mut self) -> bool {
        self.push_msg(b'I', &[])
    }

    pub fn push_error(&mut self, sqlstate: &str, message: &str) -> bool {
        let mut p = Vec::with_capacity(32 + message.len());
        p.push(b'S');
        p.extend_from_slice(b"ERROR\0");
        p.push(b'V');
        p.extend_from_slice(b"ERROR\0");
        p.push(b'C');
        p.extend_from_slice(sqlstate.as_bytes());
        p.push(0);
        p.push(b'M');
        p.extend_from_slice(message.as_bytes());
        p.push(0);
        p.push(0);
        self.push_msg(b'E', &p)
    }

    pub fn push_ready(&mut self) -> bool {
        self.push_msg(b'Z', b"I")
    }

    pub fn finish_error(sqlstate: &str, message: &str) -> Vec<u8> {
        let mut out = Self::new();
        // Reserve 6 bytes for trailing ReadyForQuery ('Z', 5, 'I') and 32 bytes for ErrorResponse
        // envelope so `'Z'` can NEVER be dropped even on a long error message.
        let max_msg = MAX_PG_WIRE_BYTES.saturating_sub(48);
        let mut end = message.len().min(max_msg);
        while end > 0 && !message.is_char_boundary(end) {
            end -= 1;
        }
        let _ = out.push_error(sqlstate, &message[..end]);
        let _ = out.push_ready();
        out.into_bytes()
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }
}
