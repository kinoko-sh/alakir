#![no_std]

//! Compact, zero-dependency, zero-`alloc` binary ABI shared between:
//!   1. `alakir-wasm-sys` / `alakir-wasm-worker` (EL0 Wasmtime hosts) and `wasm32-unknown-unknown` actors
//!   2. `alakir-netd`, `alakir-tlsd`, and `alakir-wasm-sys` over `NetWasmChannel`
//!
//! Security boundary: untrusted Wasm guests have ZERO machine-control commands (no shutdown,
//! no MMIO, no ambient I/O). Every frame decoder enforces exact byte length (no trailing bytes)
//! and every encoder uses checked arithmetic.

pub mod boot;
pub mod bundle;
pub mod cluster;
pub mod dns;
pub mod gpt;
pub mod guest;
pub mod http;
pub mod superblock;
pub mod validate;
pub mod wire;

pub use boot::*;
pub use bundle::*;
pub use cluster::*;
pub use dns::*;
pub use gpt::*;
pub use http::*;
pub use superblock::*;
pub use validate::*;
pub use wire::*;

pub const BLOCK_SIZE: usize = 4096;

/// Shared limits for `netd` / `tlsd` <-> `wasm-sys` / `wasm-worker` slab-pool IPC and Wasm guest I/O.
pub const MAX_NET_IPC_REQ_LEN: usize = 32 * 1024;
pub const MAX_HTTP_BODY_LEN: usize = 16 * 1024;
pub const MAX_HTTP_REQ_BODY_LEN: usize = 16 * 1024;
/// Slice 17b-1: Full HTTP v2 envelope limits for user workers (`ALKRAP01` v2 / chunked IPC).
pub const MAX_HTTP_HEADER_BYTES: usize = 4 * 1024;
pub const MAX_HTTP_HEADERS: usize = 32;
pub const MAX_HTTP_HEADER_NAME_LEN: usize = 64;
pub const MAX_HTTP_HEADER_VAL_LEN: usize = 2048;
pub const MAX_HTTP_REQ_BODY_LEN_V2: usize = 256 * 1024;
pub const MAX_HTTP_RESP_BODY_LEN_V2: usize = 256 * 1024;
pub const MAX_USER_ACTOR_IO_LEN: usize = 272 * 1024;
pub const MAX_NET_IPC_CHUNKED_LEN: usize = 272 * 1024;
pub const MAX_PEER_MSG_LEN: usize = 960;
pub const MAX_EGRESS_PATH_LEN: usize = 256;
pub const MAX_EGRESS_BODY_LEN: usize = 24 * 1024;
pub const MAX_PG_BRANCH_LEN: usize = 32;
pub const MAX_PG_QUERY_LEN: usize = 8 * 1024;
pub const MAX_ACTOR_IO_LEN: usize = 32 * 1024;

// Compile-time guarantee that every advertised IPC limit fits cleanly inside `MAX_ACTOR_IO_LEN` /
// `MAX_USER_ACTOR_IO_LEN` and `MAX_NET_IPC_REQ_LEN` / `MAX_NET_IPC_CHUNKED_LEN`.
const _: () = assert!(MAX_ACTOR_IO_LEN <= MAX_NET_IPC_REQ_LEN);
const _: () = assert!(MAX_HTTP_REQ_BODY_LEN + 256 + 64 <= MAX_ACTOR_IO_LEN);
const _: () = assert!(MAX_HTTP_BODY_LEN + 64 <= MAX_ACTOR_IO_LEN);
const _: () = assert!(MAX_PG_QUERY_LEN + MAX_PG_BRANCH_LEN + 64 <= MAX_ACTOR_IO_LEN);
const _: () = assert!(MAX_EGRESS_BODY_LEN + MAX_EGRESS_PATH_LEN + 64 <= MAX_ACTOR_IO_LEN);
const _: () = assert!(
    MAX_HTTP_REQ_BODY_LEN_V2 + MAX_HTTP_HEADER_BYTES + 1024 <= MAX_USER_ACTOR_IO_LEN
);
const _: () = assert!(
    MAX_HTTP_RESP_BODY_LEN_V2 + MAX_HTTP_HEADER_BYTES + 1024 <= MAX_USER_ACTOR_IO_LEN
);
const _: () = assert!(MAX_USER_ACTOR_IO_LEN <= MAX_NET_IPC_CHUNKED_LEN);
const _: () = assert!(MAX_DO_STATE_BYTES + MAX_USER_EGRESS_RESP_BYTES + 64 <= MAX_ACTOR_IO_LEN);
const _: () = assert!(
    MAX_USER_DB_SQL_LEN + MAX_USER_DB_TIMELINE_LEN + MAX_DO_KEY_LEN + 128 <= MAX_ACTOR_IO_LEN
);
const _: () = assert!(
    MAX_DO_STATE_BYTES + MAX_USER_CMD_PAYLOAD_LEN + MAX_DO_KEY_LEN + 128 <= MAX_ACTOR_IO_LEN
);

/// Capability handle identifying the configured S3 object-storage egress target (zero raw IPs in Wasm).
pub const EGRESS_TARGET_S3: u16 = 1;

#[cfg(test)]
mod tests {
    extern crate alloc;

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

        assert_eq!(encode_disk_cfg(&mut buf, 0), None);
        let d = encode_disk_cfg(&mut buf, 16_384).unwrap();
        assert_eq!(
            decode_input(&buf[..d]),
            Some(ActorInput::DiskCfg { total_blocks: 16_384 })
        );
        assert_eq!(decode_input(&buf[..d + 1]), None);
        assert_eq!(decode_input(&buf[..d - 1]), None);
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
        assert_eq!(f.as_str(), "hi 42");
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
        let big = b"HTTP/1.1 200 OK\r\nContent-Length: 24577\r\n\r\n";
        assert_eq!(parse_http_response(big, false), HttpRespParse::Invalid);
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n";
        assert_eq!(parse_http_response(chunked, true), HttpRespParse::Invalid);
        let bad_st = b"HTTP/1.1 600 Weird\r\nContent-Length: 0\r\n\r\n";
        assert_eq!(parse_http_response(bad_st, true), HttpRespParse::Invalid);
        let dup_cl = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nok";
        assert_eq!(parse_http_response(dup_cl, true), HttpRespParse::Invalid);

        // Slice 17b-2 hardening: strict 1xx/204/304/header-cap/trailing-byte rules.
        assert_eq!(
            parse_http_response_head_info(r100, MAX_APP_BUNDLE_BYTES),
            HttpRespHeadParse::Head {
                status: 200,
                hdr_end: r100.len() - 2,
                content_len: Some(2),
            }
        );
        // 101 Switching Protocols must be rejected!
        let r101 = b"HTTP/1.1 101 Switching Protocols\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        assert_eq!(parse_http_response_head_info(r101, MAX_APP_BUNDLE_BYTES), HttpRespHeadParse::Invalid);
        // 100 Continue with Content-Length or Transfer-Encoding or control bytes must be rejected!
        let r100_cl = b"HTTP/1.1 100 Continue\r\nContent-Length: 5\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        assert_eq!(parse_http_response_head_info(r100_cl, MAX_APP_BUNDLE_BYTES), HttpRespHeadParse::Invalid);
        let r100_te = b"HTTP/1.1 100 Continue\r\nTransfer-Encoding: chunked\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        assert_eq!(parse_http_response_head_info(r100_te, MAX_APP_BUNDLE_BYTES), HttpRespHeadParse::Invalid);
        let r100_ctl = b"HTTP/1.1 100 Continue\r\nX-Bad: a\x00b\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        assert_eq!(parse_http_response_head_info(r100_ctl, MAX_APP_BUNDLE_BYTES), HttpRespHeadParse::Invalid);
        // Control byte in final response header value must be rejected!
        let ctl_val = b"HTTP/1.1 200 OK\r\nX-Val: a\x01b\r\nContent-Length: 0\r\n\r\n";
        assert_eq!(parse_http_response_head_info(ctl_val, MAX_APP_BUNDLE_BYTES), HttpRespHeadParse::Invalid);
        // Header block > MAX_HTTP_HEADER_BYTES (4 KiB) without or with \r\n\r\n must be rejected!
        let mut huge_hdr = alloc::vec![b'X'; MAX_HTTP_HEADER_BYTES + 16];
        huge_hdr[..17].copy_from_slice(b"HTTP/1.1 200 OK\r\n");
        assert_eq!(parse_http_response_head_info(&huge_hdr, MAX_APP_BUNDLE_BYTES), HttpRespHeadParse::Invalid);
        // 204 / 304 with non-zero Content-Length or non-empty body must be rejected!
        let r204_cl = b"HTTP/1.1 204 No Content\r\nContent-Length: 2\r\n\r\n";
        assert_eq!(parse_http_response_head_info(r204_cl, MAX_APP_BUNDLE_BYTES), HttpRespHeadParse::Invalid);
        let r204_body = b"HTTP/1.1 204 No Content\r\n\r\nxx";
        assert_eq!(parse_http_response(r204_body, true), HttpRespParse::Invalid);
        let r304_body = b"HTTP/1.1 304 Not Modified\r\nContent-Length: 0\r\n\r\nx";
        assert_eq!(parse_http_response(r304_body, true), HttpRespParse::Invalid);
        // Trailing bytes past Content-Length must be rejected instead of silently truncated!
        let trailing = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nokEXTRA";
        assert_eq!(parse_http_response(trailing, false), HttpRespParse::Invalid);
        assert_eq!(parse_http_response(trailing, true), HttpRespParse::Invalid);

        // Max-length S3 CAS app bundle path (32-byte app name + u64::MAX version) must fit cleanly!
        let max_app = [b'a'; MAX_DEPLOY_APP_NAME_LEN];
        let p = format_s3_app_bundle_path(&max_app, u64::MAX, &[0xAB; 32]).expect("max S3 path fits");
        assert!(p.as_str().starts_with("/alakir-os/apps/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/18446744073709551615-"));
        assert!(p.as_str().ends_with(".bundle"));
        assert!(format_s3_app_bundle_path(b"", 1, &[0; 32]).is_none());
        assert!(format_s3_app_bundle_path(b"demo", 0, &[0; 32]).is_none());

        // AppFloorListIter negative cases: truncated, trailing byte, invalid name, invalid format, >16 count.
        assert!(AppFloorListIter::new(&[]).is_none());
        assert!(AppFloorListIter::new(&[0]).is_none());
        assert_eq!(AppFloorListIter::new(&[0, 0]).unwrap().count(), 0);
        assert!(AppFloorListIter::new(&[0, 0, 0xFF]).is_none());
        assert!(AppFloorListIter::new(&17u16.to_le_bytes()).is_none());
        let mut bad_list = alloc::vec![1u8, 0, 3, b'B', b'A', b'D'];
        bad_list.extend_from_slice(&AppFloorWire { version: 1, format: APP_FORMAT_AP02, body_sha256: [1; 32] }.encode());
        assert!(AppFloorListIter::new(&bad_list).is_none());
        let mut bad_fmt = alloc::vec![1u8, 0, 4, b'd', b'e', b'm', b'o'];
        let mut fw = AppFloorWire { version: 1, format: APP_FORMAT_AP02, body_sha256: [1; 32] }.encode();
        fw[8] = 99;
        bad_fmt.extend_from_slice(&fw);
        assert!(AppFloorListIter::new(&bad_fmt).is_none());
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

        // 1. Fuzz all wire decoders & HTTP response parser across 10,000 arbitrary/mutated inputs,
        //    covering small frames plus 1 KiB / 4 KiB / 16 KiB / 24 KiB Slice 18 boundary sizes.
        let mut scratch = alloc::vec![0u8; 28 * 1024];
        for i in 0..10_000u64 {
            let len = if i % 64 == 0 {
                // Exercise large multi-KiB boundaries (1..=28 KiB).
                1024 + ((next_u64(&mut rng) as usize) % (scratch.len() - 1024))
            } else {
                (next_u64(&mut rng) as usize) % 600
            };
            let fill_len = len.min(600);
            for b in &mut scratch[..fill_len] {
                *b = (next_u64(&mut rng) & 0xFF) as u8;
            }
            let slice = &scratch[..len];
            let _ = decode_http_wire(slice);
            let _ = decode_http_wire_v2(slice);
            let _ = decode_cqe_http_v2(slice);
            let _ = validate_http_headers_wire(slice, (i & 1) == 1);
            let _ = HttpHeaderIter::new(slice);
            let _ = parse_http_request_head_with_max_body(slice, MAX_HTTP_REQ_BODY_LEN_V2);
            let mut tmp_h = [0u8; 256];
            let _ = encode_http_headers_from_raw(slice, &mut tmp_h);
            let _ = write_http_response_head_v2(&mut tmp_h, 200, slice, (i as usize) & 0xFF);
            let _ = decode_egress_wire(slice);
            let _ = decode_input(slice);
            let _ = decode_cmd(slice);
            let _ = validate_cmd_batch(slice);
            let _ = parse_http_response(slice, (i & 1) == 1);
            let _ = parse_http_response_with_max_body_ex(
                slice,
                (i & 1) == 1,
                (i & 2) == 2,
                MAX_APP_BUNDLE_BYTES,
            );
            let _ = AppFloorListIter::new(slice);
            let _ = decode_worker_cap_req(slice);
            let _ = decode_worker_sys_req(slice);
            if let Ok(s) = core::str::from_utf8(slice) {
                let _ = parse_cluster_peer_addrs(s);
                let _ = parse_cluster_macs(s);
                let _ = parse_static_node_cfg(s, s);
            }
            if slice.len() >= 32 && slice.len() <= 256 {
                let sha: [u8; 32] = slice[..32].try_into().unwrap();
                let _ = format_s3_app_bundle_path(&slice[32..], i, &sha);
            }
            if slice.len() >= 64 {
                let bi: [u8; 64] = slice[..64].try_into().unwrap();
                let _ = AlakirBootInfo::from_bytes(&bi);
            }
            if slice.len() >= 1024 {
                let s0: [u8; 512] = slice[..512].try_into().unwrap();
                let s1: [u8; 512] = slice[512..1024].try_into().unwrap();
                if let GptProbe::Valid(hdr) = probe_gpt_header(&s0, &s1, 131_072) {
                    let _ = find_alakir_data_partition(&hdr, &slice[1024..], 131_072);
                }
            }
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
            let target = if ReleaseSuperblock::target_lba_for_seq(seq) == SUPERBLOCK_LBA_A {
                &mut slot_a
            } else {
                &mut slot_b
            };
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

        assert_eq!(parse_deploy_bundle(&raw[..raw.len() - 1]), None);
        let mut bad_magic = raw;
        bad_magic[0] = b'X';
        assert_eq!(parse_deploy_bundle(&bad_magic), None);
        let mut zero_ver = raw;
        zero_ver[8..12].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(parse_deploy_bundle(&zero_ver), None);

        let req = b"POST /admin/deploy/demo HTTP/1.1\r\nHost: node1\r\nContent-Length: 20000\r\n\r\n";
        assert_eq!(parse_http_request_head(req), Err(413));
        assert_eq!(
            parse_http_request_head_with_max_body(req, MAX_DEPLOY_BUNDLE_BYTES),
            Ok((&b"POST"[..], &b"/admin/deploy/demo"[..], 20000))
        );

        let floor = AppFloorWire {
            version: 3,
            format: APP_FORMAT_AP01,
            body_sha256: [0xAB; 32],
        };
        assert_eq!(AppFloorWire::decode(&floor.encode()), Some(floor));
        let floor_v2 = AppFloorWire {
            version: 4,
            format: APP_FORMAT_AP02,
            body_sha256: [0xCD; 32],
        };
        assert_eq!(AppFloorWire::decode(&floor_v2.encode()), Some(floor_v2));
        let bad_fmt = AppFloorWire {
            version: 4,
            format: 4,
            body_sha256: [0; 32],
        };
        assert_eq!(AppFloorWire::decode(&bad_fmt.encode()), None);
        let bad_ver = AppFloorWire {
            version: u64::from(u32::MAX) + 1,
            format: APP_FORMAT_AP01,
            body_sha256: [0; 32],
        };
        assert_eq!(AppFloorWire::decode(&bad_ver.encode()), None);

        // Slice 17b-2: deterministic S3 CAS bundle path + AppFloorListIter + large HTTP response head info.
        let s3p = format_s3_app_bundle_path(b"multi", 3, &[0xAB; 32]).unwrap();
        assert_eq!(
            s3p.as_str(),
            "/alakir-os/apps/multi/3-abababababababababababababababababababababababababababababababab.bundle"
        );
        assert!(format_s3_app_bundle_path(b"../bad", 1, &[0; 32]).is_none());
        assert!(format_s3_app_bundle_path(b"multi", 0, &[0; 32]).is_none());

        let mut list_buf = alloc::vec::Vec::new();
        list_buf.extend_from_slice(&2u16.to_le_bytes());
        list_buf.push(4);
        list_buf.extend_from_slice(b"demo");
        list_buf.extend_from_slice(&floor.encode());
        list_buf.push(5);
        list_buf.extend_from_slice(b"multi");
        list_buf.extend_from_slice(&floor_v2.encode());
        let entries: alloc::vec::Vec<_> = AppFloorListIter::new(&list_buf).unwrap().collect();
        assert_eq!(
            entries,
            alloc::vec![(b"demo".as_slice(), floor), (b"multi".as_slice(), floor_v2)]
        );
        // Trailing byte rejected cleanly.
        list_buf.push(0);
        assert!(AppFloorListIter::new(&list_buf).is_none());

        let big_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 400000\r\n\r\nhello";
        assert_eq!(parse_http_response(big_resp, false), HttpRespParse::Invalid);
        assert_eq!(
            parse_http_response_head_info(big_resp, MAX_APP_BUNDLE_BYTES),
            HttpRespHeadParse::Head {
                status: 200,
                hdr_end: 43,
                content_len: Some(400_000),
            }
        );
        assert_eq!(
            parse_http_response_with_max_body(big_resp, false, MAX_APP_BUNDLE_BYTES),
            HttpRespParse::Incomplete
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
        for code in [CMD_ERR_NOT_FOUND, CMD_ERR_IO, CMD_ERR_TIMEOUT] {
            let n = encode_cmd_err_input(&mut inp, 78, code).unwrap();
            assert_eq!(decode_input(&inp[..n]), Some(ActorInput::CmdErr { io_id: 78, code }));
        }
        assert_eq!(encode_cmd_err_input(&mut inp, 77, 0), None);
        assert_eq!(encode_cmd_err_input(&mut inp, 77, 6), None);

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
        assert!(is_valid_app_name(b"demo"));
        assert!(is_valid_app_name(b"0app_1-2"));
        assert!(!is_valid_app_name(b"_sys"));
        assert!(!is_valid_app_name(b"-bad"));
        assert!(!is_valid_app_name(b""));

        assert!(is_valid_export_name(b"edge_v1"));
        assert!(!is_valid_export_name(b"edge-v1"));
        assert!(!is_valid_export_name(b"_edge"));

        assert!(is_valid_secret_name(b"STRIPE_KEY"));
        assert!(!is_valid_secret_name(b"stripe_key"));
        assert!(!is_valid_secret_name(b"_SECRET"));
        assert!(!is_valid_secret_name(b"ALAKIR_INTERNAL"));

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

        assert!(is_valid_route_path_prefix(b"/"));
        assert!(is_valid_route_path_prefix(b"/api/v1"));
        assert!(!is_valid_route_path_prefix(b"/api/"));
        assert!(!is_valid_route_path_prefix(b"/raft"));
        assert!(!is_valid_route_path_prefix(b"/raft/kv"));
        assert!(!is_valid_route_path_prefix(b"/admin"));
        assert!(!is_valid_route_path_prefix(b"/admin/deploy"));
        assert!(!is_valid_route_path_prefix(b"/w"));
        assert!(!is_valid_route_path_prefix(b"/w/demo"));
        assert!(!is_valid_route_path_prefix(b"/pg"));
        assert!(!is_valid_route_path_prefix(b"/pg/sql"));
        assert!(!is_valid_route_path_prefix(b"/_internal"));
        assert!(!is_valid_route_path_prefix(b"/_internal/app-floor/a"));
        assert!(!is_valid_route_path_prefix(b"/__alakir"));
        assert!(!is_valid_route_path_prefix(b"/a/../b"));
        assert!(!is_valid_route_path_prefix(b"/a%2fb"));
        assert!(!is_valid_route_path_prefix(b"/./admin"));
        assert!(!is_valid_route_path_prefix(b"/./_internal"));
        assert!(!is_valid_route_path_prefix(b"/api/."));
        assert!(!is_valid_route_path_prefix(b"/api;v=1"));
    }

    #[test]
    fn v2_granular_validators_and_matchers() {
        // SQL & DO method identifiers
        assert!(is_valid_sql_ident(b"users"));
        assert!(is_valid_sql_ident(b"cost_events_2"));
        assert!(!is_valid_sql_ident(b""));
        assert!(!is_valid_sql_ident(b"Users"));
        assert!(!is_valid_sql_ident(b"0users"));
        assert!(!is_valid_sql_ident(b"_sys"));
        assert!(!is_valid_sql_ident(b"pg_class"));
        assert!(!is_valid_sql_ident(b"a-b"));
        assert!(is_valid_method_name(b"get_entitlement"));
        assert!(is_valid_method_name(b"pg_compat"));
        assert!(!is_valid_method_name(b"Get"));
        assert!(!is_valid_method_name(b"_priv"));

        // Branch patterns & matching
        assert!(is_valid_branch_pattern(b"main"));
        assert!(is_valid_branch_pattern(b"pr/*"));
        assert!(!is_valid_branch_pattern(b"*"));
        assert!(!is_valid_branch_pattern(b"_sys/*"));
        assert!(branch_pattern_matches(b"main", b"main"));
        assert!(!branch_pattern_matches(b"main", b"main/sub"));
        assert!(branch_pattern_matches(b"pr/*", b"pr/42"));
        assert!(!branch_pattern_matches(b"pr/*", b"pr"));
        assert!(!branch_pattern_matches(b"pr/*", b"pr2/42"));

        // DO key patterns & principal bindings
        assert!(is_valid_do_key_pattern(b"$self"));
        assert!(is_valid_do_key_pattern(b"$auth.sub"));
        assert!(is_valid_do_key_pattern(b"acct/*"));
        assert!(!is_valid_do_key_pattern(b"*"));
        assert!(!is_valid_do_key_pattern(b"$other"));
        assert!(do_key_matches(b"$self", b"u42", Some(b"u42"), None));
        assert!(!do_key_matches(b"$self", b"u42", Some(b"u99"), None));
        assert!(!do_key_matches(b"$self", b"u42", None, Some(b"u42")));
        assert!(do_key_matches(b"$auth.sub", b"u42", None, Some(b"u42")));
        assert!(!do_key_matches(b"$auth.sub", b"u42", Some(b"u42"), None));
        assert!(do_key_matches(b"acct/*", b"acct/u42", None, None));
        assert!(!do_key_matches(b"acct/*", b"acct", None, None));

        // Egress paths & patterns (rejecting `.`, `..`, `;`, `%`, `#`)
        assert!(is_valid_egress_path_pattern(b"/auth/keys"));
        assert!(is_valid_egress_path_pattern(b"/v1beta/models/*"));
        assert!(is_valid_egress_path_pattern(b"/*"));
        assert!(!is_valid_egress_path_pattern(b""));
        assert!(!is_valid_egress_path_pattern(b"auth/keys"));
        assert!(!is_valid_egress_path_pattern(b"/v1beta/./*"));
        assert!(!is_valid_egress_path_pattern(b"/v1beta/."));
        assert!(!is_valid_egress_path_pattern(b"/v1beta;v=1"));
        assert!(!is_valid_egress_path_pattern(b"/v1beta?a=1"));
        assert!(is_valid_egress_request_path(b"/v1beta/models/gemini?alt=json"));
        assert!(!is_valid_egress_request_path(b"/v1beta/models/."));
        assert!(!is_valid_egress_request_path(b"/v1beta/./models/g"));
        assert!(!is_valid_egress_request_path(b"/v1beta/models;x=1"));
        assert!(!is_valid_egress_request_path(b"/v1beta/models/.."));
        assert!(egress_path_matches(
            b"/v1beta/models/*",
            b"/v1beta/models/gemini:generateContent?alt=sse"
        ));
        assert!(!egress_path_matches(b"/v1beta/models/*", b"/v1beta/models/."));
        assert!(!egress_path_matches(b"/v1beta/models/*", b"/v1beta/models"));
        assert!(egress_path_matches(b"/auth/keys", b"/auth/keys?k=1"));
        assert!(!egress_path_matches(b"/auth/keys", b"/auth/keys/extra"));

        // Inject header denylist
        assert!(is_valid_inject_header_name(b"x-goog-api-key"));
        assert!(is_valid_inject_header_name(b"authorization"));
        assert!(!is_valid_inject_header_name(b"Authorization"));
        assert!(!is_valid_inject_header_name(b"host"));
        assert!(!is_valid_inject_header_name(b"content-length"));
        assert!(!is_valid_inject_header_name(b"transfer-encoding"));
        assert!(!is_valid_inject_header_name(b"proxy-connection"));
        assert!(!is_valid_inject_header_name(b"expect"));
        assert!(!is_valid_inject_header_name(b"forwarded"));
        assert!(!is_valid_inject_header_name(b"x-forwarded-for"));
        assert!(!is_valid_inject_header_name(b"x-forwarded-host"));
        assert!(!is_valid_inject_header_name(b"x-forwarded-proto"));
        assert!(!is_valid_inject_header_name(b"x-alakir-internal"));
        assert!(!is_valid_inject_header_name(b"x-amz-security-token"));
        assert!(!is_valid_inject_header_name(b"cookie"));
        assert!(!is_valid_inject_header_name(b"content-type"));
        assert!(!is_valid_inject_header_name(b"user-agent"));

        // CAS keys, prefixes & single-segment `$self` isolation
        assert!(is_valid_cas_key(b"avatars/u42/photo.png"));
        assert!(!is_valid_cas_key(b"avatars/u42/."));
        assert!(!is_valid_cas_key(b"avatars/u42/./photo.png"));
        assert!(!is_valid_cas_key(b"avatars/../u42/photo.png"));
        assert!(!is_valid_cas_key(b".hidden"));
        assert!(is_valid_cas_prefix_pattern(b"avatars/$self/*"));
        assert!(!is_valid_cas_prefix_pattern(b"*"));
        assert!(cas_key_matches(
            b"avatars/$self/*",
            b"avatars/u42/photo.png",
            Some(b"u42")
        ));
        assert!(!cas_key_matches(
            b"avatars/$self/*",
            b"avatars/u42/photo.png",
            Some(b"u99")
        ));
        assert!(!cas_key_matches(
            b"avatars/$self/*",
            b"avatars/team/sub/photo.png",
            Some(b"team/sub")
        ));

        // Stream event types
        assert!(is_valid_event_type(b"usage.recorded"));
        assert!(is_valid_event_type(b"v1_order-created"));
        assert!(!is_valid_event_type(b""));
        assert!(!is_valid_event_type(b"Usage.Recorded"));
        assert!(!is_valid_event_type(b"usage..recorded"));
        assert!(!is_valid_event_type(b"_internal.ev"));
    }

    #[test]
    fn http_v2_headers_large_batch_and_splitting_protection() {
        // 1. DELETE & PATCH allow request bodies up to 256 KiB; GET/HEAD still reject bodies.
        let del_req = b"DELETE /w/katari/api/v1/account HTTP/1.1\r\nHost: api.katari.app\r\nAuthorization: Bearer tok123\r\nX-Admin-Key: sec\r\nX-Alakir-Spoof: evil\r\nConnection: keep-alive\r\nContent-Length: 14\r\n\r\n";
        assert_eq!(
            parse_http_request_head_with_max_body(del_req, MAX_HTTP_REQ_BODY_LEN_V2),
            Ok((&b"DELETE"[..], &b"/w/katari/api/v1/account"[..], 14))
        );
        let patch_req = b"PATCH /w/katari/api/v1/sync HTTP/1.1\r\nHost: api.katari.app\r\nContent-Length: 262144\r\n\r\n";
        assert_eq!(
            parse_http_request_head_with_max_body(patch_req, MAX_HTTP_REQ_BODY_LEN_V2),
            Ok((&b"PATCH"[..], &b"/w/katari/api/v1/sync"[..], 262144))
        );
        let too_big = b"POST /w/katari/api/v1/sync HTTP/1.1\r\nHost: api.katari.app\r\nContent-Length: 262145\r\n\r\n";
        assert_eq!(
            parse_http_request_head_with_max_body(too_big, MAX_HTTP_REQ_BODY_LEN_V2),
            Err(413)
        );
        let get_body = b"GET /w/katari/api HTTP/1.1\r\nHost: h\r\nContent-Length: 1\r\n\r\n";
        assert_eq!(
            parse_http_request_head_with_max_body(get_body, MAX_HTTP_REQ_BODY_LEN_V2),
            Err(400)
        );
        // Control byte in header value rejected (RFC 9110 §5.5).
        let ctl_hdr = b"GET /w/a HTTP/1.1\r\nHost: h\r\nX-Bad: a\x00b\r\n\r\n";
        assert_eq!(
            parse_http_request_head_with_max_body(ctl_hdr, MAX_HTTP_REQ_BODY_LEN_V2),
            Err(400)
        );

        // 2. Canonical request header encoding strips hop-by-hop & `x-alakir-*`, lowercases names.
        let mut hbuf = [0u8; MAX_HTTP_HEADER_BYTES];
        let hlen = encode_http_headers_from_raw(del_req, &mut hbuf).expect("encode req headers");
        let hwire = &hbuf[..hlen];
        assert!(validate_http_headers_wire(hwire, false));
        assert_eq!(find_http_header(hwire, b"host"), Some(&b"api.katari.app"[..]));
        assert_eq!(find_http_header(hwire, b"authorization"), Some(&b"Bearer tok123"[..]));
        assert_eq!(find_http_header(hwire, b"x-admin-key"), Some(&b"sec"[..]));
        assert_eq!(find_http_header(hwire, b"x-alakir-spoof"), None);
        assert_eq!(find_http_header(hwire, b"connection"), None);

        // 3. Response header builder forbids framing/hop-by-hop/host/x-alakir-* and CRLF!
        let mut rh = [0u8; 512];
        let mut hw = HttpHeaderWriter::new_response(&mut rh);
        assert!(hw.push(b"Content-Type", b"application/json"));
        assert!(hw.push(b"Cache-Control", b"no-store"));
        assert!(!hw.push(b"Content-Length", b"0"));
        assert!(!hw.push(b"Transfer-Encoding", b"chunked"));
        assert!(!hw.push(b"Connection", b"keep-alive"));
        assert!(!hw.push(b"Host", b"evil.com"));
        assert!(!hw.push(b"X-Alakir-Internal", b"1"));
        assert!(!hw.push(b"X-Crlf", b"ok\r\nEvil: 1"));
        let rwire = hw.finish().expect("finish resp headers");
        assert!(validate_http_headers_wire(rwire, true));

        let mut head_out = [0u8; 1024];
        let head_len = write_http_response_head_v2(&mut head_out, 200, rwire, 42).unwrap();
        let head_str = core::str::from_utf8(&head_out[..head_len]).unwrap();
        assert!(head_str.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(head_str.contains("content-type: application/json\r\n"));
        assert!(head_str.contains("cache-control: no-store\r\n"));
        assert!(!head_str.contains("Content-Type: text/plain"));
        assert!(head_str.ends_with("Content-Length: 42\r\nConnection: close\r\n\r\n"));

        // 4. 200 KiB HTTP v2 wire + input + CmdBatch (`0xFFFF` u32 escape) roundtrip!
        let big_body = alloc::vec![0x5Au8; 200 * 1024];
        let mut wire_buf = alloc::vec![0u8; MAX_USER_ACTOR_IO_LEN];
        let wlen = encode_http_wire_v2(&mut wire_buf, b"POST", b"/w/k/api/sync", hwire, &big_body)
            .expect("encode wire v2 200KiB");
        let dec_w = decode_http_wire_v2(&wire_buf[..wlen]).expect("decode wire v2 200KiB");
        assert_eq!(dec_w.method, b"POST");
        assert_eq!(dec_w.path, b"/w/k/api/sync");
        assert_eq!(dec_w.headers, hwire);
        assert_eq!(dec_w.body.len(), 200 * 1024);

        let mut in_buf = alloc::vec![0u8; MAX_USER_ACTOR_IO_LEN];
        let test_seed = [0xABu8; 32];
        let ilen = encode_http_input_v2(
            &mut in_buf,
            77,
            1_770_000_000_123,
            &test_seed,
            b"POST",
            b"/sync",
            hwire,
            &big_body,
        )
        .expect("encode input v2 200KiB");
        let inp = decode_input(&in_buf[..ilen]).expect("decode input v2 200KiB");
        let view = inp.as_http_req().expect("as_http_req");
        assert!(view.is_v2);
        assert_eq!(view.req_id, 77);
        assert_eq!(view.now_unix_ms, Some(1_770_000_000_123));
        assert_eq!(view.rand_seed, Some(test_seed));
        assert_eq!(view.headers, hwire);
        assert_eq!(view.body.len(), 200 * 1024);
        // Legacy v1 `HttpReq` MUST expose `None` (never an all-zero CSPRNG seed!).
        let v1_view = ActorInput::HttpReq {
            req_id: 1,
            method: b"GET",
            path: b"/",
            body: b"",
        }
        .as_http_req()
        .unwrap();
        assert_eq!(v1_view.now_unix_ms, None);
        assert_eq!(v1_view.rand_seed, None);

        // RFC 9110 §9.3.2 HEAD response: large Content-Length + empty body MUST succeed!
        let head_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 999999\r\n\r\n";
        assert_eq!(
            parse_http_response_with_max_body_ex(head_resp, false, true, 1024),
            HttpRespParse::Complete {
                status: 200,
                body: b"",
            }
        );
        // HEAD response carrying unexpected body bytes MUST be rejected!
        let head_bad = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbody";
        assert_eq!(
            parse_http_response_with_max_body_ex(head_bad, true, true, 1024),
            HttpRespParse::Invalid
        );

        // UserCapDone + WorkerCapReq roundtrip & strict rejection checks.
        let mut cap_buf = [0u8; 256];
        let ulen = encode_user_cap_done(&mut cap_buf, 55, 200, b"secret-val").unwrap();
        assert_eq!(
            decode_input(&cap_buf[..ulen]),
            Some(ActorInput::UserCapDone {
                io_id: 55,
                status: 200,
                payload: b"secret-val",
            })
        );
        assert_eq!(decode_input(&cap_buf[..ulen + 1]), None);
        let too_big_done = alloc::vec![0xABu8; MAX_USER_EGRESS_RESP_BYTES + 1];
        let mut big_cap_buf = alloc::vec![0u8; MAX_USER_EGRESS_RESP_BYTES + 64];
        assert_eq!(encode_user_cap_done(&mut big_cap_buf, 55, 200, &too_big_done), None);

        let slen = encode_worker_cap_read_secret(&mut cap_buf, b"multi", 3, b"edge", b"JWT_SECRET").unwrap();
        assert_eq!(
            decode_worker_cap_req(&cap_buf[..slen]),
            Some(WorkerCapReq::ReadSecret {
                app: b"multi",
                app_version: 3,
                obj: b"edge",
                secret: b"JWT_SECRET",
            })
        );
        assert_eq!(decode_worker_cap_req(&cap_buf[..slen + 1]), None);
        assert_eq!(encode_worker_cap_read_secret(&mut cap_buf, b"multi", 0, b"edge", b"JWT_SECRET"), None);
        assert_eq!(encode_worker_cap_read_secret(&mut cap_buf, b"multi", 3, b"edge", b"ALAKIR_KEY"), None);

        let elen = encode_worker_cap_user_egress(
            &mut cap_buf,
            b"multi",
            3,
            b"edge",
            b"generativelanguage.googleapis.com",
            EGRESS_METHOD_POST,
            16384,
            2000,
            b"/v1beta/models/gemini:generate",
            b"{\"hi\":1}",
        )
        .unwrap();
        assert_eq!(
            decode_worker_cap_req(&cap_buf[..elen]),
            Some(WorkerCapReq::UserEgress {
                app: b"multi",
                app_version: 3,
                obj: b"edge",
                host: b"generativelanguage.googleapis.com",
                method_bit: EGRESS_METHOD_POST,
                max_resp_bytes: 16384,
                timeout_ms: 2000,
                path: b"/v1beta/models/gemini:generate",
                body: b"{\"hi\":1}",
            })
        );
        assert_eq!(decode_worker_cap_req(&cap_buf[..elen + 1]), None);
        // Reject GET/HEAD with non-empty body, version=0, timeout=0 or > max, multi-bit method, bad path!
        assert_eq!(
            encode_worker_cap_user_egress(&mut cap_buf, b"multi", 3, b"edge", b"appleid.apple.com", EGRESS_METHOD_GET, 1024, 1000, b"/auth/keys", b"body"),
            None
        );
        assert_eq!(
            encode_worker_cap_user_egress(&mut cap_buf, b"multi", 3, b"edge", b"appleid.apple.com", EGRESS_METHOD_HEAD, 1024, 1000, b"/auth/keys", b"body"),
            None
        );
        assert_eq!(
            encode_worker_cap_user_egress(&mut cap_buf, b"multi", 0, b"edge", b"appleid.apple.com", EGRESS_METHOD_GET, 1024, 1000, b"/auth/keys", b""),
            None
        );
        assert_eq!(
            encode_worker_cap_user_egress(&mut cap_buf, b"multi", 3, b"edge", b"appleid.apple.com", EGRESS_METHOD_GET, 1024, 0, b"/auth/keys", b""),
            None
        );
        assert_eq!(
            encode_worker_cap_user_egress(&mut cap_buf, b"multi", 3, b"edge", b"appleid.apple.com", EGRESS_METHOD_GET, 1024, OS_MAX_REPLY_TIMEOUT_MS + 1, b"/auth/keys", b""),
            None
        );
        assert_eq!(
            encode_worker_cap_user_egress(&mut cap_buf, b"multi", 3, b"edge", b"appleid.apple.com", EGRESS_METHOD_GET | EGRESS_METHOD_POST, 1024, 1000, b"/auth/keys", b""),
            None
        );
        assert_eq!(
            encode_worker_cap_user_egress(&mut cap_buf, b"multi", 3, b"edge", b"appleid.apple.com", EGRESS_METHOD_GET, 0, 1000, b"/auth/keys", b""),
            None
        );
        assert_eq!(
            encode_worker_cap_user_egress(&mut cap_buf, b"multi", 3, b"edge", b"appleid.apple.com", EGRESS_METHOD_GET, 1024, 1000, b"/../etc/passwd", b""),
            None
        );

        // Slice 19: WorkerSysReq, DoCall, UserDbQuery, DoStateOp, and ReplyDo roundtrip + negative checks!
        let mut sbuf = [0u8; 512];
        let db_n = encode_worker_sys_query_db(
            &mut sbuf,
            b"u/multi/main/main",
            b"SELECT id FROM sessions",
            100,
            b"acct_id",
            b"acct/1",
        )
        .unwrap();
        assert_eq!(
            decode_worker_sys_req(&sbuf[..db_n]),
            Some(WorkerSysReq::QueryDb {
                timeline: b"u/multi/main/main",
                sql: b"SELECT id FROM sessions",
                max_rows: 100,
                scope_col: b"acct_id",
                scope_val: b"acct/1",
            })
        );
        assert_eq!(decode_worker_sys_req(&sbuf[..db_n + 1]), None);
        assert_eq!(encode_worker_sys_query_db(&mut sbuf, b"main", b"SELECT 1", 10, b"", b""), None);
        assert_eq!(encode_worker_sys_query_db(&mut sbuf, b"u/multi/main/main", b"SELECT 1", 10, b"id", b""), None);

        // Verify hierarchical branch (`pr/42`) and 100-byte max timeline (`u/<32>/<32>/<32>`)!
        assert!(is_valid_user_db_timeline(b"u/multi/main/pr/42"));
        let max_tl = alloc::format!("u/{}/{}/{}", "a".repeat(32), "b".repeat(32), "c".repeat(32));
        assert_eq!(max_tl.len(), 100);
        assert!(is_valid_user_db_timeline(max_tl.as_bytes()));
        assert!(!is_valid_user_db_timeline(b"u/multi/main/"));
        assert!(!is_valid_user_db_timeline(b"u/multi/main/a//b"));

        let dg_n = encode_worker_sys_do_get(&mut sbuf, b"multi:billing:acct/1", true).unwrap();
        assert_eq!(
            decode_worker_sys_req(&sbuf[..dg_n]),
            Some(WorkerSysReq::DoGet {
                full_key: b"multi:billing:acct/1",
                lock_rw: true,
            })
        );
        let du_n = encode_worker_sys_do_unlock(&mut sbuf, b"multi:billing:acct/1").unwrap();
        assert_eq!(
            decode_worker_sys_req(&sbuf[..du_n]),
            Some(WorkerSysReq::DoUnlock {
                full_key: b"multi:billing:acct/1",
            })
        );
        let dp_n = encode_worker_sys_do_put(&mut sbuf, b"multi:billing:acct/1", 4, b"bal=40").unwrap();
        assert_eq!(
            decode_worker_sys_req(&sbuf[..dp_n]),
            Some(WorkerSysReq::DoPut {
                full_key: b"multi:billing:acct/1",
                expected_ver: 4,
                state: b"bal=40",
            })
        );
        assert_eq!(encode_worker_sys_do_get(&mut sbuf, b"bad_key_no_colons", false), None);

        let dc_n = encode_do_call_input(
            &mut sbuf,
            99,
            DO_MODE_RW,
            1_770_000_000_000,
            &test_seed,
            b"acct/1",
            b"credit",
            b"bal=10",
            b"15",
        )
        .unwrap();
        assert_eq!(
            decode_input(&sbuf[..dc_n]),
            Some(ActorInput::DoCall {
                call_id: 99,
                mode: DO_MODE_RW,
                now_unix_ms: 1_770_000_000_000,
                rand_seed: test_seed,
                key: b"acct/1",
                method: b"credit",
                state: b"bal=10",
                payload: b"15",
            })
        );
        let rdo_n = encode_cmd_reply_do(&mut sbuf, 99, 200, true, b"bal=25", b"ok:25").unwrap();
        assert_eq!(
            decode_cmd(&sbuf[..rdo_n]),
            Some(ActorCmd::ReplyDo {
                call_id: 99,
                status: 200,
                save_state: true,
                state: b"bal=25",
                body: b"ok:25",
            })
        );
        assert_eq!(encode_cmd_reply_do(&mut sbuf, 99, 200, false, b"nonempty", b"ok"), None);

        let mut out_buf = alloc::vec![0u8; MAX_USER_ACTOR_IO_LEN];
        let mut bw = CmdBatchWriter::new(&mut out_buf);
        assert!(bw.push_reply_http_v2(77, 200, rwire, &big_body));
        let blen = bw.finish().expect("finish large batch");
        // Verify `0xFFFF` sentinel was used for > 64 KiB command!
        assert_eq!(u16::from_le_bytes([out_buf[2], out_buf[3]]), u16::MAX);
        let cmds: alloc::vec::Vec<_> = CmdBatchIter::new(&out_buf[..blen]).unwrap().collect();
        assert_eq!(cmds.len(), 1);
        match cmds[0] {
            ActorCmd::ReplyHttpV2 {
                req_id,
                status,
                headers,
                body,
            } => {
                assert_eq!(req_id, 77);
                assert_eq!(status, 200);
                assert_eq!(headers, rwire);
                assert_eq!(body.len(), 200 * 1024);
            }
            other => panic!("unexpected cmd: {other:?}"),
        }
        // Reject non-minimal `0xFFFF` escape when length < 65535!
        let mut bogus = [0u8; 32];
        bogus[0..2].copy_from_slice(&1u16.to_le_bytes());
        bogus[2..4].copy_from_slice(&u16::MAX.to_le_bytes());
        bogus[4..8].copy_from_slice(&10u32.to_le_bytes());
        assert!(validate_cmd_batch(&bogus).is_none());

        // CQE v2 roundtrip + rejects poisoned headers.
        let mut cqe_buf = alloc::vec![0u8; 2 + rwire.len() + big_body.len()];
        let clen = encode_cqe_http_v2(&mut cqe_buf, rwire, &big_body).unwrap();
        let (ch, cb) = decode_cqe_http_v2(&cqe_buf[..clen]).unwrap();
        assert_eq!(ch, rwire);
        assert_eq!(cb.len(), 200 * 1024);

        // 5. Hardening checks (C1/H2/H4/M1/M3):
        //    - Underscore header smuggling (`X_Alakir_Spoof`, `X-Alakir`) & `Connection:`-nominated hop-by-hop stripping.
        let smuggle_req = b"GET /w/a HTTP/1.1\r\nHost: api.example.com:8443\r\nX_Alakir_Spoof: 1\r\nX-Alakir: 1\r\nProxy-Authorization: secret\r\nConnection: close, X-Hop-Secret, host\r\nX-Hop-Secret: leak\r\nX-Safe: ok\r\n\r\n";
        assert_eq!(
            parse_http_request_head_with_max_body(smuggle_req, MAX_HTTP_REQ_BODY_LEN_V2),
            Ok((&b"GET"[..], &b"/w/a"[..], 0))
        );
        let hlen2 = encode_http_headers_from_raw(smuggle_req, &mut hbuf).expect("encode smuggle req");
        let hwire2 = &hbuf[..hlen2];
        assert_eq!(find_http_header(hwire2, b"x_alakir_spoof"), None);
        assert_eq!(find_http_header(hwire2, b"x-alakir"), None);
        assert_eq!(find_http_header(hwire2, b"proxy-authorization"), None);
        assert_eq!(find_http_header(hwire2, b"x-hop-secret"), None);
        assert_eq!(find_http_header(hwire2, b"host"), Some(&b"api.example.com:8443"[..]));
        assert_eq!(find_http_header(hwire2, b"x-safe"), Some(&b"ok"[..]));

        //    - Trailing bytes after `\r\n\r\n` and bad `Host` values rejected.
        assert_eq!(
            parse_http_request_head_with_max_body(
                b"GET /w/a HTTP/1.1\r\nHost: ok\r\n\r\nextra",
                MAX_HTTP_REQ_BODY_LEN_V2
            ),
            Err(400)
        );
        for bad_host in [
            b"GET / HTTP/1.1\r\nHost: bad host\r\n\r\n".as_slice(),
            b"GET / HTTP/1.1\r\nHost: user@host\r\n\r\n".as_slice(),
            b"GET / HTTP/1.1\r\nHost: host/path\r\n\r\n".as_slice(),
            b"GET / HTTP/1.1\r\nHost: host:99999\r\n\r\n".as_slice(),
            b"GET / HTTP/1.1\r\nHost: [::1]:0\r\n\r\n".as_slice(),
        ] {
            assert_eq!(parse_http_request_head(bad_host), Err(400));
        }
        assert!(parse_http_request_head(b"GET / HTTP/1.1\r\nHost: [::1]:8080\r\n\r\n").is_ok());

        //    - Non-canonical `count == 0`, duplicate `content-type`/`location`, leading/trailing OWS, `204`/`304` rules.
        assert!(!validate_http_headers_wire(&[0, 0], false));
        assert!(!validate_http_headers_wire(&[0, 0], true));
        assert!(HttpHeaderIter::new(&[0, 0]).is_none());
        let mut rh2 = [0u8; 256];
        let mut hw2 = HttpHeaderWriter::new_response(&mut rh2);
        assert!(hw2.push(b"content-type", b"application/json"));
        assert!(!hw2.push(b"content-type", b"text/html"));
        assert!(hw2.push(b"location", b"/next"));
        assert!(!hw2.push(b"location", b"/evil"));
        assert!(!hw2.push(b"x-ows", b" leading"));
        assert!(!hw2.push(b"x-ows", b"trailing "));
        assert!(!hw2.push(b"X_Alakir_Resp", b"1"));
        assert!(!hw2.push(b"x-alakir", b"1"));
        assert!(!is_valid_http_reply_v2(204, &[], 1));
        assert!(is_valid_http_reply_v2(204, &[], 0));
        assert!(!is_valid_http_reply_v2(304, &[], 1));
        assert!(is_valid_http_reply_v2(304, &[], 0));
        let h204_len = write_http_response_head_v2(&mut head_out, 204, &[], 0).unwrap();
        assert_eq!(
            &head_out[..h204_len],
            b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"
        );

        //    - Exact `0xFFFF` escape boundary tests (`65534`, `65535`, `65536`, overflow rollback).
        for exact_cmd_len in [65534usize, 65535, 65536] {
            let blen_body = exact_cmd_len - 17;
            let payload = alloc::vec![0x33u8; blen_body];
            let mut bbuf = alloc::vec![0u8; exact_cmd_len + 16];
            let mut bw = CmdBatchWriter::new(&mut bbuf);
            assert!(bw.push_reply_http_v2(11, 200, &[], &payload));
            let total = bw.finish().unwrap();
            let raw_prefix = u16::from_le_bytes([bbuf[2], bbuf[3]]);
            if exact_cmd_len < 65535 {
                assert_eq!(raw_prefix, exact_cmd_len as u16);
            } else {
                assert_eq!(raw_prefix, u16::MAX);
                assert_eq!(
                    u32::from_le_bytes([bbuf[4], bbuf[5], bbuf[6], bbuf[7]]) as usize,
                    exact_cmd_len
                );
            }
            let decoded: alloc::vec::Vec<_> = CmdBatchIter::new(&bbuf[..total]).unwrap().collect();
            assert_eq!(decoded.len(), 1);
            match decoded[0] {
                ActorCmd::ReplyHttpV2 { body, .. } => assert_eq!(body.len(), blen_body),
                other => panic!("unexpected {other:?}"),
            }
        }
        // Overflow rollback on large `push_reply_http_v2` preserves earlier commands cleanly!
        let mut tight = alloc::vec![0u8; 65535 + 4];
        let mut bw = CmdBatchWriter::new(&mut tight);
        assert!(bw.push_reply_http(1, 200, b"ok"));
        let too_large_body = alloc::vec![0x44u8; 65535];
        assert!(!bw.push_reply_http_v2(2, 200, &[], &too_large_body));
        let n = bw.finish().unwrap();
        let cmds: alloc::vec::Vec<_> = CmdBatchIter::new(&tight[..n]).unwrap().collect();
        assert_eq!(
            cmds,
            alloc::vec![ActorCmd::ReplyHttp {
                req_id: 1,
                status: 200,
                body: b"ok"
            }]
        );
    }

    #[test]
    fn dynamic_guest_io_disjoint_borrows_and_lifecycle() {
        mod dyn_io_test {
            extern crate std;
            use crate::define_dynamic_guest_io;
            define_dynamic_guest_io!(TEST_IO, 16384);

            pub fn run() {
                // Over-cap allocation cleanly returns 0.
                assert_eq!(alakir_io_alloc(16385), 0);
                // Zero-length allocation returns non-null valid pointer and validates empty slice.
                let p0 = alakir_io_alloc(0);
                assert_ne!(p0, 0);
                assert_eq!(unsafe { TEST_IO.validated_in(p0, 0) }, Some(&[][..]));
                assert_eq!(unsafe { TEST_IO.validated_in(p0, 1) }, None);
                assert_eq!(unsafe { TEST_IO.validated_in(p0.wrapping_add(1), 0) }, None);
                alakir_io_free(p0, 0);
                // Double-free and unknown-ptr free are harmless no-ops.
                alakir_io_free(p0, 0);
                alakir_io_free(0xDEAD_BEEF, 64);
                assert_eq!(unsafe { TEST_IO.validated_in(p0, 0) }, None);

                // Full-cap allocation + simultaneous disjoint borrow of `validated_in` & `with_out_mut`.
                let p_big = alakir_io_alloc(16384);
                assert_ne!(p_big, 0);
                let out_len = unsafe {
                    let inp = TEST_IO.validated_in(p_big, 16384).expect("valid in");
                    assert_eq!(inp.len(), 16384);
                    TEST_IO.with_out_mut(|out| {
                        assert_eq!(out.len(), 16384);
                        out[0] = inp[0] ^ 0x5A;
                        1usize
                    })
                };
                let packed = TEST_IO.pack_out(out_len);
                assert_eq!((packed & 0xFFFF_FFFF) as usize, 1);
                assert_ne!(packed >> 32, 0);

                // Freeing oversized input shrinks `in_buf` while subsequent small alloc reuses cleanly.
                alakir_io_free(p_big, 16384);
                let p_small = alakir_alloc(128);
                assert_ne!(p_small, 0);
                assert_eq!(unsafe { TEST_IO.validated_in(p_small, 128) }.unwrap().len(), 128);
            }
        }
        dyn_io_test::run();
    }

    #[test]
    fn ingress_host_forwarded_proto_and_ctl_codecs() {
        // 1. Host extraction (unique Host) + normalization (port-strip, lowercase, reject IP/bad DNS).
        let req = b"GET /v1/health HTTP/1.1\r\nHost: API.Katari.App:443\r\nX-Forwarded-Proto: http\r\nX_Forwarded_Proto: evil\r\nAuthorization: Bearer abc\r\n\r\n";
        assert_eq!(extract_http_host_from_raw(req), Some(&b"API.Katari.App:443"[..]));
        let mut norm = [0u8; 253];
        let n = normalize_dns_host(b"API.Katari.App:443", &mut norm).unwrap();
        assert_eq!(&norm[..n], b"api.katari.app");
        // Reject duplicate Host, IP literals, userinfo, invalid port, trailing dot.
        let dup_host = b"GET / HTTP/1.1\r\nHost: a.com\r\nHost: b.com\r\n\r\n";
        assert_eq!(extract_http_host_from_raw(dup_host), None);
        assert_eq!(normalize_dns_host(b"127.0.0.1:443", &mut norm), None);
        assert_eq!(normalize_dns_host(b"[::1]:443", &mut norm), None);
        assert_eq!(normalize_dns_host(b"api.katari.app:0", &mut norm), None);
        assert_eq!(normalize_dns_host(b"api.katari.app.", &mut norm), None);
        assert_eq!(normalize_dns_host(b"bad@api.katari.app", &mut norm), None);

        // 2. Authoritative x-forwarded-proto strips ALL untrusted client proxy headers (including
        //    mixed `-`/`_` variants, X-Forwarded-For, X-Real-IP, Forwarded) and injects https!
        let proxy_req = b"GET /v1/health HTTP/1.1\r\nHost: API.Katari.App:443\r\nX-Forwarded-Proto: http\r\nX_Forwarded_Proto: evil\r\nX-Forwarded_Proto: mixed\r\nX-Forwarded-For: 1.2.3.4\r\nX-Real-IP: 5.6.7.8\r\nForwarded: for=1.2.3.4\r\nAuthorization: Bearer abc\r\n\r\n";
        let mut hbuf = [0u8; MAX_HTTP_HEADER_BYTES];
        let hlen = encode_http_headers_from_raw_ex(proxy_req, &mut hbuf, Some(b"https")).unwrap();
        let hwire = &hbuf[..hlen];
        assert!(validate_http_headers_wire(hwire, false));
        assert_eq!(find_http_header(hwire, b"x-forwarded-proto"), Some(&b"https"[..]));
        assert_eq!(find_http_header(hwire, b"x_forwarded_proto"), None);
        assert_eq!(find_http_header(hwire, b"x-forwarded_proto"), None);
        assert_eq!(find_http_header(hwire, b"x-forwarded-for"), None);
        assert_eq!(find_http_header(hwire, b"x-real-ip"), None);
        assert_eq!(find_http_header(hwire, b"forwarded"), None);
        assert_eq!(find_http_header(hwire, b"authorization"), Some(&b"Bearer abc"[..]));
        assert_eq!(http_reason_phrase(421), "Misdirected Request");

        // 3. Ingress route & ACME control wire codecs (unified with `is_valid_route_path_prefix`).
        let mut cbuf = [0u8; 512];
        let rlen =
            encode_ingress_route_ctl(&mut cbuf, b"katari", b"api", b"api.katari.app", b"/v1/users:search")
                .unwrap();
        assert_eq!(
            decode_ingress_route_ctl(&cbuf[..rlen]),
            Some(DecodedIngressRoute {
                app: b"katari",
                object: b"api",
                host: b"api.katari.app",
                path_prefix: b"/v1/users:search",
            })
        );
        assert_eq!(decode_ingress_route_ctl(&cbuf[..rlen + 1]), None);
        assert_eq!(
            encode_ingress_route_ctl(&mut cbuf, b"katari", b"api", b"api.katari.app", b"/admin"),
            None
        );
        assert_eq!(
            encode_ingress_route_ctl(&mut cbuf, b"katari", b"api", b"node.alakir.internal", b"/v1"),
            None
        );

        let alen = encode_ingress_acme_ctl(&mut cbuf, b"tok-123_ABC", b"tok-123_ABC.thumb_99")
            .unwrap();
        assert_eq!(
            decode_ingress_acme_ctl(&cbuf[..alen]),
            Some((&b"tok-123_ABC"[..], &b"tok-123_ABC.thumb_99"[..]))
        );
        let dlen = encode_ingress_acme_ctl(&mut cbuf, b"tok-123_ABC", b"").unwrap();
        assert_eq!(
            decode_ingress_acme_ctl(&cbuf[..dlen]),
            Some((&b"tok-123_ABC"[..], &b""[..]))
        );
        assert_eq!(encode_ingress_acme_ctl(&mut cbuf, b"../bad", b"x"), None);
    }
}
