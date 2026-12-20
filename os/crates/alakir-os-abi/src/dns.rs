//! Pure `#![no_std]`, zero-`alloc` RFC 1035 DNS `A`-record wire encoder & strict decoder.
//!
//! Security properties:
//! - Rejects invalid/reserved hostnames (`is_valid_hostname`) before encoding.
//! - Enforces exact `txid` match, `QR == 1`, `OPCODE == 0`, `TC == 0` (truncated rejected),
//!   `RCODE == 0`, `QDCOUNT == 1`, and echoed question name + `QTYPE=A`/`QCLASS=IN`.
//! - DNS name decompression strictly requires backward-only pointers (`ptr < current_offset`)
//!   with at most 8 pointer jumps and max 253 ASCII chars, preventing pointer loops and CPU DoS.
//! - Follows bounded CNAME chains (max 8 hops) so real-world CDN/API hosts (Google, Apple,
//!   Let's Encrypt, Cloudflare) resolve reliably without accepting unrequested poison records.

use crate::validate::is_valid_hostname;

pub const DNS_MAX_PACKET_LEN: usize = 512;
pub const DNS_MAX_ANSWERS: usize = 4;
const DNS_MAX_NAME_LEN: usize = 253;
const DNS_MAX_PTR_JUMPS: usize = 8;
const DNS_MAX_CNAME_HOPS: usize = 8;
const DNS_MAX_ANSWER_RRS: usize = 32;
pub const DNS_MIN_TTL_SECS: u32 = 10;
pub const DNS_MAX_TTL_SECS: u32 = 3600;

const DNS_TYPE_A: u16 = 1;
const DNS_TYPE_CNAME: u16 = 5;
const DNS_CLASS_IN: u16 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DnsAResponse {
    pub addrs: [[u8; 4]; DNS_MAX_ANSWERS],
    pub count: usize,
    pub min_ttl: u32,
}

/// Encode a standard recursive RFC 1035 `A` (`IN`) query for `host` with transaction ID `txid`.
/// Returns the encoded packet byte length, or `None` if `host` is invalid or `out` is too small.
pub fn encode_dns_a_query(out: &mut [u8], txid: u16, host: &[u8]) -> Option<usize> {
    if !is_valid_hostname(host) || host.len() > DNS_MAX_NAME_LEN {
        return None;
    }
    // 12B header + labels (host.len() + 1 leading length byte + 1 trailing NUL) + 4B QTYPE/QCLASS.
    let needed = 12usize.checked_add(host.len())?.checked_add(6)?;
    if needed > out.len() || needed > DNS_MAX_PACKET_LEN {
        return None;
    }
    out[0..2].copy_from_slice(&txid.to_be_bytes());
    // QR=0, OPCODE=0, AA=0, TC=0, RD=1 (0x0100).
    out[2..4].copy_from_slice(&0x0100u16.to_be_bytes());
    out[4..6].copy_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    out[6..8].copy_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    out[8..10].copy_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    out[10..12].copy_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0

    let mut pos = 12usize;
    for label in host.split(|&b| b == b'.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        out[pos] = label.len() as u8;
        pos += 1;
        out[pos..pos + label.len()].copy_from_slice(label);
        pos += label.len();
    }
    out[pos] = 0;
    pos += 1;
    out[pos..pos + 2].copy_from_slice(&DNS_TYPE_A.to_be_bytes());
    pos += 2;
    out[pos..pos + 2].copy_from_slice(&DNS_CLASS_IN.to_be_bytes());
    pos += 2;
    Some(pos)
}

/// Decode a compressed RFC 1035 domain name starting at `start` into lowercase ASCII in `out`.
/// Returns `(decoded_len, next_offset_after_name_in_wire)`.
/// Strictly enforces backward-only compression pointers (`ptr < cur`) and bounded jumps.
fn decode_dns_name(pkt: &[u8], start: usize, out: &mut [u8; DNS_MAX_NAME_LEN]) -> Option<(usize, usize)> {
    let mut cur = start;
    let mut next_wire_pos = start;
    let mut jumped = false;
    let mut jumps = 0usize;
    let mut out_len = 0usize;
    let mut visited_labels = 0usize;

    loop {
        let len_byte = *pkt.get(cur)?;
        if len_byte == 0 {
            if !jumped {
                next_wire_pos = cur + 1;
            }
            return (out_len > 0).then_some((out_len, next_wire_pos));
        }
        match len_byte & 0xC0 {
            0xC0 => {
                let lo = *pkt.get(cur + 1)?;
                let ptr = (((len_byte & 0x3F) as usize) << 8) | (lo as usize);
                // Strictly backward pointer prevents cycles and forward-jump obfuscation!
                if ptr < 12 || ptr >= cur || jumps >= DNS_MAX_PTR_JUMPS {
                    return None;
                }
                if !jumped {
                    next_wire_pos = cur + 2;
                    jumped = true;
                }
                cur = ptr;
                jumps += 1;
            }
            0x00 => {
                let lab_len = len_byte as usize;
                visited_labels += 1;
                if lab_len == 0 || lab_len > 63 || visited_labels > 127 {
                    return None;
                }
                let lab_start = cur + 1;
                let lab_end = lab_start.checked_add(lab_len)?;
                let lab = pkt.get(lab_start..lab_end)?;
                if out_len > 0 {
                    if out_len >= DNS_MAX_NAME_LEN {
                        return None;
                    }
                    out[out_len] = b'.';
                    out_len += 1;
                }
                if out_len + lab_len > DNS_MAX_NAME_LEN {
                    return None;
                }
                for &b in lab {
                    let lc = b.to_ascii_lowercase();
                    if !(lc.is_ascii_lowercase() || lc.is_ascii_digit() || lc == b'-' || lc == b'_')
                    {
                        return None;
                    }
                    out[out_len] = lc;
                    out_len += 1;
                }
                cur = lab_end;
            }
            _ => return None, // Reserved 0x40 / 0x80 label bits forbidden by RFC 1035.
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsDecode {
    /// Authenticated DNS response containing 1..=4 IPv4 `A` records.
    Ok(DnsAResponse),
    /// Authenticated DNS negative response matching `(txid, host)` (e.g. NXDOMAIN / SERVFAIL / NODATA).
    Failed,
    /// Unrelated, spoofed, truncated, or malformed packet (ignore and keep waiting).
    Mismatch,
}

/// Strictly decode an RFC 1035 DNS `A`-record response packet matching `(expected_txid, expected_host)`.
/// Follows up to 8 CNAME hops in the Answer section and returns up to 4 IPv4 addresses + clamped min TTL.
/// Returns `DnsDecode::Failed` on authenticated NXDOMAIN/error/NODATA so callers fail fast without stalling!
pub fn decode_dns_a_response_status(
    pkt: &[u8],
    expected_txid: u16,
    expected_host: &[u8],
) -> DnsDecode {
    if pkt.len() < 12 || pkt.len() > DNS_MAX_PACKET_LEN || !is_valid_hostname(expected_host) {
        return DnsDecode::Mismatch;
    }
    let txid = u16::from_be_bytes([pkt[0], pkt[1]]);
    if txid != expected_txid {
        return DnsDecode::Mismatch;
    }
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    let qr = (flags >> 15) & 1;
    let opcode = (flags >> 11) & 0xF;
    let tc = (flags >> 9) & 1;
    let rcode = flags & 0xF;
    if qr != 1 || opcode != 0 {
        return DnsDecode::Mismatch;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    if qdcount != 1 {
        return DnsDecode::Mismatch;
    }

    let mut qname_buf = [0u8; DNS_MAX_NAME_LEN];
    let Some((qlen, mut pos)) = decode_dns_name(pkt, 12, &mut qname_buf) else {
        return DnsDecode::Mismatch;
    };
    if qlen != expected_host.len() || &qname_buf[..qlen] != expected_host {
        return DnsDecode::Mismatch;
    }
    if pos + 4 > pkt.len() {
        return DnsDecode::Mismatch;
    }
    let qtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
    let qclass = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
    pos += 4;
    if qtype != DNS_TYPE_A || qclass != DNS_CLASS_IN {
        return DnsDecode::Mismatch;
    }
    // Authenticated truncated (`TC=1`) or negative response (NXDOMAIN / SERVFAIL / REFUSED / NODATA).
    if tc != 0 || rcode != 0 || ancount == 0 {
        return DnsDecode::Failed;
    }

    let answers_start = pos;
    let mut target = [0u8; DNS_MAX_NAME_LEN];
    let mut target_len = expected_host.len();
    target[..target_len].copy_from_slice(expected_host);
    let mut cname_hops = 0usize;

    let mut addrs = [[0u8; 4]; DNS_MAX_ANSWERS];
    let mut count = 0usize;
    let mut min_ttl = DNS_MAX_TTL_SECS;

    let mut name_buf = [0u8; DNS_MAX_NAME_LEN];
    let mut cname_buf = [0u8; DNS_MAX_NAME_LEN];
    let limit = ancount.min(DNS_MAX_ANSWER_RRS);

    // Multi-pass CNAME chain resolution (handles out-of-order Answer RRs where A precedes CNAME).
    for _pass in 0..=DNS_MAX_CNAME_HOPS {
        let mut cur = answers_start;
        let mut followed_cname = false;
        for _ in 0..limit {
            let Some((nlen, after_name)) = decode_dns_name(pkt, cur, &mut name_buf) else {
                return DnsDecode::Mismatch;
            };
            if after_name + 10 > pkt.len() {
                return DnsDecode::Mismatch;
            }
            let rtype = u16::from_be_bytes([pkt[after_name], pkt[after_name + 1]]);
            let rclass = u16::from_be_bytes([pkt[after_name + 2], pkt[after_name + 3]]);
            let raw_ttl = u32::from_be_bytes([
                pkt[after_name + 4],
                pkt[after_name + 5],
                pkt[after_name + 6],
                pkt[after_name + 7],
            ]);
            // RFC 2181 §8: TTL values with MSB set MUST be treated as 0!
            let ttl = if (raw_ttl & 0x8000_0000) != 0 { 0 } else { raw_ttl };
            let rdlen = u16::from_be_bytes([pkt[after_name + 8], pkt[after_name + 9]]) as usize;
            let rdata_start = after_name + 10;
            let Some(rdata_end) = rdata_start.checked_add(rdlen) else {
                return DnsDecode::Mismatch;
            };
            if rdata_end > pkt.len() {
                return DnsDecode::Mismatch;
            }

            if rclass == DNS_CLASS_IN
                && nlen == target_len
                && name_buf[..nlen] == target[..target_len]
                && rtype == DNS_TYPE_CNAME
                && !followed_cname
            {
                if cname_hops >= DNS_MAX_CNAME_HOPS {
                    return DnsDecode::Mismatch;
                }
                let Some((clen, cname_next)) = decode_dns_name(pkt, rdata_start, &mut cname_buf)
                else {
                    return DnsDecode::Mismatch;
                };
                if cname_next != rdata_end {
                    return DnsDecode::Mismatch;
                }
                if clen != target_len || cname_buf[..clen] != target[..target_len] {
                    target[..clen].copy_from_slice(&cname_buf[..clen]);
                    target_len = clen;
                    cname_hops += 1;
                    min_ttl = min_ttl.min(ttl.clamp(DNS_MIN_TTL_SECS, DNS_MAX_TTL_SECS));
                    followed_cname = true;
                }
            }
            cur = rdata_end;
        }
        if !followed_cname {
            break;
        }
    }

    // Collect A records matching final resolved `target`.
    let mut cur = answers_start;
    for _ in 0..limit {
        let Some((nlen, after_name)) = decode_dns_name(pkt, cur, &mut name_buf) else {
            return DnsDecode::Mismatch;
        };
        if after_name + 10 > pkt.len() {
            return DnsDecode::Mismatch;
        }
        let rtype = u16::from_be_bytes([pkt[after_name], pkt[after_name + 1]]);
        let rclass = u16::from_be_bytes([pkt[after_name + 2], pkt[after_name + 3]]);
        let raw_ttl = u32::from_be_bytes([
            pkt[after_name + 4],
            pkt[after_name + 5],
            pkt[after_name + 6],
            pkt[after_name + 7],
        ]);
        let ttl = if (raw_ttl & 0x8000_0000) != 0 { 0 } else { raw_ttl };
        let rdlen = u16::from_be_bytes([pkt[after_name + 8], pkt[after_name + 9]]) as usize;
        let rdata_start = after_name + 10;
        let Some(rdata_end) = rdata_start.checked_add(rdlen) else {
            return DnsDecode::Mismatch;
        };
        if rdata_end > pkt.len() {
            return DnsDecode::Mismatch;
        }
        if rclass == DNS_CLASS_IN
            && rtype == DNS_TYPE_A
            && rdlen == 4
            && nlen == target_len
            && name_buf[..nlen] == target[..target_len]
        {
            if count < DNS_MAX_ANSWERS {
                addrs[count] = [
                    pkt[rdata_start],
                    pkt[rdata_start + 1],
                    pkt[rdata_start + 2],
                    pkt[rdata_start + 3],
                ];
                count += 1;
            }
            min_ttl = min_ttl.min(ttl.clamp(DNS_MIN_TTL_SECS, DNS_MAX_TTL_SECS));
        }
        cur = rdata_end;
    }

    if count > 0 {
        DnsDecode::Ok(DnsAResponse {
            addrs,
            count,
            min_ttl,
        })
    } else {
        DnsDecode::Failed
    }
}

/// Convenience wrapper returning `Some(DnsAResponse)` only when at least one `A` record decoded.
pub fn decode_dns_a_response(
    pkt: &[u8],
    expected_txid: u16,
    expected_host: &[u8],
) -> Option<DnsAResponse> {
    match decode_dns_a_response_status(pkt, expected_txid, expected_host) {
        DnsDecode::Ok(resp) => Some(resp),
        DnsDecode::Failed | DnsDecode::Mismatch => None,
    }
}

/// Decode DHCPv4 Option 121 (RFC 3442 Classless Static Routes) and extract the default route
/// (`0.0.0.0/0`) next-hop IPv4 gateway if present and unicast (used by Hetzner Cloud `/32` DHCP).
pub fn parse_dhcp_option_121_default_gw(opt_data: &[u8]) -> Option<[u8; 4]> {
    let mut pos = 0usize;
    let mut default_gw: Option<[u8; 4]> = None;
    while pos < opt_data.len() {
        let width_bits = opt_data[pos];
        pos += 1;
        if width_bits > 32 {
            return None;
        }
        let sig_octets = (width_bits as usize).div_ceil(8);
        let needed = sig_octets.checked_add(4)?;
        if pos.checked_add(needed)? > opt_data.len() {
            return None;
        }
        let r_off = pos + sig_octets;
        let router = [
            opt_data[r_off],
            opt_data[r_off + 1],
            opt_data[r_off + 2],
            opt_data[r_off + 3],
        ];
        if width_bits == 0
            && default_gw.is_none()
            && router != [0, 0, 0, 0]
            && router != [255, 255, 255, 255]
            && router[0] < 224
            && router[0] != 0
            && router[0] != 127
        {
            default_gw = Some(router);
        }
        pos += needed;
    }
    default_gw
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_answer_pkt(txid: u16, host: &[u8], include_cname: bool, ips: &[[u8; 4]], ttl: u32) -> [u8; 512] {
        let mut pkt = [0u8; 512];
        let qlen = encode_dns_a_query(&mut pkt, txid, host).unwrap();
        // Flip QR=1, RA=1 (0x8180)
        pkt[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
        let ancount = ips.len() + usize::from(include_cname);
        pkt[6..8].copy_from_slice(&(ancount as u16).to_be_bytes());
        let mut pos = qlen;
        let mut owner_ptr: u16 = 0xC00C; // points to offset 12 (question name)
        if include_cname {
            // CNAME: host -> edge.example.com
            pkt[pos..pos + 2].copy_from_slice(&owner_ptr.to_be_bytes());
            pos += 2;
            pkt[pos..pos + 2].copy_from_slice(&DNS_TYPE_CNAME.to_be_bytes());
            pos += 2;
            pkt[pos..pos + 2].copy_from_slice(&DNS_CLASS_IN.to_be_bytes());
            pos += 2;
            pkt[pos..pos + 4].copy_from_slice(&ttl.to_be_bytes());
            pos += 4;
            let target_wire = b"\x04edge\x07example\x03com\x00";
            pkt[pos..pos + 2].copy_from_slice(&(target_wire.len() as u16).to_be_bytes());
            pos += 2;
            owner_ptr = 0xC000 | (pos as u16);
            pkt[pos..pos + target_wire.len()].copy_from_slice(target_wire);
            pos += target_wire.len();
        }
        for ip in ips {
            pkt[pos..pos + 2].copy_from_slice(&owner_ptr.to_be_bytes());
            pos += 2;
            pkt[pos..pos + 2].copy_from_slice(&DNS_TYPE_A.to_be_bytes());
            pos += 2;
            pkt[pos..pos + 2].copy_from_slice(&DNS_CLASS_IN.to_be_bytes());
            pos += 2;
            pkt[pos..pos + 4].copy_from_slice(&ttl.to_be_bytes());
            pos += 4;
            pkt[pos..pos + 2].copy_from_slice(&4u16.to_be_bytes());
            pos += 2;
            pkt[pos..pos + 4].copy_from_slice(ip);
            pos += 4;
        }
        // Return full array; callers slice to `pos` via helper below
        let _ = pos;
        pkt
    }

    #[test]
    fn dns_a_query_and_cname_chain_decode_strict() {
        let mut q = [0u8; 256];
        let qn = encode_dns_a_query(&mut q, 0xABCD, b"api.katari.app").unwrap();
        assert_eq!(&q[0..2], &[0xAB, 0xCD]);
        assert_eq!(&q[qn - 4..qn], &[0, 1, 0, 1]);
        // Reserved `.internal` and bad hosts must fail closed.
        assert!(encode_dns_a_query(&mut q, 1, b"node.alakir.internal").is_none());
        assert!(encode_dns_a_query(&mut q, 1, b"localhost").is_none());

        // Direct A record with compressed owner pointer.
        let pkt = build_answer_pkt(0xABCD, b"api.katari.app", false, &[[1, 2, 3, 4], [5, 6, 7, 8]], 120);
        let resp = decode_dns_a_response(&pkt[..qlen_plus(&pkt)], 0xABCD, b"api.katari.app").unwrap();
        assert_eq!(resp.count, 2);
        assert_eq!(resp.addrs[0], [1, 2, 3, 4]);
        assert_eq!(resp.addrs[1], [5, 6, 7, 8]);
        assert_eq!(resp.min_ttl, 120);

        // Wrong txid or wrong host MUST be rejected!
        assert!(decode_dns_a_response(&pkt[..qlen_plus(&pkt)], 0x1111, b"api.katari.app").is_none());
        assert!(decode_dns_a_response(&pkt[..qlen_plus(&pkt)], 0xABCD, b"other.katari.app").is_none());

        // CNAME chain -> A record!
        let mut cpkt = build_answer_pkt(0x5566, b"api.katari.app", true, &[[9, 9, 9, 9]], 5);
        let clen = qlen_plus(&cpkt);
        let cresp = decode_dns_a_response(&cpkt[..clen], 0x5566, b"api.katari.app").unwrap();
        assert_eq!(cresp.count, 1);
        assert_eq!(cresp.addrs[0], [9, 9, 9, 9]);
        assert_eq!(cresp.min_ttl, DNS_MIN_TTL_SECS); // clamped up from 5 to 10

        // TC=1 (truncated) MUST fail fast (`DnsDecode::Failed`, never returning Ok)!
        cpkt[2] |= 0x02;
        assert_eq!(
            decode_dns_a_response_status(&cpkt[..clen], 0x5566, b"api.katari.app"),
            DnsDecode::Failed
        );

        // Out-of-order Answer RRs (`A` before `CNAME`) + RFC 2181 §8 MSB-set TTL -> 0 -> clamped to 10!
        let mut ooo = [0u8; 256];
        let oq = encode_dns_a_query(&mut ooo, 0x7788, b"api.katari.app").unwrap();
        ooo[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
        ooo[6..8].copy_from_slice(&2u16.to_be_bytes());
        let mut p = oq;
        let target_wire = b"\x04edge\x07example\x03com\x00";
        // RR 1: A record for edge.example.com (BEFORE CNAME!) with MSB-set TTL 0x8000_0500
        ooo[p..p + target_wire.len()].copy_from_slice(target_wire);
        p += target_wire.len();
        ooo[p..p + 2].copy_from_slice(&DNS_TYPE_A.to_be_bytes());
        p += 2;
        ooo[p..p + 2].copy_from_slice(&DNS_CLASS_IN.to_be_bytes());
        p += 2;
        ooo[p..p + 4].copy_from_slice(&0x8000_0500u32.to_be_bytes());
        p += 4;
        ooo[p..p + 2].copy_from_slice(&4u16.to_be_bytes());
        p += 2;
        ooo[p..p + 4].copy_from_slice(&[7, 7, 7, 7]);
        p += 4;
        // RR 2: CNAME api.katari.app -> edge.example.com
        ooo[p..p + 2].copy_from_slice(&0xC00Cu16.to_be_bytes());
        p += 2;
        ooo[p..p + 2].copy_from_slice(&DNS_TYPE_CNAME.to_be_bytes());
        p += 2;
        ooo[p..p + 2].copy_from_slice(&DNS_CLASS_IN.to_be_bytes());
        p += 2;
        ooo[p..p + 4].copy_from_slice(&120u32.to_be_bytes());
        p += 4;
        ooo[p..p + 2].copy_from_slice(&(target_wire.len() as u16).to_be_bytes());
        p += 2;
        ooo[p..p + target_wire.len()].copy_from_slice(target_wire);
        p += target_wire.len();
        let oresp = decode_dns_a_response(&ooo[..p], 0x7788, b"api.katari.app").unwrap();
        assert_eq!(oresp.count, 1);
        assert_eq!(oresp.addrs[0], [7, 7, 7, 7]);
        assert_eq!(oresp.min_ttl, DNS_MIN_TTL_SECS);

        // Self-pointer loop in answer name MUST be rejected without hanging!
        let mut loop_pkt = [0u8; 64];
        let ql = encode_dns_a_query(&mut loop_pkt, 0x2222, b"api.katari.app").unwrap();
        loop_pkt[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
        loop_pkt[6..8].copy_from_slice(&1u16.to_be_bytes());
        let self_ptr = 0xC000u16 | (ql as u16);
        loop_pkt[ql..ql + 2].copy_from_slice(&self_ptr.to_be_bytes());
        assert!(decode_dns_a_response(&loop_pkt[..ql + 16], 0x2222, b"api.katari.app").is_none());

        // Deterministic 5,000-iteration fuzz of `decode_dns_a_response` (never panics).
        let mut seed = 0xDEAD_BEEF_1234_5678u64;
        let mut fuzz = [0u8; 512];
        for i in 0..5000usize {
            let len = (i * 37) % 512;
            for b in &mut fuzz[..len] {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                *b = (seed >> 56) as u8;
            }
            let _ = decode_dns_a_response(&fuzz[..len], 0xABCD, b"api.katari.app");
        }
    }

    fn qlen_plus(pkt: &[u8; 512]) -> usize {
        // Compute exact populated length by finding last non-zero byte + 4 (fine for test helper).
        let mut end = 512;
        while end > 0 && pkt[end - 1] == 0 {
            end -= 1;
        }
        end
    }

    #[test]
    fn dhcp_option_121_hetzner_default_gw_decode_and_reject_malformed() {
        let hetzner_opt121 = [
            32, 172, 31, 1, 1, 0, 0, 0, 0, // 172.31.1.1/32 via 0.0.0.0
            0, 172, 31, 1, 1, // 0.0.0.0/0 via 172.31.1.1
        ];
        assert_eq!(
            parse_dhcp_option_121_default_gw(&hetzner_opt121),
            Some([172, 31, 1, 1])
        );
        assert_eq!(parse_dhcp_option_121_default_gw(&[33, 0, 0, 0, 0]), None);
        assert_eq!(parse_dhcp_option_121_default_gw(&[0, 172, 31, 1]), None);
        assert_eq!(parse_dhcp_option_121_default_gw(&[0, 0, 0, 0, 0]), None);
        assert_eq!(
            parse_dhcp_option_121_default_gw(&[0, 255, 255, 255, 255]),
            None
        );
        assert_eq!(parse_dhcp_option_121_default_gw(&[0, 224, 0, 0, 1]), None);
    }
}
