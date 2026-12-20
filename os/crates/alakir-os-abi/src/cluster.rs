//! Pure, zero-`alloc` cluster identity & peer-address configuration parsers shared across
//! `alakir-kernel` (`pci.rs`) and `alakir-netd`.
//!
//! Supports three mutually exclusive cluster identity modes:
//! 1. Static per-node build config (`ALAKIR_NODE_ID=1..=3` + `ALAKIR_CLUSTER_SIZE=1|3`)
//! 2. Unified single-image hardware MAC table (`ALAKIR_CLUSTER_MACS="1=aa:bb:...,2=...,3=..."`),
//!    failing closed if the host NIC MAC is not listed
//! 3. QEMU synthetic locally-administered MAC (`52:54:a1:<port_hi>:<port_lo>:<node_id>`)
//!    or default single-node mode `(1, 1)` when unset.

pub const MAX_CLUSTER_NODES: usize = 3;
pub type ClusterPeerAddrs = [([u8; 4], u16); MAX_CLUSTER_NODES];
pub type ClusterMacs = [[u8; 6]; MAX_CLUSTER_NODES];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClusterCfgError {
    Malformed,
    DuplicateNode,
    DuplicateAddress,
    DuplicateMac,
    IncompleteCluster,
    InvalidNodeId,
    InvalidClusterSize,
    InvalidAddress,
    InvalidPort,
    InvalidMac,
    UnrecognizedMac,
    ConflictingConfig,
}

fn parse_u8_strict(s: &str) -> Option<u8> {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 3 {
        return None;
    }
    if b.len() > 1 && b[0] == b'0' {
        return None;
    }
    let mut val = 0u16;
    for &c in b {
        if !c.is_ascii_digit() {
            return None;
        }
        val = val * 10 + (c - b'0') as u16;
    }
    if val > 255 {
        None
    } else {
        Some(val as u8)
    }
}

fn parse_u16_strict(s: &str) -> Option<u16> {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 5 {
        return None;
    }
    if b.len() > 1 && b[0] == b'0' {
        return None;
    }
    let mut val = 0u32;
    for &c in b {
        if !c.is_ascii_digit() {
            return None;
        }
        val = val * 10 + (c - b'0') as u32;
    }
    if val > u16::MAX as u32 {
        None
    } else {
        Some(val as u16)
    }
}

fn parse_hex_byte(s: &str) -> Option<u8> {
    let b = s.as_bytes();
    if b.len() != 2 {
        return None;
    }
    let hi = match b[0] {
        b'0'..=b'9' => b[0] - b'0',
        b'a'..=b'f' => b[0] - b'a' + 10,
        b'A'..=b'F' => b[0] - b'A' + 10,
        _ => return None,
    };
    let lo = match b[1] {
        b'0'..=b'9' => b[1] - b'0',
        b'a'..=b'f' => b[1] - b'a' + 10,
        b'A'..=b'F' => b[1] - b'A' + 10,
        _ => return None,
    };
    Some((hi << 4) | lo)
}

fn parse_ipv4_strict(s: &str) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut parts = s.split('.');
    for slot in &mut out {
        *slot = parse_u8_strict(parts.next()?)?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(out)
}

fn parse_mac_strict(s: &str) -> Option<[u8; 6]> {
    let mut out = [0u8; 6];
    let mut parts = s.split(':');
    for slot in &mut out {
        *slot = parse_hex_byte(parts.next()?)?;
    }
    if parts.next().is_some() {
        return None;
    }
    // Reject all-zero, broadcast, and multicast MACs (`mac[0] & 1 != 0`).
    if out == [0; 6] || out == [0xFF; 6] || (out[0] & 1) != 0 {
        return None;
    }
    Some(out)
}

fn is_valid_peer_ipv4(ip: [u8; 4]) -> bool {
    let [a, b, _, _] = ip;
    // Reject unspecified (`0.0.0.0/8`), loopback (`127.0.0.0/8`), link-local / cloud IMDS
    // (`169.254.0.0/16`), and multicast/reserved (`>= 224.0.0.0/4`).
    // Allow both public cloud IPs and RFC1918 private VPC/LAN IPs.
    a != 0 && a != 127 && a < 224 && !(a == 169 && b == 254)
}

/// Reserved AlakirOS service ports that cannot be used as the Raft peer mTLS port.
#[inline]
const fn is_reserved_service_port(port: u16) -> bool {
    matches!(port, 80 | 443 | 5432 | 8080 | 8443)
}

/// Parse `ALAKIR_PEER_ADDRS` (`"1=ip:port,2=ip:port,3=ip:port"`).
///
/// Returns `Ok(None)` when `s` is empty (QEMU synthetic-MAC fallback).
/// When non-empty, requires ALL 3 distinct nodes `1..=3` with valid unicast IPv4 and non-zero port.
pub fn parse_cluster_peer_addrs(s: &str) -> Result<Option<ClusterPeerAddrs>, ClusterCfgError> {
    if s.is_empty() {
        return Ok(None);
    }
    let mut seen = [false; MAX_CLUSTER_NODES];
    let mut out = [([0u8; 4], 0u16); MAX_CLUSTER_NODES];
    for entry in s.split(',') {
        let Some((id_s, addr_s)) = entry.split_once('=') else {
            return Err(ClusterCfgError::Malformed);
        };
        let node_id = parse_u8_strict(id_s).ok_or(ClusterCfgError::InvalidNodeId)?;
        if !(1..=MAX_CLUSTER_NODES as u8).contains(&node_id) {
            return Err(ClusterCfgError::InvalidNodeId);
        }
        let idx = (node_id - 1) as usize;
        if seen[idx] {
            return Err(ClusterCfgError::DuplicateNode);
        }
        let Some((ip_s, port_s)) = addr_s.split_once(':') else {
            return Err(ClusterCfgError::Malformed);
        };
        let ip = parse_ipv4_strict(ip_s).ok_or(ClusterCfgError::InvalidAddress)?;
        if !is_valid_peer_ipv4(ip) {
            return Err(ClusterCfgError::InvalidAddress);
        }
        let port = parse_u16_strict(port_s).ok_or(ClusterCfgError::InvalidPort)?;
        if port == 0 || is_reserved_service_port(port) {
            return Err(ClusterCfgError::InvalidPort);
        }
        for (j, &is_set) in seen.iter().enumerate() {
            if is_set && out[j] == (ip, port) {
                return Err(ClusterCfgError::DuplicateAddress);
            }
        }
        seen[idx] = true;
        out[idx] = (ip, port);
    }
    if !seen.iter().all(|&x| x) {
        return Err(ClusterCfgError::IncompleteCluster);
    }
    Ok(Some(out))
}

/// Parse `ALAKIR_CLUSTER_MACS` (`"1=aa:bb:cc:dd:ee:ff,2=...,3=..."`).
///
/// Returns `Ok(None)` when `s` is empty. When non-empty, requires ALL 3 distinct nodes `1..=3`
/// with distinct unicast non-zero hardware MACs.
pub fn parse_cluster_macs(s: &str) -> Result<Option<ClusterMacs>, ClusterCfgError> {
    if s.is_empty() {
        return Ok(None);
    }
    let mut seen = [false; MAX_CLUSTER_NODES];
    let mut out = [[0u8; 6]; MAX_CLUSTER_NODES];
    for entry in s.split(',') {
        let Some((id_s, mac_s)) = entry.split_once('=') else {
            return Err(ClusterCfgError::Malformed);
        };
        let node_id = parse_u8_strict(id_s).ok_or(ClusterCfgError::InvalidNodeId)?;
        if !(1..=MAX_CLUSTER_NODES as u8).contains(&node_id) {
            return Err(ClusterCfgError::InvalidNodeId);
        }
        let idx = (node_id - 1) as usize;
        if seen[idx] {
            return Err(ClusterCfgError::DuplicateNode);
        }
        let mac = parse_mac_strict(mac_s).ok_or(ClusterCfgError::InvalidMac)?;
        for (j, &is_set) in seen.iter().enumerate() {
            if is_set && out[j] == mac {
                return Err(ClusterCfgError::DuplicateMac);
            }
        }
        seen[idx] = true;
        out[idx] = mac;
    }
    if !seen.iter().all(|&x| x) {
        return Err(ClusterCfgError::IncompleteCluster);
    }
    Ok(Some(out))
}

/// Parse explicit static node build config `(ALAKIR_NODE_ID, ALAKIR_CLUSTER_SIZE)`.
///
/// Both empty -> `Ok(None)`. Only one set -> `Err(Malformed)` (fail closed).
pub fn parse_static_node_cfg(
    node_id_str: &str,
    cluster_size_str: &str,
) -> Result<Option<(u64, u8)>, ClusterCfgError> {
    if node_id_str.is_empty() && cluster_size_str.is_empty() {
        return Ok(None);
    }
    if node_id_str.is_empty() || cluster_size_str.is_empty() {
        return Err(ClusterCfgError::Malformed);
    }
    let cluster_size =
        parse_u8_strict(cluster_size_str).ok_or(ClusterCfgError::InvalidClusterSize)?;
    if cluster_size != 1 && cluster_size != 3 {
        return Err(ClusterCfgError::InvalidClusterSize);
    }
    let node_id = parse_u8_strict(node_id_str).ok_or(ClusterCfgError::InvalidNodeId)?;
    if node_id < 1 || node_id > cluster_size {
        return Err(ClusterCfgError::InvalidNodeId);
    }
    Ok(Some((node_id as u64, cluster_size)))
}

/// Resolve authoritative `(node_id, cluster_size)` from hardware NIC MAC + optional build config.
///
/// Fails closed if both `static_cfg` and `mac_map` are configured simultaneously, or if `mac_map`
/// is configured and the host NIC's MAC does not match any node `1..=3`.
pub fn resolve_cluster_identity(
    mac: [u8; 6],
    static_cfg: Option<(u64, u8)>,
    mac_map: Option<ClusterMacs>,
) -> Result<(u64, u8), ClusterCfgError> {
    if static_cfg.is_some() && mac_map.is_some() {
        return Err(ClusterCfgError::ConflictingConfig);
    }
    if let Some((node_id, cluster_size)) = static_cfg {
        return Ok((node_id, cluster_size));
    }
    if let Some(macs) = mac_map {
        for (idx, m) in macs.iter().enumerate() {
            if *m == mac {
                return Ok(((idx + 1) as u64, 3));
            }
        }
        return Err(ClusterCfgError::UnrecognizedMac);
    }
    // Existing QEMU 3-node cluster convention: `52:54:a1:<base_hi>:<base_lo>:<node_id>`.
    if mac[0] == 0x52 && mac[1] == 0x54 && mac[2] == 0xA1 && (1..=3).contains(&mac[5]) {
        return Ok((mac[5] as u64, 3));
    }
    Ok((1, 1))
}

#[cfg(test)]
mod tests {
    extern crate alloc;
    use super::*;

    #[test]
    fn peer_addrs_parser_valid_and_fail_closed() {
        assert_eq!(parse_cluster_peer_addrs(""), Ok(None));

        let ok = parse_cluster_peer_addrs(
            "1=78.18.47.141:9000,2=78.18.35.106:9000,3=78.18.39.44:9000",
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            ok,
            [
                ([78, 18, 47, 141], 9000),
                ([78, 18, 35, 106], 9000),
                ([78, 18, 39, 44], 9000),
            ]
        );

        // Out-of-order IDs and RFC1918 private IPs are valid.
        let priv_ok = parse_cluster_peer_addrs("3=10.0.0.3:9443,1=10.0.0.1:9443,2=10.0.0.2:9443")
            .unwrap()
            .unwrap();
        assert_eq!(priv_ok[0], ([10, 0, 0, 1], 9443));
        assert_eq!(priv_ok[2], ([10, 0, 0, 3], 9443));

        // Fail-closed negative cases: partial, duplicate, bad node, port 0, loopback, multicast, leading zero.
        assert_eq!(
            parse_cluster_peer_addrs("1=78.18.47.141:9000,2=78.18.35.106:9000"),
            Err(ClusterCfgError::IncompleteCluster)
        );
        assert_eq!(
            parse_cluster_peer_addrs(
                "1=78.18.47.141:9000,1=78.18.35.106:9000,3=78.18.39.44:9000"
            ),
            Err(ClusterCfgError::DuplicateNode)
        );
        assert_eq!(
            parse_cluster_peer_addrs(
                "1=78.18.47.141:9000,2=78.18.47.141:9000,3=78.18.39.44:9000"
            ),
            Err(ClusterCfgError::DuplicateAddress)
        );
        assert_eq!(
            parse_cluster_peer_addrs("1=127.0.0.1:9000,2=78.18.35.106:9000,3=78.18.39.44:9000"),
            Err(ClusterCfgError::InvalidAddress)
        );
        assert_eq!(
            parse_cluster_peer_addrs("1=224.0.0.1:9000,2=78.18.35.106:9000,3=78.18.39.44:9000"),
            Err(ClusterCfgError::InvalidAddress)
        );
        assert_eq!(
            parse_cluster_peer_addrs("1=0.0.0.0:9000,2=78.18.35.106:9000,3=78.18.39.44:9000"),
            Err(ClusterCfgError::InvalidAddress)
        );
        assert_eq!(
            parse_cluster_peer_addrs("1=169.254.169.254:9000,2=78.18.35.106:9000,3=78.18.39.44:9000"),
            Err(ClusterCfgError::InvalidAddress)
        );
        assert_eq!(
            parse_cluster_peer_addrs("1=78.18.47.141:0,2=78.18.35.106:9000,3=78.18.39.44:9000"),
            Err(ClusterCfgError::InvalidPort)
        );
        for reserved in [80u16, 443, 5432, 8080, 8443] {
            let s = alloc::format!(
                "1=78.18.47.141:9000,2=78.18.35.106:{reserved},3=78.18.39.44:9000"
            );
            assert_eq!(parse_cluster_peer_addrs(&s), Err(ClusterCfgError::InvalidPort));
        }
        assert_eq!(
            parse_cluster_peer_addrs("1=78.018.47.141:9000,2=78.18.35.106:9000,3=78.18.39.44:9000"),
            Err(ClusterCfgError::InvalidAddress)
        );
        assert_eq!(
            parse_cluster_peer_addrs("4=78.18.47.141:9000,2=78.18.35.106:9000,3=78.18.39.44:9000"),
            Err(ClusterCfgError::InvalidNodeId)
        );
        assert_eq!(
            parse_cluster_peer_addrs("1=78.18.47.141:9000,2=78.18.35.106:9000,3=78.18.39.44:9000,"),
            Err(ClusterCfgError::Malformed)
        );
    }

    #[test]
    fn cluster_macs_and_identity_resolution_fail_closed() {
        assert_eq!(parse_cluster_macs(""), Ok(None));

        let macs = parse_cluster_macs(
            "1=92:00:0a:d7:ee:fc,2=92:00:0a:d7:ee:fd,3=92:00:0A:D7:EE:FE",
        )
        .unwrap()
        .unwrap();
        assert_eq!(macs[2], [0x92, 0x00, 0x0A, 0xD7, 0xEE, 0xFE]);

        // Duplicate MACs and multicast/zero MACs rejected.
        assert_eq!(
            parse_cluster_macs("1=92:00:0a:d7:ee:fc,2=92:00:0a:d7:ee:fc,3=92:00:0a:d7:ee:fe"),
            Err(ClusterCfgError::DuplicateMac)
        );
        assert_eq!(
            parse_cluster_macs("1=01:00:0a:d7:ee:fc,2=92:00:0a:d7:ee:fd,3=92:00:0a:d7:ee:fe"),
            Err(ClusterCfgError::InvalidMac)
        );
        assert_eq!(
            parse_cluster_macs("1=00:00:00:00:00:00,2=92:00:0a:d7:ee:fd,3=92:00:0a:d7:ee:fe"),
            Err(ClusterCfgError::InvalidMac)
        );

        // Static config validation.
        assert_eq!(parse_static_node_cfg("", ""), Ok(None));
        assert_eq!(parse_static_node_cfg("2", "3"), Ok(Some((2, 3))));
        assert_eq!(parse_static_node_cfg("1", "1"), Ok(Some((1, 1))));
        assert_eq!(parse_static_node_cfg("2", ""), Err(ClusterCfgError::Malformed));
        assert_eq!(parse_static_node_cfg("2", "1"), Err(ClusterCfgError::InvalidNodeId));
        assert_eq!(parse_static_node_cfg("1", "2"), Err(ClusterCfgError::InvalidClusterSize));

        // Resolution precedence & fail-closed on unknown MAC when mac_map is active.
        assert_eq!(
            resolve_cluster_identity([0x92, 0x00, 0x0A, 0xD7, 0xEE, 0xFD], None, Some(macs)),
            Ok((2, 3))
        );
        assert_eq!(
            resolve_cluster_identity([0x92, 0x00, 0x0A, 0xD7, 0xEE, 0x99], None, Some(macs)),
            Err(ClusterCfgError::UnrecognizedMac)
        );
        assert_eq!(
            resolve_cluster_identity([0x92, 0x00, 0x0A, 0xD7, 0xEE, 0xFC], Some((1, 3)), Some(macs)),
            Err(ClusterCfgError::ConflictingConfig)
        );
        // QEMU synthetic MAC still works when no build config is provided.
        assert_eq!(
            resolve_cluster_identity([0x52, 0x54, 0xA1, 0x71, 0x48, 0x03], None, None),
            Ok((3, 3))
        );
        // Default single-node mode when no build config and non-synthetic MAC.
        assert_eq!(
            resolve_cluster_identity([0x92, 0x00, 0x0A, 0xD7, 0xEE, 0xFC], None, None),
            Ok((1, 1))
        );
    }
}
