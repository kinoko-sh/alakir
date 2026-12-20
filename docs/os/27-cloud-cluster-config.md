# Slice 27: Real Multi-Node Cloud Cluster Configuration & Hetzner CAX21 3-Node Deployment

Previously, 3-node Raft clustering (`node_id=1..=3`, `cluster_size=3`) relied on QEMU's synthetic locally-administered NIC MAC (`52:54:a1:<port_hi>:<port_lo>:<node_id>`) and hardcoded QEMU SLIRP peer gateway `10.0.2.2`. On real cloud VPS hardware (such as three Hetzner Cloud CAX21 servers with real provider MACs and `/32` public IPv4s), nodes need authoritative cloud cluster identity, compile-time config validation, `:9000` public-Internet DoS protection, and real peer IPv4 endpoints while preserving 100% backward compatibility with local QEMU cluster testing.

## Architecture

1. **Zero-`alloc` Fail-Closed Cluster Config Parsers (`os/crates/alakir-os-abi/src/cluster.rs`):**
   - `parse_cluster_peer_addrs("1=ip:port,2=ip:port,3=ip:port")`: rejects partial clusters, duplicate node IDs, duplicate `(ip, port)` addresses, leading-zero octets, port `0`, reserved AlakirOS service ports (`80/443/5432/8080/8443`) across ALL 3 entries, unspecified (`0.0.0.0/8`), loopback (`127.0.0.0/8`), link-local / cloud IMDS (`169.254.0.0/16`), and multicast/reserved (`>= 224.0.0.0/4`) addresses. Allows both public cloud IPv4s and RFC1918 VPC addresses.
   - `parse_cluster_macs("1=aa:bb:...,2=...,3=...")`: rejects partial clusters, duplicate nodes, duplicate MACs, zero/broadcast/multicast MACs.
   - `parse_static_node_cfg(node_id, cluster_size)` & `resolve_cluster_identity(mac, static_cfg, mac_map)`: strict fail-closed precedence (`static_cfg` XOR `mac_map`, failing closed on conflicting config or unrecognized NIC MAC when `mac_map` is set; falling back to QEMU `52:54:a1:...` or single-node `(1, 1)` when unset).
2. **Compile-Time Validation & Authoritative EL1 -> `supervisor` -> `tlsd` + `netd` Handoff:**
   - `alakir-kernel/build.rs` and `alakir-netd/build.rs` depend on `alakir-os-abi` and validate `ALAKIR_NODE_ID`, `ALAKIR_CLUSTER_SIZE`, `ALAKIR_CLUSTER_MACS`, and `ALAKIR_PEER_ADDRS` (including newline and conflict rejection) at **compile time** so broken configs never produce flashable `.img` files.
   - `pci::read_trusted_cluster_cfg` checks `VIRTIO_NET_F_MAC` before reading `device_cfg[0..6]` (matching `VirtioNet::init`) and resolves authoritative `(node_id, cluster_size)` in EL1; `alakir-syscall::unpack_boot_cluster_cfg` strictly enforces `(cluster_size == 1 || cluster_size == 3) && node_id <= cluster_size`; `alakir-supervisor` delivers the identical packed `boot_cfg` to BOTH `tlsd` and `netd`.
3. **Cloud Peer Mesh, `:9000` Source-IP Allowlist & Wrong-Node Fail-Closed (`alakir-netd`):**
   - `netd` fails closed if `ALAKIR_PEER_ADDRS` is set with `cluster_size != 3` (preventing silent single-node split-brain), if `cluster_size > 1` with neither `ALAKIR_PEER_ADDRS` nor valid QEMU synthetic MAC (`1..=65532`), or if local DHCPv4 matches **another** node's configured IP in `ALAKIR_PEER_ADDRS` (preventing duplicate-`node_id` Raft equivocation on wrong-node image flash).
   - When `ALAKIR_PEER_ADDRS` is configured, inbound `:9000` (`PeerIn`) filters `AcceptToken::remote_addr()` **before** sending `SYN|ACK` or consuming one of the 4 `PeerIn` slots, dropping any non-peer scanner IP silently.
   - Outbound `PeerOut` gates connects on `net_ready` (`self_ipv4.is_some()` + resolved `/32` on-link gateway MAC) and skips `self_ipv4 == Some(ip)`, connecting directly to `(peer_ip, peer_port)` over mutual TLS 1.3 (`node-{1,2,3}.alakir.internal`).
4. **Reproducible Production 3-Node Builder (`os/scripts/build-hetzner-cluster.sh`):**
   - Builds zero-`test-hooks` production actors, EL0 services (with `ALAKIR_PEER_ADDRS`), per-node `alakir-kernel` images (`ALAKIR_NODE_ID={1,2,3}` or unified `--macs`), and GPT+FAT32 UEFI VPS `.img` files via `build-vps-image.sh` with canonicalized absolute paths and an isolated production PKI directory (`$OUT_DIR/pki` by default).
   - **Cloud Firewall Note:** When deploying on public Hetzner IPv4s, attach a Hetzner Cloud Firewall allowing only `:80`/`:443` (public ingress), `:8443` (operator admin IPs), and `:9000` (the 3 cluster node IPs) while blocking plain `:8080` and `:5432` from the public Internet.

## Verification

- `alakir-os-abi::cluster` host unit tests + 10k-iteration `seeded_fuzz_abi_decoders_and_sector_torn_superblocks` fuzz coverage.
- `os/scripts/test-qemu-hetzner.sh` Boot #4: builds a real `ALAKIR_NODE_ID=2 ALAKIR_CLUSTER_SIZE=3 ALAKIR_PEER_ADDRS="1=198.51.100.1:9000,2=78.18.39.44:9000,3=198.51.100.3:9000"` kernel on the live `/32` Option-121 Ethernet harness and verifies on the wire that `PeerOut` waits for `172.31.1.1` ARP resolution, emits outbound TCP SYNs routed via `fe:00:00:00:01:01` ONLY to `198.51.100.1:9000` and `198.51.100.3:9000` (zero SYNs to self or `10.0.2.2`), and enforces the `:9000` inbound allowlist (dropping unauthorized `1.1.1.1` while returning `SYN|ACK` to authorized `198.51.100.1`).
- `os/scripts/test-qemu-cluster.sh` + `os/scripts/stress-smp.sh` verifying zero regression on QEMU 3-node mTLS Raft quorum, failover, and chaos recovery.
