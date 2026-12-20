# Slice 22 — Live UDP DNS, Mozilla WebPKI Roots & Automatic ACME HTTP-01 TLS

Slice 22 completes AlakirOS's real-internet networking & TLS stack so an internet-facing VPS running AlakirOS can resolve arbitrary external HTTPS endpoints (`appleid.apple.com`, `generativelanguage.googleapis.com`, `acme-v02.api.letsencrypt.org`, S3/R2) without static IP entries and automatically obtain and install ECDSA P-256 TLS 1.3 certificates via RFC 8555 ACME HTTP-01.

## Architecture

1. **Heapless RFC 1035 UDP DNS Resolver (`alakir-os-abi/src/dns.rs` + `alakir-netd`)**:
   - `alakir-netd` binds a single `xarxa` UDP socket (`DNS_QUERY_SLOTS`, 4 concurrent queries, zero `alloc`) using DHCPv4-advertised DNS servers (or `1.1.1.1:53` fallback, or mTLS-admin override via `POST /admin/dns`).
   - `alakir-tlsd` generates a hardware-CSPRNG `txid` (`random_u16()`) for every `TLS_NET_DNS_QUERY` over `SHM_NET_TLS`.
   - `alakir-netd` validates strict source IP:port match, `txid`, `QR=1`, `OPCODE=0`, `TC=0`, `RCODE=0`, echoed question name, backward-only compression pointers (max 8 hops, zero loops), and bounded CNAME chains (max 8 hops), returning up to 4 IPv4 `A` records + clamped TTL (`10..=3600` s) in `TLS_NET_DNS_RESULT`.
   - **Anti-SSRF / Anti-DNS-Rebinding**: `alakir-tlsd` validates EVERY returned IPv4 through `is_allowed_egress_ipv4` before caching in its bounded 32-entry `DnsCache` or opening a TCP connection; private/loopback/link-local/metadata IPs (`169.254.169.254`, `127.0.0.1`, RFC 1918, CGNAT) fail closed (`CMD_ERR_CAP_DENIED`).

2. **Pure-Rust Mozilla WebPKI Verification (`alakir-tls-crypto/src/verify.rs`)**:
   - `ALAKIR_CRYPTO_PROVIDER` verifies `Ed25519`, `ECDSA P-256` (SHA-256/384), `ECDSA P-384` (SHA-256/384), `RSA-PSS` (SHA-256/384/512), and `RSA PKCS#1 v1.5` (SHA-256/384/512) with strict `2048..=4096`-bit RSA modulus bounds.
   - `build_public_egress_client_config` anchors outbound user egress (`ClientUserEgress`) and ACME (`ClientAcme`) in `webpki-roots` (Mozilla Root CAs), while internal mTLS (`:9000`, `:8443`) and internal S3 CAS remain strictly pinned to the private Cluster CA (`CA_DER`).
   - `SniCertResolver` accepts both **ECDSA P-256** (Let's Encrypt / browser universal) and **Ed25519** leaf certificate chains + PKCS#8 keys.

3. **RFC 8555 ACME HTTP-01 Automatic Issuance (`alakir-tls-crypto/src/acme_crypto.rs` + `alakir-tlsd/src/acme.rs`)**:
   - Triggered over `:8443` mTLS via `POST /admin/acme/issue/<host>` (defaulting to `https://acme-v02.api.letsencrypt.org/directory`, or custom directory URL in body) and monitored via `GET /admin/acme/status`.
   - Generates hardware-CSPRNG ECDSA P-256 account + leaf keys strictly inside Ring-3 `tlsd`, signs ES256 JWS requests (`newAccount`, `newOrder`, `authz`, `challenge`, `finalize` with DER PKCS#10 CSR + `subjectAltName`, `certificate`), installs the temporary HTTP-01 challenge token into `alakir-ingressd` via `INGRESS_CTL_SET_ACME(1)`, validates & installs the issued PEM chain atomically into `SniCertResolver`, and unconditionally deletes the temporary HTTP-01 token on success, error, or timeout.
