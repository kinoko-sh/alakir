# Slice 21: Privilege-Separated Public Ingress Router (`alakir-ingressd`) + Public SNI TLS 1.3 (`:443`) + `:80` Redirect & ACME HTTP-01

## Overview

Slice 21 adds internet-facing HTTP (`:80`) and HTTPS (`:443`) termination and host/path routing to AlakirOS while preserving strict privilege separation across Ring-3 EL0 processes:

```mermaid
flowchart LR
    Client["Public Internet Client"]
    Netd["alakir-netd (EL0, heapless, NIC MMIO)\n:80 raw TCP + :443 raw ciphertext"]
    Tlsd["alakir-tlsd (EL0, 16 MiB heap, Keys & Secrets)\nDynamic SNI TLS 1.3 (:443) + mTLS Admin (:8443)"]
    Ingressd["alakir-ingressd (EL0, heapless, 0 anon quota)\nStrict SNI==Host + Longest-Prefix Router + :80 ACME/308"]
    Workers["alakir-wasm-worker-{0,1} (EL0, 24 MiB each)\nPer-object Wasmtime Pulley64 Stores"]

    Client -- ":443 ciphertext" --> Netd
    Client -- ":80 HTTP" --> Netd
    Netd -- "SHM_NET_TLS\n(opaque ciphertext)" --> Tlsd
    Netd -- "SHM_NET_INGRESS\n(raw :80 streams)" --> Ingressd
    Tlsd -- "SHM_TLS_INGRESS\n(decrypted :443 + SNI + trusted routes/ACME)" --> Ingressd
    Ingressd -- "SHM_INGRESS_WORKER{0,1}\n(256 KiB chunked HTTP v2)" --> Workers
```

## Privilege Separation (Option A: Dedicated Heapless `alakir-ingressd`)

Rather than parsing untrusted public HTTP inside `alakir-tlsd` (which holds cluster mTLS private keys, public SNI private keys, and application secrets) or `alakir-netd` (which holds VirtIO-Net MMIO/DMA), public HTTP parsing and routing live in a dedicated Ring-3 EL0 process **`alakir-ingressd`** (`ElfId::Ingressd = 8`):

- **Strictly heapless (`anon_quota_pages = 0`):** Zero `alloc`, zero `OsHeap`, zero `SYS_MAP_ANON` (self-verified on boot), with all connection/route/ACME/chunk pools bounded in static `.bss` (`< 2 MiB`).
- **Least-privilege capabilities (8 slots):** Holds ONLY `SHM_NET_INGRESS`, `SHM_TLS_INGRESS`, `SHM_INGRESS_WORKER{0,1}`, and notification endpoints to `tlsd` and `wasm-worker-{0,1}`. Holds **zero MMIO, zero DMA, zero `#blk`, zero `DeployShm`, zero TLS private keys, zero secrets, and zero `wasm-sys` (Raft/Mini-Neon) capabilities**.
- **Minimal EL1 touch:** Only 4 lines added to `alakir-kernel` (`INGRESSD_ELF` initramfs entry + `anon_quota = 0`, `pt_quota = 32`); zero scheduler, MMU, or syscall ABI changes.

## Dynamic SNI TLS 1.3 (`alakir-tlsd` & `alakir-tls-crypto`)

- **`SniCertResolver` (`MAX_PUBLIC_TLS_CERTS = 16`):** Dynamic `ResolvesServerCert` store in `alakir-tls-crypto` using per-session `CapturedSni` slots bound 1-to-1 to each `UnbufferedServerConnection` (eliminating any cross-handshake SNI interleaving).
- **Strict Certificate Validation on Upload:** `PUT /admin/certs/<host>` (mTLS `:8443` admin only, up to `32 KiB` PEM bundle with `1..=4` certs + `1` PKCS#8 Ed25519 key) validates:
  1. Normalized lowercase DNS hostname (`normalize_dns_host`),
  2. Leaf certificate X.509 SAN matches `<host>` (`rustls-webpki`),
  3. Private key cryptographically verifies a signature against the leaf cert public key (`verify_signature` + `CertifiedKey::keys_match`),
  4. PKCS#8 DER and raw seeds are immediately zeroized after loading.
- **Admin Endpoints (`:8443` mTLS `admin.alakir.internal`):**
  - `PUT /admin/certs/<host>` / `DELETE /admin/certs/<host>` / `GET /admin/certs` (returns sorted hostnames only, never private keys).
  - `PUT /admin/acme/<token>` / `DELETE /admin/acme/<token>` (forwards validated ACME HTTP-01 token + key authorization over `SHM_TLS_INGRESS`).
- **Fail-Closed Handshake:** Missing or unknown SNI fails the TLS 1.3 handshake cleanly before any session opens in `ingressd`. Public `:443` sessions are capped (`MAX_PUBLIC_HTTPS_SESSIONS = 6`) so public traffic can never starve `:9000` Raft peers, `:8443` Admin, or S3 egress.

## Routing, Security Invariants, and Backpressure

1. **Anti-Domain-Fronting (`421 Misdirected Request`):** `ingressd` extracts the unique `Host` header (rejecting missing/duplicate `Host` with `400`), strips optional valid `:port`, lowercases, and enforces exact equality against the TLS SNI hostname passed by `tlsd` in `TLS_NET_OPEN_SERVER_PUBLIC_HTTPS`. Any mismatch returns `421 Misdirected Request`.
2. **Longest Segment-Safe Prefix Matching:** `RouteTable` (`[RouteEntry; 64]`, up to 16 routes per app) matches exact lowercase `host` and longest `path_prefix` on segment boundaries (`/v1` matches `/v1`, `/v1/`, `/v1/users`, `/v1?a=1`, never `/v10`), rewriting the path to `/w/<app>/<object><req_path>`.
3. **Header Sanitization:** Strips client-supplied `X-Alakir-*`, `X_Alakir_*`, hop-by-hop headers (including `Connection:`-nominated names), and spoofed `X-Forwarded-Proto` / `X_Forwarded_Proto`, injecting authoritative `x-forwarded-proto: https`.
4. **Cross-App Route Exclusivity (`409 Conflict`):** `tlsd` rejects any deploy claiming a `(host, path_prefix)` already owned by another live app with `409 Conflict`, and `ingressd`'s atomic staged route commit enforces the same check as defense-in-depth. On `DEPLOY_OP_COMMIT` (both live deploys and cold-reboot S3 CAS auto-reloads), `tlsd` atomically syncs the app's routes to `ingressd` via `INGRESS_CTL_APP_SYNC_BEGIN` + `INGRESS_CTL_APP_SYNC_ROUTE`.
5. **`:80` ACME HTTP-01 & Safe Redirects:** `GET`/`HEAD /.well-known/acme-challenge/<token>` serves registered challenges (`200 text/plain`); other requests for registered hosts return `308 Permanent Redirect` to `https://<host><path>`; unregistered hosts return `404` (preventing open-redirector abuse).
6. **End-to-End Credit Flow Control & 256 KiB Chunked HTTP v2:** Credit-based `TLS_NET_TX_ACK` backpressure spans `netd` ↔ `tlsd` ↔ `ingressd` (and `netd` ↔ `ingressd` on `:80`), supporting full 256 KiB chunked request/response bodies over public `:443`.

## Verification

- Host unit tests: `alakir-tls-crypto` (`public_https_sni_resolver_validation_and_handshake`), `alakir-os-abi` (`ingress_host_forwarded_proto_and_ctl_codecs`), `alakir-ingressd --lib` (longest prefix, segment boundary, cross-app collision, `SNI == Host` `421`, `:80` ACME/`308`/`404`).
- QEMU E2E (`os/scripts/test-qemu.sh`): cert SAN/key validation, unknown SNI rejection, `:80` ACME HTTP-01 + `308` + `404`, `:443` `x-forwarded-proto: https` + spoof stripping, multi-object routing + `/bump2` segment boundary `404`, 64 KiB chunked POST roundtrip over `:443`, `421` domain fronting, `409` cross-app route hijack, and cold-reboot S3 CAS route auto-sync.
- HVF `katari-api` (`os/scripts/bench-katari.sh`): `katari-api/alakir.toml` declares `api.katari.app` (`/health`, `/v1`) and verifies live `:443` `https://api.katari.app/health`, `:80` `308` redirect, and `421` domain fronting.
