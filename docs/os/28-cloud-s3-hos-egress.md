# Slice 28: Real Cloud S3 / Hetzner Object Storage (HOS) Egress via Live DNS & WebPKI TLS 1.3

Previously, `alakir-tlsd`'s S3 egress (`POST /admin/egress/s3`) accepted only a raw `ip:port` pointing at a hardcoded internal mock (`s3.alakir.internal`, Cluster CA, `us-east-1`, dev test keys). Slice 28 generalizes `alakir-tlsd` to connect natively to real **Hetzner Object Storage** (`fsn1.your-objectstorage.com`, `nbg1.your-objectstorage.com`, `hel1.your-objectstorage.com`) and S3v4 endpoints supporting TLS 1.3 `TLS_CHACHA20_POLY1305_SHA256` (e.g., Hetzner Object Storage, Cloudflare R2, MinIO) over live DNS + WebPKI TLS 1.3 with zero credentials ever touching disk images.

## Architecture

1. **Fail-Closed S3 Config & SigV4 Builder (`os/crates/alakir-tls-crypto/src/s3_cfg.rs`):**
   - `parse_s3_config_body` supports:
     - **Cloud S3 / HOS mode (`use_webpki = true`)**: `key=value` lines (`endpoint`, `bucket`, `region`, `access_key`, `secret_key`, optional `port` restricted to `443` in production, optional `ip` validated via `is_allowed_egress_ipv4`). Normalizes `endpoint` to lowercase (`<= 128` B parity with `netd` DNS), rejects IP/all-digit-TLD/internal (`.localhost`/`.local`/`.internal`/`.alakir`) endpoints, restricts `bucket`/`region` to `[a-z0-9-]`, rejects `/` and `,` in `access_key`, and rejects unknown/duplicate keys, control characters, and SSRF IPs.
     - **Legacy mock mode (`use_webpki = false`)**: single-line `ip:port` (`s3.alakir.internal`, Cluster CA) strictly gated to `test-hooks` builds (`allow_nonstandard_port = true`) for local QEMU E2E suites.
   - `access_key` and `secret_key` are wrapped in `Zeroizing<String>` (with redacted `Debug`), never logged, never exposed in `GET /admin/egress/s3`, and never leaked via `PUT /admin/egress/s3` (`405 Method Not Allowed`).
   - Path-style rewriting requires `/alakir-os/` prefix and strict RFC 3986 unreserved + `/` bytes (`[A-Za-z0-9._~/-]`, rejecting `%`, `?`, `#`, `//`, `.`/`..`) to map to `/<bucket>/alakir-os/...` while keeping SigV4 `Host` canonical and omitting `Content-Length` on bodyless `GET`/`HEAD`/`DELETE`.
2. **Async DNS + WebPKI TLS 1.3 S3 Dispatch (`os/crates/alakir-tlsd` & `os/crates/alakir-netd`):**
   - Adds `PendingDnsKind::S3Egress` and `PendingDnsKind::S3Bundle` (with host-coalesced UDP DNS queries, reserved S3 DNS slot, `netd` eviction fail-fast notification, shared DNS+TLS timeout budget, monotonic `s3_gen` generation guard, and fallible `Zeroizing` request buffers) so both Mini-Neon S3 layer `PUT`/`GET` and cold-reboot/deploy app CAS bundle `PUT`/`GET` resolve cloud S3 endpoints live via `netd` DNS-A + `DnsCache` with SSRF rebinding protection.
   - Supports bounded RFC 9112 `Transfer-Encoding: chunked` and up to 8 KiB headers on `ClientEgress` and non-200 `ClientS3Bundle` responses (Ceph RGW / HOS / R2 XML errors) while preserving zero-copy `Content-Length` downloads for HTTP 200 multi-MiB bundles.
   - Exposes mTLS `:8443` `GET /admin/egress/s3` (non-secret status summary) and `DELETE /admin/egress/s3` (rejects non-empty body, clears & zeroizes credentials, invalidates `DnsCache`, purges pending DNS waits, aborts all in-flight S3 sessions fail-closed, and cleanly exits `BootReloadState`).
3. **Zero-Secrets-On-Disk Cluster Push (`os/scripts/deploy-hetzner-cluster.sh`):**
   - Supports `--s3-config FILE` or `--s3-env` (`ALAKIR_S3_{ENDPOINT,BUCKET,REGION,ACCESS_KEY,SECRET_KEY}`) with pre-flash validation (before touching `/dev/sda`), rejects `--build-only`/`--no-verify` combinations, and retries mTLS `:8443` `POST`/`GET /admin/egress/s3` up to 3 times per node right after quorum verification.

## Verification

- `alakir-tls-crypto::s3_cfg` host unit tests (HOS `fsn1` SigV4 signing, base64 `=` in `secret_key`, redacted `Debug`, `GET` omitting `Content-Length`, path-style rewriting, `%2e%2e`/`?`/`#`/traversal rejection, non-secret `safe_summary`, `test-hooks`-only legacy mode, and SSRF/port/bucket/endpoint/credential rejections).
- `os/scripts/test-qemu.sh` Step 6: live QEMU E2E verifying `POST /admin/egress/s3` HOS `key=value` config (`region=fsn1`, `bucket=alakir-hos-test`, custom credentials), flushed-cache **cold** UDP DNS resolution (`+1` query on PUT, `+0` cached hit on GET), SigV4 `PUT` + `GET` to path-style `/alakir-hos-test/...` + expected `Host` header, `PUT /admin/egress/s3 -> 405`, `DELETE` with body `-> 400`, S3 DNS SSRF rebinding (`169.254.169.254`) `-> 502`, `GET /admin/egress/s3` zero-secret-leakage check, and `DELETE /admin/egress/s3` fail-closed + non-wedged `BootReloadState` check.
- Live TLS 1.3 handshake probe verified `TLS_CHACHA20_POLY1305_SHA256` against real `fsn1`, `nbg1`, and `hel1.your-objectstorage.com`.
