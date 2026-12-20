# Slice 18 — Real UTC Wall-Clock, Hardware CSPRNG, Live `caps.secrets` & Live TLS 1.3 `caps.egress` (with Opaque `inject_secret`)

## Overview

Slice 18 wires the first two live capability families through AlakirOS's sealed `CapGate` chokepoint — **`caps.secrets`** and **`caps.egress`** (including opaque `inject_secret` header injection) — while delivering real UTC wall-clock time (`SYS_WALL_CLOCK_MS`, ARM PrimeCell PL031 RTC) and per-request 256-bit hardware CSPRNG entropy (`SYS_GETRANDOM`, VirtIO-RNG) directly into zero-import pure-Wasm user workers via `ActorInput::HttpReqV2`.

## Architecture & Two-Layer Defense-in-Depth

1. **Real UTC Wall-Clock (`SYS_WALL_CLOCK_MS = 21`) & Per-Request Hardware CSPRNG:**
   - EL1 maps the ARM PrimeCell PL031 RTC (`0x0901_0000`, `PagePerm::KernelDevice`) once during `install_kernel_wx_tables`, samples `RTCDR` at boot into `(BOOT_UNIX_MS, BOOT_UPTIME_MS)` (with `2026-01-01` floor after Cluster PKI `not_before`), and advances monotonically using `CNTVCT_EL0` (`wall_clock_ms()`).
   - `alakir-tlsd` feeds `user::wall_clock_ms() / 1000` into `alakir_tls_crypto::set_wall_clock_secs(...)` so TLS 1.3 X.509 certificate validity windows and AWS SigV4 dates use real UTC time.
   - `alakir-wasm-worker` stamps `now_unix_ms: u64` (PL031 RTC) and `rand_seed: [u8; 32]` (`SYS_GETRANDOM` VirtIO-RNG, fail-closed `503`) into every `ActorInput::HttpReqV2` frame before entering Wasm — exposing `Option<u64>` / `Option<[u8; 32]>` on `HttpReqView` so legacy v1 requests never synthesize an all-zero seed.
2. **Per-Worker Isolated Capability Channels (`SHM_TLS_WORKER{0,1}`):**
   - `supervisor` allocates two dedicated `NetWasmChannel` regions (`TLSD_CAP_SHM_WCAP0/1` <-> `WORKER_CAP_SHM_TLS`) so `wasm-worker-0` and `wasm-worker-1` communicate with Ring-3 `tlsd` using lock-free generation-checked slab IPC (`MAX_USER_CMD_PAYLOAD_LEN = 16 KiB`, `MAX_USER_EGRESS_RESP_BYTES = 24 KiB`).
   - `wasm-worker` unconditionally drains & zeroizes orphaned late CQ completions in its main loop and before sending, and `tlsd` caps `ClientUserEgress` at `MAX_USER_EGRESS_SESSIONS = 2` (1 per worker, cancelling prior orphaned egress for the same worker) with `timeout_ms <= 3.5 s` so hanging upstreams never wedge `SHM_TLS_WORKER` or starve S3/Admin/Raft.
   - `wasm-worker` NEVER holds secrets used only for `inject_secret`, TLS private keys, or raw sockets.
3. **Version-Pinned Independent Manifest Policy Verification Inside `tlsd` (`alakir_app_manifest::tls_caps`):**
   - Every `UserCap` in `wasm-worker` passes through the compile-time-sealed `CapGate::authorize` -> `AuthorizedCap` proof token (exact-host rules taking precedence over wildcard `*.` rules; `GET`/`HEAD` request bodies rejected).
   - Independently, `tlsd` stages each Ed25519-verified `AppCapPolicy` in `AppPolicySlot` keyed by `(app, app_version)` across 2PC `DEPLOY_OP_COMMIT` (`active` vs `committing`), promoting only on worker commit and rolling back on abort so in-flight `v_old` turns are never evaluated against `v_new`'s policy.
   - On every `WorkerCapReq::{ReadSecret, UserEgress}`, `tlsd` re-verifies `(app, app_version, obj)` against its Ed25519-verified `AppCapPolicy`, keeping direct-read `caps.secrets` strictly disjoint from opaque `inject_secret` credentials even under a hypothetical Wasmtime compromise.
4. **Zeroized Secrets Store & SSRF-Defended Outbound TLS 1.3 Egress:**
   - Admin mTLS `:8443` endpoints:
     - `PUT /admin/secrets/<app>/<NAME>` (rejects `ALAKIR_*`, bounds `<= 4 KiB`, zeroizes on overwrite/drop, never logs values)
     - `DELETE /admin/secrets/<app>/<NAME>` (strict name validation + empty body check, zeroizes immediately)
     - `GET /admin/secrets/<app>` (lists secret names ONLY; values never readable over `:8443`)
     - `POST /admin/egress/host/<hostname>`, `DELETE /admin/egress/host/<hostname>`, `GET /admin/egress/hosts` (full SSRF CIDR blocklist: `0/8`, `10/8`, `100.64/10`, `127/8`, `169.254/16`, `172.16/12`, `192.0.0/24`, `192.168/16`, `198.18/15`, `>=224/4`, with strict `test-hooks`-only carve-out for QEMU SLIRP gateway `10.0.2.2`, shared with `POST /admin/egress/s3`)
   - Outbound `ClientUserEgress` sessions verify the remote server's TLS 1.3 certificate strictly against `host` SAN, inject `inject_secret` headers strictly inside `tlsd` (zero-reallocation `Zeroizing<Vec<u8>>`, rejecting CR/LF/NUL/CTL & OWS), zeroize `tx_plain` (`WriteTraffic` + `TransmitTlsData` + `Drop`), `rx_cipher`, and `rx_plain`, support RFC 9110 §9.3.2 `HEAD` responses, fail closed on any AEAD/cap error, and deliver completions back to Wasm via `ActorInput::UserCapDone` (`TAG_IN_USER_CAP_DONE = 17`) or `ActorInput::CmdErr` (`CMD_ERR_NOT_FOUND = 3`, `CMD_ERR_IO = 4`, `CMD_ERR_TIMEOUT = 5`).
