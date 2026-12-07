# Alakir Ephemeral Sandbox & App Primitives — Stack Plan

Adds three general, composable primitives that let stateful apps (like Conclave, code-execution agents, and preview-env runners) run entirely as Alakir Apps at native speed with **zero Core Raft writes per execution** and **zero KVM/bare-metal requirement**:

1. **Durable Object CAS Pinning (`Cmd::CasPin` / `Cmd::CasUnpin`):** lets Wasm DOs pin immutable `CasDigest`s (whether uploaded via `Cmd::CasPut` or by a sibling Nix service via `ALAKIR_SOCK`) across DO hibernation so `CasStore::gc_sweep` never reclaims live blobs, and automatically releases pins on `Cmd::DestroySelf`.
2. **`ALAKIR_SOCK` Mini-Neon Branching (`GET/POST/DELETE /v1/db/<db>/branches`):** lets authorized services create/delete O(1) Copy-on-Write Postgres branches on demand without cluster admin tokens.
3. **Ephemeral Sandbox Runtime (`/v1/sandbox/{exec,start,http}`):** the native-code sibling of Elm-Wasm Request Workers — runs disposable Linux-isolated processes (~10–15 ms spawn, 0 Core Raft writes) using:
   - **Cgroup v2** direct limits (`memory.max`, `cpu.max`, `pids.max`) + atomic `cgroup.kill`.
   - **Linux namespaces** (`NEWNS` + `pivot_root`, `NEWPID`, `NEWNET` loopback-only, `NEWIPC`, `NEWUTS`) + unprivileged UID + `NO_NEW_PRIVS` + seccomp.
   - **OverlayFS** over read-only `/nix/store` + content-addressed CAS layers (`layers: [CasDigest]` unpacked once into local LRU) + bounded `tmpfs` `upperdir` for O(changed files) diffs and `capture_layer: true` layer baking.
   - **Controlled holes only:** Unix-socket HTTP CONNECT egress proxy (strict host allowlist, zero iptables/veth) + optional Mini-Neon `<db>/<branch>` forwarder.

## Ordered Stack

| Slice | Bookmark | Scope |
|---|---|---|
| 00 | `mcoll/sandbox-00-plan` | Stack plan & slice specs (`docs/sandbox/`). |
| 01 | `mcoll/sandbox-01-cas-db-primitives` | `Cmd::CasPin`/`Cmd::CasUnpin` (`alakir-sdk`, `alakir-core::do_shard`, `do_runtime`) + `GET/POST/DELETE /v1/db/<db>/branches` on `ALAKIR_SOCK` + PBTs/E2E tests. |
| 02 | `mcoll/sandbox-02-core` | Pure `alakir-core::sandbox` specs, `Capabilities.sandbox` validation/graph, OverlayFS layer manifest & diff codec, and `sandbox_pbt`. |
| 03 | `mcoll/sandbox-03-runtime` | `crates/alakir/src/sandbox.rs` (Linux namespaces + cgroup v2 + OverlayFS `layers`/`capture_layer` + Unix-socket egress proxy + Mini-Neon attach + idle-reaped `start`/`http` preview sessions + macOS mock), `ALAKIR_SOCK` wiring, and `sandbox_e2e`. |
| 04 | `mcoll/sandbox-04-kinoko` | `PROPERTIES.md` invariants, `kinoko/sandbox/` DST suite (isolation, OOM/timeout `cgroup.kill`, CAS layer cache eviction, egress allowlist, DB branch cleanup), and architecture doc updates. |
