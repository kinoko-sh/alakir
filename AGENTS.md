# Alakir — Agent & Contributor Guide

Alakir is a single-binary, pure-Rust cluster orchestrator and cloud runtime built on sans-IO Raft, Chubby leases, Mini-Neon separated Postgres storage, a Nix+systemd supervisor, an Elm-Wasm actor runtime, and an in-process HTTP/HTTPS edge ingress.

## Workspace Map

| Path | Responsibility |
|---|---|
| `crates/alakir-core` | Pure, sans-IO state machines: Raft, `ClusterState`, scheduler, capabilities, `PageServerCore`, auth policy, alerts, streams, CI state. Zero async I/O or wall-clock calls. |
| `crates/alakir-api` | Pure HTTP/wire DTOs (`serde` + optional `specta` TS export). No runtime I/O so `ts-types` stays fast and cached. |
| `crates/alakir` | Runtime & I/O shell: daemon, CLI, HTTP/TLS edge ingress, Nix+systemd/process supervisor, Mini-Neon storage/SQL, DO shards, auth gateway, sandbox, CI runner. |
| `crates/alakir-sdk` | Language-agnostic `wasm32-unknown-unknown` guest ABI (`Ctx` / `Cmd`). |
| `crates/alakir-do-actors` | Built-in Wasm DO actors compiled for tests and CI fuzz suites. |
| `crates/alakir-temporal` | Temporal gRPC/protobuf state machine and wire adapter. |
| `crates/alakir-canary` | Minimal canary workload binary for deployment verification. |
| `ui/` | React + TanStack Router/Query web console (`bun`, generated types in `ui/src/api/generated.ts`). |
| `site/` | Public documentation site. |
| `kinoko/` | Deterministic simulation testing (DST) suites (`auth`, `chubby`, `ci`, `durable-objects`, `postgres`, `sandbox`, `streams`, `temporal`, `global`). |

## Non-Negotiable Rules

1. **Keep `alakir-core` pure and Core Raft minimal.** Put deterministic logic in `alakir-core` and never store large payloads, `.wasm` binaries, or unbounded app data in Core Raft.
2. **Loopback TCP is not a trust boundary.** Nix services run under `DynamicUser=true` in the host network namespace; never authorize `:7400` or trust identity headers solely on `peer.is_loopback()`.
3. **Preserve rolling-upgrade compatibility.** Follow expand-and-contract (`#[serde(default)]`, no `deny_unknown_fields`, backward-compatible wire codecs) across all persisted/replicated types.
4. **Register every new test file in `flake.nix`.** Adding a `tests/<name>.rs` without adding `<pkg>__test__<name>` to `coreTestSuites` or `alakirTestSuites` fails Nix CI.
5. **Regenerate TS types when touching `alakir-api`.** Run `cd ui && bun run gen:types && bun run typecheck && bun test`.
6. **Keep docs and `PROPERTIES.md` living.** Update architecture docs and safety/liveness properties in the same change.

## Skills (Read Before Working in Each Area)

| Task | Skill |
|---|---|
| Designing features, layers, storage placement, Raft/wire schema evolution | [alakir-architecture](.agents/skills/alakir-architecture/SKILL.md) |
| Deciding where code lives, splitting modules, API DTOs, CLI surface, PR slicing | [alakir-code-organization](.agents/skills/alakir-code-organization/SKILL.md) |
| Auth, ingress, HTTP/API endpoints, secrets, capabilities, sandboxing, SSRF | [alakir-security](.agents/skills/alakir-security/SKILL.md) |
| Writing PBTs, E2E tests, `wire_compat`, `flake.nix` suites, or Kinoko DST | [alakir-testing](.agents/skills/alakir-testing/SKILL.md) |
| Reviewing an Alakir PR (internal or external) | [alakir-pr-review](.agents/skills/alakir-pr-review/SKILL.md) |
