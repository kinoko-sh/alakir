---
name: alakir-pr-review
description: >-
  Repeatable, high-signal PR review checklist for Alakir pull requests (internal
  and external). Read when reviewing any PR or auditing a branch before merge.
---

# Reviewing Pull Requests in Alakir

Run this pass in order — start with the highest-leverage risks (security & schema breaks) before style or nits. Keep review output concise, grouped by severity (**Blockers**, **Bugs**, **Shape/Scope**), with exact file/line pointers.

---

## 1. Security & Trust Boundaries (Blockers)

Cross-check against [alakir-security](../alakir-security/SKILL.md):
- [ ] **No loopback-as-auth:** Does any code trust `peer_addr.ip().is_loopback()` for control-plane auth or reverse-proxy identity headers? (Remember: Nix services run in the host network namespace.)
- [ ] **CSRF on browser-ambient auth:** If a new auth path lets browsers authenticate without explicit JS Bearer headers (cookies, proxy headers, mTLS), does it enforce H5 CSRF guards (`Origin`, `Sec-Fetch-Site`, `X-Alakir-Csrf` / `application/json`) on all non-`GET`/`HEAD` requests?
- [ ] **Phase-1 & fast-path parity (`daemon.rs`):** Are Phase-1 head-only checks gated properly (no pre-auth body allocation when feature is off or user is unauthorized)? Do `/nix-cache/*`, `/v1/telemetry/*`, and `/v1/streams/*` agree with `handle_api`?
- [ ] **Ingress interactions (`ingress/proxy.rs`):** Are untrusted headers scrubbed before auth? If plain-HTTP proxying is added, does it avoid `308` redirect loops with `--redirect-https` and `system/control_host`?
- [ ] **Secrets & UTF-8 safety:** Are secret files written via `crate::tls::write_secret_file` (atomic `0o600`), tokens compared with `ct_eq`, and error redaction/truncation safe on UTF-8 char boundaries (no `String::truncate`)?
- [ ] **Fail-closed defaults:** Do role checks, capability checks, API failures, and missing config fail closed rather than silently falling back or broadening access?

---

## 2. Architecture & Rolling Upgrades

Cross-check against [alakir-architecture](../alakir-architecture/SKILL.md):
- [ ] **Core Raft minimalism:** No large blobs, binaries, or unbounded data added to `ClusterState`.
- [ ] **Expand-and-contract compatibility:** All new persisted/replicated/wire fields use `#[serde(default)]`, no `deny_unknown_fields`, and legacy decoders/handlers remain intact for `N-1 ↔ N` mixed clusters.
- [ ] **Declared vs. transient state:** Reconcilers (certs, DNS, external ingress) read declared routes/specs, not `routes_by_host` (which empties during single-replica restarts and causes flapping/draining).
- [ ] **No parallel bolt-on subsystems** where an existing layer (CAS, DOs, `_auth`/`_cluster` realm, `ALAKIR_SOCK`) already solves the problem.

---

## 3. Correctness & Edge Cases

- [ ] **Partial failure handling:** If step A fails (e.g. configuring an endpoint), does step B avoid publishing/advertising broken state?
- [ ] **State drift & re-entry:** Are in-memory caches/sets cleared on removal, error, `401` token revocation, or out-of-band drift?
- [ ] **Config persistence round-trips:** Can defaults be disabled (e.g. empty string overrides)? Does re-running setup preserve unrelated keys? Are CLI env vars consistent with existing names (`ALAKIR_TOKEN`)?
- [ ] **Docs & UI sync:** Do docs claim UI/API integration (e.g. a new endpoint) that `ui/src/` actually calls, or is it dead/diverged?

---

## 4. Verification & CI Wiring

Cross-check against [alakir-testing](../alakir-testing/SKILL.md):
- [ ] **`flake.nix` registration:** Every new `tests/<name>.rs` file is listed in `coreTestSuites` or `alakirTestSuites` in [flake.nix](../../../flake.nix).
- [ ] **Real E2E coverage:** New daemon/ingress/auth behavior is tested through real `spawn_daemon_with_ingress` / `spawn_ingress` HTTP calls, not only in-memory trait fakes.
- [ ] **Properties & compat:** `PROPERTIES.md` updated for new invariants; `wire_compat.rs` updated for wire/state changes; `ui/src/api/generated.ts` regenerated if `alakir-api` changed.

---

## 5. Scope & Code Organization

Cross-check against [alakir-code-organization](../alakir-code-organization/SKILL.md):
- [ ] **Clean slicing:** Are unrelated bug fixes or refactors bundled into a large feature PR? Recommend splitting them so easy wins land immediately.
- [ ] **Module shape:** Did the PR dump a large subsystem into `daemon.rs`, `cli.rs`, or a single 1,500+ LOC file instead of a focused directory module?
