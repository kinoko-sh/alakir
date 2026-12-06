# Slice 01 — Public Hygiene, Licensing, Changelog & Upgrades

## Goals
- Make Alakir's license unambiguous (`MIT OR Apache-2.0`) across the repo, Rust workspace, JS packages, and Nix flake.
- State clearly up front that Alakir is **alpha software** moving fast with no stability guarantees yet.
- Establish `CHANGELOG.md`, `SECURITY.md`, `docs/operations/upgrades.md`, and `alakir --version` / `GET /v1/version`.
- Fix stale/insecure Quick Start commands and broken links without touching `site/` (avoiding conflicts with the open `docs@` Starlight branch).

## Deliverables
- `LICENSE-MIT` and `LICENSE-APACHE` at repo root; update `Cargo.toml` (`license = "MIT OR Apache-2.0"` + repository/homepage), `package.json`, `sdks/alchemy-alakir/package.json`, `examples/alchemy-effect/package.json`, and `flake.nix` package `meta`.
- `SECURITY.md`: vulnerability reporting channel, current alpha threat model, and known crypto posture.
- `CHANGELOG.md`: Keep-a-Changelog format starting at `[Unreleased]` / `0.1.0-alpha`, including explicit **Upgrade Notes** sections for breaking/operational changes.
- `docs/operations/upgrades.md`: self-hoster runbook covering `alakir --version` / `/v1/version`, pre-upgrade `alakir raft-backup`, NixOS rolling switch vs binary rolling upgrade, `alakir drain`/`undrain`, rollback (`nixos-rebuild switch --rollback` / `raft-restore`), and alpha expand-and-contract rules.
- `README.md` & `examples/infra/*/README.md`: prominent Alpha warning banner, updated Quick Start (`127.0.0.1:7400`, `alakir token`, SSH tunnel / `system/control_host`), links to `CHANGELOG.md`, `docs/operations/upgrades.md`, `SECURITY.md`, license section, and fix `github:MarceColl/alakir` → `github:kinoko-sh/alakir` + removed `--separated` flag.
- CLI & API version reporting: `#[command(version)]` in `crates/alakir/src/cli.rs` and `GET /v1/version` returning `{ version, git_sha? }`.

## Verification
- `cargo test -p alakir --test daemon_e2e` (with `/v1/version` test) and `cargo clippy --workspace --all-targets -- -D warnings`.
