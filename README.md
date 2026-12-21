<p align="center">
  <img src="assets/logo.svg" alt="Alakir elemental pixel vortex" width="120" />
</p>

<h1 align="center">Alakir</h1>

<p align="center">
  A self-contained, pure-Rust single-binary cluster orchestrator and cloud runtime.
</p>

<p align="center">
  <a href="https://discord.gg/gJEMdSBjfS">
    <img src="https://img.shields.io/badge/Join_the_Conversation-5865F2?style=for-the-badge&logo=discord&logoColor=white" alt="Join the Conversation on Discord" />
  </a>
</p>

> [!WARNING]
> **Alpha Software — Moving Fast, No Stability Guarantees**
>
> Alakir is in active **alpha** (`0.1.x`) and evolving rapidly. APIs, CLI flags, storage schemas, and defaults can change between commits. **No guarantees are made at this time regarding stability, backwards compatibility, or multi-tenant security isolation.**
>
> Before upgrading any self-hosted cluster, always check [CHANGELOG.md](CHANGELOG.md), follow [docs/operations/upgrades.md](docs/operations/upgrades.md), and take an S3 Raft backup (`alakir raft-backup`). See [SECURITY.md](SECURITY.md) for current hardening guidelines and vulnerability reporting.

---

Alakir is my solution to the current lack of solutions for self-hosting at scale for small teams.
My thesis is that if you provide a way to deploy workloads AND a set of core primitives to build systems reliably this will accelerate your development in the Agent age.

But more importantly it needs to be as painless and require as little moving parts as possible.

Alakir includes a series of primitives that build one on top of the other that I think make it a fairly unique setup:

## What's Inside

- **Locking and Leasing**, at the core there is a Raft-based leasing service for distributed systems, all the rest of the systems rely on this for cluster-coordination.
- **Painless databases**, Alakir includes a pg-compatible, object-storage backed database with branching. Your services can declare a database and it will be provisioned for you. This is included in the single binary.
- **Durable Objects**, Alakir includes a Durable Object runtime built on top of the two systems above with an opinionated Rust framework for building them.
- **Workflows**, a Temporal SDK drop-in replacement server built on top of the DO runtime. Take your existing Temporal workflows and run them unchanged inside Alakir or implement them with the Alakir SDK for a more principled approach.
- **Streams & Observability**, append-only S3-backed streams (`Local` and `Durable`) powering built-in live logs, W3C trace waterfalls, and OTLP ingest.
- **Nix based services**, deploy your services using Nix and Systemd, no docker, no container registry.
- **Tailscale Services edge (opt-in)**, expose exact `<service>.<tailnet>.ts.net` routes as native Tailscale Services (`svc:<service>`) that proxy HTTPS 443 to Alakir's loopback ingress, with ownership tags and policy-only approval.

## Why would I trust this?

The above is probably attractive but it sounds like a bug soup, thankfully before building this I also built [my own DST stack](https://kinoko.sh) (deterministic hypervisor + fuzzer) and all of the above has been extensively tested with it finding a lot of subtle bugs. That said, Alakir is still **alpha** — run backups and expect fast iteration.

## Architecture & Operations

- **[Architecture Overview](docs/architecture/overview.md)** — The 5-layer stack (Substrate/CAS → Raft/Chubby → Mini-Neon → Runtimes → Declarative Capabilities) and why it composes cleanly.
- **[Storage Architecture](docs/architecture/storage.md)** — What lives in Core Raft vs S3 CAS vs Mini-Neon vs DO Shards, Raft minimalism rules, and GC invariants.
- **[Workloads & Capability Graph](docs/architecture/workloads-and-capabilities.md)** — Definition vs Deployment/Run, unified primitives (`Ctx`/`Cmd` & `ALAKIR_SOCK`), Elixir `call`/`cast`, and single `alakir deploy`.
- **[Wasm ABI Specification](docs/architecture/wasm-abi.md)** — Language-agnostic `wasm32-unknown-unknown` host/guest contract for building SDKs in any language.
- **[Mini-Neon Internals](docs/architecture/mini-neon.md)** — Separated storage and SQL engine details.
- **[Tailscale Services Ingress](docs/architecture/tailscale-services.md)** — Opt-in native `svc:<name>` reconciliation: exact host matching, ownership/adoption, Serve preservation, policy-only approval, and OAuth credential handling.
- **[Verification Properties](PROPERTIES.md)** — Safety and liveness invariants enforced by PBTs and Kinoko DST.
- **[Upgrading Alakir](docs/operations/upgrades.md)** — Rolling upgrades (NixOS & binary), backups, and rollback runbook.
- **[Changelog](CHANGELOG.md)** — Release history, breaking changes, and upgrade notes.
- **[Security Policy](SECURITY.md)** — Hardening guidance and private vulnerability reporting.

## Quick Start

Keep the plaintext control API (`:7400`) bound to loopback or a private/WireGuard IP (never exposed directly to the public internet — use `https://<control_host>` via Edge Ingress, Tailscale/WireGuard, or an SSH tunnel for remote access):

```bash
# Bootstrap node 1 (binds control API on private IP + companion 127.0.0.1:7400)
alakir init --data-dir /var/lib/alakir --addr <private-ip1>:7400 --peer-addr <ip1>:7401
alakir daemon --data-dir /var/lib/alakir

# Inspect generated join & API tokens on node 1
alakir token --data-dir /var/lib/alakir
alakir token --data-dir /var/lib/alakir --api

# Join additional voter/worker nodes over the private network
alakir join --peer <private-ip1>:7400 --token <join-token> --role voter \
  --data-dir /var/lib/alakir --addr <private-ip2>:7400 --peer-addr <ip2>:7401
alakir daemon --data-dir /var/lib/alakir
```

Reach the cluster dashboard and built-in Mini-Neon SQL Console locally (or over an SSH tunnel `ssh -L 7400:127.0.0.1:7400 root@<node1>`) at **`http://127.0.0.1:7400/ui`**, or connect directly with `psql` on loopback/WireGuard:

```bash
psql "postgresql://postgres@127.0.0.1:5433/<db>?sslmode=disable"
# Or straight into an O(1) CoW branch:
psql "postgresql://postgres@127.0.0.1:5433/<db>/<branch>?sslmode=disable"
```

## Deploy Examples (OpenTofu + NixOS)

- **[AWS (3-AZ Graviton + S3)](examples/infra/aws/README.md)** — 3-AZ NixOS cluster with Raft/WireGuard bootstrap, Let's Encrypt HTTPS, and S3 + EC2 IMDSv2 IAM profile.
- **[UpCloud (3-Node + Private SDN Object Storage)](examples/infra/upcloud/README.md)** — 3-node NixOS cluster via `nixos-anywhere` + `disko` + UpCloud Managed Object Storage.

## Verification

```bash
cargo clippy --workspace --all-targets -- -D warnings
cargo test -p alakir-core --release
cargo test -p alakir --test pg_sqllogictest
cargo test -p alakir --test mini_neon_e2e
```

## License

Dual-licensed under either of:

- **MIT License** ([LICENSE-MIT](LICENSE-MIT))
- **Apache License, Version 2.0** ([LICENSE-APACHE](LICENSE-APACHE))

at your option.
