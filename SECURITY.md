# Security Policy

## Alpha Status Warning

> **Alakir is alpha software under rapid active development.**
> No security audit by an independent third party has been completed yet, and no guarantees of stability, backwards compatibility, or multi-tenant isolation are made. Do not expose the plaintext `:7400` control API to the public internet, and do not run untrusted third-party tenants on the same cluster.

## Reporting a Vulnerability

Please **do not** open public GitHub issues for security vulnerabilities.

Instead, report vulnerabilities privately via **GitHub Security Advisories**:
- https://github.com/kinoko-sh/alakir/security/advisories/new

Include:
- Affected commit SHA or release version (`alakir --version`)
- Minimal reproduction steps or proof of concept
- Impact assessment (cluster takeover, secret disclosure, DoS, etc.)

We aim to acknowledge reports within 48 hours and coordinate a fix before public disclosure.

## Hardening Guidelines for Self-Hosters

- **Control API (`:7400`):** Keep `:7400` bound to `127.0.0.1` or a private subnet / WireGuard / Tailscale interface. For remote browser/CLI access, expose the control plane over HTTPS via Edge Ingress (`system/control_host`) or an SSH tunnel — never plaintext HTTP on the public internet.
- **Data Directory (`/var/lib/alakir`):** Contains `secrets.key`, `ca.key`, `node.key`, `wg.key`, and `node.json`. Keep `/var/lib/alakir` owned by root with `0700` permissions and secret files `0600`.
- **Backups:** Run `alakir raft-backup` to encrypted S3 storage before every cluster upgrade.
- **Cryptography:** Alakir is actively transitioning from 256-bit classical curves toward hybrid post-quantum TLS (`X25519MLKEM768`), ECDSA P-384 certificates, and WireGuard preshared keys (PSKs). Nix binary cache `.narinfo` signing remains Ed25519 due to upstream Nix format requirements and is protected by authenticated cluster transport.
