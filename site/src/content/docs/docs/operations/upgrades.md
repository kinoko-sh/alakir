---
title: Upgrades & Changelog
description: Rolling upgrade runbook, WireGuard PSK cutover, rollback procedures, and alpha stability policy for Alakir self-hosters.
---

:::caution[Alpha software — moving fast]
Alakir (`0.1.x`) is in **active alpha**. Wire formats, APIs, CLI flags, NixOS options, and defaults are evolving rapidly and **no stability guarantees are made yet**. Always check [CHANGELOG.md on GitHub](https://github.com/kinoko-sh/alakir/blob/main/CHANGELOG.md) for breaking changes and take a Raft backup before upgrading a live cluster.
:::

## How rolling upgrades work

Alakir follows an **expand-and-contract** discipline across adjacent releases (`N-1` → `N`):

- **Release `N` (Expand):** Adds new Raft/WAL/wire fields with `#[serde(default)]` and continues accepting formats from `N-1`.
- **Release `N+1` (Contract):** Drops deprecated formats only after `N` has shipped.
- Mixed-version live ops, rolling upgrades (`N-1` → `N`), and mid-rollout rollbacks (`N` → `N-1`) are verified in full-VM Linux DST via `kinoko/global`.

**Rule of thumb:** Upgrade **one release step at a time**, and always roll **followers first, leader last**.

## Pre-upgrade checklist

1. Read the release's **Upgrade Notes** in [CHANGELOG.md](https://github.com/kinoko-sh/alakir/blob/main/CHANGELOG.md).
2. Check current binary versions and cluster quorum:

```bash
# Local CLI version
alakir --version

# Cluster node versions & Raft health
curl -sH "Authorization: Bearer $ALAKIR_TOKEN" "$ALAKIR_API/v1/version" | jq
curl -sH "Authorization: Bearer $ALAKIR_TOKEN" "$ALAKIR_API/v1/state" \
  | jq '{leader: .leader_id, term: .term, voters: .voters, wg_psk_enabled: .state.wg_psk_enabled}'
```

3. Take an encrypted Raft backup to S3 before touching any node:

```bash
alakir raft-backup --api "$ALAKIR_API"
```

## Upgrading a NixOS cluster

Lock the target Alakir revision on one node, copy the identical `flake.lock` to every node, and switch **one node at a time** (followers first, leader last):

```bash
# 1. Lock the target commit on node-1
ssh root@<node-1> "cd /etc/nixos && nix flake update alakir"

# 2. Distribute the exact same flake.lock to the remaining nodes
scp root@<node-1>:/etc/nixos/flake.lock /tmp/alakir-flake.lock
for host in <node-2> <node-3>; do
  scp /tmp/alakir-flake.lock "root@${host}:/etc/nixos/flake.lock"
done

# 3. Roll one node at a time (followers first, leader last)
for host in <follower-1> <follower-2> <leader>; do
  # Optional: drain workloads before restarting
  # alakir drain <node-id> --api "$ALAKIR_API"

  ssh "root@${host}" "nixos-rebuild switch --flake /etc/nixos#alakir"
  ssh "root@${host}" "systemctl is-active alakir && curl -fsS http://127.0.0.1:7400/ui >/dev/null"

  # alakir undrain <node-id> --api "$ALAKIR_API"
done
```

Wait for each upgraded node to rejoin Raft quorum before proceeding to the next node.

## Upgrading a standalone binary cluster

Repeat **one node at a time** (followers first, leader last):

```bash
scp ./target/release/alakir root@<node>:/usr/local/bin/alakir.new
ssh root@<node> "chmod 0755 /usr/local/bin/alakir.new && mv /usr/local/bin/alakir.new /usr/local/bin/alakir"
ssh root@<node> "systemctl restart alakir && alakir --version && systemctl is-active alakir"
```

## WireGuard PSK cutover (`alakir wg-psk`)

Alakir uses HKDF-derived 256-bit symmetric WireGuard preshared keys (PSKs) across the `alakir0` mesh for post-quantum and Curve25519-break resistance:

- **Fresh clusters (`alakir init`):** WireGuard PSKs are **enabled by default** (`wg_psk_enabled: true`). Joining nodes inherit the flag from Raft automatically.
- **Upgraded pre-PSK clusters:** WireGuard PSKs remain **off** during the rolling upgrade so `N-1` and `N` peers stay connected. Once **every** node in the cluster has upgraded, enable PSKs cluster-wide in one command:

```bash
alakir wg-psk --enable --api "$ALAKIR_API"
```

:::caution[Wait for all nodes before enabling]
Never run `alakir wg-psk --enable` while any live peer is still running an older binary that does not support PSKs — WireGuard drops handshakes when one side sets a PSK and the other does not. You can revert with `alakir wg-psk --disable --api "$ALAKIR_API"`.
:::

## Rollback & disaster recovery

- **NixOS rollback (`N` → `N-1`):** Run `nixos-rebuild switch --rollback` one node at a time.
- **Standalone binary rollback:** Swap the previous binary back in and run `systemctl restart alakir`.
- **Full quorum loss / disk wipe:** Stop `alakir` on all nodes and restore from the latest encrypted S3 Raft snapshot:

```bash
alakir raft-restore --data-dir /var/lib/alakir --s3-target s3://<bucket>/<prefix>
```

## Changelog & security advisories

- Full release history & breaking upgrade notes: [CHANGELOG.md](https://github.com/kinoko-sh/alakir/blob/main/CHANGELOG.md)
- Vulnerability reporting policy: [SECURITY.md](https://github.com/kinoko-sh/alakir/blob/main/SECURITY.md)
- License: Dual-licensed under **`MIT OR Apache-2.0`**.
