# Upgrading Alakir (Self-Hoster Operations Guide)

> **Alpha Notice:** Alakir is in active alpha and moving fast. Breaking changes happen. Always read [CHANGELOG.md](../../CHANGELOG.md) for **Upgrade Notes** before upgrading, and take a Raft backup first.

---

## How Alakir Rolling Upgrades Work

Alakir follows an **expand-and-contract** discipline across adjacent releases (`N-1` → `N`):
- **Release `N` (Expand):** Adds new Raft/WAL/wire fields with `#[serde(default)]` and continues accepting formats from `N-1`.
- **Release `N+1` (Contract):** Drops deprecated formats only after `N` has shipped.
- Mixed-version live ops, rolling upgrades (`N-1` → `N`), and mid-rollout rollbacks (`N` → `N-1`) are continuously verified by Kinoko DST (`kinoko/global`).

**Rule of thumb:** Upgrade **one release step at a time** (do not skip across multiple breaking releases without checking `CHANGELOG.md`), and upgrade **followers first, leader last**.

---

## Pre-Upgrade Checklist

1. **Read the release's Upgrade Notes** in [CHANGELOG.md](../../CHANGELOG.md).
2. **Check current cluster health and versions:**
   ```bash
   # Check CLI version
   alakir --version

   # Check cluster nodes, leader, and Raft health
   curl -sH "Authorization: Bearer $ALAKIR_TOKEN" "$ALAKIR_API/v1/version" | jq
   curl -sH "Authorization: Bearer $ALAKIR_TOKEN" "$ALAKIR_API/v1/state" \
     | jq '{leader: .leader_id, term: .term, voters: .voters, nodes: (.state.nodes | keys)}'
   ```
   Verify all voters are healthy and online before touching any node.
3. **Take a Raft backup to S3 (recommended before every upgrade):**
   ```bash
   alakir raft-backup --api "$ALAKIR_API"
   ```

---

## Upgrading a NixOS Cluster (Recommended)

Update the `alakir` flake input on one node to lock the target revision, distribute the same `flake.lock` to all nodes, and switch **one node at a time** (followers first, leader last):

```bash
# 1. On node-1, pin the target commit/tag in /etc/nixos/flake.lock
ssh root@<node-1> "cd /etc/nixos && nix flake update alakir"

# 2. Copy the exact locked flake.lock to the remaining nodes so every node builds the same closure
scp root@<node-1>:/etc/nixos/flake.lock /tmp/alakir-flake.lock
for host in <node-2> <node-3>; do
  scp /tmp/alakir-flake.lock "root@${host}:/etc/nixos/flake.lock"
done

# 3. Roll one node at a time (followers first, leader last)
for host in <follower-1> <follower-2> <leader>; do
  # Optional: gracefully drain workloads off the node before restarting the daemon
  # alakir drain <node-id> --api "$ALAKIR_API"

  ssh "root@${host}" "nixos-rebuild switch --flake /etc/nixos#alakir"

  # Verify daemon came back healthy and rejoined Raft
  ssh "root@${host}" "systemctl is-active alakir && curl -fsS http://127.0.0.1:7400/ui >/dev/null"

  # If drained:
  # alakir undrain <node-id> --api "$ALAKIR_API"
done
```

Wait until `/v1/state` reports the upgraded node back in quorum before proceeding to the next node.

### Post-Upgrade: Enabling WireGuard PSKs (One-Time Cutover)
Fresh clusters created with `alakir init` enable HKDF-derived 256-bit WireGuard preshared keys automatically (`wg_psk_enabled: true`).

For **existing** clusters upgraded from an earlier release, WireGuard PSKs stay off during the rolling upgrade so `N-1` and `N` peers remain connected. After **every** node in the cluster is upgraded, enable PSKs across the `alakir0` mesh:

```bash
alakir wg-psk --enable --api "$ALAKIR_API"
```

---

## Upgrading a Standalone Binary Cluster

For non-NixOS Linux hosts running `alakir` directly under systemd:

```bash
# Repeat one node at a time — followers first, leader last:
# 1. Copy the new binary atomically into place
scp ./target/release/alakir root@<node>:/usr/local/bin/alakir.new
ssh root@<node> "chmod 0755 /usr/local/bin/alakir.new && mv /usr/local/bin/alakir.new /usr/local/bin/alakir"

# 2. Restart the daemon
ssh root@<node> "systemctl restart alakir"

# 3. Verify version and cluster health before moving to the next node
ssh root@<node> "alakir --version && systemctl is-active alakir"
curl -sH "Authorization: Bearer $ALAKIR_TOKEN" "$ALAKIR_API/v1/state" | jq '{leader: .leader_id, term: .term}'
```

---

## Rollback & Disaster Recovery

### Rolling Back a Bad Upgrade (`N` → `N-1`)
- **NixOS:** Run `nixos-rebuild switch --rollback` on each upgraded node (one at a time).
- **Standalone binary:** Swap the previous `alakir` binary back in and run `systemctl restart alakir`.

Because Alakir uses expand-and-contract serialization, rolling back from `N` to `N-1` during a rollout is supported unless explicitly marked as a one-way alpha breaking change in `CHANGELOG.md`.

### Restoring from an S3 Raft Backup
If quorum is permanently lost or Raft state is corrupted:

```bash
# Stop alakir on all nodes first, then restore on the bootstrap node:
alakir raft-restore --data-dir /var/lib/alakir --from s3://<bucket>/<prefix>
```

Check `alakir raft-restore --help` for S3 endpoint/region options.
