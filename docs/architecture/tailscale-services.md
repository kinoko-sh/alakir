# Tailscale Services Edge Ingress (opt-in)

Alakir can expose every declared route whose host is **exactly one DNS label below your tailnet MagicDNS suffix** (`<service>.<tailnet>.ts.net`) — including Alakir's own control plane when `system/control_host` is set to `<name>.<tailnet>.ts.net` — as a native **Tailscale Service** (`svc:<service>`).

Tailscale Services serves purely as **private HTTPS edge ingress** (MagicDNS + automatic Let's Encrypt TLS + multi-node VIP failover + tailnet ACLs) for clusters with no public IP. Authentication stays 100% inside Alakir's existing Bearer token and `_auth` / `_cluster` Passkey & OIDC edge auth — `Tailscale-User-*` headers are never trusted or passed through.

---

## Request Flow

```text
Browser ──HTTPS──▶ myapp.<tailnet>.ts.net (Tailscale VIP)
                      │  (Tailscale picks any healthy advertising Alakir node)
                      ▼
                   local tailscaled (terminates TLS on :443)
                      │  HTTP + Host: myapp.<tailnet>.ts.net
                      ▼
                   Alakir :7481 (strict loopback, is_https=true, host-scoped to *.<suffix>)
                      │  existing Host/path router + _auth / _cluster
                      ▼
                   App backend (over Alakir WireGuard mesh)
```

---

## Setup

Follow this order so every node is authenticated to the tailnet and cluster secrets exist before Alakir starts reconciling Services.

### 1. Tailscale Admin Console prerequisites

1. **Enable MagicDNS & HTTPS Certificates:** in the Tailscale Admin Console go to **DNS**, enable **MagicDNS**, and enable **HTTPS Certificates** (Tailscale uses Let's Encrypt to issue TLS certs automatically on the first request to each `https://<service>.<tailnet>.ts.net`, which takes ~15–20 seconds once per Service).
2. **Add tags, auto-approvers, and grants** in **Access Controls** (Alakir never calls device/approval APIs):

```jsonc
{
  "tagOwners": {
    "tag:alakir-access": ["autogroup:admin"],
    "tag:alakir-svc": ["tag:alakir-access"]
  },
  "autoApprovers": {
    "services": {
      "tag:alakir-svc": ["tag:alakir-access"]
    }
  },
  "grants": [
    { "src": ["autogroup:member"], "dst": ["tag:alakir-svc"], "ip": ["443"] }
  ]
}
```

3. **Create a Tailscale OAuth client:** go to **Settings → Trust credentials → Credential → OAuth**, grant **Services → Write** (no device or approval scopes are needed), and save the **Client ID** and **Client Secret**.
   *(Alternatively, an API access token `tskey-api-...` works, though OAuth is recommended for long-lived clusters. Node auth keys `tskey-auth-...` are rejected.)*
4. **Create a tagged node auth key:** go to **Settings → Keys** (or **Trust credentials → Credential → Auth key**), generate a **Reusable** key tagged **`tag:alakir-access`** so your cluster nodes join as tagged hosts (Tailscale Services require tagged hosts).

### 2. Join each cluster node to your tailnet

On NixOS, enable `services.tailscale.enable = true;` first, then join every edge node as a tagged host:

```bash
tailscale up --auth-key=tskey-auth-... --advertise-tags=tag:alakir-access
# Verify the node is tagged and check your MagicDNS suffix:
tailscale status --json | jq '{MagicDNSSuffix, Tags: .Self.Tags}'
```

### 3. Store Tailscale API credentials once (cluster-wide encrypted secret)

Store the OAuth credentials in Alakir's encrypted Raft secrets (`system/tailscale_*` secrets are shielded from all user workloads):

```bash
# Option A: OAuth client (recommended; `services` scope only)
alakir secret set system/tailscale_oauth_client_id
alakir secret set system/tailscale_oauth_client_secret

# Option B: API access token (`tskey-api-...`)
alakir secret set system/tailscale_api_key
```

*(Environment variables `TAILSCALE_API_KEY` or `TAILSCALE_OAUTH_CLIENT_ID` / `TAILSCALE_OAUTH_CLIENT_SECRET` plus `*_FILE` variants are also accepted as fallback.)*

### 4. Enable `--tailscale-ingress` on edge nodes

On NixOS (roll one node at a time):

```nix
services.tailscale.enable = true;
services.alakir.tailscaleIngress = true;
```

Or via CLI flags directly:

```bash
alakir daemon --data-dir /var/lib/alakir --tailscale-ingress
```

Optional flags & env overrides:

| Setting | Default | Meaning |
|---|---|---|
| `--tailscale-ingress` | `false` | Enable Tailscale Services reconciliation + dedicated strict-loopback ingress listener. |
| `--tailscale-ingress-addr` | `127.0.0.1:7481` | Strict loopback bind address for Tailscale Serve traffic (rejects `0.0.0.0`, `[::]`, and non-loopback IPs). |
| `--tailscale-service-tag` | `tag:alakir-svc` | Ownership tag applied to created Services and required to adopt or drain existing ones. |
| `TAILSCALE_OAUTH_SCOPES` | `services` | Space-delimited OAuth scopes (no device/approval scopes needed). |
| `ALAKIR_TAILSCALE_BIN` | `tailscale` | Path to the `tailscale` CLI binary. |
| `ALAKIR_TAILSCALE_API_URL` | `https://api.tailscale.com/api/v2` | API base URL (`https://` required; plaintext `http://` allowed only for loopback tests). |
| `ALAKIR_TAILSCALE_RECONCILE_SECS` | `30` | Periodic heal interval (clamped to `5..=3600`). |

### 5. Expose Alakir's own UI & Control API (optional)

Reuse Alakir's existing `system/control_host` — no special self-service config or parallel auth gate:

```bash
# Tailscale-only admin UI & API (unreachable from public :80/:443):
alakir kv set system/control_host alakir.<tailnet>.ts.net

# Or serve both (e.g., if GitHub CI webhooks still need a public hostname):
alakir kv set system/control_host alakir.example.com,alakir.<tailnet>.ts.net
```

Alakir creates `svc:alakir` through the exact same pipeline, routes it through the dedicated `:7481` listener (`X-Forwarded-Proto: https`, `__Host-` secure cookies, no `308` redirect loop), and gates `/ui` and `/v1/*` with your Bearer token or `_cluster` Passkey/OIDC realm.

### 6. Verify convergence

```bash
# Confirm local serve config and auto-approved Tailscale VIP on each node:
tailscale serve get-config --all
tailscale status --json | jq '.Self.CapMap."service-host"'
```

---

## Architecture & Safety Guarantees

* **Pure sans-IO planner (`alakir-core/src/tailscale.rs`):** `plan_tailscale_reconcile` computes deterministic `Vec<TailscaleEffect>` (`PutService`, `SetEndpoint`, `Advertise`, `Drain`). Approval effects do not exist in the type system.
* **Leader-only API writes:** Only the Raft leader executes `PUT /tailnet/-/services/{svc}` (mirroring leader-only ACME), eliminating multi-node API races. Every `--tailscale-ingress` node reconciles its own local `tailscale serve` endpoints.
* **Declared routes, not transient backends:** Driven by `IngressSnapshot::declared_route_hosts()` (`state.services` + `state.workers` + `system/control_host`), so brief single-replica restarts never drain Tailscale Services.
* **ACME skip:** `domains_needing_cert_with_tailscale` excludes `<svc>.<tailnet_suffix>` hosts so Let's Encrypt HTTP-01 never wastes retries on private `.ts.net` names.
* **Strict network-plane isolation:** `:7481` binds strictly to loopback (`ip.is_loopback()`), fails closed until the tailnet suffix is known, rejects non-`<svc>.<suffix>` `Host` headers with `404`, and unconditionally strips `Tailscale-User-*` and other untrusted proxy headers. Conversely, public `:80`/`:443` listeners return `404` for any `*.<suffix>` host — so putting `system/control_host` on `alakir.<tailnet>.ts.net` keeps Alakir's admin UI & API strictly unreachable from the public internet.
* **Bounded ownership & non-destructive drain:** Untagged/external Services are never modified, configured, or drained. Removing a route runs `tailscale serve drain` + `clear` locally without deleting the Tailscale Service definition.
