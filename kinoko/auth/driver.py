#!/usr/bin/env python3
"""Kinoko DST driver for Alakir Identity & Zero-Trust Edge Auth.

Continuously verifies under node crashes, SIGSTOP pauses, partitions, S3 outages, and latency:
- Single-use admin invites (prefetch-safe read-only GET, atomic POST consume, cross-node replay 410).
- Edge Ingress header spoofing & `Connection:` stripping, path-normalization bypass blocking,
  and stripping of `__Host-alakir_*` cookies before forwarding to upstreams.
- Refresh token rotation and immediate lockout of disabled users across all edge nodes.
- Monotonic `revocation_epoch` convergence (never regresses; invalidates old tokens across nodes).
- System `_auth` Mini-Neon DB shielding (`pg_port == 0`, no VIP export, `/v1/databases/_auth` 403).
"""

from concurrent.futures import ThreadPoolExecutor
import base64
import hashlib
import http.client
import http.server
import json
import os
import socketserver
import struct
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

NODES = [n.strip() for n in os.environ.get("ALAKIR_NODES", "n1:7400,n2:7400,n3:7400").split(",") if n.strip()]
INGRESS = [n.strip() for n in os.environ.get("INGRESS_NODES", "n1:8080,n2:8080,n3:8080").split(",") if n.strip()]
API_TOKEN = os.environ.get("API_TOKEN", "kinoko-auth-api-0001")
REALM = "demo"
APP_HOST = "app.test"

POOL = ThreadPoolExecutor(max_workers=32)
LOCK = threading.Lock()
OBS_CACHE_LOCK = threading.Lock()
OBS_CACHE = {"ts": 0.0, "val": None}
OBS_TTL_S = 0.15

SEQ = 0
BOOTSTRAPPED = False
MAX_REVOCATION_EPOCH = 0
MAX_LEADER_TERM = 0

# Ground-truth registries protected by LOCK:
# SESSIONS[uid] = {"uid": str, "email": str, "at": str, "rt": str, "epoch": int, "disabled": bool}
SESSIONS = {}
# REVOKED_TOKENS = list of {"at": str, "epoch": int} known to have epoch < MAX_REVOCATION_EPOCH
OLD_TOKENS = []

VIOLATIONS = {
    "invite_replay_violation": 0,
    "header_spoof_violation": 0,
    "cookie_leak_violation": 0,
    "path_bypass_violation": 0,
    "disabled_user_violation": 0,
    "revocation_violation": 0,
    "epoch_regression_violation": 0,
    "system_db_exposure_violation": 0,
}

COUNTS = {
    "invite_ok": 0,
    "edge_verify_ok": 0,
    "refresh_ok": 0,
    "disable_ok": 0,
    "revoke_ok": 0,
    "db_shield_ok": 0,
}


def next_seq() -> int:
    global SEQ
    with LOCK:
        SEQ += 1
        return SEQ


def api_req(node_addr: str, method: str, path: str, body=None, timeout: float = 3.0):
    url = f"http://{node_addr}{path}"
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Authorization": f"Bearer {API_TOKEN}"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read()
            try:
                parsed = json.loads(raw) if raw else None
            except Exception:
                parsed = raw.decode("utf-8", errors="replace")
            return r.status, parsed
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            parsed = json.loads(raw) if raw else None
        except Exception:
            parsed = raw.decode("utf-8", errors="replace")
        return e.code, parsed
    except Exception as e:
        return 599, {"error": str(e)}


def ingress_req(node_idx: int, method: str, path: str, headers=None, body: bytes = b"", timeout: float = 3.0):
    target = INGRESS[node_idx % len(INGRESS)]
    host, port_s = target.split(":")
    conn = http.client.HTTPConnection(host, int(port_s), timeout=timeout)
    try:
        hdrs = {"Host": APP_HOST}
        if headers:
            hdrs.update(headers)
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read()
        set_cookies = [v for k, v in resp.getheaders() if k.lower() == "set-cookie"]
        resp_hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_hdrs, set_cookies, raw.decode("utf-8", errors="replace")
    except Exception as e:
        return 599, {}, [], str(e)
    finally:
        try:
            conn.close()
        except Exception:
            pass


def extract_cookie(set_cookies, name: str):
    for sc in set_cookies:
        first = sc.split(";", 1)[0].strip()
        if "=" in first:
            k, v = first.split("=", 1)
            if k.strip() == name:
                return v.strip()
    return None


def fetch_node_state(node_addr: str, timeout: float = 0.7):
    st, body = api_req(node_addr, "GET", "/v1/state", timeout=timeout)
    if st == 200 and isinstance(body, dict):
        return body
    return None


def find_leader_addr():
    states = list(POOL.map(lambda n: fetch_node_state(n, timeout=0.6), NODES))
    for addr, st in zip(NODES, states):
        if st and st.get("is_leader") and st.get("leader_ready"):
            return addr, st
    for addr, st in zip(NODES, states):
        if st and st.get("is_leader"):
            return addr, st
    return None, None


def ensure_bootstrapped():
    global BOOTSTRAPPED, MAX_REVOCATION_EPOCH
    if BOOTSTRAPPED:
        return True
    leader, st = find_leader_addr()
    if not leader or not st:
        return False
    cluster = st.get("state") or {}
    nodes = cluster.get("nodes") or {}
    # Wait until all 3 nodes are Ready and advertise `_feature_auth_v1`.
    ready_v1 = [
        n for n in nodes.values()
        if n.get("status") == "Ready" and (n.get("labels") or {}).get("_feature_auth_v1") == "true"
    ]
    if len(ready_v1) < 3:
        return False

    # 1. Upsert `demo` auth realm (auto-bootstraps `_auth` Mini-Neon DB).
    realms = cluster.get("auth_realms") or {}
    if REALM not in realms:
        spec = {
            "name": REALM,
            "signup": {"kind": "invite_only"},
            "passkeys": True,
            "require_uv": True,
            "oidc": [],
            "rp_id": None,
            "access_ttl_secs": 900,
            "session_ttl_secs": 86400,
            "revocation_epoch": 1,
            "key_version": 1,
            "enforce_ui": False,
            "app": None,
        }
        code, _ = api_req(leader, "PUT", f"/v1/auth/realms/{REALM}", spec, timeout=4.0)
        if code != 200:
            return False

    # Wait until `_auth` DB has assigned members and `echo-app` is deployed + healthy.
    dbs = cluster.get("databases") or {}
    auth_db = dbs.get("_auth")
    if not auth_db or not (auth_db.get("members") or []):
        return False

    services = cluster.get("services") or {}
    if "echo-app" not in services:
        svc = {
            "name": "echo-app",
            "store_path": "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-echo",
            "exec": ["bin/echo-app"],
            "replicas": 3,
            "routes": [
                {
                    "host": APP_HOST,
                    "path_prefix": "/",
                    "auth": {"realm": REALM, "mode": "optional", "roles": []},
                },
                {
                    "host": APP_HOST,
                    "path_prefix": "/admin",
                    "auth": {"realm": REALM, "mode": "required", "roles": ["admin"]},
                },
            ],
            "healthcheck": None,
            "resources": {"memory_mb": 64, "cpu_millicores": 100},
            "env": {},
            "secrets": [],
            "secret_env": {},
            "databases": [],
            "placement": {},
            "strategy": "Rolling",
            "internal_port": 20000,
            "pre_deploy": None,
            "capabilities": None,
            "internal_ci": False,
            "bundle_digest": None,
            "app": None,
            "environment": None,
        }
        code, _ = api_req(leader, "POST", "/v1/deploy", svc, timeout=4.0)
        if code != 200:
            return False

    allocs = cluster.get("allocs") or {}
    healthy = [a for a in allocs.values() if a.get("service") == "echo-app" and a.get("observed") == "Healthy"]
    if len(healthy) < 2:
        return False

    # Verify `_auth` store can serve queries before marking ready.
    code, _ = api_req(leader, "GET", f"/v1/auth/realms/{REALM}/users", timeout=3.0)
    if code != 200:
        return False

    with LOCK:
        MAX_REVOCATION_EPOCH = max(MAX_REVOCATION_EPOCH, int((realms.get(REALM) or {}).get("revocation_epoch", 1)))
        BOOTSTRAPPED = True
    return True


def observe():
    global MAX_REVOCATION_EPOCH, MAX_LEADER_TERM
    now = time.monotonic()
    with OBS_CACHE_LOCK:
        if OBS_CACHE["val"] is not None and (now - OBS_CACHE["ts"]) < OBS_TTL_S:
            return OBS_CACHE["val"]

    # Snapshot committed `(epoch, term)` high-water marks BEFORE polling nodes so neither
    # concurrent `action_revoke_all()` threads nor deposed stale-term leaders after SIGCONT
    # trigger false-positive regression alerts on non-linearizable local `/v1/state` reads.
    with LOCK:
        floor_epoch = MAX_REVOCATION_EPOCH
        floor_term = MAX_LEADER_TERM

    states = list(POOL.map(lambda n: fetch_node_state(n, timeout=0.7), NODES))
    up_nodes = 0
    has_leader = False
    best_ready_term = 0
    best_ready_epoch = 0
    for st in states:
        if not st:
            continue
        up_nodes += 1
        cluster = st.get("state") or {}
        realm = (cluster.get("auth_realms") or {}).get(REALM)
        ep = int(realm.get("revocation_epoch", 0)) if realm else 0
        term = int(st.get("term", 0))
        if st.get("is_leader"):
            has_leader = True
            if st.get("leader_ready") and (term > best_ready_term or (term == best_ready_term and ep > best_ready_epoch)):
                best_ready_term = term
                best_ready_epoch = ep
        # Check `_auth` DB never binds pgwire TCP or exports `pg-_auth` VIP.
        auth_db = (cluster.get("databases") or {}).get("_auth")
        if auth_db:
            pg_port = int(((auth_db.get("spec") or {}).get("pg_port")) or 0)
            if pg_port != 0:
                with LOCK:
                    VIOLATIONS["system_db_exposure_violation"] += 1
        svc_eps = st.get("service_endpoints") or {}
        if "pg-_auth" in svc_eps:
            with LOCK:
                VIOLATIONS["system_db_exposure_violation"] += 1

    with LOCK:
        # Only a `leader_ready` leader in a term >= `floor_term` is authoritative; a paused
        # deposed leader waking up on an older term cannot commit and steps down on first RPC.
        if best_ready_epoch > 0 and best_ready_term >= floor_term:
            if best_ready_epoch < floor_epoch:
                VIOLATIONS["epoch_regression_violation"] += 1
            if best_ready_epoch > MAX_REVOCATION_EPOCH:
                MAX_REVOCATION_EPOCH = best_ready_epoch
            if best_ready_term > MAX_LEADER_TERM:
                MAX_LEADER_TERM = best_ready_term
        active_sessions = sum(1 for s in SESSIONS.values() if not s["disabled"])
        disabled_sessions = sum(1 for s in SESSIONS.values() if s["disabled"])
        out = {
            "phase": "ready" if BOOTSTRAPPED else "boot",
            "up_nodes": up_nodes,
            "has_leader": has_leader,
            "active_sessions": min(active_sessions, 4),
            "disabled_sessions": min(disabled_sessions, 4),
            "old_tokens": min(len(OLD_TOKENS), 4),
            "invite_ok": min(COUNTS["invite_ok"], 4),
            "edge_verify_ok": min(COUNTS["edge_verify_ok"], 4),
            "refresh_ok": min(COUNTS["refresh_ok"], 4),
            "disable_ok": min(COUNTS["disable_ok"], 4),
            "revoke_ok": min(COUNTS["revoke_ok"], 4),
            "db_shield_ok": min(COUNTS["db_shield_ok"], 4),
            **VIOLATIONS,
        }

    with OBS_CACHE_LOCK:
        OBS_CACHE["ts"] = time.monotonic()
        OBS_CACHE["val"] = out
    return out


# ── Actions ───────────────────────────────────────────────────────────────────

def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _cbor_head(major: int, n: int) -> bytes:
    m = major << 5
    if n < 24:
        return bytes([m | n])
    if n < 256:
        return bytes([m | 24, n])
    if n < 65536:
        return bytes([m | 25]) + struct.pack(">H", n)
    return bytes([m | 26]) + struct.pack(">I", n)


def _cbor_int(n: int) -> bytes:
    return _cbor_head(0, n) if n >= 0 else _cbor_head(1, -1 - n)


def _cbor_bytes(b: bytes) -> bytes:
    return _cbor_head(2, len(b)) + b


def _cbor_text(s: str) -> bytes:
    raw = s.encode("utf-8")
    return _cbor_head(3, len(raw)) + raw


def _cbor_map(pairs) -> bytes:
    return _cbor_head(5, len(pairs)) + b"".join(k + v for k, v in pairs)


def _build_passkey_reg_body(challenge: str, seq: int) -> bytes:
    # Build valid WebAuthn `attestation: "none"` Ed25519 COSE key registration payload.
    pubkey = hashlib.sha256(f"kinoko-ed25519-{seq}".encode("utf-8")).digest()
    cose = _cbor_map([
        (_cbor_int(1), _cbor_int(1)),       # kty = OKP
        (_cbor_int(3), _cbor_int(-8)),      # alg = EdDSA
        (_cbor_int(-1), _cbor_int(6)),      # crv = Ed25519
        (_cbor_int(-2), _cbor_bytes(pubkey)),
    ])
    cred_id = f"kinoko-cred-{seq}".encode("utf-8")
    auth_data = (
        hashlib.sha256(APP_HOST.encode("utf-8")).digest()
        + bytes([0x01 | 0x04 | 0x40])  # UP | UV | AT
        + struct.pack(">I", 0)         # sign_count = 0
        + b"\x00" * 16                 # AAGUID
        + struct.pack(">H", len(cred_id))
        + cred_id
        + cose
    )
    att_obj = _cbor_map([
        (_cbor_text("fmt"), _cbor_text("none")),
        (_cbor_text("authData"), _cbor_bytes(auth_data)),
        (_cbor_text("attStmt"), _cbor_map([])),
    ])
    cdj = json.dumps({
        "type": "webauthn.create",
        "challenge": challenge,
        "origin": f"http://{APP_HOST}",
        "crossOrigin": False,
    }).encode("utf-8")
    return json.dumps({
        "client_data_json": _b64u(cdj),
        "attestation_object": _b64u(att_obj),
    }).encode("utf-8")


def action_mint_and_accept_invite(node: int):
    leader, st = find_leader_addr()
    if not leader or not st:
        return 503, {"error": "no leader"}
    cur_epoch = int((((st.get("state") or {}).get("auth_realms") or {}).get(REALM) or {}).get("revocation_epoch", 1))
    seq = next_seq()
    email = f"user-{seq}@example.test"
    code, body = api_req(
        leader,
        "POST",
        f"/v1/auth/realms/{REALM}/invites",
        {"email": email, "roles": ["admin"], "ttl_secs": 3600, "host": APP_HOST},
        timeout=4.0,
    )
    if code != 200 or not isinstance(body, dict) or not body.get("token"):
        return (code if code in (400, 403, 404, 409, 503, 504) else 503), {"error": "invite create failed"}
    token = body["token"]

    # Prefetch-safe read-only GET twice!
    st1, _, sc1, _ = ingress_req(node, "GET", f"/__alakir_auth/invite?token={urllib.parse.quote(token, safe='')}")
    if st1 != 303:
        return (st1 if st1 in (404, 429, 503, 504) else 503), {"error": f"invite get1={st1}"}
    tx_cookie = extract_cookie(sc1, "__Host-alakir_tx")
    if not tx_cookie:
        return 503, {"error": "missing tx cookie"}
    st2, _, _, _ = ingress_req(node, "GET", f"/__alakir_auth/invite?token={urllib.parse.quote(token, safe='')}")
    if st2 != 303:
        return (st2 if st2 in (404, 429, 503, 504) else 503), {"error": f"invite get2={st2}"}

    # H3: Legacy passwordless `POST /__alakir_auth/invite/accept` MUST NEVER succeed!
    st_legacy, _, _, _ = ingress_req(
        node,
        "POST",
        "/__alakir_auth/invite/accept",
        headers={
            "Origin": f"http://{APP_HOST}",
            "Sec-Fetch-Site": "same-origin",
            "Cookie": f"__Host-alakir_tx={tx_cookie}",
            "Content-Length": "0",
        },
    )
    if st_legacy == 200:
        with LOCK:
            VIOLATIONS["invite_replay_violation"] += 1

    # Enroll via real WebAuthn Passkey registration (`/passkey/register/start` -> `/finish`).
    st_start, _, sc_start, raw_start = ingress_req(
        node,
        "POST",
        "/__alakir_auth/passkey/register/start",
        headers={
            "Origin": f"http://{APP_HOST}",
            "Sec-Fetch-Site": "same-origin",
            "Cookie": f"__Host-alakir_tx={tx_cookie}",
            "Content-Type": "application/json",
        },
        body=b"{}",
    )
    if st_start != 200:
        return (st_start if st_start in (400, 403, 409, 410, 429, 503, 504) else 503), {"error": f"reg_start={st_start}"}
    reg_tx = extract_cookie(sc_start, "__Host-alakir_tx")
    try:
        challenge = json.loads(raw_start)["challenge"]
    except Exception:
        return 503, {"error": "malformed reg_start json"}
    if not reg_tx or not challenge:
        return 503, {"error": "missing reg challenge"}

    finish_body = _build_passkey_reg_body(challenge, seq)
    st_acc, _, sc_acc, raw_acc = ingress_req(
        node,
        "POST",
        "/__alakir_auth/passkey/register/finish",
        headers={
            "Origin": f"http://{APP_HOST}",
            "Sec-Fetch-Site": "same-origin",
            "Cookie": f"__Host-alakir_tx={reg_tx}",
            "Content-Type": "application/json",
        },
        body=finish_body,
    )
    if st_acc != 200:
        return (st_acc if st_acc in (400, 403, 409, 410, 429, 503, 504) else 503), {"error": f"reg_finish={st_acc}"}
    at = extract_cookie(sc_acc, "__Host-alakir_at")
    rt = extract_cookie(sc_acc, "__Host-alakir_rt")
    try:
        acc_json = json.loads(raw_acc)
        uid = acc_json["user"]
    except Exception:
        return 503, {"error": "malformed accept json"}
    if not at or not rt:
        return 503, {"error": "missing issued cookies"}

    # Replay registration finish on a peer node -> MUST NEVER return 200 (single-use invite + tx)!
    peer = (node + 1) % len(INGRESS)
    st_rep, _, _, _ = ingress_req(
        peer,
        "POST",
        "/__alakir_auth/passkey/register/finish",
        headers={
            "Origin": f"http://{APP_HOST}",
            "Sec-Fetch-Site": "same-origin",
            "Cookie": f"__Host-alakir_tx={reg_tx}",
            "Content-Type": "application/json",
        },
        body=finish_body,
    )
    if st_rep == 200:
        with LOCK:
            VIOLATIONS["invite_replay_violation"] += 1

    with LOCK:
        SESSIONS[uid] = {
            "uid": uid,
            "email": email,
            "at": at,
            "rt": rt,
            "epoch": max(cur_epoch, MAX_REVOCATION_EPOCH),
            "disabled": False,
        }
        COUNTS["invite_ok"] += 1
    return 200, {"ok": True, "uid": uid}


def action_verify_edge_and_spoof(node: int):
    # 1. Path normalization bypass probes MUST return 400!
    for bad_path in ("/%61dmin", "//admin", "/public/.%2e/admin"):
        st, _, _, _ = ingress_req(node, "GET", bad_path)
        if st == 599:
            return 503, {"error": "node unreachable"}
        if st != 400:
            with LOCK:
                VIOLATIONS["path_bypass_violation"] += 1

    # 2. Unauthenticated `/admin` MUST NOT return 200.
    st_unauth, _, _, _ = ingress_req(node, "GET", "/admin", headers={"Accept": "application/json"})
    if st_unauth == 200:
        with LOCK:
            VIOLATIONS["header_spoof_violation"] += 1

    # 3. Spoofed `X-Alakir-Auth-*` & underscore variants on Optional `/public` MUST be stripped!
    st_pub, _, _, raw_pub = ingress_req(
        node,
        "GET",
        "/public",
        headers={
            "X-Alakir-Auth-User": "evil-spoof",
            "X_Alakir_Auth_Roles": "admin",
        },
    )
    if st_pub == 200:
        try:
            echo = json.loads(raw_pub)
            hdrs = echo.get("headers") or {}
            if any(k.replace("_", "-").startswith("x-alakir-auth-") for k in hdrs):
                with LOCK:
                    VIOLATIONS["header_spoof_violation"] += 1
        except Exception:
            pass

    # 4. If we have an active session whose epoch matches this node's applied epoch, verify
    #    trusted headers + `Connection:` stripping immunity + cookie stripping!
    with LOCK:
        candidate = next(
            (dict(s) for s in SESSIONS.values() if not s["disabled"] and s["epoch"] >= MAX_REVOCATION_EPOCH),
            None,
        )
    if candidate:
        st_ok, _, _, raw_ok = ingress_req(
            node,
            "GET",
            "/admin",
            headers={
                "Accept": "application/json",
                "Cookie": f"app=1; __Host-alakir_at={candidate['at']}; __Host-alakir_rt={candidate['rt']}",
                "Connection": "x-alakir-auth-roles",
            },
        )
        if st_ok == 200:
            try:
                echo = json.loads(raw_ok)
                hdrs = echo.get("headers") or {}
                if hdrs.get("x-alakir-auth-user") != candidate["uid"] or hdrs.get("x-alakir-auth-roles") != "admin":
                    with LOCK:
                        VIOLATIONS["header_spoof_violation"] += 1
                cookie_hdr = hdrs.get("cookie") or ""
                if candidate["at"] in cookie_hdr or candidate["rt"] in cookie_hdr:
                    with LOCK:
                        VIOLATIONS["cookie_leak_violation"] += 1
            except Exception:
                pass

    with LOCK:
        COUNTS["edge_verify_ok"] += 1
    return 200, {"ok": True}


def action_refresh_session(node: int):
    with LOCK:
        active = next((dict(s) for s in SESSIONS.values() if not s["disabled"]), None)
    if not active:
        return 404, {"error": "no active session"}
    st, _, sc, _ = ingress_req(
        node,
        "POST",
        "/__alakir_auth/refresh",
        headers={
            "Origin": f"http://{APP_HOST}",
            "Sec-Fetch-Site": "same-origin",
            "Cookie": f"__Host-alakir_rt={active['rt']}",
            "Content-Length": "0",
        },
    )
    if st == 200:
        new_at = extract_cookie(sc, "__Host-alakir_at")
        new_rt = extract_cookie(sc, "__Host-alakir_rt")
        with LOCK:
            cur = SESSIONS.get(active["uid"])
            if cur and cur["disabled"]:
                VIOLATIONS["disabled_user_violation"] += 1
            elif cur:
                if new_at:
                    cur["at"] = new_at
                if new_rt:
                    cur["rt"] = new_rt
                cur["epoch"] = max(cur["epoch"], MAX_REVOCATION_EPOCH)
            COUNTS["refresh_ok"] += 1
        return 200, {"ok": True}
    return (st if st in (401, 403, 429, 503, 504) else 503), {"error": f"refresh={st}"}


def action_disable_user(node: int):
    leader, _ = find_leader_addr()
    if not leader:
        return 503, {"error": "no leader"}
    with LOCK:
        target = next((dict(s) for s in SESSIONS.values() if not s["disabled"]), None)
    if not target:
        return 404, {"error": "no active user to disable"}
    code, _ = api_req(
        leader,
        "PATCH",
        f"/v1/auth/realms/{REALM}/users/{target['uid']}",
        {"disabled": True},
        timeout=4.0,
    )
    if code != 200:
        return (code if code in (400, 404, 503, 504) else 503), {"error": f"disable={code}"}
    with LOCK:
        if target["uid"] in SESSIONS:
            SESSIONS[target["uid"]]["disabled"] = True

    # Refresh on a peer node MUST NOT succeed for a disabled user!
    peer = (node + 1) % len(INGRESS)
    st_ref, _, _, _ = ingress_req(
        peer,
        "POST",
        "/__alakir_auth/refresh",
        headers={
            "Origin": f"http://{APP_HOST}",
            "Sec-Fetch-Site": "same-origin",
            "Cookie": f"__Host-alakir_rt={target['rt']}",
            "Content-Length": "0",
        },
    )
    if st_ref == 200:
        with LOCK:
            VIOLATIONS["disabled_user_violation"] += 1

    with LOCK:
        COUNTS["disable_ok"] += 1
    return 200, {"ok": True}


def action_revoke_all(node: int):
    global MAX_REVOCATION_EPOCH, MAX_LEADER_TERM
    leader, st = find_leader_addr()
    if not leader or not st:
        return 503, {"error": "no leader"}
    code, _ = api_req(leader, "POST", f"/v1/auth/realms/{REALM}/revoke-all", timeout=4.0)
    if code != 200:
        return (code if code in (404, 503, 504) else 503), {"error": f"revoke={code}"}

    # Read updated epoch & term from leader.
    st2 = fetch_node_state(leader, timeout=1.0)
    new_ep = 0
    new_term = 0
    if st2:
        new_ep = int((((st2.get("state") or {}).get("auth_realms") or {}).get(REALM) or {}).get("revocation_epoch", 0))
        new_term = int(st2.get("term", 0))
    with LOCK:
        if new_term > MAX_LEADER_TERM:
            MAX_LEADER_TERM = new_term
        if new_ep > MAX_REVOCATION_EPOCH:
            for s in SESSIONS.values():
                if s["epoch"] < new_ep:
                    OLD_TOKENS.append({"at": s["at"], "rt": s["rt"], "epoch": s["epoch"]})
            OLD_TOKENS[:] = OLD_TOKENS[-8:]
            MAX_REVOCATION_EPOCH = new_ep

    # Verify any node whose applied epoch >= new_ep rejects BOTH old access AND old refresh tokens!
    node_state = fetch_node_state(NODES[node % len(NODES)], timeout=0.8)
    node_ep = int((((node_state or {}).get("state") or {}).get("auth_realms") or {}).get(REALM, {}).get("revocation_epoch", 0))
    with LOCK:
        old = next((dict(t) for t in OLD_TOKENS if t["epoch"] < node_ep), None)
    if old and node_ep > 0:
        st_me, _, _, _ = ingress_req(
            node,
            "GET",
            "/__alakir_auth/me",
            headers={"Cookie": f"__Host-alakir_at={old['at']}"},
        )
        if st_me == 200:
            with LOCK:
                VIOLATIONS["revocation_violation"] += 1
        st_rt, _, _, _ = ingress_req(
            node,
            "POST",
            "/__alakir_auth/refresh",
            headers={
                "Origin": f"http://{APP_HOST}",
                "Sec-Fetch-Site": "same-origin",
                "Cookie": f"__Host-alakir_rt={old['rt']}",
                "Content-Length": "0",
            },
        )
        if st_rt == 200:
            with LOCK:
                VIOLATIONS["revocation_violation"] += 1

    with LOCK:
        COUNTS["revoke_ok"] += 1
    return 200, {"ok": True, "epoch": new_ep}


def action_probe_db_shield(node: int):
    target = NODES[node % len(NODES)]
    c1, _ = api_req(target, "GET", "/v1/databases/_auth/url", timeout=2.0)
    c2, _ = api_req(target, "DELETE", "/v1/databases/_auth", timeout=2.0)
    if c1 == 200 or c2 == 200:
        with LOCK:
            VIOLATIONS["system_db_exposure_violation"] += 1
    if c1 == 403 and c2 == 403:
        with LOCK:
            COUNTS["db_shield_ok"] += 1
        return 200, {"ok": True}
    return 503, {"error": f"db_shield c1={c1} c2={c2}"}


class DriverHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def _reply(self, code: int, body):
        raw = json.dumps(body).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/health":
            return self._reply(200, {"ok": True})
        if parsed.path == "/ready":
            if ensure_bootstrapped():
                return self._reply(200, {"ready": True})
            return self._reply(503, {"ready": False})
        if parsed.path == "/observe":
            return self._reply(200, observe())
        return self._reply(404, {"error": "not found"})

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(parsed.query)
        node = int(qs.get("node", ["0"])[0])
        if parsed.path == "/action/mint_and_accept_invite":
            code, body = action_mint_and_accept_invite(node)
        elif parsed.path == "/action/verify_edge_and_spoof":
            code, body = action_verify_edge_and_spoof(node)
        elif parsed.path == "/action/refresh_session":
            code, body = action_refresh_session(node)
        elif parsed.path == "/action/disable_user":
            code, body = action_disable_user(node)
        elif parsed.path == "/action/revoke_all":
            code, body = action_revoke_all(node)
        elif parsed.path == "/action/probe_db_shield":
            code, body = action_probe_db_shield(node)
        else:
            code, body = 404, {"error": "unknown action"}
        return self._reply(code, body)


class ThreadedServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def main():
    ThreadedServer(("0.0.0.0", 9000), DriverHandler).serve_forever()


if __name__ == "__main__":
    main()
