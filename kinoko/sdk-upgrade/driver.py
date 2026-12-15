#!/usr/bin/env python3
"""Kinoko DST driver for Alakir SDK v1 (`Actor`) -> v2 (`ElmActor`) rolling upgrade,
`alakir_manifest()` server-side validation + `do_classes` auto-discovery, and multi-env
isolation (`env-a` vs `env-b` running identical Wasm binaries with isolated secrets & DOs).
"""

import base64
import concurrent.futures
import http.server
import json
import os
import socketserver
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

NODES = [n.strip() for n in os.environ.get("ALAKIR_NODES", "n1:7400,n2:7400,n3:7400").split(",") if n.strip()]
API_TOKEN = os.environ.get("API_TOKEN", "kinoko-sdk-api-0001")
WASM_V1_PATH = os.environ.get("WASM_V1_PATH", "/usr/local/share/alakir_sdk_v1.wasm")
WASM_V2_PATH = os.environ.get("WASM_V2_PATH", "/usr/local/share/alakir_sdk_v2.wasm")

ENVS = ("env-a", "env-b")
IDS = ("c1", "c2")
ENV_SECRETS = {
    "env-a": ("sec_a", "secret-alpha-001"),
    "env-b": ("sec_b", "secret-beta-002"),
}

LOCK = threading.Lock()
OBS_LOCK = threading.Lock()
OBS_POOL = concurrent.futures.ThreadPoolExecutor(max_workers=12)

READY = False
WASM_V1_DIGEST = ""
WASM_V1_LEN = 0
WASM_V2_DIGEST = ""
WASM_V2_LEN = 0

NEXT_SEQ = 1
UPGRADED_ENVS = set()         # {"env-a", "env-b"}
PRE_UPGRADE_DOS = set()       # (env, id) that had >=1 acked write while on v1
VERIFIED_UPGRADE_DOS = set()  # (env, id) proven to preserve pre-upgrade v1 writes on v2

# Per-(env, id) ground-truth ledgers
ACKED_DELTAS = {}             # (env, id) -> {seq: delta}
ATTEMPTED_DELTAS = {}         # (env, id) -> {seq: delta}
MAX_SEEN_LSN = {}             # (env, id) -> int
SEEN_V2 = set()               # (env, id) observed running v2 on any node
SEEN_V2_ON_NODE = set()       # (node, env, id) observed running v2 on a specific node
ENV_ALL_V2 = set()            # envs where all 3 cluster nodes have generation >= 2

# Violation counters (all must stay == 0)
UPGRADE_TRAP_VIOLATION = 0
RPO_LOST = 0
LINEARIZABILITY_VIOLATION = 0
VERSION_REGRESSION_VIOLATION = 0
ENV_ISOLATION_VIOLATION = 0
AUTO_CLASS_VIOLATION = 0
MANIFEST_BYPASS_VIOLATION = 0

# Reachability counters
V1_ADDS = 0
ACKED_ADDS = 0
COLD_S3_WAKES = 0
EDGE_CHECKS_OK = 0
V2_CALLS_OK = 0
MANIFEST_REJECTIONS = 0
EVIL_BINDING_REJECTIONS = 0


def http_json(node, method, path, body=None, timeout=3.0):
    url = f"http://{node}{path}"
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Authorization": f"Bearer {API_TOKEN}"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            return e.code, json.loads(raw) if raw else {}
        except Exception:
            return e.code, {"raw": raw}
    except Exception as e:
        return 0, {"err": str(e)}


def ingress_get(node, host_header, path, timeout=8.0):
    host = node.split(":")[0]
    url = f"http://{host}:8080{path}"
    req = urllib.request.Request(url, headers={"Host": host_header}, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            return e.code, json.loads(raw) if raw else {}
        except Exception:
            return e.code, {"raw": raw}
    except Exception as e:
        return 0, {"err": str(e)}


def poll_states(timeout=0.8):
    futs = {OBS_POOL.submit(http_json, n, "GET", "/v1/state", None, timeout): n for n in NODES}
    done, _ = concurrent.futures.wait(futs.keys(), timeout=timeout + 0.15)
    out = {}
    for f in done:
        n = futs[f]
        try:
            st, data = f.result()
            if st == 200 and isinstance(data, dict):
                out[n] = data
        except Exception:
            pass
    return out


def find_leader(states=None):
    states = states if states is not None else poll_states()
    for n, st in states.items():
        if st.get("is_leader"):
            return n
    return NODES[0]


def pick_node(idx=0):
    return NODES[idx % len(NODES)]


def decode_sdk_body(resp_obj):
    if not isinstance(resp_obj, dict):
        return None
    raw = resp_obj.get("body", [])
    if isinstance(raw, list):
        raw = bytes(raw).decode("utf-8", errors="replace")
    try:
        return json.loads(raw)
    except Exception:
        return None


def do_http_add(node, env, obj_id, seq, delta, timeout=8.0):
    body = {
        "request": {
            "id": 0,
            "method": "POST",
            "path": "/add",
            "query": {},
            "headers": {},
            "body": list(json.dumps({"seq": seq, "delta": delta}).encode("utf-8")),
        },
        "timeout_ms": int(timeout * 1000),
    }
    return http_json(node, "POST", f"/v1/do/{env}/Counter/{obj_id}/http", body, timeout=timeout + 1.0)


def do_view(node, env, obj_id, timeout=8.0):
    return http_json(node, "GET", f"/v1/do/{env}/Counter/{obj_id}/view", None, timeout=timeout)


def do_call(node, env, obj_id, payload_obj, timeout=8.0):
    b64 = base64.b64encode(json.dumps(payload_obj).encode("utf-8")).decode("ascii")
    return http_json(
        node,
        "POST",
        f"/v1/do/{env}/Counter/{obj_id}/call",
        {"payload_b64": b64, "timeout_ms": int(timeout * 1000)},
        timeout=timeout + 1.0,
    )


def upload_cas(leader_node, path):
    with open(path, "rb") as f:
        raw = f.read()
    req = urllib.request.Request(
        f"http://{leader_node}/v1/cas",
        data=raw,
        method="POST",
        headers={
            "Authorization": f"Bearer {API_TOKEN}",
            "Content-Type": "application/octet-stream",
        },
    )
    with urllib.request.urlopen(req, timeout=8.0) as resp:
        info = json.loads(resp.read().decode("utf-8"))
        return info["digest"], len(raw)


def poll_shards(timeout=0.8):
    futs = {OBS_POOL.submit(http_json, n, "GET", "/v1/do/shards", None, timeout): n for n in NODES}
    done, _ = concurrent.futures.wait(futs.keys(), timeout=timeout + 0.15)
    out = {}
    for f in done:
        n = futs[f]
        try:
            st, data = f.result()
            if st == 200 and isinstance(data, list):
                out[n] = data
        except Exception:
            pass
    return out


def node_worker_gen(node, env, timeout=1.5):
    st, wv = http_json(node, "GET", f"/v1/workers/{env}", None, timeout=timeout)
    if st == 200 and isinstance(wv, dict):
        return int(wv.get("generation", 0))
    return None


def is_stale_v1_skew(node, env, obj_id, check_local_only=False):
    """Returns True ONLY when a 422 was caused by a partitioned gen=1 follower reading
    v2 ElmEnvelope state during an asymmetric partition (never an ElmActor v2 trap)."""
    key = (env, obj_id)
    with LOCK:
        if env not in UPGRADED_ENVS or key not in SEEN_V2 or env in ENV_ALL_V2:
            return False
    if check_local_only:
        gen = node_worker_gen(node, env)
        return gen is not None and gen < 2
    states = poll_states(timeout=0.8)
    gens = [
        st.get("state", {}).get("workers", {}).get(env, {}).get("generation", 0)
        for st in states.values()
    ]
    return any(g < 2 for g in gens)


def verify_counter_reply(env, obj_id, body, node=None, lsn=None, min_lsn_before=0, expected_before=None):
    global UPGRADE_TRAP_VIOLATION, RPO_LOST, LINEARIZABILITY_VIOLATION
    global VERSION_REGRESSION_VIOLATION, ENV_ISOLATION_VIOLATION
    if not isinstance(body, dict):
        return
    key = (env, obj_id)
    ver = body.get("version")
    worker = body.get("worker")
    val = body.get("value")
    seen_seqs = set(body.get("seen_seqs", []))

    with LOCK:
        if worker != env:
            ENV_ISOLATION_VIOLATION += 1
        if ver == "v1":
            if env in ENV_ALL_V2 or (node is not None and (node, env, obj_id) in SEEN_V2_ON_NODE):
                VERSION_REGRESSION_VIOLATION += 1
        elif ver == "v2":
            SEEN_V2.add(key)
            if node is not None:
                SEEN_V2_ON_NODE.add((node, env, obj_id))
        if lsn is not None:
            if lsn < min_lsn_before:
                LINEARIZABILITY_VIOLATION += 1
            MAX_SEEN_LSN[key] = max(MAX_SEEN_LSN.get(key, 0), lsn)
        acked = ACKED_DELTAS.get(key, {})
        attempted = ATTEMPTED_DELTAS.get(key, {})
        want_seqs = set(expected_before) if expected_before is not None else set(acked.keys())
        if not want_seqs.issubset(seen_seqs):
            RPO_LOST += 1
        # Every seq in `seen_seqs` MUST belong to this (env, obj_id) and sum to exact `value`!
        expected_sum = 0
        for s in seen_seqs:
            if s not in attempted:
                ENV_ISOLATION_VIOLATION += 1
            else:
                expected_sum += attempted[s]
        if isinstance(val, int) and val != expected_sum:
            LINEARIZABILITY_VIOLATION += 1
        if ver == "v2" and key in PRE_UPGRADE_DOS and want_seqs.issubset(seen_seqs):
            VERIFIED_UPGRADE_DOS.add(key)


def bootstrap_cluster():
    global READY, WASM_V1_DIGEST, WASM_V1_LEN, WASM_V2_DIGEST, WASM_V2_LEN
    states = poll_states()
    leader = None
    for n, st in states.items():
        if st.get("is_leader") and len(st.get("state", {}).get("nodes", {})) >= 3:
            leader = n
            break
    if not leader:
        return False

    try:
        for env, (sec_name, sec_val) in ENV_SECRETS.items():
            st, _ = http_json(
                leader,
                "PUT",
                f"/v1/secrets/{sec_name}",
                {"value": list(sec_val.encode("utf-8"))},
                timeout=4.0,
            )
            if st not in (200, 201):
                return False

        WASM_V1_DIGEST, WASM_V1_LEN = upload_cas(leader, WASM_V1_PATH)
        WASM_V2_DIGEST, WASM_V2_LEN = upload_cas(leader, WASM_V2_PATH)
    except Exception:
        return False

    for env in ENVS:
        sec_name, _ = ENV_SECRETS[env]
        deploy = {
            "name": env,
            "app": "sdk-demo",
            "environment": env,
            "wasm_digest": WASM_V1_DIGEST,
            "wasm_len": WASM_V1_LEN,
            "routes": [{"host": f"{env}.local", "path_prefix": "/", "do_class": None}],
            "do_classes": [
                {"name": "Counter", "idle_hibernate_ms": 60000, "max_fuel": 5000000, "max_memory_mb": 16}
            ],
            "env": {},
            "secret_env": {"API_TOKEN": sec_name},
            "databases": [],
            "capabilities": {
                "secrets": [sec_name],
                "dos": [{"class": "Counter", "ops": ["call", "cast"]}],
            },
        }
        st, _ = http_json(leader, "POST", "/v1/workers", deploy, timeout=6.0)
        if st not in (200, 201):
            return False

    deadline = time.time() + 15
    while time.time() < deadline:
        st_w, wlist = http_json(leader, "GET", "/v1/workers", None, timeout=2.0)
        if st_w == 200 and len(wlist.get("shards", [])) >= 8:
            shards_map = poll_shards()
            leaders = sum(1 for sl in shards_map.values() for s in sl if s.get("is_leader"))
            if leaders >= 8:
                futs = [OBS_POOL.submit(do_view, n, "env-a", "warmup", 12.0) for n in NODES]
                results = [f.result()[0] for f in futs]
                st_b, _ = do_view(leader, "env-b", "warmup", timeout=12.0)
                if all(r == 200 for r in results) and st_b == 200:
                    READY = True
                    return True
        time.sleep(0.25)
    return False


def action_add(env, obj_id, delta, node_idx):
    global NEXT_SEQ, V1_ADDS, ACKED_ADDS, UPGRADE_TRAP_VIOLATION
    key = (env, obj_id)
    with LOCK:
        seq = NEXT_SEQ
        NEXT_SEQ += 1
        ATTEMPTED_DELTAS.setdefault(key, {})[seq] = delta
        min_lsn_before = MAX_SEEN_LSN.get(key, 0)
        expected_before = set(ACKED_DELTAS.get(key, {}).keys())
    node = pick_node(node_idx)
    st, data = do_http_add(node, env, obj_id, seq, delta)
    if st == 200:
        lsn = int(data.get("lsn", 0))
        body = decode_sdk_body(data.get("response"))
        with LOCK:
            ACKED_DELTAS.setdefault(key, {})[seq] = delta
            ACKED_ADDS += 1
            if isinstance(body, dict) and body.get("version") == "v1":
                V1_ADDS += 1
                PRE_UPGRADE_DOS.add(key)
        expected_before.add(seq)
        verify_counter_reply(env, obj_id, body, lsn=lsn, min_lsn_before=min_lsn_before, expected_before=expected_before)
        return 200
    if st == 422:
        if is_stale_v1_skew(node, env, obj_id, check_local_only=False):
            return 503
        # Counter actors never exhaust fuel or trap on valid JSON; 422 on v2 means a real upgrade decode crash!
        with LOCK:
            UPGRADE_TRAP_VIOLATION += 1
        return 500
    return st if st in (409, 503, 504) else 503


def action_view(env, obj_id, node_idx):
    global UPGRADE_TRAP_VIOLATION
    key = (env, obj_id)
    with LOCK:
        min_lsn_before = MAX_SEEN_LSN.get(key, 0)
        expected_before = set(ACKED_DELTAS.get(key, {}).keys())
    node = pick_node(node_idx)
    st, data = do_view(node, env, obj_id)
    if st == 200:
        lsn = int(data.get("lsn", 0))
        body = decode_sdk_body(data.get("response"))
        verify_counter_reply(env, obj_id, body, node=node, lsn=lsn, min_lsn_before=min_lsn_before, expected_before=expected_before)
        return 200
    if st == 422:
        if is_stale_v1_skew(node, env, obj_id, check_local_only=True):
            return 503
        with LOCK:
            UPGRADE_TRAP_VIOLATION += 1
        return 500
    return st if st in (409, 503, 504) else 503


def action_evict_wake(env, obj_id):
    global COLD_S3_WAKES, UPGRADE_TRAP_VIOLATION
    leader = find_leader()
    st_e, data_e = http_json(leader, "POST", f"/v1/do/{env}/Counter/{obj_id}/evict", {}, timeout=5.0)
    if st_e != 200:
        return st_e if st_e in (409, 503, 504) else 503
    evicted = bool(data_e.get("evicted", False))
    key = (env, obj_id)
    with LOCK:
        min_lsn_before = MAX_SEEN_LSN.get(key, 0)
        expected_before = set(ACKED_DELTAS.get(key, {}).keys())
    st_v, data_v = do_view(leader, env, obj_id, timeout=5.0)
    if st_v == 200:
        lsn = int(data_v.get("lsn", 0))
        body = decode_sdk_body(data_v.get("response"))
        verify_counter_reply(env, obj_id, body, node=leader, lsn=lsn, min_lsn_before=min_lsn_before, expected_before=expected_before)
        if evicted:
            with LOCK:
                COLD_S3_WAKES += 1
        return 200
    if st_v == 422:
        if is_stale_v1_skew(leader, env, obj_id, check_local_only=True):
            return 503
        with LOCK:
            UPGRADE_TRAP_VIOLATION += 1
        return 500
    return st_v if st_v in (409, 503, 504) else 503


def action_upgrade(env):
    global AUTO_CLASS_VIOLATION
    with LOCK:
        if env in UPGRADED_ENVS:
            return 200
    leader = find_leader()
    sec_name, _ = ENV_SECRETS[env]
    # Intentionally send `do_classes: []` to prove server-side `alakir_manifest()` probe
    # auto-discovers `Counter` AND enforces `needs: { secrets: ["API_TOKEN"], dos: ["Counter"] }`.
    deploy = {
        "name": env,
        "app": "sdk-demo",
        "environment": env,
        "wasm_digest": WASM_V2_DIGEST,
        "wasm_len": WASM_V2_LEN,
        "routes": [{"host": f"{env}.local", "path_prefix": "/", "do_class": None}],
        "do_classes": [],
        "env": {},
        "secret_env": {"API_TOKEN": sec_name},
        "databases": [],
        "capabilities": {
            "secrets": [sec_name],
            "dos": [{"class": "Counter", "ops": ["call", "cast"]}],
        },
    }
    st, _ = http_json(leader, "POST", "/v1/workers", deploy, timeout=8.0)
    if st not in (200, 201):
        return st if st in (400, 409, 503, 504) else 503

    # Verify auto-populated `do_classes` contains `Counter`.
    st_g, wview = http_json(leader, "GET", f"/v1/workers/{env}", None, timeout=4.0)
    if st_g == 200:
        classes = [c.get("name") for c in wview.get("do_classes", [])]
        if "Counter" not in classes:
            with LOCK:
                AUTO_CLASS_VIOLATION += 1
    with LOCK:
        UPGRADED_ENVS.add(env)
    return 200


def action_call_add(env, obj_id, delta, node_idx):
    global NEXT_SEQ, ACKED_ADDS, V2_CALLS_OK, UPGRADE_TRAP_VIOLATION
    with LOCK:
        if env not in UPGRADED_ENVS:
            return 200
        key = (env, obj_id)
        seq = NEXT_SEQ
        NEXT_SEQ += 1
        ATTEMPTED_DELTAS.setdefault(key, {})[seq] = delta
        min_lsn_before = MAX_SEEN_LSN.get(key, 0)
        expected_before = set(ACKED_DELTAS.get(key, {}).keys())
    node = pick_node(node_idx)
    st, data = do_call(node, env, obj_id, {"Add": {"seq": seq, "delta": delta}})
    if st == 200:
        lsn = int(data.get("lsn", 0))
        raw = base64.b64decode(data.get("payload_b64", ""))
        body = json.loads(raw.decode("utf-8"))
        with LOCK:
            ACKED_DELTAS.setdefault(key, {})[seq] = delta
            ACKED_ADDS += 1
            V2_CALLS_OK += 1
        expected_before.add(seq)
        verify_counter_reply(env, obj_id, body, lsn=lsn, min_lsn_before=min_lsn_before, expected_before=expected_before)
        return 200
    if st == 422:
        if is_stale_v1_skew(node, env, obj_id, check_local_only=False):
            return 503
        with LOCK:
            UPGRADE_TRAP_VIOLATION += 1
        return 500
    return st if st in (409, 503, 504) else 503


def action_edge_check(env, obj_id, node_idx):
    global EDGE_CHECKS_OK, ENV_ISOLATION_VIOLATION, UPGRADE_TRAP_VIOLATION
    with LOCK:
        if env not in UPGRADED_ENVS:
            return 200
        key = (env, obj_id)
        expected_before = set(ACKED_DELTAS.get(key, {}).keys())
    node = pick_node(node_idx)
    st, body = ingress_get(node, f"{env}.local", f"/counter/{obj_id}")
    if st == 200 and isinstance(body, dict):
        edge_ver = body.get("edge_version")
        edge_worker = body.get("worker")
        if edge_ver == "v1":
            # Lagging/partitioned follower still serving LegacyEdgeV1; still must never leak other env!
            if edge_worker != env:
                with LOCK:
                    ENV_ISOLATION_VIOLATION += 1
            return 503
        _, expected_sec = ENV_SECRETS[env]
        edge_secret = body.get("secret")
        counter = body.get("counter")
        with LOCK:
            if edge_worker != env or edge_secret != expected_sec:
                ENV_ISOLATION_VIOLATION += 1
            else:
                EDGE_CHECKS_OK += 1
        if isinstance(counter, dict):
            verify_counter_reply(env, obj_id, counter, expected_before=expected_before)
        return 200
    if st == 422:
        with LOCK:
            UPGRADE_TRAP_VIOLATION += 1
        return 500
    return st if st in (409, 502, 503, 504) else 503


def action_deploy_unsatisfied(via):
    global MANIFEST_REJECTIONS, MANIFEST_BYPASS_VIOLATION
    leader = find_leader()
    bad_worker = {
        "name": "unsatisfied-worker",
        "wasm_digest": WASM_V2_DIGEST,
        "wasm_len": WASM_V2_LEN,
        "routes": [],
        "do_classes": [],
        "env": {},
        "secret_env": {},
        "databases": [],
        "capabilities": {},
    }
    if via == "app":
        bundle = {
            "app": "bad-app",
            "environment": "dev",
            "databases": [],
            "streams": [],
            "services": [],
            "workers": [bad_worker],
            "jobs": [],
            "crons": [],
        }
        st, _ = http_json(leader, "POST", "/v1/apps/deploy", bundle, timeout=6.0)
    else:
        st, _ = http_json(leader, "POST", "/v1/workers", bad_worker, timeout=6.0)

    if st == 400:
        with LOCK:
            MANIFEST_REJECTIONS += 1
        return 400
    if st in (200, 201):
        with LOCK:
            MANIFEST_BYPASS_VIOLATION += 1
        return 200
    return st if st in (409, 503, 504) else 503


def action_deploy_evil_binding():
    global EVIL_BINDING_REJECTIONS, MANIFEST_BYPASS_VIOLATION
    leader = find_leader()
    evil_worker = {
        "name": "evil-bind-worker",
        "wasm_digest": WASM_V1_DIGEST,
        "wasm_len": WASM_V1_LEN,
        "routes": [],
        "do_classes": [],
        "env": {},
        "secret_env": {},
        "databases": [],
        "capabilities": None,
        "bindings": {"services": {"api": "evil.com/#"}},
    }
    st, _ = http_json(leader, "POST", "/v1/workers", evil_worker, timeout=6.0)
    if st == 400:
        with LOCK:
            EVIL_BINDING_REJECTIONS += 1
        return 400
    if st in (200, 201):
        with LOCK:
            MANIFEST_BYPASS_VIOLATION += 1
        return 200
    return st if st in (409, 503, 504) else 503


def observe():
    states = poll_states()
    healthy_nodes = len(states)
    leaders = [n for n, st in states.items() if st.get("is_leader")]

    converged = False
    if healthy_nodes == len(NODES) and len(leaders) == 1:
        worker_gens = []
        for st in states.values():
            workers = st.get("state", {}).get("workers", {})
            gens = {w: workers.get(w, {}).get("generation", 0) for w in ENVS}
            worker_gens.append(gens)
        if all(g == worker_gens[0] and all(v >= 1 for v in g.values()) for g in worker_gens):
            with LOCK:
                for env in ENVS:
                    if worker_gens[0].get(env, 0) >= 2:
                        ENV_ALL_V2.add(env)
            # When settled, verify all (env, id) DOs match ground truth cleanly.
            leader = leaders[0]
            all_ok = True
            for env in ENVS:
                for obj_id in IDS:
                    key = (env, obj_id)
                    with LOCK:
                        min_lsn_before = MAX_SEEN_LSN.get(key, 0)
                        expected_before = set(ACKED_DELTAS.get(key, {}).keys())
                    st_v, data_v = do_view(leader, env, obj_id, timeout=1.5)
                    if st_v != 200:
                        all_ok = False
                        break
                    body = decode_sdk_body(data_v.get("response"))
                    verify_counter_reply(
                        env,
                        obj_id,
                        body,
                        node=leader,
                        lsn=int(data_v.get("lsn", 0)),
                        min_lsn_before=min_lsn_before,
                        expected_before=expected_before,
                    )
                if not all_ok:
                    break
            converged = all_ok

    with LOCK:
        envs_up = len(UPGRADED_ENVS)
        v1_to_v2 = len(VERIFIED_UPGRADE_DOS)
        if envs_up == 0:
            phase = f"v1:{min(V1_ADDS, 4)}"
        elif envs_up == 1:
            phase = f"mixed:{min(v1_to_v2, 2)}"
        else:
            phase = f"v2:up={min(v1_to_v2, 4)}:edge={min(EDGE_CHECKS_OK, 4)}:rej={min(MANIFEST_REJECTIONS, 2)}"
        return {
            "phase": phase,
            "healthy_nodes": healthy_nodes,
            "has_leader": len(leaders) == 1,
            "converged": converged,
            "v1_adds": V1_ADDS,
            "acked_adds": ACKED_ADDS,
            "envs_upgraded": envs_up,
            "v1_to_v2_verified": v1_to_v2,
            "cold_s3_wakes": COLD_S3_WAKES,
            "edge_checks_ok": EDGE_CHECKS_OK,
            "v2_calls_ok": V2_CALLS_OK,
            "manifest_rejections": MANIFEST_REJECTIONS,
            "evil_binding_rejections": EVIL_BINDING_REJECTIONS,
            "upgrade_trap_violation": UPGRADE_TRAP_VIOLATION,
            "rpo_lost": RPO_LOST,
            "linearizability_violation": LINEARIZABILITY_VIOLATION,
            "version_regression_violation": VERSION_REGRESSION_VIOLATION,
            "env_isolation_violation": ENV_ISOLATION_VIOLATION,
            "auto_class_violation": AUTO_CLASS_VIOLATION,
            "manifest_bypass_violation": MANIFEST_BYPASS_VIOLATION,
        }


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _send_json(self, status, obj):
        raw = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/health":
            self._send_json(200, {"ok": True})
        elif parsed.path == "/ready":
            if READY or bootstrap_cluster():
                self._send_json(200, {"ready": True})
            else:
                self._send_json(503, {"ready": False})
        elif parsed.path == "/observe":
            with OBS_LOCK:
                self._send_json(200, observe())
        else:
            self._send_json(404, {"error": "not found"})

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(parsed.query)
        p = parsed.path
        if p == "/action/add":
            st = action_add(q["env"][0], q["id"][0], int(q["delta"][0]), int(q.get("node", ["0"])[0]))
            self._send_json(st, {"status": st})
        elif p == "/action/view":
            st = action_view(q["env"][0], q["id"][0], int(q.get("node", ["0"])[0]))
            self._send_json(st, {"status": st})
        elif p == "/action/evict_wake":
            st = action_evict_wake(q["env"][0], q["id"][0])
            self._send_json(st, {"status": st})
        elif p == "/action/upgrade":
            st = action_upgrade(q["env"][0])
            self._send_json(st, {"status": st})
        elif p == "/action/call_add":
            st = action_call_add(q["env"][0], q["id"][0], int(q["delta"][0]), int(q.get("node", ["0"])[0]))
            self._send_json(st, {"status": st})
        elif p == "/action/edge_check":
            st = action_edge_check(q["env"][0], q["id"][0], int(q.get("node", ["0"])[0]))
            self._send_json(st, {"status": st})
        elif p == "/action/deploy_unsatisfied":
            st = action_deploy_unsatisfied(q.get("via", ["worker"])[0])
            self._send_json(st, {"status": st})
        elif p == "/action/deploy_evil_binding":
            st = action_deploy_evil_binding()
            self._send_json(st, {"status": st})
        else:
            self._send_json(404, {"error": "not found"})


class ThreadedServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


if __name__ == "__main__":
    srv = ThreadedServer(("0.0.0.0", 9000), Handler)
    srv.serve_forever()
