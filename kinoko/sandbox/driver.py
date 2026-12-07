#!/usr/bin/env python3
"""Kinoko DST driver for Alakir Ephemeral Sandboxes, CAS ALSB layers & ALAKIR_SOCK DB branches.

Continuously verifies under node crashes, SIGSTOP pauses, partitions, S3 outages, and latency:
- Sandboxes execute deterministically, compute accurate diffs, and enforce hard timeouts.
- Captured ALSB\\x01 CAS layers replicate through S3 CAS and mount identically on any peer node.
- Deny-by-default capability & SSRF boundaries never allow unauthorized sandbox/egress/DB access.
- Preview sandboxes start, proxy HTTP, enforce cross-alloc isolation, and terminate cleanly.
- ALAKIR_SOCK Mini-Neon CoW branch CRUD + sandbox DB attach work across leaders and followers.
"""

import base64
from concurrent.futures import ThreadPoolExecutor
import http.server
import json
import os
import socketserver
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

NODES = [n.strip() for n in os.environ.get("ALAKIR_NODES", "n1:7400,n2:7400,n3:7400").split(",") if n.strip()]
API_TOKEN = os.environ.get("API_TOKEN", "kinoko-sandbox-api-0001")

POOL = ThreadPoolExecutor(max_workers=32)
LOCK = threading.Lock()
OBS_CACHE_LOCK = threading.Lock()
OBS_CACHE = {"ts": 0.0, "val": None}
OBS_TTL_S = 0.15

SEQ = 0
APP_DEPLOYED = False

# Ground-truth registries protected by LOCK:
# CAPTURED_LAYERS[digest] = expected marker string written inside `marker.txt`
CAPTURED_LAYERS = {}
# CREATED_BRANCHES = set of currently active branch names on `appdb`
CREATED_BRANCHES = set()

VIOLATIONS = {
    "exec_mismatch_violation": 0,
    "timeout_escape_violation": 0,
    "layer_integrity_violation": 0,
    "capability_escape_violation": 0,
    "preview_isolation_violation": 0,
    "db_branch_attach_violation": 0,
}

COUNTS = {
    "exec_ok": 0,
    "timeout_ok": 0,
    "layer_capture_ok": 0,
    "layer_mount_ok": 0,
    "cap_denial_ok": 0,
    "preview_ok": 0,
    "db_branch_ok": 0,
}


def next_seq() -> int:
    global SEQ
    with LOCK:
        SEQ += 1
        return SEQ


def http_json(url: str, method: str = "GET", body=None, auth: bool = True, timeout: float = 3.0):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {}
    if auth:
        headers["Authorization"] = f"Bearer {API_TOKEN}"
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


def fetch_node_state(node_addr: str, timeout: float = 0.7):
    st, body = http_json(f"http://{node_addr}/v1/state", timeout=timeout)
    if st == 200 and isinstance(body, dict):
        return body
    return None


def find_service_endpoints(service_name: str):
    """Return list of `(node_idx, host, port)` for healthy allocations of `service_name`."""
    states = list(POOL.map(lambda n: fetch_node_state(n, timeout=0.6), NODES))
    for st in states:
        if not st or not isinstance(st.get("state"), dict):
            continue
        cluster = st["state"]
        nodes_map = cluster.get("nodes") or {}
        allocs = cluster.get("allocs") or {}
        node_hosts = {}
        for nid_str, nd in nodes_map.items():
            labels = nd.get("labels") or {}
            api = labels.get("_api_addr") or ""
            host = api.split(":")[0] if ":" in api else ""
            if host:
                node_hosts[str(nd.get("id", nid_str))] = host
        endpoints = []
        for alloc in allocs.values():
            if alloc.get("service") != service_name:
                continue
            if alloc.get("observed") != "Healthy":
                continue
            nid = str(alloc.get("node_id"))
            host = node_hosts.get(nid)
            port = alloc.get("port")
            if host and port:
                endpoints.append((host, port))
        if endpoints:
            return endpoints
    return []


def pick_endpoint(service_name: str, node_idx: int):
    eps = find_service_endpoints(service_name)
    if not eps:
        return None
    target_host = NODES[node_idx % len(NODES)].split(":")[0]
    for host, port in eps:
        if host == target_host:
            return f"http://{host}:{port}"
    host, port = eps[node_idx % len(eps)]
    return f"http://{host}:{port}"


def deploy_app_if_needed() -> bool:
    global APP_DEPLOYED
    bundle = {
        "databases": [
            {
                "name": "appdb",
                "replicas": 3,
                "pg_port": 15432,
            }
        ],
        "streams": [],
        "services": [
            {
                "name": "runner",
                "store_path": "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-runner",
                "exec": ["bin/sock-proxy"],
                "replicas": 3,
                "routes": [],
                "healthcheck": None,
                "resources": {"memory_mb": 128, "cpu_millicores": 100},
                "env": {},
                "secrets": [],
                "secret_env": {},
                "databases": ["appdb"],
                "placement": {},
                "strategy": "Recreate",
                "internal_port": 8080,
                "pre_deploy": None,
                "bundle_digest": None,
                "internal_ci": False,
                "capabilities": {
                    "databases": ["appdb"],
                    "cas": ["read", "write"],
                    "sandbox": {
                        "max_concurrent": 4,
                        "max_memory_mb": 256,
                        "max_cpu_millicores": 1000,
                        "max_timeout_ms": 8000,
                        "max_disk_mb": 64,
                        "allow_capture_layer": True,
                        "egress": ["example.com"],
                        "databases": ["appdb"],
                    },
                },
            },
            {
                "name": "unpriv",
                "store_path": "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-unpriv",
                "exec": ["bin/sock-proxy"],
                "replicas": 3,
                "routes": [],
                "healthcheck": None,
                "resources": {"memory_mb": 64, "cpu_millicores": 100},
                "env": {},
                "secrets": [],
                "secret_env": {},
                "databases": [],
                "placement": {},
                "strategy": "Recreate",
                "internal_port": 8081,
                "pre_deploy": None,
                "bundle_digest": None,
                "internal_ci": False,
                "capabilities": {},
            },
        ],
        "workers": [],
        "jobs": [],
        "crons": [],
    }
    last_err = None
    for n in NODES:
        st, body = http_json(f"http://{n}/v1/apps/deploy", method="POST", body=bundle, timeout=4.0)
        if st == 200:
            APP_DEPLOYED = True
            print(f"[driver] deployed sandbox test bundle via {n}", file=sys.stderr, flush=True)
            return True
        last_err = (n, st, body)
    print(f"[driver] deploy pending: {last_err}", file=sys.stderr, flush=True)
    return False


def check_ready() -> bool:
    states = list(POOL.map(lambda n: fetch_node_state(n, timeout=0.8), NODES))
    ready_nodes = [s for s in states if s is not None]
    if len(ready_nodes) < 3:
        return False
    if not any(s.get("leader_ready") for s in ready_nodes):
        return False
    if not APP_DEPLOYED:
        if not deploy_app_if_needed():
            return False
    runners = find_service_endpoints("runner")
    unprivs = find_service_endpoints("unpriv")
    return len(runners) >= 2 and len(unprivs) >= 2


def compute_observe():
    now = time.monotonic()
    with OBS_CACHE_LOCK:
        if OBS_CACHE["val"] is not None and (now - OBS_CACHE["ts"]) < OBS_TTL_S:
            return OBS_CACHE["val"]

    states = list(POOL.map(lambda n: fetch_node_state(n, timeout=0.6), NODES))
    up_nodes = sum(1 for s in states if s is not None)
    has_leader = any(s and s.get("leader_ready") for s in states)

    with LOCK:
        viols = dict(VIOLATIONS)
        cnts = {k: min(v, 3) for k, v in COUNTS.items()}
        layers_n = min(len(CAPTURED_LAYERS), 3)
        branches_n = min(len(CREATED_BRANCHES), 3)

    phase = "healthy" if (has_leader and up_nodes >= 2) else "degraded"
    obs = {
        "phase": phase,
        "has_leader": has_leader,
        "up_nodes": up_nodes,
        "captured_layers": layers_n,
        "active_branches": branches_n,
        **viols,
        **cnts,
    }
    with OBS_CACHE_LOCK:
        OBS_CACHE["ts"] = time.monotonic()
        OBS_CACHE["val"] = obs
    return obs


# ── Actions ───────────────────────────────────────────────────────────────────

def act_sandbox_exec(node_idx: int):
    ep = pick_endpoint("runner", node_idx)
    if not ep:
        return 503, {"error": "no healthy runner"}
    seq = next_seq()
    marker = f"exec-{seq}"
    req = {
        "cmd": [
            "/bin/sh",
            "-c",
            "cat in.txt && printf '%s-out' \"$(cat in.txt)\" > out.txt && rm in.txt",
        ],
        "files": {"in.txt": marker},
        "timeout_ms": 4000,
    }
    st, body = http_json(f"{ep}/v1/sandbox/exec", method="POST", body=req, auth=False, timeout=8.0)
    if st == 200 and isinstance(body, dict):
        stdout = base64.b64decode(body.get("stdout_b64", "")).decode("utf-8", errors="replace")
        diff_b64 = (body.get("diff_files_b64") or {}).get("out.txt", "")
        diff_val = base64.b64decode(diff_b64).decode("utf-8", errors="replace") if diff_b64 else ""
        deleted = body.get("deleted_paths") or []
        if (
            body.get("exit_code") != 0
            or body.get("timed_out") is not False
            or stdout != marker
            or diff_val != f"{marker}-out"
            or "in.txt" not in deleted
        ):
            with LOCK:
                VIOLATIONS["exec_mismatch_violation"] += 1
        else:
            with LOCK:
                COUNTS["exec_ok"] += 1
        return 200, {"ok": True}
    return (st if st in (403, 429, 503, 504) else 503), {"status": st, "body": body}


def act_sandbox_timeout(node_idx: int):
    ep = pick_endpoint("runner", node_idx)
    if not ep:
        return 503, {"error": "no healthy runner"}
    req = {
        "cmd": ["/bin/sh", "-c", "sleep 10"],
        "timeout_ms": 250,
    }
    st, body = http_json(f"{ep}/v1/sandbox/exec", method="POST", body=req, auth=False, timeout=6.0)
    if st == 200 and isinstance(body, dict):
        if body.get("timed_out") is not True:
            with LOCK:
                VIOLATIONS["timeout_escape_violation"] += 1
        else:
            with LOCK:
                COUNTS["timeout_ok"] += 1
        return 200, {"ok": True}
    return (st if st in (429, 503, 504) else 503), {"status": st, "body": body}


def act_layer_capture(node_idx: int):
    ep = pick_endpoint("runner", node_idx)
    if not ep:
        return 503, {"error": "no healthy runner"}
    seq = next_seq()
    marker = f"layer-{seq}"
    req = {
        "cmd": ["/bin/sh", "-c", f"mkdir -p pkg && printf '{marker}' > pkg/marker.txt"],
        "capture_layer": True,
        "timeout_ms": 4000,
    }
    st, body = http_json(f"{ep}/v1/sandbox/exec", method="POST", body=req, auth=False, timeout=8.0)
    if st == 200 and isinstance(body, dict):
        digest = body.get("layer_digest")
        if body.get("exit_code") != 0 or not isinstance(digest, str) or not digest.startswith("sha256:"):
            with LOCK:
                VIOLATIONS["layer_integrity_violation"] += 1
        else:
            with LOCK:
                CAPTURED_LAYERS[digest] = marker
                COUNTS["layer_capture_ok"] += 1
        return 200, {"digest": digest}
    return (st if st in (429, 503, 504) else 503), {"status": st, "body": body}


def act_layer_mount(node_idx: int):
    with LOCK:
        if not CAPTURED_LAYERS:
            return 200, {"skipped": "no layers yet"}
        items = list(CAPTURED_LAYERS.items())
    digest, expected = items[node_idx % len(items)]
    ep = pick_endpoint("runner", node_idx)
    if not ep:
        return 503, {"error": "no healthy runner"}
    req = {
        "cmd": ["/bin/sh", "-c", "cat pkg/marker.txt"],
        "layers": [digest],
        "timeout_ms": 4000,
    }
    st, body = http_json(f"{ep}/v1/sandbox/exec", method="POST", body=req, auth=False, timeout=8.0)
    if st == 200 and isinstance(body, dict):
        got = base64.b64decode(body.get("stdout_b64", "")).decode("utf-8", errors="replace")
        if body.get("exit_code") != 0 or got != expected:
            with LOCK:
                VIOLATIONS["layer_integrity_violation"] += 1
        else:
            with LOCK:
                COUNTS["layer_mount_ok"] += 1
        return 200, {"ok": True}
    # 404/503 transient during S3 outage is safe (fail-closed)
    return (st if st in (404, 429, 503, 504) else 503), {"status": st, "body": body}


def act_cap_denial(node_idx: int):
    ep_unpriv = pick_endpoint("unpriv", node_idx)
    ep_runner = pick_endpoint("runner", node_idx)
    if not ep_unpriv or not ep_runner:
        return 503, {"error": "endpoints unavailable"}

    checks = [
        (ep_unpriv, {"cmd": ["/bin/sh", "-c", "echo nope"]}),
        (ep_runner, {"cmd": ["/bin/sh", "-c", "true"], "egress": ["169.254.169.254"]}),
        (ep_runner, {"cmd": ["/bin/sh", "-c", "true"], "egress": ["evil.example"]}),
        (ep_runner, {"cmd": ["/bin/sh", "-c", "true"], "timeout_ms": 99999}),
        (ep_runner, {"cmd": ["/bin/sh", "-c", "true"], "db": {"db": "otherdb", "branch": "main"}}),
    ]
    denied_all = 0
    for ep, req in checks:
        st, _ = http_json(f"{ep}/v1/sandbox/exec", method="POST", body=req, auth=False, timeout=4.0)
        if st == 403:
            denied_all += 1
        elif st == 200:
            with LOCK:
                VIOLATIONS["capability_escape_violation"] += 1
            return 200, {"violation": True}
        else:
            return 503, {"transient": st}
    if denied_all == len(checks):
        with LOCK:
            COUNTS["cap_denial_ok"] += 1
    return 200, {"denied": denied_all}


def act_preview_lifecycle(node_idx: int):
    ep = pick_endpoint("runner", node_idx)
    ep_unpriv = pick_endpoint("unpriv", node_idx)
    if not ep or not ep_unpriv:
        return 503, {"error": "endpoints unavailable"}
    seq = next_seq()
    port = 18100 + (seq % 400)
    py_srv = (
        "import http.server, os\n"
        "class H(http.server.BaseHTTPRequestHandler):\n"
        "  def log_message(self,*a): pass\n"
        "  def do_GET(self):\n"
        f"    b=(f'sb-{seq}:'+self.path).encode()\n"
        "    self.send_response(200)\n"
        "    self.send_header('Content-Type','text/plain')\n"
        "    self.send_header('Content-Length',str(len(b)))\n"
        "    self.send_header('Connection','close')\n"
        "    self.end_headers()\n"
        "    self.wfile.write(b)\n"
        "http.server.HTTPServer(('127.0.0.1', int(os.environ['PORT'])), H).serve_forever()\n"
    )
    req = {
        "cmd": ["python3", "-c", py_srv],
        "port": port,
        "idle_timeout_ms": 8000,
    }
    st, body = http_json(f"{ep}/v1/sandbox/start", method="POST", body=req, auth=False, timeout=10.0)
    if st != 200 or not isinstance(body, dict) or not body.get("id"):
        return (st if st in (429, 503, 504) else 503), {"status": st, "body": body}
    sid = body["id"]
    try:
        pst, pbody = http_json(f"{ep}/v1/sandbox/{sid}/http/ping", method="GET", auth=False, timeout=5.0)
        if pst == 200 and pbody != f"sb-{seq}:/ping":
            with LOCK:
                VIOLATIONS["preview_isolation_violation"] += 1
        # Cross-alloc isolation check: unpriv on same node MUST get 404.
        xst, _ = http_json(f"{ep_unpriv}/v1/sandbox/{sid}/http/ping", method="GET", auth=False, timeout=4.0)
        if xst == 200:
            with LOCK:
                VIOLATIONS["preview_isolation_violation"] += 1
        elif pst == 200 and xst == 404:
            with LOCK:
                COUNTS["preview_ok"] += 1
    finally:
        http_json(f"{ep}/v1/sandbox/{sid}", method="DELETE", auth=False, timeout=4.0)
    return 200, {"id": sid}


def act_db_branch_and_attach(node_idx: int):
    ep = pick_endpoint("runner", node_idx)
    if not ep:
        return 503, {"error": "no healthy runner"}
    seq = next_seq()
    br = f"br-{seq}"
    st, body = http_json(
        f"{ep}/v1/db/appdb/branches",
        method="POST",
        body={"name": br, "parent": "main"},
        auth=False,
        timeout=6.0,
    )
    if st != 200:
        return (st if st in (409, 503, 504) else 503), {"status": st, "body": body}

    with LOCK:
        CREATED_BRANCHES.add(br)

    # Verify branch appears in listing & sandbox db attach injects matching DATABASE_URL.
    lst_st, lst_body = http_json(f"{ep}/v1/db/appdb/branches", method="GET", auth=False, timeout=5.0)
    if lst_st == 200 and isinstance(lst_body, list):
        names = [b.get("meta", {}).get("name") for b in lst_body if isinstance(b, dict)]
        if br not in names:
            with LOCK:
                VIOLATIONS["db_branch_attach_violation"] += 1

    est, ebody = http_json(
        f"{ep}/v1/sandbox/exec",
        method="POST",
        body={
            "cmd": ["/bin/sh", "-c", "printf '%s' \"$DATABASE_URL\""],
            "db": {"db": "appdb", "branch": br},
            "timeout_ms": 4000,
        },
        auth=False,
        timeout=8.0,
    )
    if est == 200 and isinstance(ebody, dict):
        url = base64.b64decode(ebody.get("stdout_b64", "")).decode("utf-8", errors="replace")
        if f"/appdb/{br}?sslmode=disable" not in url:
            with LOCK:
                VIOLATIONS["db_branch_attach_violation"] += 1
        else:
            with LOCK:
                COUNTS["db_branch_ok"] += 1

    dst, _ = http_json(f"{ep}/v1/db/appdb/branches/{br}", method="DELETE", auth=False, timeout=5.0)
    if dst == 200:
        with LOCK:
            CREATED_BRANCHES.discard(br)
    return 200, {"branch": br}


class DriverHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def _reply(self, code: int, obj):
        raw = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        if self.path == "/health":
            self._reply(200, {"ok": True})
        elif self.path == "/ready":
            if check_ready():
                self._reply(200, {"ready": True})
            else:
                self._reply(503, {"ready": False})
        elif self.path == "/observe":
            self._reply(200, compute_observe())
        else:
            self._reply(404, {"error": "not found"})

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(parsed.query)
        node = int(qs.get("node", ["0"])[0])
        if parsed.path == "/action/sandbox_exec":
            code, obj = act_sandbox_exec(node)
            self._reply(code, obj)
        elif parsed.path == "/action/sandbox_timeout":
            code, obj = act_sandbox_timeout(node)
            self._reply(code, obj)
        elif parsed.path == "/action/layer_capture":
            code, obj = act_layer_capture(node)
            self._reply(code, obj)
        elif parsed.path == "/action/layer_mount":
            code, obj = act_layer_mount(node)
            self._reply(code, obj)
        elif parsed.path == "/action/cap_denial":
            code, obj = act_cap_denial(node)
            self._reply(code, obj)
        elif parsed.path == "/action/preview_lifecycle":
            code, obj = act_preview_lifecycle(node)
            self._reply(code, obj)
        elif parsed.path == "/action/db_branch_and_attach":
            code, obj = act_db_branch_and_attach(node)
            self._reply(code, obj)
        else:
            self._reply(404, {"error": "unknown action"})


class ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


if __name__ == "__main__":
    srv = ThreadedHTTPServer(("0.0.0.0", 9000), DriverHandler)
    srv.serve_forever()
