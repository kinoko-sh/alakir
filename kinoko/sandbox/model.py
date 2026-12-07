"""3-node Ephemeral Sandbox, ALSB CAS Layers & ALAKIR_SOCK DB Branch Kinoko DST suite.

Verifies exec determinism, timeout enforcement, cross-node CAS layer integrity, fail-closed
capability/SSRF guards, preview HTTP isolation, and Mini-Neon CoW branch CRUD + attach under
node crashes, SIGSTOP pauses, network partitions, S3 outages, and slow links.
"""
import json
import time
import urllib.error
import urllib.request

from kinoko import Property, config, domain, fault, flow, resource, setup

config(
    container="client",
    ready_deadline_s=120,
    observe_ms=50,
    settle_s=10,
    max_fault_s=6,
    action_timeout_s=12,
)

DRIVER = "http://127.0.0.1:9000"


def _req(method: str, path: str, timeout: float = 10.0) -> dict:
    req = urllib.request.Request(f"{DRIVER}{path}", method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read()
            return {"status": r.status, "json": json.loads(raw) if raw else None}
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            body = json.loads(raw) if raw else None
        except Exception:
            body = raw.decode("utf-8", errors="replace")
        return {"status": e.code, "json": body}


@setup
def init():
    while True:
        try:
            if _req("GET", "/health", timeout=2.0)["status"] == 200:
                break
        except Exception:
            pass
        time.sleep(0.2)
    while True:
        try:
            if _req("GET", "/ready", timeout=3.0)["status"] == 200:
                break
        except Exception:
            pass
        time.sleep(0.3)


@resource(steer=True)
def obs():
    r = _req("GET", "/observe", timeout=5.0)
    assert r["status"] == 200 and isinstance(r["json"], dict), f"bad /observe: {r}"
    return r["json"]


@obs.dimension
def phase(obs):
    return obs["phase"]


# ── Flows ─────────────────────────────────────────────────────────────────────

@flow(node=domain.of(0, 1, 2))
def sandbox_exec(node):
    return _req("POST", f"/action/sandbox_exec?node={node}")


@flow(node=domain.of(0, 1, 2))
def sandbox_timeout(node):
    return _req("POST", f"/action/sandbox_timeout?node={node}")


@flow(node=domain.of(0, 1, 2))
def layer_capture(node):
    return _req("POST", f"/action/layer_capture?node={node}")


@flow(when=lambda obs: obs["captured_layers"] >= 1, node=domain.of(0, 1, 2))
def layer_mount(node):
    return _req("POST", f"/action/layer_mount?node={node}")


@flow(node=domain.of(0, 1, 2))
def cap_denial(node):
    return _req("POST", f"/action/cap_denial?node={node}")


@flow(node=domain.of(0, 1, 2))
def preview_lifecycle(node):
    return _req("POST", f"/action/preview_lifecycle?node={node}")


@flow(node=domain.of(0, 1, 2))
def db_branch_and_attach(node):
    return _req("POST", f"/action/db_branch_and_attach?node={node}")


# ── Properties ────────────────────────────────────────────────────────────────

sandbox_safety = Property(
    "sandbox-exec-layers-and-isolation",
    what="Ephemeral sandboxes execute cleanly, enforce timeouts, preserve cross-node ALSB CAS layer integrity, and never bypass capability or SSRF guards.",
    why="Untrusted code execution must remain strictly isolated and deterministic across cluster nodes and faults.",
)


@sandbox_safety.always
def sandbox_invariants_hold(obs):
    assert obs["exec_mismatch_violation"] == 0, "sandbox exec output/diff mismatch"
    assert obs["timeout_escape_violation"] == 0, "sandbox child escaped configured timeout"
    assert obs["layer_integrity_violation"] == 0, "captured ALSB CAS layer corrupted or mismatched across nodes"
    assert obs["capability_escape_violation"] == 0, "unauthorized sandbox, egress, timeout, or DB attach succeeded"
    assert obs["preview_isolation_violation"] == 0, "preview sandbox returned wrong payload or leaked across allocations"
    assert obs["db_branch_attach_violation"] == 0, "Mini-Neon branch CRUD or sandbox DATABASE_URL attach violated consistency"


@sandbox_safety.eventually
def sandbox_cluster_recovers(obs):
    assert obs["has_leader"] is True and obs["up_nodes"] >= 2


@sandbox_safety.sometimes
def sandbox_exec_and_timeout_reached(obs):
    assert obs["exec_ok"] >= 3 and obs["timeout_ok"] >= 1


@sandbox_safety.sometimes
def sandbox_layers_reached(obs):
    assert obs["layer_capture_ok"] >= 2 and obs["layer_mount_ok"] >= 2


@sandbox_safety.sometimes
def sandbox_caps_and_preview_reached(obs):
    assert obs["cap_denial_ok"] >= 2 and obs["preview_ok"] >= 1


@sandbox_safety.sometimes
def sandbox_db_branches_reached(obs):
    assert obs["db_branch_ok"] >= 2


clean_replies = Property(
    "sandbox-clean-replies",
    what="All sandbox DST flows return clean HTTP statuses without unhandled 500s.",
    why="Unhandled 500s indicate uncaught panics or protocol errors under faults.",
)

for _fname in (
    "sandbox_exec",
    "sandbox_timeout",
    "layer_capture",
    "layer_mount",
    "cap_denial",
    "preview_lifecycle",
    "db_branch_and_attach",
):
    @clean_replies.per_call(flow=_fname, id=f"reply-{_fname}")
    def _check_reply(call):
        if call.error:
            return
        assert call.answer["status"] in (200, 403, 404, 409, 429, 503, 504), f"unexpected status: {call.answer}"


# ── Faults ────────────────────────────────────────────────────────────────────
fault.down("n1")
fault.down("n2")
fault.down("n3")
fault.down("s3")
fault.pause("n1")
fault.pause("n2")
fault.pause("n3")
fault.cut("n1", "n2")
fault.cut("n2", "n3")
fault.cut("n1", "n3")
fault.cut("n1", "s3")
fault.cut("n2", "s3")
fault.slow("n1", ms=150)
fault.slow("s3", ms=120)
