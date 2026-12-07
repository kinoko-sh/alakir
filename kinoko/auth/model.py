"""3-node Identity & Zero-Trust Edge Auth Kinoko DST suite.

Verifies single-use invites across nodes, edge header/cookie/path isolation, refresh rotation,
disabled-user lockout, monotonic revocation_epoch convergence, and `_auth` system DB shielding
under node crashes, SIGSTOP pauses, network partitions, S3 outages, and latency.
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
def mint_and_accept_invite(node):
    return _req("POST", f"/action/mint_and_accept_invite?node={node}")


@flow(node=domain.of(0, 1, 2))
def verify_edge_and_spoof(node):
    return _req("POST", f"/action/verify_edge_and_spoof?node={node}")


@flow(when=lambda obs: obs["active_sessions"] >= 1, node=domain.of(0, 1, 2))
def refresh_session(node):
    return _req("POST", f"/action/refresh_session?node={node}")


@flow(when=lambda obs: obs["active_sessions"] >= 1, node=domain.of(0, 1, 2))
def disable_user(node):
    return _req("POST", f"/action/disable_user?node={node}")


@flow(when=lambda obs: obs["active_sessions"] >= 1, node=domain.of(0, 1, 2))
def revoke_all(node):
    return _req("POST", f"/action/revoke_all?node={node}")


@flow(node=domain.of(0, 1, 2))
def probe_db_shield(node):
    return _req("POST", f"/action/probe_db_shield?node={node}")


# ── Properties ────────────────────────────────────────────────────────────────

auth_safety = Property(
    "auth-edge-and-store-invariants",
    what="Edge Auth enforces single-use invites, header/cookie/path isolation, disabled-user lockout, monotonic revocation_epoch, and _auth DB shielding across faults.",
    why="Identity boundaries must never fail open or lose revocations under crashes, partitions, or S3 disruptions.",
)


@auth_safety.always
def auth_invariants_hold(obs):
    assert obs["invite_replay_violation"] == 0, "one-time invite accepted more than once across nodes"
    assert obs["header_spoof_violation"] == 0, "spoofed or missing x-alakir-auth-* header reached upstream"
    assert obs["cookie_leak_violation"] == 0, "__Host-alakir_* auth cookie leaked to upstream"
    assert obs["path_bypass_violation"] == 0, "non-canonical path bypassed ingress validation"
    assert obs["disabled_user_violation"] == 0, "disabled user refreshed a session"
    assert obs["revocation_violation"] == 0, "revoked access token accepted after revocation_epoch bump"
    assert obs["epoch_regression_violation"] == 0, "revocation_epoch regressed across leader failover"
    assert obs["system_db_exposure_violation"] == 0, "reserved _auth system DB exposed via pgwire/VIP/API"


@auth_safety.eventually
def auth_cluster_recovers(obs):
    assert obs["has_leader"] is True and obs["up_nodes"] >= 2


@auth_safety.sometimes
def auth_invites_and_edge_reached(obs):
    assert obs["invite_ok"] >= 2 and obs["edge_verify_ok"] >= 3


@auth_safety.sometimes
def auth_refresh_and_disable_reached(obs):
    assert obs["refresh_ok"] >= 1 and obs["disable_ok"] >= 1


@auth_safety.sometimes
def auth_revoke_and_shield_reached(obs):
    assert obs["revoke_ok"] >= 1 and obs["db_shield_ok"] >= 2


clean_replies = Property(
    "auth-clean-replies",
    what="All Edge Auth DST flows return clean HTTP statuses without unhandled 500s.",
    why="Unhandled 500s indicate uncaught panics or protocol errors under faults.",
)

for _fname in (
    "mint_and_accept_invite",
    "verify_edge_and_spoof",
    "refresh_session",
    "disable_user",
    "revoke_all",
    "probe_db_shield",
):
    @clean_replies.per_call(flow=_fname, id=f"reply-{_fname}")
    def _check_reply(call):
        if call.error:
            return
        assert call.answer["status"] in (200, 400, 401, 403, 404, 409, 410, 429, 503, 504), f"unexpected status: {call.answer}"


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
