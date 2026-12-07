"""Kinoko DST model for Alakir Rust SDK v1 (`Actor`) -> v2 (`ElmActor`) rolling upgrade,
server-side `alakir_manifest()` contract enforcement & auto-discovered `do_classes`,
logical `ResourceBindings` validation, and multi-env isolation (`env-a` vs `env-b`) under
container kills, SIGSTOP pauses, node/S3 partitions, and latency.
"""
import json
import time
import urllib.error
import urllib.request

from kinoko import Property, config, domain, fault, flow, resource, setup

config(
    container="client",
    ready_deadline_s=120,
    observe_ms=250,
    settle_s=14,
    max_fault_s=5,
    action_timeout_s=15,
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
            if _req("GET", "/ready", timeout=5.0)["status"] == 200:
                break
        except Exception:
            pass
        time.sleep(0.3)


@resource(steer=True)
def obs():
    r = _req("GET", "/observe", timeout=6.0)
    assert r["status"] == 200 and isinstance(r["json"], dict), f"bad /observe: {r}"
    return r["json"]


@obs.dimension
def phase(obs):
    return obs["phase"]


# ── Flows ─────────────────────────────────────────────────────────────────────

@flow(
    env=domain.of("env-a", "env-b"),
    id=domain.of("c1", "c2"),
    delta=domain.of(1, 5, 10),
    node=domain.of(0, 1, 2),
)
def add_counter(env, id, delta, node):
    return _req("POST", f"/action/add?env={env}&id={id}&delta={delta}&node={node}")


@flow(
    env=domain.of("env-a", "env-b"),
    id=domain.of("c1", "c2"),
    node=domain.of(0, 1, 2),
)
def view_counter(env, id, node):
    return _req("POST", f"/action/view?env={env}&id={id}&node={node}")


@flow(
    when=lambda obs: obs["acked_adds"] >= 2,
    env=domain.of("env-a", "env-b"),
    id=domain.of("c1", "c2"),
)
def evict_and_wake(env, id):
    return _req("POST", f"/action/evict_wake?env={env}&id={id}")


@flow(
    when=lambda obs: obs["v1_adds"] >= 2 and obs["envs_upgraded"] < 2,
    env=domain.of("env-a", "env-b"),
)
def upgrade_to_v2(env):
    return _req("POST", f"/action/upgrade?env={env}")


@flow(
    when=lambda obs: obs["envs_upgraded"] >= 1,
    env=domain.of("env-a", "env-b"),
    id=domain.of("c1", "c2"),
    delta=domain.of(2, 7),
    node=domain.of(0, 1, 2),
)
def call_add_v2(env, id, delta, node):
    return _req("POST", f"/action/call_add?env={env}&id={id}&delta={delta}&node={node}")


@flow(
    when=lambda obs: obs["envs_upgraded"] >= 1,
    env=domain.of("env-a", "env-b"),
    id=domain.of("c1", "c2"),
    node=domain.of(0, 1, 2),
)
def edge_check_v2(env, id, node):
    return _req("POST", f"/action/edge_check?env={env}&id={id}&node={node}")


@flow(via=domain.of("worker", "app"))
def deploy_unsatisfied_manifest(via):
    return _req("POST", f"/action/deploy_unsatisfied?via={via}")


@flow()
def deploy_evil_binding():
    return _req("POST", "/action/deploy_evil_binding")


# ── Properties ────────────────────────────────────────────────────────────────

sdk_upgrade_safety = Property(
    "sdk-upgrade-and-isolation",
    what="Live Actor -> ElmActor upgrades preserve all acknowledged DO state with zero Wasm traps, multi-env isolation holds strictly, and manifest/binding validation fails closed.",
    why="A broken ElmEnvelope decoder traps every live DO on upgrade; leaked bindings or weak manifest checks break multi-env isolation.",
)


@sdk_upgrade_safety.always
def upgrade_and_isolation_invariants_hold(obs):
    assert obs["upgrade_trap_violation"] == 0, "Wasm trap during/after Actor -> ElmActor upgrade"
    assert obs["rpo_lost"] == 0, "acknowledged counter delta lost across upgrade/failover/hibernation"
    assert obs["linearizability_violation"] == 0, "stale LSN or counter value mismatch"
    assert obs["version_regression_violation"] == 0, "upgraded v2 DO regressed to v1"
    assert obs["env_isolation_violation"] == 0, "cross-env state, ctx.worker(), or secret leakage between env-a and env-b"
    assert obs["auto_class_violation"] == 0, "v2 deploy with do_classes=[] did not auto-populate Counter from alakir_manifest()"
    assert obs["manifest_bypass_violation"] == 0, "unsatisfied manifest or invalid service binding bypassed fail-closed validation"


@sdk_upgrade_safety.eventually
def upgraded_envs_converge(obs):
    assert obs["converged"] is True, "cluster did not converge on consistent worker generations and DO counter states"


@sdk_upgrade_safety.sometimes
def both_envs_upgraded_with_v1_state_preserved(obs):
    assert obs["envs_upgraded"] >= 2 and obs["v1_to_v2_verified"] >= 2 and obs["cold_s3_wakes"] >= 2


@sdk_upgrade_safety.sometimes
def v2_edge_and_calls_verified_across_envs(obs):
    assert obs["edge_checks_ok"] >= 4 and obs["v2_calls_ok"] >= 2


@sdk_upgrade_safety.sometimes
def adversarial_manifest_and_bindings_rejected(obs):
    assert obs["manifest_rejections"] >= 2 and obs["evil_binding_rejections"] >= 1


clean_replies = Property(
    "sdk-clean-replies",
    what="All SDK upgrade flows return clean HTTP statuses without unhandled 500s.",
    why="Unhandled server errors during faults or upgrades indicate uncaught failure paths.",
)

for _fname in (
    "add_counter",
    "view_counter",
    "evict_and_wake",
    "upgrade_to_v2",
    "call_add_v2",
    "edge_check_v2",
    "deploy_unsatisfied_manifest",
    "deploy_evil_binding",
):
    @clean_replies.per_call(flow=_fname, id=f"reply-{_fname}")
    def _check_reply(call):
        if call.error:
            return
        assert call.answer["status"] in (200, 400, 409, 502, 503, 504), f"unexpected status: {call.answer}"


# ── Faults ────────────────────────────────────────────────────────────────────
fault.down("n1")
fault.down("n2")
fault.down("n3")
fault.pause("n1")
fault.pause("n2")
fault.pause("n3")
fault.cut("n1", "n2")
fault.cut("n2", "n3")
fault.cut("n1", "n3")
fault.cut("n1", "s3")
fault.cut("n2", "s3")
fault.slow("n1", ms=120)
fault.slow("s3", ms=80)
