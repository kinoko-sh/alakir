"""3-node Alakir Streams (`Durable` WarpStream + `Local` `_telemetry`) Kinoko DST suite.

Jepsen-style consistency & fault-tolerance detectors under crashes, SIGSTOP zombie pauses,
network partitions, S3 outages, and slow links.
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


def _req(method: str, path: str, timeout: float = 9.0) -> dict:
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

@flow(p=domain.of(0, 1), node=domain.of(0, 1, 2))
def durable_append(p, node):
    return _req("POST", f"/action/durable_append?p={p}&node={node}")


@flow(p=domain.of(0, 1))
def durable_race(p):
    return _req("POST", f"/action/durable_race?p={p}")


@flow(p=domain.of(0, 1), node=domain.of(0, 1, 2))
def durable_read(p, node):
    return _req("POST", f"/action/durable_read?p={p}&node={node}")


@flow(
    when=lambda obs: obs["durable_appends_ok"] >= 1,
    group=domain.of("g1", "g2"),
    p=domain.of(0, 1),
    node=domain.of(0, 1, 2),
)
def group_step(group, p, node):
    return _req("POST", f"/action/group_step?group={group}&p={p}&node={node}")


@flow(node=domain.of(0, 1, 2), trace=domain.of("t1", "t2", "t3"))
def local_emit(node, trace):
    return _req("POST", f"/action/local_emit?node={node}&trace={trace}")


@flow(when=lambda obs: obs["local_emits_ok"] >= 1, node=domain.of(0, 1, 2))
def local_flush(node):
    return _req("POST", f"/action/local_flush?node={node}")


@flow(
    when=lambda obs: obs["local_flushes_ok"] >= 1,
    trace=domain.of("t1", "t2", "t3"),
    node=domain.of(0, 1, 2),
)
def local_verify_trace(trace, node):
    return _req("POST", f"/action/local_verify_trace?trace={trace}&node={node}")


@flow(node=domain.of(0, 1, 2))
def local_flood(node):
    return _req("POST", f"/action/local_flood?node={node}")


# ── Properties (Jepsen-style consistency + outage isolation) ──────────────────

durable_linearizability = Property(
    "streams-durable-serializability",
    what="Durable partitions preserve RPO=0, contiguous offsets, zero split-brain conflicts, and strict single-partition real-time serializability.",
    why="Chubby Lease + S3 If-Match must prevent zombie writers and stale reads under crashes, SIGSTOP pauses, and partitions.",
)


@durable_linearizability.always
def durable_safety_holds(obs):
    assert obs["lost_ack_violation"] == 0, "acknowledged Durable write was lost"
    assert obs["offset_conflict_violation"] == 0, "split-brain: two distinct values occupied the same (partition, offset)"
    assert obs["gap_or_dirty_read_violation"] == 0, "Durable log read had offset gap or phantom/corrupt value"
    assert obs["serializability_violation"] == 0, "Durable partition violated real-time strict serializability or read-your-writes"
    assert obs["read_divergence_violation"] == 0, "cross-node reads diverged on same offset"


@durable_linearizability.eventually
def durable_cluster_recovers(obs):
    assert obs["has_leader"] is True and obs["stream_replicated"] is True


@durable_linearizability.sometimes
def durable_writes_and_reads_reached(obs):
    assert obs["durable_appends_ok"] >= 6 and obs["durable_reads_ok"] >= 3


@durable_linearizability.sometimes
def durable_races_reached(obs):
    assert obs["durable_races_ok"] >= 2


consumer_groups = Property(
    "streams-consumer-group-monotonicity",
    what="Consumer group committed offsets never regress across owner failover and crashes.",
    why="Regressing cursors cause unbounded duplicate reprocessing after failover.",
)


@consumer_groups.always
def group_offsets_never_regress(obs):
    assert obs["group_regression_violation"] == 0, "consumer group committed offset regressed"


@consumer_groups.sometimes
def group_commits_reached(obs):
    assert obs["group_commits_ok"] >= 2


local_telemetry = Property(
    "streams-local-outage-isolation-and-bloom",
    what="Local streams never block under floods/outages, keep monotonic per-node offsets, and have zero bloom false negatives on flushed traces.",
    why="Observability (_telemetry) must stay live when S3/Raft fail and reliably stitch traces once flushed.",
)


@local_telemetry.always
def local_invariants_hold(obs):
    assert obs["local_offset_violation"] == 0, "local stream offset regressed without restart"
    assert obs["local_bloom_miss_violation"] == 0, "flushed trace record missed by ALST bloom index"


@local_telemetry.sometimes
def local_flush_and_bloom_reached(obs):
    assert obs["local_flushes_ok"] >= 1 and obs["local_bloom_checks_ok"] >= 1


@local_telemetry.sometimes
def local_backpressure_reached(obs):
    assert obs["local_flood_drops_seen"] >= 1


clean_replies = Property(
    "streams-clean-replies",
    what="All stream flows return clean HTTP statuses without unhandled 500s.",
    why="Unhandled 500s indicate uncaught panics or protocol errors under faults.",
)

for _fname in (
    "durable_append",
    "durable_race",
    "durable_read",
    "group_step",
    "local_emit",
    "local_flush",
    "local_verify_trace",
    "local_flood",
):
    @clean_replies.per_call(flow=_fname, id=f"reply-{_fname}")
    def _check_reply(call):
        if call.error:
            return
        assert call.answer["status"] in (200, 409, 503, 504), f"unexpected status: {call.answer}"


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
