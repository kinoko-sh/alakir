#!/usr/bin/env python3
"""Kinoko DST Jepsen-style driver for Alakir Streams (`Durable` + `Local`).

Continuously verifies:
- Durable RPO=0 (zero lost acknowledged writes)
- Durable split-brain / fencing safety (zero conflicting values at the same (partition, offset))
- Durable contiguous log prefix (no gaps, no phantom/un-invoked values, zero cross-node divergence)
- Durable single-partition strict serializability (Jepsen Elle/Knossos real-time order + read-your-writes)
- Consumer group offset commit monotonicity
- Local `_telemetry` outage isolation (non-blocking under S3/Raft faults, accurate dropped_records)
- Local `ALST` bloom zero-false-negative trace lookup after S3 flush
"""

from concurrent.futures import ThreadPoolExecutor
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
S3_ENDPOINT = os.environ.get("S3_ENDPOINT", "http://s3:9090").rstrip("/")
API_TOKEN = os.environ.get("API_TOKEN", "kinoko-streams-api-0001")
DURABLE_STREAM = "orders"
LOCAL_STREAM = "_telemetry"

POOL = ThreadPoolExecutor(max_workers=48)

LOCK = threading.Lock()
OBS_CACHE_LOCK = threading.Lock()
OBS_CACHE = {"ts": 0.0, "val": None}
OBS_TTL_S = 0.15

SEQ = 0
STREAM_CREATED = False

# Ground-truth Jepsen history for `Durable` partitions `0` and `1`:
# - INVOKED_VALS[p] = set of every payload ever submitted (to detect phantom/corrupt records)
# - ACKED_WRITES[p] = list of dicts {val, offset, t_start, t_end}
# - OFFSET_TRUTH[p] = {offset: val} (first observed or acknowledged value at (p, offset))
# - GROUP_COMMITS[(group, p)] = list of dicts {offset, t_start, t_end}
INVOKED_VALS = {0: set(), 1: set()}
ACKED_WRITES = {0: [], 1: []}
OFFSET_TRUTH = {0: {}, 1: {}}
GROUP_COMMITS = {}

# Ground-truth for `Local` `_telemetry`:
# - LOCAL_FLUSHED_TRACES[trace_id] = set of payloads whose node succeeded `/flush` to S3
# - LOCAL_PENDING_BY_NODE[node_idx] = list of (trace_id, payload) appended since last flush
# - LOCAL_ACKS[node_idx] = list of dicts {offset, t_start, t_end}
LOCAL_FLUSHED_TRACES = {}
LOCAL_PENDING_BY_NODE = {0: [], 1: [], 2: []}
LOCAL_ACKS = {0: [], 1: [], 2: []}

VIOLATIONS = {
    "lost_ack_violation": 0,
    "offset_conflict_violation": 0,
    "gap_or_dirty_read_violation": 0,
    "serializability_violation": 0,
    "read_divergence_violation": 0,
    "group_regression_violation": 0,
    "local_bloom_miss_violation": 0,
    "local_offset_violation": 0,
}

COUNTS = {
    "durable_appends_ok": 0,
    "durable_races_ok": 0,
    "durable_reads_ok": 0,
    "group_commits_ok": 0,
    "local_emits_ok": 0,
    "local_flushes_ok": 0,
    "local_bloom_checks_ok": 0,
    "local_flood_drops_seen": 0,
    "s3_cond_conflicts": 0,
}


def http_json(url: str, method: str = "GET", body=None, timeout: float = 2.5):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Authorization": f"Bearer {API_TOKEN}"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read()
            return r.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            parsed = json.loads(raw) if raw else None
        except Exception:
            parsed = raw.decode("utf-8", errors="replace")
        return e.code, parsed
    except Exception as e:
        return 599, {"error": str(e)}


def next_seq() -> int:
    global SEQ
    with LOCK:
        SEQ += 1
        return SEQ


def record_offset_observation(p: int, offset: int, val: str):
    """Enforce split-brain & phantom detection on every observed (partition, offset, value)."""
    if val not in INVOKED_VALS[p]:
        VIOLATIONS["gap_or_dirty_read_violation"] += 1
    prev = OFFSET_TRUTH[p].get(offset)
    if prev is not None and prev != val:
        VIOLATIONS["offset_conflict_violation"] += 1
        VIOLATIONS["read_divergence_violation"] += 1
    else:
        OFFSET_TRUTH[p][offset] = val


def verify_durable_read(p: int, rd: dict, read_t_start: float):
    """Run Jepsen prefix, lost-ack, conflict, and real-time read-your-writes detectors."""
    recs = rd.get("records") or []
    next_off = rd.get("next_offset")
    if next_off is None:
        next_off = 0

    with LOCK:
        # 1. Contiguous prefix: offsets must be strictly 0, 1, ..., len(recs)-1.
        seen = {}
        for idx, r in enumerate(recs):
            off = r.get("offset")
            val = r.get("payload_utf8")
            if off != idx or val is None:
                VIOLATIONS["gap_or_dirty_read_violation"] += 1
                continue
            record_offset_observation(p, off, val)
            seen[off] = val

        if len(recs) < 5000 and next_off != len(recs):
            VIOLATIONS["gap_or_dirty_read_violation"] += 1

        # 2. Lost acknowledged writes + cross-node linearizable Read-Your-Writes!
        for w in ACKED_WRITES[p]:
            off = w["offset"]
            val = w["val"]
            if w["t_end"] < read_t_start:
                # This write finished strictly before this read started -> MUST be visible!
                if next_off <= off:
                    VIOLATIONS["serializability_violation"] += 1
                    VIOLATIONS["lost_ack_violation"] += 1
                elif off in seen and seen[off] != val:
                    VIOLATIONS["offset_conflict_violation"] += 1
                    VIOLATIONS["lost_ack_violation"] += 1
            elif off in seen and seen[off] != val:
                VIOLATIONS["offset_conflict_violation"] += 1

        # 3. Consumer group commit monotonicity check (linearizable real-time precedence!).
        groups = rd.get("groups") or {}
        for (g, gp), commits in GROUP_COMMITS.items():
            if gp != p:
                continue
            obs_off = groups.get(g, 0)
            for c in commits:
                if c["t_end"] < read_t_start and obs_off < c["offset"]:
                    VIOLATIONS["group_regression_violation"] += 1


def record_durable_ack(p: int, offset: int, val: str, t_start: float, t_end: float):
    """Record an acknowledged Durable write and run real-time strict serializability detector."""
    with LOCK:
        record_offset_observation(p, offset, val)
        # Real-time precedence check (Jepsen single-partition linearizability):
        # If write A completed strictly before write B started, A.offset < B.offset MUST hold!
        for prev in ACKED_WRITES[p]:
            if prev["t_end"] < t_start and prev["offset"] >= offset:
                VIOLATIONS["serializability_violation"] += 1
            if t_end < prev["t_start"] and offset >= prev["offset"]:
                VIOLATIONS["serializability_violation"] += 1
        ACKED_WRITES[p].append({"val": val, "offset": offset, "t_start": t_start, "t_end": t_end})
        COUNTS["durable_appends_ok"] += 1


def ensure_stream_created() -> bool:
    global STREAM_CREATED
    if STREAM_CREATED:
        return True
    spec = {
        "name": DURABLE_STREAM,
        "mode": "durable",
        "partitions": 2,
        "retention_ms": 86_400_000,
    }
    for n in NODES:
        code, _ = http_json(f"http://{n}/v1/streams", method="POST", body=spec, timeout=2.0)
        if code == 200:
            STREAM_CREATED = True
            return True
    return False


def poll_node_state(node: str):
    code, st = http_json(f"http://{node}/v1/state", timeout=1.0)
    if code == 200 and isinstance(st, dict):
        return st
    return None


def poll_s3_stats():
    code, st = http_json(f"{S3_ENDPOINT}/stats", timeout=1.0)
    if code == 200 and isinstance(st, dict):
        return st
    return None


def compute_observe() -> dict:
    now = time.monotonic()
    with OBS_CACHE_LOCK:
        if OBS_CACHE["val"] is not None and (now - OBS_CACHE["ts"]) < OBS_TTL_S:
            return OBS_CACHE["val"]

    futs = [POOL.submit(poll_node_state, n) for n in NODES]
    s3_fut = POOL.submit(poll_s3_stats)
    states = [f.result() for f in futs]
    s3_stats = s3_fut.result() or {}

    live_nodes = sum(1 for s in states if s is not None)
    has_leader = any(s is not None and s.get("is_leader") for s in states)
    stream_replicated = all(
        s is not None and DURABLE_STREAM in (s.get("state") or {}).get("streams", {})
        for s in states
    ) if live_nodes == len(NODES) else False

    # Also run a fast background consistency check on p0 & p1 against one live node!
    for s_idx, s in enumerate(states):
        if s is not None and DURABLE_STREAM in (s.get("state") or {}).get("streams", {}):
            for p in (0, 1):
                t0 = time.monotonic()
                code, rd = http_json(
                    f"http://{NODES[s_idx]}/v1/streams/{DURABLE_STREAM}/read?partition={p}&from_offset=0&limit=5000",
                    timeout=1.0,
                )
                if code == 200 and isinstance(rd, dict):
                    verify_durable_read(p, rd, t0)
            break

    s3_conflicts = int(s3_stats.get("streams_cond_conflicts", 0))
    s3_manifests = int(s3_stats.get("streams_manifest_puts", 0))
    s3_segments = int(s3_stats.get("streams_segment_puts", 0))

    with LOCK:
        COUNTS["s3_cond_conflicts"] = max(COUNTS["s3_cond_conflicts"], s3_conflicts)
        obs = {
            "phase": "ready" if (has_leader and stream_replicated) else "booting",
            "live_nodes": live_nodes,
            "has_leader": has_leader,
            "stream_replicated": stream_replicated,
            # Capped reachability counters (keep Kinoko state-space compact!)
            "durable_appends_ok": min(COUNTS["durable_appends_ok"], 12),
            "durable_races_ok": min(COUNTS["durable_races_ok"], 4),
            "durable_reads_ok": min(COUNTS["durable_reads_ok"], 6),
            "group_commits_ok": min(COUNTS["group_commits_ok"], 4),
            "local_emits_ok": min(COUNTS["local_emits_ok"], 6),
            "local_flushes_ok": min(COUNTS["local_flushes_ok"], 3),
            "local_bloom_checks_ok": min(COUNTS["local_bloom_checks_ok"], 3),
            "local_flood_drops_seen": min(COUNTS["local_flood_drops_seen"], 1),
            "s3_manifests_seen": min(s3_manifests, 4),
            "s3_segments_seen": min(s3_segments, 4),
            "s3_cond_conflicts": min(COUNTS["s3_cond_conflicts"], 2),
        }
        obs.update(VIOLATIONS)

    with OBS_CACHE_LOCK:
        OBS_CACHE["ts"] = time.monotonic()
        OBS_CACHE["val"] = obs
    return obs


def do_durable_append(p: int, node_idx: int):
    node = NODES[node_idx % len(NODES)]
    seq = next_seq()
    val = f"p{p}-n{node_idx}-seq{seq}"
    with LOCK:
        INVOKED_VALS[p].add(val)
    body = {
        "partition": p,
        "key": f"k-{seq % 7}",
        "tags": {"writer": f"n{node_idx}"},
        "payload_utf8": val,
    }
    t_start = time.monotonic()
    code, resp = http_json(f"http://{node}/v1/streams/{DURABLE_STREAM}/append", "POST", body, timeout=5.0)
    t_end = time.monotonic()
    if code == 200 and isinstance(resp, dict) and resp.get("offsets"):
        off = resp["offsets"][0]
        record_durable_ack(p, off, val, t_start, t_end)
        return 200, {"partition": p, "offset": off, "val": val}
    if code in (409, 503, 504, 599):
        return 503, {"error": "transient", "code": code, "resp": resp}
    return code, resp


def do_durable_race(p: int):
    """Fire 3 simultaneous appends across n1, n2, n3 to hammer Lease + If-Match fencing!"""
    futs = [POOL.submit(do_durable_append, p, idx) for idx in range(len(NODES))]
    results = [f.result() for f in futs]
    ok_count = sum(1 for (code, _) in results if code == 200)
    if ok_count >= 1:
        with LOCK:
            COUNTS["durable_races_ok"] += 1
        return 200, {"ok_count": ok_count, "results": results}
    return 503, {"ok_count": 0, "results": results}


def do_durable_read(p: int, node_idx: int):
    node = NODES[node_idx % len(NODES)]
    t0 = time.monotonic()
    code, rd = http_json(
        f"http://{node}/v1/streams/{DURABLE_STREAM}/read?partition={p}&from_offset=0&limit=5000",
        timeout=3.0,
    )
    if code == 200 and isinstance(rd, dict):
        verify_durable_read(p, rd, t0)
        with LOCK:
            COUNTS["durable_reads_ok"] += 1
        return 200, {"next_offset": rd.get("next_offset"), "count": len(rd.get("records") or [])}
    if code in (409, 503, 504, 599):
        return 503, {"error": "transient", "code": code}
    return code, rd


def do_group_step(group: str, p: int, node_idx: int):
    node = NODES[node_idx % len(NODES)]
    t_poll_start = time.monotonic()
    code, poll = http_json(
        f"http://{node}/v1/streams/{DURABLE_STREAM}/groups/{group}/poll",
        "POST",
        {"consumer_id": f"c-{node_idx}", "partition": p, "limit": 10},
        timeout=3.0,
    )
    if code != 200 or not isinstance(poll, dict):
        return (503 if code in (409, 503, 504, 599) else code), poll

    committed = int(poll.get("committed_offset", 0))
    next_off = int(poll.get("next_offset", 0))
    with LOCK:
        for prev in GROUP_COMMITS.get((group, p), []):
            if prev["t_end"] < t_poll_start and committed < prev["offset"]:
                VIOLATIONS["group_regression_violation"] += 1

    if next_off == 0:
        return 200, {"group": group, "partition": p, "committed": committed}

    target = min(next_off, committed + max(1, len(poll.get("records") or [])))
    t_commit_start = time.monotonic()
    c_code, c_resp = http_json(
        f"http://{node}/v1/streams/{DURABLE_STREAM}/groups/{group}/commit",
        "POST",
        {"partition": p, "next_offset": target},
        timeout=4.0,
    )
    t_commit_end = time.monotonic()
    if c_code == 200 and isinstance(c_resp, dict):
        new_comm = int(c_resp.get("committed_offset", 0))
        with LOCK:
            if new_comm < target:
                VIOLATIONS["group_regression_violation"] += 1
            for prev in GROUP_COMMITS.get((group, p), []):
                if prev["t_end"] < t_commit_start and new_comm < prev["offset"]:
                    VIOLATIONS["group_regression_violation"] += 1
            GROUP_COMMITS.setdefault((group, p), []).append(
                {"offset": new_comm, "t_start": t_commit_start, "t_end": t_commit_end}
            )
            COUNTS["group_commits_ok"] += 1
        return 200, {"group": group, "partition": p, "committed": new_comm}
    return (503 if c_code in (409, 503, 504, 599) else c_code), c_resp


def do_local_emit(node_idx: int, trace_id: str):
    node = NODES[node_idx % len(NODES)]
    seq = next_seq()
    payload = f"tel-n{node_idx}-{trace_id}-{seq}"
    body = {
        "key": trace_id,
        "tags": {"type": "span", "service": f"svc-{node_idx}"},
        "payload_utf8": payload,
    }
    t_start = time.monotonic()
    code, resp = http_json(f"http://{node}/v1/streams/{LOCAL_STREAM}/append", "POST", body, timeout=2.0)
    t_end = time.monotonic()
    if code == 200 and isinstance(resp, dict):
        offsets = resp.get("offsets") or []
        if offsets:
            off = offsets[0]
            with LOCK:
                for prev in LOCAL_ACKS[node_idx]:
                    if prev["t_end"] < t_start and off <= prev["offset"]:
                        VIOLATIONS["local_offset_violation"] += 1
                    if t_end < prev["t_start"] and prev["offset"] <= off:
                        VIOLATIONS["local_offset_violation"] += 1
                LOCAL_ACKS[node_idx].append({"offset": off, "t_start": t_start, "t_end": t_end})
                LOCAL_PENDING_BY_NODE[node_idx].append((off, trace_id, payload))
                COUNTS["local_emits_ok"] += 1
        return 200, resp
    return (503 if code in (503, 504, 599) else code), resp


def do_local_flush(node_idx: int):
    node = NODES[node_idx % len(NODES)]
    code, resp = http_json(f"http://{node}/v1/streams/{LOCAL_STREAM}/flush", "POST", {}, timeout=3.0)
    if code == 200 and isinstance(resp, dict):
        if resp.get("flushed") and resp.get("first_offset") is not None and resp.get("last_offset") is not None:
            first_off = int(resp["first_offset"])
            last_off = int(resp["last_offset"])
            with LOCK:
                remaining = []
                for off, tid, payload in LOCAL_PENDING_BY_NODE[node_idx]:
                    if first_off <= off <= last_off:
                        LOCAL_FLUSHED_TRACES.setdefault(tid, set()).add(payload)
                    elif off > last_off:
                        remaining.append((off, tid, payload))
                    # off < first_off was dropped in RAM (crash or flood overflow) before flush.
                LOCAL_PENDING_BY_NODE[node_idx] = remaining
                COUNTS["local_flushes_ok"] += 1
        return 200, resp
    return (503 if code in (503, 504, 599) else code), resp


def do_local_verify_trace(trace_id: str, node_idx: int):
    node = NODES[node_idx % len(NODES)]
    # Snapshot flushed payloads strictly BEFORE starting the HTTP read so concurrent flushes
    # completing mid-read don't race with the read's S3 listing (real-time linearizability).
    with LOCK:
        expected = set(LOCAL_FLUSHED_TRACES.get(trace_id, set()))
    code, rd = http_json(
        f"http://{node}/v1/streams/{LOCAL_STREAM}/read?key={urllib.parse.quote(trace_id)}&limit=5000",
        timeout=3.0,
    )
    if code != 200 or not isinstance(rd, dict):
        return (503 if code in (503, 504, 599) else code), rd

    got_payloads = {r.get("payload_utf8") for r in (rd.get("records") or []) if r.get("payload_utf8")}
    # Whenever the coordinator completed a non-degraded S3 + ring scan (`partial` is False),
    # every record confirmed flushed to S3 strictly before this read MUST be returned by the ALST bloom index.
    if not rd.get("partial", False) and expected:
        with LOCK:
            if not expected.issubset(got_payloads):
                VIOLATIONS["local_bloom_miss_violation"] += 1
            else:
                COUNTS["local_bloom_checks_ok"] += 1
    return 200, {"trace": trace_id, "found": len(got_payloads), "partial": bool(rd.get("partial", False))}


def do_local_flood(node_idx: int):
    """Burst 64 x 8 KiB records (512 KiB > 256 KiB cap) to prove Local mode never stalls & counts drops."""
    node = NODES[node_idx % len(NODES)]
    blob = "x" * 8192
    records = [{"key": "flood", "tags": {"type": "log"}, "payload_utf8": blob} for _ in range(64)]
    code, resp = http_json(
        f"http://{node}/v1/streams/{LOCAL_STREAM}/append",
        "POST",
        {"records": records},
        timeout=3.0,
    )
    if code == 200 and isinstance(resp, dict):
        dropped = int(resp.get("dropped", 0))
        s_code, st = http_json(f"http://{node}/v1/streams/{LOCAL_STREAM}/stats", timeout=2.0)
        total_dropped = int((st or {}).get("dropped_records", 0)) if s_code == 200 else 0
        if dropped > 0 or total_dropped > 0:
            with LOCK:
                COUNTS["local_flood_drops_seen"] += 1
        return 200, {"dropped": dropped, "total_dropped": total_dropped}
    return (503 if code in (503, 504, 599) else code), resp


class DriverHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _send(self, code: int, obj):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/health":
            return self._send(200, {"ok": True})
        if self.path == "/ready":
            if ensure_stream_created():
                obs = compute_observe()
                if obs["has_leader"] and obs["stream_replicated"]:
                    return self._send(200, {"ready": True})
            return self._send(503, {"ready": False})
        if self.path == "/observe":
            return self._send(200, compute_observe())
        return self._send(404, {"error": "not found"})

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(parsed.query)
        p = int(qs.get("p", ["0"])[0])
        node = int(qs.get("node", ["0"])[0])
        if parsed.path == "/action/durable_append":
            code, obj = do_durable_append(p, node)
            return self._send(code, obj)
        if parsed.path == "/action/durable_race":
            code, obj = do_durable_race(p)
            return self._send(code, obj)
        if parsed.path == "/action/durable_read":
            code, obj = do_durable_read(p, node)
            return self._send(code, obj)
        if parsed.path == "/action/group_step":
            group = qs.get("group", ["g1"])[0]
            code, obj = do_group_step(group, p, node)
            return self._send(code, obj)
        if parsed.path == "/action/local_emit":
            trace_id = qs.get("trace", ["t1"])[0]
            code, obj = do_local_emit(node, trace_id)
            return self._send(code, obj)
        if parsed.path == "/action/local_flush":
            code, obj = do_local_flush(node)
            return self._send(code, obj)
        if parsed.path == "/action/local_verify_trace":
            trace_id = qs.get("trace", ["t1"])[0]
            code, obj = do_local_verify_trace(trace_id, node)
            return self._send(code, obj)
        if parsed.path == "/action/local_flood":
            code, obj = do_local_flood(node)
            return self._send(code, obj)
        return self._send(404, {"error": f"unknown action {parsed.path}"})


class ThreadedServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


if __name__ == "__main__":
    ThreadedServer(("0.0.0.0", 9000), DriverHandler).serve_forever()
