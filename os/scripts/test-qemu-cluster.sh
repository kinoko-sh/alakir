#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT_DIR/target}"
PROFILE="${PROFILE:-release}"
TEST_TARGET_DIR="$CARGO_TARGET_DIR/test-hooks"
KERNEL_ELF="$TEST_TARGET_DIR/aarch64-unknown-none/$PROFILE/alakir-kernel"
PKI_DIR="$CARGO_TARGET_DIR/pki"

if [ ! -f "$KERNEL_ELF" ] || [ ! -f "$CARGO_TARGET_DIR/multi_v1.alkrap" ]; then
    echo "missing kernel or multi_v1.alkrap (run ./os/scripts/test-qemu.sh first)" >&2
    exit 1
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

for i in 1 2 3; do
    dd if=/dev/zero of="$TMP_DIR/node${i}.img" bs=4096 count=256 status=none
done

python3 - "$KERNEL_ELF" "$TMP_DIR" "$PKI_DIR" "$CARGO_TARGET_DIR" <<'PY'
import http.client
import re
import socket
import ssl
import subprocess
import sys
import threading
import time

kernel_elf, tmp_dir, pki_dir, bundle_dir = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]

def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]

def find_contiguous_peer_base() -> int:
    """Find a base port `b` where `b+1`, `b+2`, `b+3` are all free on 127.0.0.1."""
    for base in range(29000, 59000, 10):
        socks = []
        ok = True
        for offset in (1, 2, 3):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                s.bind(("127.0.0.1", base + offset))
                socks.append(s)
            except OSError:
                ok = False
                break
        for s in socks:
            s.close()
        if ok:
            return base
    raise RuntimeError("could not find 3 contiguous free TCP ports")

def http_req(port: int, method: str, path: str, timeout: float = 4.0) -> tuple[int, str]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        conn.request(method, path)
        resp = conn.getresponse()
        body = resp.read().decode("utf-8", errors="replace")
        return resp.status, body
    finally:
        conn.close()

def https_mtls_req(
    port: int,
    node_id: int,
    method: str,
    path: str,
    body: bytes = b"",
    timeout: float = 15.0,
) -> tuple[int, str]:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(cafile=f"{pki_dir}/ca.pem")
    ctx.load_cert_chain(certfile=f"{pki_dir}/admin.pem", keyfile=f"{pki_dir}/admin.key.pem")
    ctx.check_hostname = True
    raw = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    tls = ctx.wrap_socket(raw, server_hostname=f"node-{node_id}.alakir.internal")
    try:
        hdr = (
            f"{method} {path} HTTP/1.1\r\n"
            f"Host: node-{node_id}.alakir.internal\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        tls.sendall(hdr + body)
        chunks = []
        while True:
            chunk = tls.recv(4096)
            if not chunk:
                break
            chunks.append(chunk)
        raw_resp = b"".join(chunks)
        head, _, resp_body = raw_resp.partition(b"\r\n\r\n")
        status_line = head.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
        status = int(status_line.split()[1])
        return status, resp_body.decode("utf-8", errors="replace")
    finally:
        tls.close()

def parse_status(body: str) -> dict[str, str]:
    out = {}
    for tok in body.strip().split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            out[k] = v
    return out

class QemuNode:
    def __init__(self, node_id: int, http_port: int, admin_port: int, peer_base: int, disk_path: str):
        self.node_id = node_id
        self.http_port = http_port
        self.admin_port = admin_port
        self.peer_base = peer_base
        self.peer_port = peer_base + node_id
        self.disk_path = disk_path
        self.proc = None
        self.lines: list[str] = []
        self.ready = threading.Event()
        self.thread = None

    def start(self):
        self.lines = []
        self.ready = threading.Event()
        hi = (self.peer_base >> 8) & 0xFF
        lo = self.peer_base & 0xFF
        mac = f"52:54:a1:{hi:02x}:{lo:02x}:{self.node_id:02x}"
        cmd = [
            "qemu-system-aarch64",
            "-machine", "virt,gic-version=3",
            "-cpu", "cortex-a72",
            "-smp", "2",
            "-accel", "tcg,thread=multi",
            "-m", "128M",
            "-nographic",
            "-serial", "mon:stdio",
            "-drive", f"if=none,format=raw,file={self.disk_path},id=hd0",
            "-device", "virtio-blk-pci,drive=hd0,disable-legacy=on,disable-modern=off",
            "-device", "virtio-rng-pci,disable-legacy=on,disable-modern=off",
            "-netdev", (
                f"user,id=n0,"
                f"hostfwd=tcp:127.0.0.1:{self.http_port}-:8080,"
                f"hostfwd=tcp:127.0.0.1:{self.admin_port}-:8443,"
                f"hostfwd=tcp:127.0.0.1:{self.peer_port}-:9000"
            ),
            "-device", f"virtio-net-pci,netdev=n0,mac={mac},disable-legacy=on,disable-modern=off",
            "-kernel", kernel_elf,
        ]
        self.proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

        def reader():
            assert self.proc is not None and self.proc.stdout is not None
            pending = b""
            while True:
                chunk = self.proc.stdout.read1(4096) if hasattr(self.proc.stdout, "read1") else self.proc.stdout.read(256)
                if not chunk:
                    break
                pending += chunk
                while b"\n" in pending:
                    raw, pending = pending.split(b"\n", 1)
                    line = raw.decode("utf-8", errors="replace") + "\n"
                    self.lines.append(line)
                    if "U| EL0[netd]: dhcpv4 up" in line and "listening on :8080" in line:
                        self.ready.set()

        self.thread = threading.Thread(target=reader, daemon=True)
        self.thread.start()

    def wait_ready(self, timeout: float = 20.0):
        if not self.ready.wait(timeout=timeout):
            tail = "".join(self.lines[-20:])
            raise RuntimeError(f"node {self.node_id} timed out waiting for DHCPv4:\n{tail}")

    def status(self) -> dict[str, str] | None:
        try:
            st, body = http_req(self.http_port, "GET", "/raft/status", timeout=1.5)
            if st == 200:
                return parse_status(body)
        except Exception:
            pass
        return None

    def kill(self):
        if self.proc is not None and self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait()
        if self.thread is not None:
            self.thread.join(timeout=2)

    def shutdown(self):
        if self.proc is not None and self.proc.poll() is None:
            try:
                http_req(self.http_port, "POST", "/shutdown", timeout=2.0)
                self.proc.wait(timeout=6)
            except Exception:
                self.proc.kill()
                self.proc.wait()
        if self.thread is not None:
            self.thread.join(timeout=2)

peer_base = find_contiguous_peer_base()
nodes = {
    i: QemuNode(i, free_port(), free_port(), peer_base, f"{tmp_dir}/node{i}.img")
    for i in (1, 2, 3)
}

try:
    print(f"==> Booting 3-node AlakirOS Raft cluster (peer_base={peer_base})...", flush=True)
    for n in nodes.values():
        n.start()
    for n in nodes.values():
        n.wait_ready()
        print(f"    node {n.node_id} ready (http=:{n.http_port}, peer=:{n.peer_port})", flush=True)

    # 1. Wait for 3-node Raft leader election (exactly one Leader, all 3 agree on term/leader).
    leader_id = None
    term1 = 0
    deadline = time.time() + 15.0
    while time.time() < deadline:
        statuses = {i: n.status() for i, n in nodes.items()}
        leaders = [i for i, s in statuses.items() if s and s.get("role") == "Leader"]
        if len(leaders) == 1:
            lid = leaders[0]
            t = int(statuses[lid]["term"])
            if all(
                s and int(s["term"]) == t and int(s["leader"]) == lid
                for s in statuses.values()
            ):
                leader_id = lid
                term1 = t
                print(f"==> 3-node quorum elected Leader=node {leader_id} at term={term1}: {statuses}", flush=True)
                break
        time.sleep(0.15)
    assert leader_id is not None, f"cluster failed to elect a leader: {[n.status() for n in nodes.values()]}"

    # 2. Propose KV + Chubby lease on the Leader -> must replicate to 3-node quorum!
    lport = nodes[leader_id].http_port
    st, body = http_req(lport, "POST", "/raft/kv/quorum/live?cas=0")
    print(f"    Leader POST /raft/kv/quorum/live?cas=0 -> {st} {body.strip()!r}", flush=True)
    assert st == 200 and body.startswith("kv key=quorum val=live ver=1 "), f"kv write failed: {st} {body!r}"

    st, body = http_req(lport, "POST", "/raft/lease/acquire/lock/w1/60000/1")
    print(f"    Leader POST /raft/lease/acquire -> {st} {body.strip()!r}", flush=True)
    assert st == 200 and "lease name=lock holder=w1 fence=1 " in body, f"lease acquire failed: {st} {body!r}"

    # Verify followers reject writes (503 not leader) and catch up applied/kv/leases!
    follower_ids = [i for i in (1, 2, 3) if i != leader_id]
    st_f, _ = http_req(nodes[follower_ids[0]].http_port, "POST", "/raft/kv/bad/nope")
    assert st_f == 503, f"follower should reject write with 503, got {st_f}"

    deadline = time.time() + 10.0
    converged = False
    while time.time() < deadline:
        f_stats = [nodes[fid].status() for fid in follower_ids]
        if all(s and int(s["kv"]) == 1 and int(s["leases"]) == 1 for s in f_stats):
            converged = True
            print(f"==> All 3 nodes replicated kv=1 leases=1: {f_stats}", flush=True)
            break
        time.sleep(0.15)
    assert converged, f"followers did not replicate: {[nodes[fid].status() for fid in follower_ids]}"

    # 3. SIGKILL the Leader QEMU VM!
    print(f"==> SIGKILL Leader VM (node {leader_id})...", flush=True)
    nodes[leader_id].kill()

    # 4. Remaining 2 nodes must elect a NEW Leader at term2 > term1!
    new_leader_id = None
    term2 = 0
    deadline = time.time() + 15.0
    while time.time() < deadline:
        statuses = {fid: nodes[fid].status() for fid in follower_ids}
        leaders = [fid for fid, s in statuses.items() if s and s.get("role") == "Leader"]
        if len(leaders) == 1:
            lid = leaders[0]
            t = int(statuses[lid]["term"])
            if t > term1 and all(
                s and int(s["term"]) == t and int(s["leader"]) == lid
                for s in statuses.values()
            ):
                new_leader_id = lid
                term2 = t
                print(f"==> Failover elected NEW Leader=node {new_leader_id} at term={term2}: {statuses}", flush=True)
                break
        time.sleep(0.15)
    assert new_leader_id is not None, f"2-node quorum failed to elect new leader: {[nodes[fid].status() for fid in follower_ids]}"

    # 5. Verify linearizable reads & new quorum writes succeed on 2/3 survivors!
    nlport = nodes[new_leader_id].http_port
    st, body = http_req(nlport, "GET", "/raft/kv/quorum")
    print(f"    New Leader GET /raft/kv/quorum -> {st} {body.strip()!r}", flush=True)
    assert st == 200 and body == "kv key=quorum val=live ver=1\n", f"failover kv lost: {st} {body!r}"

    st, body = http_req(nlport, "GET", "/raft/lease/lock")
    print(f"    New Leader GET /raft/lease/lock -> {st} {body.strip()!r}", flush=True)
    assert st == 200 and "lease name=lock holder=w1 fence=1 " in body, f"failover lease lost: {st} {body!r}"

    st, body = http_req(nlport, "POST", "/raft/kv/after/failover?cas=0")
    print(f"    New Leader POST /raft/kv/after/failover?cas=0 -> {st} {body.strip()!r}", flush=True)
    assert st == 200 and body.startswith("kv key=after val=failover ver=1 "), f"failover write failed: {st} {body!r}"

    # 6. Restart killed old Leader VM against its same disk -> must rejoin as Follower & catch up!
    print(f"==> Restarting old Leader VM (node {leader_id}) against persisted disk...", flush=True)
    nodes[leader_id].start()
    nodes[leader_id].wait_ready()

    deadline = time.time() + 15.0
    caught_up = False
    while time.time() < deadline:
        s = nodes[leader_id].status()
        if (
            s
            and s.get("role") == "Follower"
            and int(s["term"]) == term2
            and int(s["leader"]) == new_leader_id
            and int(s["kv"]) == 2
            and int(s["leases"]) == 1
        ):
            caught_up = True
            print(f"==> Old Leader (node {leader_id}) rejoined as Follower & caught up: {s}", flush=True)
            break
        time.sleep(0.15)
    assert caught_up, f"old leader failed to rejoin & catch up: {nodes[leader_id].status()}"

    # 7. Slice 15 Proof (9): 3-node cluster ALKRAP01 deploy + `:9000` mTLS follower-to-leader
    #    `MSG_FLOOR_REQ` forwarding + cross-node monotonic AppFloor anti-replay!
    with open(f"{bundle_dir}/multi_v1.alkrap", "rb") as f:
        multi_v1 = f.read()
    with open(f"{bundle_dir}/multi_v2.alkrap", "rb") as f:
        multi_v2 = f.read()

    cluster_leader = nodes[new_leader_id]
    cluster_follower = nodes[leader_id]  # Rejoined old leader is now an active Follower!

    st, body = https_mtls_req(
        cluster_leader.admin_port, cluster_leader.node_id, "POST", "/admin/deploy/multi", multi_v1
    )
    print(f"    Leader (node {cluster_leader.node_id}) deploy multi v1 -> {st} {body.strip()!r}", flush=True)
    assert st == 200 and "deployed multi v1" in body, f"leader v1 deploy failed: {st} {body!r}"

    # Deploy the EXACT SAME v1 bundle through the Follower (proves `:9000` MSG_FLOOR_REQ forwarding + idempotent floor)!
    st, body = https_mtls_req(
        cluster_follower.admin_port, cluster_follower.node_id, "POST", "/admin/deploy/multi", multi_v1
    )
    print(f"    Follower (node {cluster_follower.node_id}) deploy multi v1 via :9000 forward -> {st} {body.strip()!r}", flush=True)
    assert st == 200 and "deployed multi v1" in body, f"follower v1 deploy failed: {st} {body!r}"

    st, body = http_req(cluster_follower.http_port, "GET", "/w/multi/edge/hello")
    print(f"    Follower (node {cluster_follower.node_id}) GET /w/multi/edge/hello -> {st} {body.strip()!r}", flush=True)
    assert st == 200 and body == "edge v1\n", f"follower /w/multi/edge/hello failed: {st} {body!r}"

    # Upgrade to v2 on Leader, then verify replaying v1 against Follower returns 409!
    st, body = https_mtls_req(
        cluster_leader.admin_port, cluster_leader.node_id, "POST", "/admin/deploy/multi", multi_v2
    )
    print(f"    Leader (node {cluster_leader.node_id}) deploy multi v2 -> {st} {body.strip()!r}", flush=True)
    assert st == 200 and "deployed multi v2" in body, f"leader v2 deploy failed: {st} {body!r}"

    st, body = https_mtls_req(
        cluster_follower.admin_port, cluster_follower.node_id, "POST", "/admin/deploy/multi", multi_v1
    )
    print(f"    Follower (node {cluster_follower.node_id}) replay multi v1 after leader v2 -> {st} {body.strip()!r}", flush=True)
    assert st == 409, f"follower must reject stale v1 replay after leader v2 with 409, got {st} {body!r}"

    for i, n in nodes.items():
        out = "".join(n.lines)
        assert f"EL1: trusted cluster identity derived from PCI NIC (node={i}, cluster=3)" in out, (
            f"node {i} missing EL1 trusted identity log"
        )
        assert f"U| EL0[tlsd]: mTLS PKI loaded (node-{i}.alakir.internal, cluster=3, hw-rng=ok)" in out, (
            f"node {i} missing mTLS PKI + hw-rng load log"
        )
        assert "FAIL" not in out and "rejected peer" not in out, (
            f"node {i} logged TLS/kernel error:\n{out[-1200:]}"
        )

    print("==> PASS: 3-node AlakirOS QEMU Raft quorum over Ring-3 TLS 1.3 mTLS, SIGKILL leader failover, and log catch-up verified!", flush=True)
finally:
    for n in nodes.values():
        n.shutdown()
PY
