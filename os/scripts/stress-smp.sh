#!/usr/bin/env bash
set -euo pipefail

# Layer 3: Hardware Apple Silicon HVF (-accel hvf -cpu host -smp 4) + QEMU MTTCG
# SMP Torture, Live Protocol Fuzzing (:8080/:8443/:9000), WAL Compaction, and
# 3-Node SMP SIGKILL Chaos Suite.

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT_DIR/target}"
PROFILE="${PROFILE:-release}"
TEST_TARGET_DIR="$CARGO_TARGET_DIR/test-hooks"
KERNEL_ELF="$TEST_TARGET_DIR/aarch64-unknown-none/$PROFILE/alakir-kernel"
PKI_DIR="$CARGO_TARGET_DIR/pki"

if [ ! -f "$KERNEL_ELF" ]; then
    echo "missing kernel binary at $KERNEL_ELF (build or run ./os/scripts/test-qemu.sh first)" >&2
    exit 1
fi

# Detect Apple Silicon HVF support unless caller overrides ALAKIR_ACCEL=tcg|hvf.
ACCEL="${ALAKIR_ACCEL:-auto}"
if [ "$ACCEL" = "auto" ]; then
    if [ "$(uname -s)" = "Darwin" ] && [ "$(uname -m)" = "arm64" ] && \
       sysctl -n kern.hv_support 2>/dev/null | grep -q '^1$'; then
        ACCEL="hvf"
    else
        ACCEL="tcg"
    fi
fi

echo "==> Layer 3 SMP Stress & Chaos Suite (accel=$ACCEL, kernel=$KERNEL_ELF)"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

python3 - "$KERNEL_ELF" "$PKI_DIR" "$TMP_DIR" "$ACCEL" "$CARGO_TARGET_DIR" <<'PY'
import concurrent.futures
import http.client
import os
import random
import re
import socket
import ssl
import subprocess
import sys
import threading
import time

kernel_elf, pki_dir, tmp_dir, accel, bundle_dir = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]

def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]

def find_contiguous_peer_base() -> int:
    for base in range(31000, 59000, 10):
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

def qemu_accel_args() -> list[str]:
    if accel == "hvf":
        return ["-accel", "hvf", "-cpu", "host"]
    return ["-accel", "tcg,thread=multi", "-cpu", "cortex-a72"]

def http_req(port: int, method: str, path: str, body: bytes = b"", timeout: float = 5.0) -> tuple[int, str]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        conn.request(method, path, body=body if body else None)
        resp = conn.getresponse()
        data = resp.read().decode("utf-8", errors="replace")
        return resp.status, data
    finally:
        conn.close()

def mtls_ctx(cert_name: str, key_name: str) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(cafile=os.path.join(pki_dir, "ca.pem"))
    ctx.load_cert_chain(
        certfile=os.path.join(pki_dir, cert_name),
        keyfile=os.path.join(pki_dir, key_name),
    )
    ctx.check_hostname = True
    return ctx

def mtls_req(
    port: int,
    method: str,
    path: str,
    ctx: ssl.SSLContext,
    body: bytes = b"",
    timeout: float = 8.0,
) -> tuple[int, str]:
    raw = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    tls = ctx.wrap_socket(raw, server_hostname="node-1.alakir.internal")
    try:
        hdr = f"{method} {path} HTTP/1.1\r\nHost: node-1.alakir.internal\r\n"
        if body:
            hdr += f"Content-Length: {len(body)}\r\n"
        hdr += "Connection: close\r\n\r\n"
        tls.sendall(hdr.encode("ascii") + body)
        chunks = []
        while True:
            try:
                data = tls.recv(4096)
            except TimeoutError:
                break
            if not data:
                break
            chunks.append(data)
        raw_resp = b"".join(chunks).decode("utf-8", errors="replace")
        head, _, body = raw_resp.partition("\r\n\r\n")
        status = int(head.splitlines()[0].split()[1])
        return status, body
    finally:
        tls.close()

def parse_status(body: str) -> dict[str, str]:
    out = {}
    for tok in body.strip().split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            out[k] = v
    return out

class QemuVm:
    def __init__(self, name: str, smp: int, disk: str, mac: str, hostfwds: list[str], ready_re: str):
        self.name = name
        self.smp = smp
        self.disk = disk
        self.mac = mac
        self.hostfwds = hostfwds
        self.ready_re = re.compile(ready_re)
        self.proc = None
        self.lines: list[str] = []
        self.all_logs: list[str] = []
        self.ready = threading.Event()
        self.thread = None

    def start(self):
        self.lines = []
        self.ready = threading.Event()
        fwd_str = ",".join(f"hostfwd={f}" for f in self.hostfwds)
        cmd = [
            "qemu-system-aarch64",
            "-machine", "virt,gic-version=3",
            *qemu_accel_args(),
            "-smp", str(self.smp),
            "-m", "128M",
            "-nographic",
            "-serial", "mon:stdio",
            "-drive", f"if=none,format=raw,cache=none,file={self.disk},id=hd0",
            "-device", "virtio-blk-pci,drive=hd0,disable-legacy=on,disable-modern=off",
            "-device", "virtio-rng-pci,disable-legacy=on,disable-modern=off",
            "-netdev", f"user,id=n0,{fwd_str}",
            "-device", f"virtio-net-pci,netdev=n0,mac={self.mac},disable-legacy=on,disable-modern=off",
            "-kernel", kernel_elf,
        ]
        self.proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

        def reader():
            assert self.proc is not None and self.proc.stdout is not None
            fd = self.proc.stdout.fileno()
            buf = b""
            while True:
                ch = os.read(fd, 4096)
                if not ch:
                    break
                buf += ch
                while b"\n" in buf:
                    line_b, buf = buf.split(b"\n", 1)
                    line = line_b.decode("utf-8", errors="replace").rstrip("\r")
                    self.lines.append(line)
                    self.all_logs.append(line)
                    if self.ready_re.search(line):
                        self.ready.set()

        self.thread = threading.Thread(target=reader, daemon=True)
        self.thread.start()
        if not self.ready.wait(timeout=25.0):
            self.kill()
            raise RuntimeError(f"{self.name} failed to boot:\n" + "\n".join(self.lines[-40:]))

    def kill(self):
        if self.proc is not None:
            try:
                self.proc.kill()
                self.proc.wait(timeout=5.0)
            except Exception:
                pass
            self.proc = None
        if self.thread is not None:
            self.thread.join(timeout=2.0)
            self.thread = None

    def wait_clean(self, timeout: float = 10.0) -> int:
        assert self.proc is not None
        rc = self.proc.wait(timeout=timeout)
        if self.thread is not None:
            self.thread.join(timeout=2.0)
        self.proc = None
        return rc

def assert_no_kernel_panics(vm: QemuVm):
    bad_re = re.compile(r"panic|FATAL|EL1: unhandled|EL0\[.*\]: FAIL|EL1: EL0 process faulted", re.IGNORECASE)
    bad = [l for l in vm.all_logs if bad_re.search(l)]
    if bad:
        raise AssertionError(f"{vm.name} had unexpected panic/fatal/EL0 FAIL: {bad[:5]}")

# ==============================================================================
# PHASE 1: 4-core SMP (HVF/MTTCG) Torture + Live Protocol Fuzzing + Compaction
# ==============================================================================
print(f"\n==> Phase 1: 4-core SMP ({accel}, cache=none) Torture + Live Fuzzing + WAL Compaction...")
single_disk = os.path.join(tmp_dir, "single.img")
with open(single_disk, "wb") as f:
    f.truncate(256 * 4096)

http_p = free_port()
mtls_p = free_port()
vm1 = QemuVm(
    "single-4core",
    smp=4,
    disk=single_disk,
    mac="52:54:00:12:34:56",
    hostfwds=[f"tcp:127.0.0.1:{http_p}-:8080", f"tcp:127.0.0.1:{mtls_p}-:8443"],
    ready_re=r"dhcpv4 up ip=.*listening on :8080",
)
vm1.start()
try:
    assert any("4/4 CPUs online via PSCI CPU_ON" in l for l in vm1.lines), "expected 4/4 CPUs online"

    # 1a. Live malformed HTTP & slowloris fuzzing on :8080
    rng = random.Random(0xA1A812C)
    fuzz_payloads = [
        b"GARBAGE\r\n\r\n",
        b"GET / HTTP/0.9\r\n\r\n",
        b"GET / HTTP/1.1\r\nContent-Length: 999999999\r\n\r\n",
        b"POST /raft/kv/a/b HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n0\r\n\r\n",
        b"GET /" + b"A" * 1500 + b" HTTP/1.1\r\nHost: x\r\n\r\n",
        b"GET / HTTP/1.1\r\nBad Header Without Colon\r\n\r\n",
        b"\x00\xff\xfe\xfd" * 32,
    ]
    for _ in range(10):
        fuzz_payloads.append(bytes(rng.getrandbits(8) for _ in range(rng.randint(1, 256))))

    for p in fuzz_payloads:
        try:
            s = socket.create_connection(("127.0.0.1", http_p), timeout=2.0)
            s.settimeout(0.5)
            s.sendall(p)
            try:
                _ = s.recv(512)
            except Exception:
                pass
            s.close()
        except Exception:
            pass

    # 1b. Live garbage TLS + bad-cert fuzzing on :8443
    for _ in range(10):
        try:
            s = socket.create_connection(("127.0.0.1", mtls_p), timeout=2.0)
            s.settimeout(0.5)
            # Mix valid TLS record header with garbage bytes + completely random bytes
            junk = b"\x16\x03\x01\x00\x20" + bytes(rng.getrandbits(8) for _ in range(32))
            s.sendall(junk)
            try:
                _ = s.recv(512)
            except Exception:
                pass
            s.close()
        except Exception:
            pass

    st, body = http_req(http_p, "GET", "/health")
    assert st == 200 and body.strip() == "ok", f"post-fuzz /health failed: {st} {body!r}"
    print("    Live :8080 HTTP + :8443 TLS fuzzing (27 payloads) -> 0 crashes, /health=ok")

    # 1c. Wait for single-node Raft Leader
    for _ in range(40):
        st, body = http_req(http_p, "GET", "/raft/status")
        if st == 200 and "role=Leader" in body:
            break
        time.sleep(0.05)
    else:
        raise RuntimeError("single-node core-raft did not elect Leader")

    # 1d. Deploy external Ed25519-signed user-worker v1 onto the 2-worker EL0 pool, then run an
    #     11-thread concurrent SMP storm: 76 Raft KV writes (forcing WAL compaction) + Counter +
    #     Wasm OutOfFuel/trap aborts + mTLS admin + parallel multi-core `/w/demo/cpu/20000` workers!
    admin_ctx = mtls_ctx("admin.pem", "admin.key.pem")
    v1_bundle_path = os.path.join(bundle_dir, "user_worker_v1.bundle")
    assert os.path.isfile(v1_bundle_path), f"missing {v1_bundle_path} (run test-qemu.sh first)"
    with open(v1_bundle_path, "rb") as f:
        v1_bundle = f.read()
    st, b = mtls_req(mtls_p, "POST", "/admin/deploy/demo", admin_ctx, body=v1_bundle, timeout=10.0)
    assert st == 200 and "deployed demo v1" in b, f"HVF user-worker deploy failed: {st} {b!r}"
    print(f"    mTLS :8443 live deploy demo v1 ({len(v1_bundle)}B) -> {b.strip()}")

    committed_kv: dict[str, str] = {}
    kv_lock = threading.Lock()
    errors: list[str] = []

    def kv_writer(worker_id: int):
        for i in range(1, 20):  # 4 writers x 19 = 76 writes -> forces >=3 WAL compactions!
            key = f"k{worker_id}"
            val = f"w{worker_id}_{i}"
            for attempt in range(5):
                try:
                    st, b = http_req(http_p, "POST", f"/raft/kv/{key}/{val}", timeout=6.0)
                    if st == 200:
                        with kv_lock:
                            committed_kv[key] = val
                        break
                    if st in (503, 504):
                        if attempt == 4:
                            errors.append(f"kv_writer {key}={val} exhausted retries: {st} {b!r}")
                        time.sleep(0.05)
                        continue
                    errors.append(f"kv_writer {key}={val} got {st} {b!r}")
                    break
                except Exception as e:
                    if attempt == 4:
                        errors.append(f"kv_writer {key} exc: {e}")
                    time.sleep(0.05)

    def counter_and_abort_worker(wid: int):
        for i in range(12):
            try:
                if i % 4 == 0:
                    st, _ = http_req(http_p, "GET", "/loop" if wid % 2 == 0 else "/trap", timeout=6.0)
                    if st not in (500, 503):
                        errors.append(f"abort worker expected 500/503, got {st}")
                else:
                    st, _ = http_req(http_p, "GET", f"/slot/{(wid % 3) + 1}", timeout=6.0)
                    if st not in (200, 500, 503):
                        errors.append(f"slot worker got {st}")
            except Exception as e:
                errors.append(f"counter worker exc: {e}")

    def mtls_poller():
        for _ in range(8):
            try:
                st, b = mtls_req(mtls_p, "GET", "/admin/status", admin_ctx, timeout=6.0)
                if st != 200 or "release=" not in b:
                    errors.append(f"mtls status got {st} {b!r}")
            except Exception as e:
                errors.append(f"mtls poller exc: {e}")
            time.sleep(0.05)

    def user_wasm_storm(wid: int):
        for i in range(8):
            try:
                if i == 3:
                    st, _ = http_req(http_p, "GET", "/w/demo/trap" if wid % 2 == 0 else "/w/demo/loop", timeout=6.0)
                    if st not in (500, 503):
                        errors.append(f"user worker trap expected 500/503, got {st}")
                else:
                    st, b = http_req(http_p, "GET", "/w/demo/cpu/20000", timeout=6.0)
                    if st not in (200, 503) or (st == 200 and not b.startswith("cpu n=20000 digest=")):
                        errors.append(f"user worker cpu got {st} {b!r}")
            except Exception as e:
                errors.append(f"user worker exc: {e}")

    with concurrent.futures.ThreadPoolExecutor(max_workers=11) as ex:
        futs = [ex.submit(kv_writer, w) for w in range(4)]
        futs += [ex.submit(counter_and_abort_worker, w) for w in range(3)]
        futs.append(ex.submit(mtls_poller))
        futs += [ex.submit(user_wasm_storm, w) for w in range(3)]
        for f in futs:
            f.result()

    assert not errors, f"SMP storm errors: {errors[:10]}"
    assert len(committed_kv) == 4, f"expected 4 committed keys, got {committed_kv}"

    st, wstat = mtls_req(mtls_p, "GET", "/admin/workers", admin_ctx, timeout=6.0)
    assert st == 200, f"/admin/workers failed: {st} {wstat!r}"
    wm = parse_status(wstat)
    assert int(wm["w0_reqs"]) > 0 and int(wm["w1_reqs"]) > 0, f"expected BOTH workers active on HVF: {wm}"
    print(f"    Multi-core user-worker SMP stats: {wstat.strip()}")

    st, status_body = http_req(http_p, "GET", "/raft/status")
    assert st == 200, status_body
    info = parse_status(status_body)
    assert int(info["applied"]) >= 75, f"expected >=75 applied entries, got {info}"
    assert int(info["snap"]) >= 48, f"expected WAL compaction snap>=48, got {info}"
    print(f"    8-thread 4-core SMP storm PASS: {status_body.strip()}")

    st, _ = http_req(http_p, "POST", "/shutdown")
    assert st == 200
    rc = vm1.wait_clean()
    assert rc == 0, f"clean shutdown rc={rc}"
    assert_no_kernel_panics(vm1)
    summary_line = [l for l in vm1.lines if "ALL SLICE 11 CHECKS PASSED" in l]
    assert summary_line, "missing kernel SMP summary line"
    print(f"    4-core SMP summary: {summary_line[-1]}")
finally:
    vm1.kill()

# 1e. Cold reboot persistence check after 76+ compacted writes!
http_p2 = free_port()
mtls_p2 = free_port()
vm1_reboot = QemuVm(
    "single-reboot",
    smp=4,
    disk=single_disk,
    mac="52:54:00:12:34:56",
    hostfwds=[f"tcp:127.0.0.1:{http_p2}-:8080", f"tcp:127.0.0.1:{mtls_p2}-:8443"],
    ready_re=r"dhcpv4 up ip=.*listening on :8080",
)
vm1_reboot.start()
try:
    for _ in range(40):
        st, body = http_req(http_p2, "GET", "/raft/status")
        if st == 200 and "role=Leader" in body:
            break
        time.sleep(0.05)
    for k, expected_v in committed_kv.items():
        st, body = http_req(http_p2, "GET", f"/raft/kv/{k}")
        assert st == 200 and f"val={expected_v} " in body, f"reboot mismatch {k}: {st} {body!r}"
    st, _ = http_req(http_p2, "POST", "/shutdown")
    assert st == 200
    assert vm1_reboot.wait_clean() == 0
    assert_no_kernel_panics(vm1_reboot)
    print(f"    Cold reboot persistence after WAL compaction verified ({len(committed_kv)}/4 keys intact)")
finally:
    vm1_reboot.kill()

# ==============================================================================
# PHASE 2: 3-Node SMP (cache=none) SIGKILL Chaos + :9000 Peer Slowloris Fuzz
# ==============================================================================
print(f"\n==> Phase 2: 3-node SMP ({accel}, cache=none) :9000 Slowloris Fuzz + 3-Round SIGKILL Chaos...")
peer_base = find_contiguous_peer_base()
hi = (peer_base >> 8) & 0xFF
lo = peer_base & 0xFF

nodes: dict[int, tuple[QemuVm, int, int]] = {}
for nid in (1, 2, 3):
    disk = os.path.join(tmp_dir, f"cluster_{nid}.img")
    with open(disk, "wb") as f:
        f.truncate(256 * 4096)
    hp = free_port()
    pp = peer_base + nid
    mac = f"52:54:a1:{hi:02x}:{lo:02x}:{nid:02x}"
    vm = QemuVm(
        f"node-{nid}",
        smp=2,
        disk=disk,
        mac=mac,
        hostfwds=[f"tcp:127.0.0.1:{hp}-:8080", f"tcp:127.0.0.1:{pp}-:9000"],
        ready_re=r"dhcpv4 up ip=.*listening on :8080",
    )
    nodes[nid] = (vm, hp, pp)

def wait_leader(
    live_ids: list[int],
    min_term: int = 1,
    min_commit: int = 1,
    timeout_s: float = 15.0,
) -> tuple[int, dict[int, dict[str, str]]]:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        statuses = {}
        leaders = []
        for nid in live_ids:
            try:
                st, b = http_req(nodes[nid][1], "GET", "/raft/status", timeout=2.0)
                if st == 200:
                    info = parse_status(b)
                    statuses[nid] = info
                    if info.get("role") == "Leader" and int(info.get("term", "0")) >= min_term:
                        leaders.append(nid)
            except Exception:
                pass
        if len(leaders) == 1 and len(statuses) == len(live_ids):
            lid = leaders[0]
            t = int(statuses[lid]["term"])
            c = int(statuses[lid]["commit"])
            a = int(statuses[lid]["applied"])
            # Wait for Ongaro §8 readiness: all live nodes agree on (term, leader) AND the new
            # Leader has committed & applied its current-term no-op entry (`commit >= min_commit`)
            # so linearizable `ReadIndex` queries (`can_serve_linearizable_read`) are live.
            if (
                c >= min_commit
                and a >= c
                and all(
                    int(s["term"]) == t and int(s["leader"]) == lid
                    for s in statuses.values()
                )
            ):
                return lid, statuses
        time.sleep(0.15)
    raise RuntimeError(
        f"no leader elected among {live_ids} (min_term={min_term}, min_commit={min_commit})"
    )

try:
    for nid in (1, 2, 3):
        nodes[nid][0].start()

    leader, st_map = wait_leader([1, 2, 3], min_term=1)
    cur_term = int(st_map[leader]["term"])
    print(f"    Initial quorum Leader=node-{leader} term={cur_term}")

    # 2a. Bug #6 Live Verification: flood Leader's :9000 peer port with 6 half-open / garbage sockets!
    leader_peer_port = nodes[leader][2]
    slow_socks = []
    for i in range(6):
        try:
            s = socket.create_connection(("127.0.0.1", leader_peer_port), timeout=2.0)
            if i % 2 == 0:
                s.sendall(b"\x16\x03\x01\x00\x05hello")  # bogus TLS fragment
            slow_socks.append(s)
        except Exception:
            pass
    # Even with 6 rogue connections hitting :9000, cluster must stay healthy and commit writes!
    st, body = http_req(nodes[leader][1], "POST", "/raft/kv/slowloris/survived?cas=0", timeout=5.0)
    assert st == 200, f"write failed during :9000 slowloris attack: {st} {body!r}"
    for s in slow_socks:
        try:
            s.close()
        except Exception:
            pass
    print("    :9000 peer slowloris/garbage flood (6 conns > MAX_PEER_IN_CONNS=4) -> quorum unaffected!")

    # 2b. Acquire one persistent active lease and verify competing takeover is REJECTED (409)
    #     across EVERY Leader SIGKILL failover (proving Chubby failover grace + persistence)!
    st, b = http_req(
        nodes[leader][1],
        "POST",
        "/raft/lease/acquire/shared-lock/primary-holder/30000",
        timeout=5.0,
    )
    assert st == 200, f"initial shared-lock acquire failed: {st} {b!r}"
    m = re.search(r"fence=(\d+)", b)
    assert m, f"missing fence in {b!r}"
    max_fence = int(m.group(1))

    # 3-Round SIGKILL Leader Chaos Loop (with monotonic Chubby fence, active-lease contention,
    # exact state hash= convergence, CAS version progression, & KV durability checks!)
    oracle_kv: dict[str, tuple[str, int]] = {"slowloris": ("survived", 1)}
    for rnd in range(1, 4):
        # Update 6 KV keys with strict CAS (`cas=prev_ver`) + 1 lease acquire on current Leader
        # (21+ Raft log entries across rounds -> triggers live WAL compaction & snapshot catch-up!).
        for j in range(1, 7):
            k = f"k{j}"
            v = f"val_{rnd}_{j}"
            prev_ver = oracle_kv.get(k, ("", 0))[1]
            st, b = http_req(nodes[leader][1], "POST", f"/raft/kv/{k}/{v}?cas={prev_ver}", timeout=5.0)
            assert st == 200, f"round {rnd} write {k} failed: {st} {b!r}"
            oracle_kv[k] = (v, prev_ver + 1)

        # Acquire a fresh Chubby lease (unique lease name per round)
        st, b = http_req(
            nodes[leader][1],
            "POST",
            f"/raft/lease/acquire/chaos-{rnd}/worker-{rnd}/30000",
            timeout=5.0,
        )
        assert st == 200, f"round {rnd} lease acquire failed: {st} {b!r}"
        m = re.search(r"fence=(\d+)", b)
        assert m, f"missing fence in {b!r}"
        fence = int(m.group(1))
        assert fence > max_fence, f"FENCE MONOTONICITY VIOLATION: {fence} <= {max_fence}"
        max_fence = fence

        # SIGKILL the current Leader!
        victim = leader
        survivors = [n for n in (1, 2, 3) if n != victim]
        st_pre, b_pre = http_req(nodes[victim][1], "GET", "/raft/status", timeout=5.0)
        assert st_pre == 200, f"pre-kill status failed on node-{victim}: {st_pre} {b_pre!r}"
        pre_kill_commit = int(parse_status(b_pre)["commit"])
        print(f"    Round {rnd}: SIGKILL Leader node-{victim} (committed {len(oracle_kv)} keys, commit={pre_kill_commit}, max_fence={max_fence})...")
        nodes[victim][0].kill()

        # Remaining 2 nodes MUST elect a new Leader at a higher term & commit its term no-op!
        new_leader, st_map = wait_leader(
            survivors,
            min_term=cur_term + 1,
            min_commit=pre_kill_commit + 1,
            timeout_s=15.0,
        )
        cur_term = int(st_map[new_leader]["term"])
        leader = new_leader

        # Competing holder MUST be rejected (409) on active `shared-lock` after Leader failover!
        st_take, b_take = http_req(
            nodes[leader][1],
            "POST",
            f"/raft/lease/acquire/shared-lock/intruder-{rnd}/30000",
            timeout=5.0,
        )
        assert st_take == 409, f"active lease takeover MUST return 409 after failover: {st_take} {b_take!r}"

        # Verify EVERY previously acknowledged KV key & version survived SIGKILL!
        for k, (expected_v, expected_ver) in oracle_kv.items():
            st, b = http_req(nodes[leader][1], "GET", f"/raft/kv/{k}", timeout=5.0)
            assert st == 200 and f"val={expected_v} ver={expected_ver}" in b, (
                f"LOST WRITE {k} after SIGKILL: {st} {b!r}"
            )

        # Write post-failover key on the new Leader
        pk = "post_kill"
        pv = f"term_{cur_term}"
        prev_ver = oracle_kv.get(pk, ("", 0))[1]
        st, b = http_req(nodes[leader][1], "POST", f"/raft/kv/{pk}/{pv}?cas={prev_ver}", timeout=5.0)
        assert st == 200, f"post-failover write failed: {st} {b!r}"
        oracle_kv[pk] = (pv, prev_ver + 1)

        # Restart killed Leader against its persisted `cache=none` disk & verify exact `hash=` catch-up!
        nodes[victim][0].start()
        deadline = time.time() + 15.0
        caught_up = False
        while time.time() < deadline:
            try:
                sl, bl = http_req(nodes[leader][1], "GET", "/raft/status", timeout=2.0)
                sv, bv = http_req(nodes[victim][1], "GET", "/raft/status", timeout=2.0)
                if sl == 200 and sv == 200:
                    il, iv = parse_status(bl), parse_status(bv)
                    if (
                        iv.get("role") == "Follower"
                        and int(iv["applied"]) >= int(il["commit"])
                        and iv["kv"] == il["kv"]
                        and iv["leases"] == il["leases"]
                        and iv.get("hash") == il.get("hash")
                        and iv.get("hash")
                    ):
                        caught_up = True
                        print(f"    Round {rnd}: node-{victim} rejoined & caught up (term={cur_term}, kv={iv['kv']}, leases={iv['leases']}, snap={iv['snap']}, hash={iv['hash']})")
                        break
            except Exception:
                pass
            time.sleep(0.2)
        assert caught_up, f"node-{victim} did not catch up in round {rnd}"

    for nid in (1, 2, 3):
        assert_no_kernel_panics(nodes[nid][0])
finally:
    for nid in (1, 2, 3):
        nodes[nid][0].kill()

print(f"\n==> PASS: Layer 3 SMP Stress, Live Fuzzing, WAL Compaction & 3-Node SIGKILL Chaos verified (accel={accel})!")
PY
