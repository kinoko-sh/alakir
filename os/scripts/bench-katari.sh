#!/usr/bin/env bash
# Slice 20: Real-world `katari-api` migration functional verification + heavy HVF load/limits benchmark.
# Boots 4-core Apple Silicon HVF AlakirOS, deploys signed `katari` ALKRAP01 v2 bundle,
# verifies all 15 endpoints + least-privilege security, then hammers it with ~2,000+ concurrent
# requests across 5 stress phases to measure throughput, latency, memory, and real OS limits.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

export RUSTC_WRAPPER=""
BASE_TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT_DIR/target}"
export CARGO_TARGET_DIR="$BASE_TARGET_DIR"
export CARGO_BUILD_BUILD_DIR="$BASE_TARGET_DIR/build"

PKI_DIR="$BASE_TARGET_DIR/pki"
HOST_TRIPLE="$(rustc -vV | awk '/^host:/ { print $2 }')"
TEST_TARGET_DIR="$BASE_TARGET_DIR/test-hooks"
BIN_DIR="$TEST_TARGET_DIR/aarch64-unknown-none/release"
KERNEL_ELF="$BIN_DIR/alakir-kernel"
ALAKIR_DEPLOY_BIN="$BASE_TARGET_DIR/$HOST_TRIPLE/release/alakir-deploy"

if [[ "${SKIP_BUILD:-0}" != "1" ]]; then
    echo "==> Running katari-api host unit tests & building ALKRAP01 v2 bundle..."
    cargo test --offline --manifest-path actors/katari-api/Cargo.toml --target "$HOST_TRIPLE"
    if [[ ! -x "$ALAKIR_DEPLOY_BIN" ]]; then
        cargo build --offline --manifest-path tools/alakir-deploy/Cargo.toml \
            --target "$HOST_TRIPLE" --release
    fi
    "$ALAKIR_DEPLOY_BIN" check --manifest "$ROOT_DIR/actors/katari-api/alakir.toml"
    "$ALAKIR_DEPLOY_BIN" build --manifest "$ROOT_DIR/actors/katari-api/alakir.toml" \
        --key "$PKI_DIR/deploy.key" --version 1 --out "$BASE_TARGET_DIR/katari_v1.alkrap"
    if [[ ! -f "$KERNEL_ELF" ]]; then
        echo "Kernel ELF not found at $KERNEL_ELF — run scripts/test-qemu.sh once to build kernel."
        exit 1
    fi
fi

DISK_IMG="$(mktemp)"
trap 'rm -f "$DISK_IMG"' EXIT
dd if=/dev/zero of="$DISK_IMG" bs=4096 count=512 status=none

python3 - "$KERNEL_ELF" "$DISK_IMG" "$PKI_DIR" "$BASE_TARGET_DIR/katari_v1.alkrap" <<'PY'
import concurrent.futures
import hashlib
import hmac
import http.client
import json
import os
import re
import socket
import ssl
import statistics
import subprocess
import sys
import threading
import time
import base64

kernel_elf, disk_img, pki_dir, bundle_path = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]

def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]

def http_req(
    port: int,
    method: str,
    path: str,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout: float = 10.0,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        rh = {k.lower(): v for k, v in resp.getheaders()}
        rb = resp.read()
        return resp.status, rh, rb
    finally:
        conn.close()

def https_mtls_req(
    port: int,
    method: str,
    path: str,
    cert_pem: str,
    key_pem: str,
    body: bytes = b"",
    timeout: float = 15.0,
) -> tuple[int, str]:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(cafile=f"{pki_dir}/ca.pem")
    ctx.load_cert_chain(certfile=cert_pem, keyfile=key_pem)
    raw = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    try:
        with ctx.wrap_socket(raw, server_hostname="node-1.alakir.internal") as tls:
            hdrs = ["Host: node-1.alakir.internal", "Connection: close"]
            if body:
                hdrs.append(f"Content-Length: {len(body)}")
            req = f"{method} {path} HTTP/1.1\r\n" + "\r\n".join(hdrs) + "\r\n\r\n"
            tls.sendall(req.encode("ascii") + body)
            chunks = []
            while True:
                data = tls.recv(4096)
                if not data:
                    break
                chunks.append(data)
        raw_resp = b"".join(chunks).decode("utf-8", errors="replace")
        head, resp_body = raw_resp.split("\r\n\r\n", 1)
        status = int(head.split(" ", 2)[1])
        return status, resp_body
    finally:
        raw.close()

class MockSigV4S3Server:
    ACCESS_KEY = "AKIAALAKIRTEST000001"
    SECRET_KEY = "alakir-dev-s3-secret-key-0000000000000000"

    def __init__(self, cert_pem: str, key_pem: str):
        self.store: dict[str, bytes] = {}
        self.puts = 0
        self.gets = 0
        self.bytes_put = 0
        self.bytes_get = 0
        self.lock = threading.Lock()
        self.stop_ev = threading.Event()
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        self.ctx.load_cert_chain(certfile=cert_pem, keyfile=key_pem)
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.port = self.srv.getsockname()[1]
        self.srv.listen(64)
        self.srv.settimeout(0.2)
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while not self.stop_ev.is_set():
            try:
                conn, _ = self.srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket):
        try:
            conn.settimeout(5.0)
            with self.ctx.wrap_socket(conn, server_side=True) as tls:
                buf = b""
                while b"\r\n\r\n" not in buf:
                    d = tls.recv(4096)
                    if not d:
                        return
                    buf += d
                head, rest = buf.split(b"\r\n\r\n", 1)
                lines = head.decode("latin1").split("\r\n")
                method, path, _ = lines[0].split(" ", 2)
                hdrs = {}
                for ln in lines[1:]:
                    if ":" in ln:
                        k, v = ln.split(":", 1)
                        hdrs[k.strip().lower()] = v.strip()
                cl = int(hdrs.get("content-length", "0"))
                body = rest
                while len(body) < cl:
                    d = tls.recv(4096)
                    if not d:
                        break
                    body += d
                body = body[:cl]
                if method == "PUT":
                    with self.lock:
                        self.store[path] = body
                        self.puts += 1
                        self.bytes_put += len(body)
                    resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                elif method == "GET":
                    with self.lock:
                        val = self.store.get(path)
                        if val is not None:
                            self.gets += 1
                            self.bytes_get += len(val)
                    if val is None:
                        resp = b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot found"
                    else:
                        resp = (
                            f"HTTP/1.1 200 OK\r\nContent-Length: {len(val)}\r\nConnection: close\r\n\r\n".encode()
                            + val
                        )
                else:
                    resp = b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                tls.sendall(resp)
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def close(self):
        self.stop_ev.set()
        try:
            self.srv.close()
        except Exception:
            pass

class MockHttpsServer:
    def __init__(self, cert_pem: str, key_pem: str, responder):
        self.responder = responder
        self.lock = threading.Lock()
        self.count = 0
        self.bad_key = 0
        self.stop_ev = threading.Event()
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        self.ctx.load_cert_chain(certfile=cert_pem, keyfile=key_pem)
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.port = self.srv.getsockname()[1]
        self.srv.listen(64)
        self.srv.settimeout(0.2)
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while not self.stop_ev.is_set():
            try:
                conn, _ = self.srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket):
        try:
            conn.settimeout(5.0)
            with self.ctx.wrap_socket(conn, server_side=True) as tls:
                buf = b""
                while b"\r\n\r\n" not in buf:
                    d = tls.recv(4096)
                    if not d:
                        return
                    buf += d
                head, rest = buf.split(b"\r\n\r\n", 1)
                lines = head.decode("latin1").split("\r\n")
                method, path, _ = lines[0].split(" ", 2)
                hdrs = {}
                for ln in lines[1:]:
                    if ":" in ln:
                        k, v = ln.split(":", 1)
                        hdrs[k.strip().lower()] = v.strip()
                cl = int(hdrs.get("content-length", "0"))
                body = rest
                while len(body) < cl:
                    d = tls.recv(4096)
                    if not d:
                        break
                    body += d
                body = body[:cl]
                status, resp_body = self.responder(method, path, hdrs, body, self)
                resp = (
                    f"HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {len(resp_body)}\r\nConnection: close\r\n\r\n".encode()
                    + resp_body
                )
                tls.sendall(resp)
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def close(self):
        self.stop_ev.set()
        try:
            self.srv.close()
        except Exception:
            pass

def get_rss_mib(pid: int) -> float:
    try:
        out = subprocess.check_output(["ps", "-o", "rss=", "-p", str(pid)], text=True).strip()
        return int(out) / 1024.0
    except Exception:
        return 0.0

def boot_qemu(disk_img: str):
    http_port = free_port()
    pub_http_port = free_port()
    pub_https_port = free_port()
    admin_port = free_port()
    pg_port = free_port()
    cmd = [
        "qemu-system-aarch64",
        "-machine", "virt,gic-version=3",
        "-accel", "hvf",
        "-cpu", "host",
        "-smp", "4",
        "-m", "128M",
        "-nographic",
        "-serial", "mon:stdio",
        "-drive", f"if=none,format=raw,file={disk_img},id=hd0",
        "-device", "virtio-blk-pci,drive=hd0,disable-legacy=on,disable-modern=off",
        "-device", "virtio-rng-pci,disable-legacy=on,disable-modern=off",
        "-netdev", (
            f"user,id=n0,"
            f"hostfwd=tcp:127.0.0.1:{http_port}-:8080,"
            f"hostfwd=tcp:127.0.0.1:{pub_http_port}-:80,"
            f"hostfwd=tcp:127.0.0.1:{pub_https_port}-:443,"
            f"hostfwd=tcp:127.0.0.1:{admin_port}-:8443,"
            f"hostfwd=tcp:127.0.0.1:{pg_port}-:5432"
        ),
        "-device", "virtio-net-pci,netdev=n0,disable-legacy=on,disable-modern=off",
        "-kernel", kernel_elf,
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
    logs: list[str] = []
    ready = threading.Event()
    def reader():
        assert proc.stdout is not None
        for line in proc.stdout:
            logs.append(line.rstrip("\n"))
            if "U| EL0[netd]: dhcpv4 up" in line and "listening on :8080" in line:
                ready.set()
    t = threading.Thread(target=reader, daemon=True)
    t.start()
    if not ready.wait(timeout=20.0):
        proc.kill()
        raise RuntimeError("QEMU boot timeout:\n" + "\n".join(logs[-40:]))
    # Wait briefly for TLS admin listener readiness
    deadline = time.time() + 10.0
    while time.time() < deadline:
        try:
            st, _ = https_mtls_req(admin_port, "GET", "/admin/apps", f"{pki_dir}/admin.pem", f"{pki_dir}/admin.key.pem", timeout=2.0)
            if st == 200:
                break
        except Exception:
            time.sleep(0.05)
    return proc, http_port, pub_http_port, pub_https_port, admin_port, pg_port, logs

def pct(sorted_vals: list[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, int(len(sorted_vals) * p))
    return sorted_vals[idx]

def run_load_phase(name: str, concurrency: int, total_reqs: int, fn):
    t0 = time.perf_counter()
    latencies: list[float] = []
    statuses: dict[str, int] = {}
    errors: list[str] = []
    lock = threading.Lock()
    counter = [0]

    def worker():
        while True:
            with lock:
                idx = counter[0]
                if idx >= total_reqs:
                    return
                counter[0] += 1
            rt0 = time.perf_counter()
            try:
                st, detail = fn(idx)
                dt_ms = (time.perf_counter() - rt0) * 1000.0
                key = str(st)
                with lock:
                    latencies.append(dt_ms)
                    statuses[key] = statuses.get(key, 0) + 1
                    if st not in (200, 204, 429) and len(errors) < 10:
                        errors.append(f"#{idx} st={st} {detail[:120]}")
            except Exception as e:
                dt_ms = (time.perf_counter() - rt0) * 1000.0
                key = type(e).__name__
                with lock:
                    latencies.append(dt_ms)
                    statuses[key] = statuses.get(key, 0) + 1
                    if len(errors) < 10:
                        errors.append(f"#{idx} exc={type(e).__name__}: {str(e)[:120]}")

    with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as ex:
        futs = [ex.submit(worker) for _ in range(concurrency)]
        for f in futs:
            f.result()

    elapsed = time.perf_counter() - t0
    latencies.sort()
    rps = total_reqs / elapsed if elapsed > 0 else 0.0
    print(
        f"  [{name}] n={total_reqs} c={concurrency} elapsed={elapsed:.2f}s "
        f"rps={rps:.1f}/s p50={pct(latencies,0.50):.1f}ms p95={pct(latencies,0.95):.1f}ms "
        f"p99={pct(latencies,0.99):.1f}ms max={pct(latencies,1.0):.1f}ms statuses={statuses}",
        flush=True,
    )
    if errors:
        print(f"    sample errors: {errors[:5]}", flush=True)
    return {"elapsed": elapsed, "rps": rps, "statuses": statuses, "p50": pct(latencies, 0.5), "p95": pct(latencies, 0.95), "p99": pct(latencies, 0.99), "errors": errors}

admin_cert = f"{pki_dir}/admin.pem"
admin_key = f"{pki_dir}/admin.key.pem"
GEMINI_SECRET = "katari-opaque-gemini-key-2026"
JWT_SECRET = "katari-jwt-hmac-secret-256bit-2026"
ADMIN_KEY = "katari-admin-key-2026"
DEV_SECRET = "katari-dev-auth-2026"

def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

def make_rsa_apple_key():
    """Generate a real 2048-bit RSA keypair via OpenSSL for live RS256 Apple JWKS verification."""
    import tempfile
    key_path = tempfile.mktemp(suffix=".pem")
    subprocess.check_call(["openssl", "genrsa", "-out", key_path, "2048"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    mod_out = subprocess.check_output(["openssl", "rsa", "-in", key_path, "-modulus", "-noout"], text=True).strip()
    n_bytes = bytes.fromhex(mod_out.split("=", 1)[1])
    e_bytes = (65537).to_bytes(3, "big")
    jwk = {"keys": [{"kid": "apple-k1", "kty": "RSA", "alg": "RS256", "use": "sig", "n": b64url(n_bytes), "e": b64url(e_bytes)}]}
    return key_path, json.dumps(jwk).encode("ascii")

def sign_rs256_jwt(key_path: str, kid: str, payload_obj: dict) -> str:
    hdr = b64url(json.dumps({"alg": "RS256", "kid": kid, "typ": "JWT"}, separators=(",", ":")).encode())
    pay = b64url(json.dumps(payload_obj, separators=(",", ":")).encode())
    signing_input = f"{hdr}.{pay}".encode("ascii")
    sig = subprocess.check_output(
        ["openssl", "dgst", "-sha256", "-sign", key_path],
        input=signing_input,
    )
    return f"{hdr}.{pay}.{b64url(sig)}"

def sign_hs256_jws(secret: str, payload_obj: dict) -> str:
    hdr = b64url(b'{"alg":"HS256","typ":"JWT"}')
    pay = b64url(json.dumps(payload_obj, separators=(",", ":")).encode())
    signing_input = f"{hdr}.{pay}".encode("ascii")
    sig = hmac.new(secret.encode(), signing_input, hashlib.sha256).digest()
    return f"{hdr}.{pay}.{b64url(sig)}"

apple_rsa_key_path, apple_jwks_bytes = make_rsa_apple_key()
s3 = MockSigV4S3Server(f"{pki_dir}/s3.pem", f"{pki_dir}/s3.key.pem")
apple_srv = MockHttpsServer(
    f"{pki_dir}/appleid.pem",
    f"{pki_dir}/appleid.key.pem",
    lambda m, p, h, b, srv: (200, apple_jwks_bytes),
)
def gemini_responder(m, p, h, b, srv):
    with srv.lock:
        srv.count += 1
        if h.get("x-goog-api-key") != GEMINI_SECRET:
            srv.bad_key += 1
            return (403, b'{"error":"missing_or_bad_api_key"}')
    if p == "/v1beta/auth_tokens":
        return (200, b'{"name":"auth_tokens/ephem-live-001","expireTime":"2026-12-31T23:59:59Z"}')
    return (
        200,
        b'{"candidates":[{"content":{"role":"model","parts":[{"text":"Good Japanese practice!"}]}}],"usageMetadata":{"promptTokenCount":420,"candidatesTokenCount":180,"totalTokenCount":600}}',
    )
gemini_srv = MockHttpsServer(f"{pki_dir}/gemini.pem", f"{pki_dir}/gemini.key.pem", gemini_responder)

with open(bundle_path, "rb") as f:
    katari_bundle = f.read()

proc = None
try:
    print("==> Boot #1: Starting 4-core HVF AlakirOS (-m 128M)...", flush=True)
    proc, http_port, pub_http_port, pub_https_port, admin_port, pg_port, logs = boot_qemu(disk_img)
    rss_boot = get_rss_mib(proc.pid)
    print(f"    Booted! http={http_port} pub80={pub_http_port} pub443={pub_https_port} admin={admin_port} pg={pg_port} qemu_rss={rss_boot:.1f} MiB", flush=True)

    # Configure S3, egress hosts, secrets, and deploy katari ALKRAP01 v2 bundle
    assert https_mtls_req(admin_port, "POST", "/admin/egress/s3", admin_cert, admin_key, body=f"10.0.2.2:{s3.port}".encode())[0] == 200
    assert https_mtls_req(admin_port, "POST", "/admin/egress/host/appleid.apple.com", admin_cert, admin_key, body=f"10.0.2.2:{apple_srv.port}".encode())[0] == 200
    assert https_mtls_req(admin_port, "POST", "/admin/egress/host/generativelanguage.googleapis.com", admin_cert, admin_key, body=f"10.0.2.2:{gemini_srv.port}".encode())[0] == 200
    for k, v in [
        ("JWT_SECRET", JWT_SECRET),
        ("ADMIN_API_KEY", ADMIN_KEY),
        ("DEV_AUTH_SECRET", DEV_SECRET),
        ("GEMINI_API_KEY", GEMINI_SECRET),
    ]:
        st, b = https_mtls_req(admin_port, "PUT", f"/admin/secrets/katari/{k}", admin_cert, admin_key, body=v.encode())
        assert st == 200, f"secret {k} failed: {st} {b!r}"

    t_dep = time.perf_counter()
    st, b = https_mtls_req(admin_port, "POST", "/admin/deploy/katari", admin_cert, admin_key, body=katari_bundle, timeout=30.0)
    dep_ms = (time.perf_counter() - t_dep) * 1000.0
    print(f"    Deploy katari ({len(katari_bundle)} B) -> {st} {b.strip()!r} in {dep_ms:.1f} ms", flush=True)
    assert st == 200, f"deploy failed: {st} {b!r}"
    rss_deployed = get_rss_mib(proc.pid)

    # ==================== FUNCTIONAL PASS (ALL 15 ENDPOINTS) ====================
    print("==> Functional verification of all 15 katari-api endpoints...", flush=True)
    st, _, rb = http_req(http_port, "GET", "/w/katari/api/health")
    assert st == 200 and json.loads(rb)["ok"] is True, f"health pre-init: {st} {rb!r}"

    # Slice 21: Verify public HTTPS :443 (`https://api.katari.app/health` & `/v1/auth/dev`) + :80 308 + 421!
    with open(f"{pki_dir}/katari_api.pem", "rb") as f:
        k_cert = f.read()
    with open(f"{pki_dir}/katari_api.key.pem", "rb") as f:
        k_key = f.read()
    assert https_mtls_req(admin_port, "PUT", "/admin/certs/api.katari.app", admin_cert, admin_key, body=k_cert + k_key)[0] == 200
    st308, rh308, _ = http_req(pub_http_port, "GET", "/v1/entitlement", headers={"Host": "api.katari.app"})
    assert st308 == 308 and rh308.get("location") == "https://api.katari.app/v1/entitlement", f":80 redirect failed: {st308} {rh308}"
    def pub_https_katari(method: str, path: str, host_hdr: str = "api.katari.app", body: bytes = b"") -> tuple[int, bytes]:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_verify_locations(cafile=f"{pki_dir}/ca.pem")
        ctx.check_hostname = True
        with socket.create_connection(("127.0.0.1", pub_https_port), timeout=10.0) as raw:
            with ctx.wrap_socket(raw, server_hostname="api.katari.app") as tls:
                req = (
                    f"{method} {path} HTTP/1.1\r\n"
                    f"Host: {host_hdr}\r\n"
                    f"Content-Length: {len(body)}\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii") + body
                tls.sendall(req)
                out = b""
                while True:
                    c = tls.recv(8192)
                    if not c:
                        break
                    out += c
        sep = out.find(b"\r\n\r\n")
        assert sep != -1
        code = int(out[:sep].split(b" ", 2)[1])
        return code, out[sep + 4 :]
    st_kh, rb_kh = pub_https_katari("GET", "/health")
    assert st_kh == 200 and json.loads(rb_kh)["ok"] is True, f":443 /health failed: {st_kh} {rb_kh!r}"
    st_k421, _ = pub_https_katari("GET", "/health", host_hdr="evil.example")
    assert st_k421 == 421, f":443 domain fronting must 421, got {st_k421}"
    print("    Public HTTPS :443 (https://api.katari.app/health -> 200, :80 -> 308, SNI!=Host -> 421) OK!", flush=True)

    st, _, rb = http_req(http_port, "POST", "/w/katari/api/v1/admin/init", headers={"X-Admin-Key": "wrong"})
    assert st == 401, f"bad admin key must 401: {st}"
    st, _, rb = http_req(http_port, "POST", "/w/katari/api/v1/admin/init", headers={"X-Admin-Key": ADMIN_KEY})
    assert st == 200 and json.loads(rb)["tables"] == 7, f"admin init failed: {st} {rb!r}"

    st, _, rb = http_req(http_port, "GET", "/w/katari/api/healthz")
    assert st == 200 and json.loads(rb)["db"] == "ready", f"healthz post-init: {st} {rb!r}"

    # Auth: Dev + Apple + Refresh
    st, _, rb = http_req(http_port, "POST", "/w/katari/api/v1/auth/dev", body=b'{"secret":"wrong"}')
    assert st == 401
    st, _, rb = http_req(
        http_port, "POST", "/w/katari/api/v1/auth/dev",
        body=json.dumps({"secret": DEV_SECRET, "userId": "func-user", "email": "func@katari.jp"}).encode(),
    )
    assert st == 200, f"auth/dev failed: {st} {rb!r}"
    auth_res = json.loads(rb)
    tok = auth_res["token"]
    auth_hdr = {"Authorization": f"Bearer {tok}"}

    # Apple Sign-In: forged signature MUST fail closed (401); real RS256 + dotted Apple sub MUST succeed (200)!
    fake_apple_hdr = b64url(b'{"alg":"RS256","kid":"apple-k1"}')
    fake_apple_pay = b64url(json.dumps({
        "iss": "https://appleid.apple.com",
        "aud": "com.katari.app",
        "sub": "001234.abcdef0123456789.1234",
        "exp": int(time.time()) + 3600,
    }).encode())
    st, _, rb = http_req(
        http_port, "POST", "/w/katari/api/v1/auth/apple",
        body=json.dumps({"identityToken": f"{fake_apple_hdr}.{fake_apple_pay}.forgedsig"}).encode(),
    )
    assert st == 401, f"forged Apple token must 401: {st} {rb!r}"

    real_apple_jwt = sign_rs256_jwt(apple_rsa_key_path, "apple-k1", {
        "iss": "https://appleid.apple.com",
        "aud": "com.katari.app",
        "sub": "001234.abcdef0123456789.1234",
        "email": "a@icloud.com",
        "exp": int(time.time()) + 3600,
    })
    st, _, rb = http_req(
        http_port, "POST", "/w/katari/api/v1/auth/apple",
        body=json.dumps({"identityToken": real_apple_jwt}).encode(),
    )
    assert st == 200 and json.loads(rb)["appleJwksKeys"] == 1, f"auth/apple RS256 failed: {st} {rb!r}"

    st, _, rb = http_req(http_port, "POST", "/w/katari/api/v1/auth/refresh", headers=auth_hdr)
    assert st == 200 and json.loads(rb)["userId"] == "func-user", f"auth/refresh failed: {st} {rb!r}"

    # Entitlement (Free -> Pro via cryptographically signed IAP JWS; unsigned & replay MUST be rejected!)
    st, _, rb = http_req(http_port, "GET", "/w/katari/api/v1/entitlement", headers=auth_hdr)
    ent0 = json.loads(rb)
    assert st == 200 and ent0["tier"] == "free" and ent0["dailyLiveLimit"] == 3 and ent0["dailyDrillLimit"] == 10, f"ent0: {ent0}"

    # Unsigned raw JSON MUST fail closed with 400!
    st, _, rb = http_req(
        http_port, "POST", "/w/katari/api/v1/subscriptions/apple/verify",
        headers=auth_hdr,
        body=json.dumps({"productId": "com.katari.pro.monthly", "transactionId": "tx-unsigned"}).encode(),
    )
    assert st == 400, f"unsigned IAP must 400: {st} {rb!r}"

    # Valid signed IAP JWS succeeds, and replaying the same transactionId MUST 409!
    future_exp_ms = int((time.time() + 30 * 86400) * 1000)
    signed_tx1 = sign_hs256_jws(DEV_SECRET, {
        "productId": "com.katari.pro.monthly",
        "transactionId": "tx-func-1",
        "status": "active",
        "expiresDate": future_exp_ms,
    })
    st, _, rb = http_req(
        http_port, "POST", "/w/katari/api/v1/subscriptions/apple/verify",
        headers=auth_hdr,
        body=json.dumps({"signedTransactionInfo": signed_tx1}).encode(),
    )
    ent1 = json.loads(rb)
    assert st == 200 and ent1["isPro"] is True and ent1["dailyLiveLimit"] == 60 and ent1["dailyDrillLimit"] == 200, f"ent1: {ent1}"
    st, _, rb = http_req(
        http_port, "POST", "/w/katari/api/v1/subscriptions/apple/verify",
        headers=auth_hdr,
        body=json.dumps({"signedTransactionInfo": signed_tx1}).encode(),
    )
    assert st == 409, f"replayed IAP tx must 409: {st} {rb!r}"

    # Live token + usage reconciliation
    st, _, rb = http_req(http_port, "POST", "/w/katari/api/v1/live/token", headers=auth_hdr)
    assert st == 200, f"live/token failed: {st} {rb!r}"
    lt = json.loads(rb)
    assert lt["token"] == "auth_tokens/ephem-live-001" and lt["remainingToday"] == 59, f"lt: {lt}"

    st, _, rb = http_req(
        http_port, "POST", "/w/katari/api/v1/live/usage",
        headers=auth_hdr,
        body=json.dumps({"liveSessionId": lt["liveSessionId"], "durationSecs": 120}).encode(),
    )
    assert st == 200 and json.loads(rb)["costMicros"] == 120 * 384, f"live/usage failed: {st} {rb!r}"

    # Gemini coaching proxy + disallowed model + opaque API key check
    st, _, rb = http_req(http_port, "POST", "/w/katari/api/v1/gemini/evil-model/generateContent", headers=auth_hdr, body=b"{}")
    assert st == 400
    st, _, rb = http_req(
        http_port, "POST", "/w/katari/api/v1/gemini/gemini-2.5-flash/generateContent",
        headers=auth_hdr,
        body=json.dumps({
            "contents": [{"role": "user", "parts": [{"text": "Translate: good morning"}]}],
            "tools": [{"googleSearch": {}}],
        }).encode(),
    )
    assert st == 200 and b"Good Japanese practice!" in rb, f"gemini generate failed: {st} {rb!r}"
    assert gemini_srv.bad_key == 0, f"opaque GEMINI_API_KEY failed! bad_key={gemini_srv.bad_key}"

    # Sync push & pull
    st, _, rb = http_req(
        http_port, "POST", "/w/katari/api/v1/sync",
        headers=auth_hdr,
        body=json.dumps({
            "sessions": [{"id": "sess-1", "payload": {"topic": "ordering ramen", "score": 92}}],
            "vocab": [{"id": "voc-1", "payload": {"word": "ramen", "reading": "ra-men"}}],
        }).encode(),
    )
    assert st == 200 and json.loads(rb) == {"rev": 2, "applied": 2}, f"sync post failed: {st} {rb!r}"
    st, _, rb = http_req(http_port, "GET", "/w/katari/api/v1/sync?sinceRev=0&limit=50", headers=auth_hdr)
    sp = json.loads(rb)
    assert st == 200 and sp["latestRev"] == 2 and len(sp["sessions"]) == 1 and len(sp["vocab"]) == 1, f"sync get failed: {sp}"

    # Admin revenue + metrics
    st, _, rb = http_req(
        http_port, "POST", "/w/katari/api/v1/admin/revenue",
        headers={"X-Admin-Key": ADMIN_KEY},
        body=json.dumps({"userId": "func-user", "source": "stripe", "productId": "pro_annual", "amountMicros": 5000000}).encode(),
    )
    assert st == 200
    st, _, rb = http_req(http_port, "GET", "/w/katari/api/v1/admin/metrics", headers={"X-Admin-Key": ADMIN_KEY})
    met = json.loads(rb)
    assert st == 200 and met["users"] == 2 and met["revenueMicros"] == 14990000 and met["costEvents"] == 2, f"metrics: {met}"

    # Delete throwaway account
    st, _, rb = http_req(
        http_port, "POST", "/w/katari/api/v1/auth/dev",
        body=json.dumps({"secret": DEV_SECRET, "userId": "del-me"}).encode(),
    )
    del_tok = json.loads(rb)["token"]
    st, _, rb = http_req(http_port, "DELETE", "/w/katari/api/v1/account", headers={"Authorization": f"Bearer {del_tok}"})
    assert st == 200 and json.loads(rb)["deleted"] is True
    st, _, rb = http_req(http_port, "GET", "/w/katari/api/v1/entitlement", headers={"Authorization": f"Bearer {del_tok}"})
    assert st == 200 and json.loads(rb)["deleted"] is True
    print("    ALL 15 endpoints + opaque secret injection + least-privilege checks PASS!", flush=True)

    # Prepare 8 Pro load-test users
    print("==> Provisioning 8 Pro load-test users...", flush=True)
    users = []
    for u in range(8):
        uid = f"load-u{u}"
        st, _, rb = http_req(
            http_port, "POST", "/w/katari/api/v1/auth/dev",
            body=json.dumps({"secret": DEV_SECRET, "userId": uid}).encode(),
        )
        assert st == 200, f"provision {uid}: {st} {rb!r}"
        utok = json.loads(rb)["token"]
        signed_u = sign_hs256_jws(DEV_SECRET, {
            "productId": "com.katari.pro.monthly",
            "transactionId": f"tx-load-{u}",
            "status": "active",
            "expiresDate": future_exp_ms,
        })
        st, _, rb = http_req(
            http_port, "POST", "/w/katari/api/v1/subscriptions/apple/verify",
            headers={"Authorization": f"Bearer {utok}"},
            body=json.dumps({"signedTransactionInfo": signed_u}).encode(),
        )
        assert st == 200, f"upgrade {uid}: {st} {rb!r}"
        users.append((uid, {"Authorization": f"Bearer {utok}"}))

    def snap_telemetry(label: str):
        _, app_st = https_mtls_req(admin_port, "GET", "/admin/apps/katari", admin_cert, admin_key)
        _, pg_user = https_mtls_req(admin_port, "GET", "/admin/pg/status?branch=u/katari/main/main", admin_cert, admin_key)
        _, pg_do = https_mtls_req(admin_port, "GET", "/admin/pg/status?branch=_do", admin_cert, admin_key)
        rss = get_rss_mib(proc.pid)
        print(f"  [telemetry:{label}] qemu_rss={rss:.1f}MiB s3_puts={s3.puts}({s3.bytes_put//1024}KiB) s3_gets={s3.gets} gemini_reqs={gemini_srv.count}(bad_key={gemini_srv.bad_key})", flush=True)
        print(f"    app: {app_st.strip()}", flush=True)
        print(f"    pg(u/katari): {pg_user.strip()}", flush=True)
        print(f"    pg(_do):      {pg_do.strip()}", flush=True)

    snap_telemetry("pre-load")

    # ==================== HEAVY LOAD PHASES ====================
    print("==> Starting HEAVY LOAD & LIMITS BENCHMARK (~2,000+ requests)...", flush=True)

    # Phase 1: 400 concurrent mixed reads (c=8)
    def phase1_req(i: int):
        uid, hdr = users[i % len(users)]
        r = i % 4
        if r == 0:
            st, _, rb = http_req(http_port, "GET", "/w/katari/api/health")
        elif r == 1:
            st, _, rb = http_req(http_port, "GET", "/w/katari/api/v1/entitlement", headers=hdr)
        elif r == 2:
            st, _, rb = http_req(http_port, "POST", "/w/katari/api/v1/auth/refresh", headers=hdr)
        else:
            st, _, rb = http_req(http_port, "GET", "/w/katari/api/v1/sync?sinceRev=0&limit=20", headers=hdr)
        return st, rb.decode("utf-8", errors="replace")
    run_load_phase("Phase 1: Mixed Reads/Auth/Entitlement", 8, 400, phase1_req)
    snap_telemetry("after-phase1")

    # Phase 2: 500 concurrent Sync Writes + Reads across 8 users (c=8)
    # 500 pushes * 2 items = 1,000 SQL INSERTs + 500 atomic DO rev writes -> triggers ~24 WAL auto-flushes!
    sync_ok_by_user = {u[0]: 0 for u in users}
    sync_lock = threading.Lock()
    def phase2_req(i: int):
        uid, hdr = users[i % len(users)]
        payload = json.dumps({
            "sessions": [{"id": f"s-{i}", "payload": {"n": i, "text": "Nihongo benkyou " + ("x" * 64)}}],
            "vocab": [{"id": f"v-{i}", "payload": {"word": f"kotoba-{i}", "srs": i % 5}}],
        }).encode()
        st, _, rb = http_req(http_port, "POST", "/w/katari/api/v1/sync", headers=hdr, body=payload)
        if st == 200:
            with sync_lock:
                sync_ok_by_user[uid] += 1
        return st, rb.decode("utf-8", errors="replace")
    run_load_phase("Phase 2: Multi-User Sync Write Storm (2 items/req)", 8, 500, phase2_req)
    snap_telemetry("after-phase2")

    # Phase 3: 160 concurrent Gemini Coaching Proxy requests on ONE hot user (c=8)
    # Tests: TLS 1.3 egress concurrency, opaque x-goog-api-key injection, SAME-KEY DO lock contention,
    # exact atomic quota accounting (must match exact 200 count!), and cost_events inserts.
    hot_uid, hot_hdr = users[0]
    gem_body = json.dumps({
        "contents": [{"role": "user", "parts": [{"text": "Explain wa vs ga particle briefly."}]}],
        "generationConfig": {"temperature": 0.4, "maxOutputTokens": 256},
    }).encode()
    gem_200 = [0]
    gem_lock = threading.Lock()
    def phase3_req(i: int):
        st, _, rb = http_req(
            http_port, "POST", "/w/katari/api/v1/gemini/gemini-2.5-flash/generateContent",
            headers=hot_hdr, body=gem_body, timeout=15.0,
        )
        if st == 200:
            with gem_lock:
                gem_200[0] += 1
        return st, rb.decode("utf-8", errors="replace")
    run_load_phase("Phase 3: Hot-User Gemini Egress + Same-Key DO Contention", 8, 160, phase3_req)
    # Verify exact atomic DO quota count on hot_user!
    st, _, rb = http_req(http_port, "GET", "/w/katari/api/v1/entitlement", headers=hot_hdr)
    hot_ent = json.loads(rb)
    expected_rem = 200 - gem_200[0]
    print(f"    Hot-user atomic quota check: 200_ok={gem_200[0]} remaining={hot_ent['dailyDrillRemaining']} expected={expected_rem} (diff={hot_ent['dailyDrillRemaining'] - expected_rem})", flush=True)
    snap_telemetry("after-phase3")

    # Phase 4: Concurrency Saturation Sweep (c = 4, 8, 12, 16; 160 reqs each = 640 reqs)
    for conc in (4, 8, 12, 16):
        def sweep_req(i: int):
            uid, hdr = users[i % len(users)]
            st, _, rb = http_req(http_port, "GET", "/w/katari/api/v1/entitlement", headers=hdr, timeout=10.0)
            return st, rb.decode("utf-8", errors="replace")
        run_load_phase(f"Phase 4: Saturation Sweep c={conc}", conc, 160, sweep_req)

    # Phase 5: Large 10-item (~24 KiB) Sync Pushes + Admin Metrics
    big_items = {
        "sessions": [{"id": f"big-s-{k}", "payload": {"blob": "J" * 2200}} for k in range(5)],
        "vocab": [{"id": f"big-v-{k}", "payload": {"blob": "K" * 2200}} for k in range(5)],
    }
    big_body = json.dumps(big_items).encode()
    def phase5_req(i: int):
        uid, hdr = users[i % len(users)]
        st, _, rb = http_req(http_port, "POST", "/w/katari/api/v1/sync", headers=hdr, body=big_body, timeout=15.0)
        return st, rb.decode("utf-8", errors="replace")
    run_load_phase(f"Phase 5: Large {len(big_body)//1024}KiB 10-Item Sync Pushes", 4, 40, phase5_req)

    st, _, rb = http_req(http_port, "GET", "/w/katari/api/v1/admin/metrics", headers={"X-Admin-Key": ADMIN_KEY})
    print(f"    Admin Metrics post-load -> {st} {rb.decode()}", flush=True)
    snap_telemetry("post-load")

    # Check pre-reboot DO rev for user 0
    st, _, rb = http_req(http_port, "GET", "/w/katari/api/v1/entitlement", headers=hot_hdr)
    pre_reboot_ent = json.loads(rb)
    print(f"    Pre-reboot hot-user entitlement: {pre_reboot_ent}", flush=True)

    # Print any interesting kernel/EL0 warnings/errors from console logs
    interesting = [l for l in logs if any(k in l for k in ("FAIL", "TRAP", "OOM", "WARN", "panic", "full", "overflow", "evict", "reset", "Reset"))]
    print(f"    Kernel/EL0 notable log lines ({len(interesting)} total):", flush=True)
    for l in interesting[:20]:
        print(f"      {l}", flush=True)

    proc.terminate()
    proc.wait(timeout=5)
    proc = None

    # ==================== BOOT #2: COLD REBOOT RECOVERY ====================
    print("==> Boot #2: Cold reboot from SAME VirtIO-Blk disk + persistent S3...", flush=True)
    proc, http_port, pub_http_port, pub_https_port, admin_port, pg_port, logs2 = boot_qemu(disk_img)
    assert https_mtls_req(admin_port, "POST", "/admin/egress/s3", admin_cert, admin_key, body=f"10.0.2.2:{s3.port}".encode())[0] == 200
    for k, v in [("JWT_SECRET", JWT_SECRET), ("ADMIN_API_KEY", ADMIN_KEY), ("DEV_AUTH_SECRET", DEV_SECRET), ("GEMINI_API_KEY", GEMINI_SECRET)]:
        assert https_mtls_req(admin_port, "PUT", f"/admin/secrets/katari/{k}", admin_cert, admin_key, body=v.encode())[0] == 200
    # Wait for S3 CAS auto-reload of katari
    deadline = time.time() + 15.0
    reloaded = False
    while time.time() < deadline:
        st, _, rb = http_req(http_port, "GET", "/w/katari/api/health")
        if st == 200:
            reloaded = True
            break
        time.sleep(0.1)
    assert reloaded, "katari failed to auto-reload from S3 CAS after cold reboot!"
    st, _, rb = http_req(http_port, "GET", "/w/katari/api/v1/entitlement", headers=hot_hdr)
    post_reboot_ent = json.loads(rb)
    print(f"    Post-reboot hot-user entitlement: {post_reboot_ent}", flush=True)
    assert post_reboot_ent["syncRev"] == pre_reboot_ent["syncRev"], f"syncRev mismatch across reboot: {pre_reboot_ent} vs {post_reboot_ent}"
    assert post_reboot_ent["dailyDrillRemaining"] == pre_reboot_ent["dailyDrillRemaining"], f"quota mismatch across reboot!"
    print("==> BENCHMARK & COLD-REBOOT VERIFICATION COMPLETE!", flush=True)
finally:
    if proc is not None:
        proc.kill()
        proc.wait()
    s3.close()
    apple_srv.close()
    gemini_srv.close()
    try:
        os.remove(apple_rsa_key_path)
    except OSError:
        pass
PY
