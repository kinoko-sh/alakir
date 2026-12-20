#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT_DIR/target}"
BASE_TARGET_DIR="$CARGO_TARGET_DIR"
PROFILE="${PROFILE:-release}"
CARGO_FLAG=""
if [ "$PROFILE" = "release" ]; then
    CARGO_FLAG="--release"
fi

HOST_TRIPLE="$(rustc -vV | sed -n 's/^host: //p')"
TEST_TARGET_DIR="$BASE_TARGET_DIR/test-hooks"
BIN_DIR="$TEST_TARGET_DIR/aarch64-unknown-none/$PROFILE"
CWASM_PATH="$TEST_TARGET_DIR/counter_actor.test-hooks.cwasm"
PKI_DIR="$BASE_TARGET_DIR/pki"

if [ "${SKIP_BUILD:-0}" != "1" ]; then
    echo "==> Running host unit tests (alakir-heap, alakir-os-abi, alakir-app-manifest, alakir-ring, alakir-tls-crypto, alakir-wasm-host, core-raft, mini-neon, alakir-deploy)..."
    cargo test --offline --target "$HOST_TRIPLE" -p alakir-heap -p alakir-os-abi -p alakir-app-manifest -p alakir-ring -p alakir-tls-crypto -p alakir-wasm-host
    cargo test --offline --target "$HOST_TRIPLE" -p alakir-ingressd --lib
    cargo test --offline --manifest-path actors/core-raft/Cargo.toml --target "$HOST_TRIPLE"
    cargo test --offline --manifest-path actors/mini-neon/Cargo.toml --target "$HOST_TRIPLE"
    cargo test --offline --manifest-path actors/katari-api/Cargo.toml --target "$HOST_TRIPLE"
    cargo test --offline --manifest-path crates/alakir-uefi-boot/Cargo.toml --target "$HOST_TRIPLE"
    cargo check --offline --manifest-path crates/alakir-uefi-boot/Cargo.toml --target aarch64-unknown-uefi
    ALAKIR_CARGO_OFFLINE=1 cargo test --offline --manifest-path tools/alakir-deploy/Cargo.toml --target "$HOST_TRIPLE"

    echo "==> Building gen-pki & generating Ed25519 cluster mTLS PKI ($PKI_DIR)..."
    cargo build --offline --manifest-path tools/gen-pki/Cargo.toml \
        --target "$HOST_TRIPLE" --release
    "$BASE_TARGET_DIR/$HOST_TRIPLE/release/gen-pki" "$PKI_DIR"

    echo "==> Building wasm-aot host tool ($HOST_TRIPLE)..."
    cargo build --offline --manifest-path tools/wasm-aot/Cargo.toml \
        --target "$HOST_TRIPLE" --release

    echo "==> Building core-raft + mini-neon Wasm actors (reusing alakir-core::raft + SafekeeperGroup + PageServerCore)..."
    cargo build --offline --manifest-path actors/core-raft/Cargo.toml \
        --target wasm32-unknown-unknown --release
    "$BASE_TARGET_DIR/$HOST_TRIPLE/release/wasm-aot" \
        "$BASE_TARGET_DIR/wasm32-unknown-unknown/release/core_raft.wasm" \
        "$BASE_TARGET_DIR/core_raft.cwasm"
    cargo build --offline --manifest-path actors/mini-neon/Cargo.toml \
        --target wasm32-unknown-unknown --release
    "$BASE_TARGET_DIR/$HOST_TRIPLE/release/wasm-aot" \
        "$BASE_TARGET_DIR/wasm32-unknown-unknown/release/mini_neon.wasm" \
        "$BASE_TARGET_DIR/mini_neon.cwasm"

    echo "==> Verifying production (no test-hooks) actors (v1/v2 + core-raft) + tlsd + netd + kernel compile..."
    cargo build --offline --manifest-path actors/counter-actor/Cargo.toml \
        --target wasm32-unknown-unknown --release
    "$BASE_TARGET_DIR/$HOST_TRIPLE/release/wasm-aot" \
        "$BASE_TARGET_DIR/wasm32-unknown-unknown/release/counter_actor.wasm" \
        "$BASE_TARGET_DIR/counter_actor.cwasm"
    cargo build --offline --manifest-path actors/counter-actor/Cargo.toml \
        --target wasm32-unknown-unknown --features actor-v2 --release
    "$BASE_TARGET_DIR/$HOST_TRIPLE/release/wasm-aot" \
        "$BASE_TARGET_DIR/wasm32-unknown-unknown/release/counter_actor.wasm" \
        "$BASE_TARGET_DIR/counter_actor_v2.cwasm"
    ALAKIR_PKI_DIR="$PKI_DIR" \
    ALAKIR_COUNTER_CWASM="$BASE_TARGET_DIR/counter_actor.cwasm" \
    ALAKIR_COUNTER_V2_CWASM="$BASE_TARGET_DIR/counter_actor_v2.cwasm" \
    ALAKIR_CORE_RAFT_CWASM="$BASE_TARGET_DIR/core_raft.cwasm" \
    ALAKIR_MINI_NEON_CWASM="$BASE_TARGET_DIR/mini_neon.cwasm" \
        cargo build --offline -p alakir-init -p alakir-supervisor -p alakir-blkd -p alakir-client -p alakir-netd -p alakir-wasm-sys -p alakir-tlsd -p alakir-wasm-worker -p alakir-ingressd $CARGO_FLAG
    PROD_BIN_DIR="$BASE_TARGET_DIR/aarch64-unknown-none/$PROFILE"
    ALAKIR_INIT_ELF="$PROD_BIN_DIR/alakir-init" \
    ALAKIR_SUPERVISOR_ELF="$PROD_BIN_DIR/alakir-supervisor" \
    ALAKIR_BLKD_ELF="$PROD_BIN_DIR/alakir-blkd" \
    ALAKIR_CLIENT_ELF="$PROD_BIN_DIR/alakir-client" \
    ALAKIR_NETD_ELF="$PROD_BIN_DIR/alakir-netd" \
    ALAKIR_WASM_SYS_ELF="$PROD_BIN_DIR/alakir-wasm-sys" \
    ALAKIR_TLSD_ELF="$PROD_BIN_DIR/alakir-tlsd" \
    ALAKIR_WASM_WORKER_ELF="$PROD_BIN_DIR/alakir-wasm-worker" \
    ALAKIR_INGRESSD_ELF="$PROD_BIN_DIR/alakir-ingressd" \
        cargo build --offline -p alakir-kernel $CARGO_FLAG

    echo "==> Building isolated test-hooks artifacts ($TEST_TARGET_DIR)..."
    mkdir -p "$TEST_TARGET_DIR"
    CARGO_TARGET_DIR="$TEST_TARGET_DIR" \
        cargo build --offline --manifest-path actors/counter-actor/Cargo.toml \
        --target wasm32-unknown-unknown --features test-hooks --release
    "$BASE_TARGET_DIR/$HOST_TRIPLE/release/wasm-aot" \
        "$TEST_TARGET_DIR/wasm32-unknown-unknown/release/counter_actor.wasm" \
        "$CWASM_PATH"
    CARGO_TARGET_DIR="$TEST_TARGET_DIR" \
        cargo build --offline --manifest-path actors/counter-actor/Cargo.toml \
        --target wasm32-unknown-unknown --features test-hooks,actor-v2 --release
    "$BASE_TARGET_DIR/$HOST_TRIPLE/release/wasm-aot" \
        "$TEST_TARGET_DIR/wasm32-unknown-unknown/release/counter_actor.wasm" \
        "$TEST_TARGET_DIR/counter_actor_v2.test-hooks.cwasm"
    CARGO_TARGET_DIR="$TEST_TARGET_DIR" \
        cargo build --offline --manifest-path actors/counter-actor/Cargo.toml \
        --target wasm32-unknown-unknown --features test-hooks,actor-v3-broken --release
    "$BASE_TARGET_DIR/$HOST_TRIPLE/release/wasm-aot" \
        "$TEST_TARGET_DIR/wasm32-unknown-unknown/release/counter_actor.wasm" \
        "$TEST_TARGET_DIR/counter_actor_v3.test-hooks.cwasm"
    CARGO_TARGET_DIR="$TEST_TARGET_DIR" \
    ALAKIR_PKI_DIR="$PKI_DIR" \
        cargo build --offline -p alakir-init -p alakir-supervisor -p alakir-blkd -p alakir-client -p alakir-wasm-worker -p alakir-ingressd $CARGO_FLAG
    CARGO_TARGET_DIR="$TEST_TARGET_DIR" \
    ALAKIR_PKI_DIR="$PKI_DIR" \
        cargo build --offline -p alakir-tlsd --features test-hooks $CARGO_FLAG
    CARGO_TARGET_DIR="$TEST_TARGET_DIR" \
    ALAKIR_COUNTER_CWASM="$CWASM_PATH" \
    ALAKIR_COUNTER_V2_CWASM="$TEST_TARGET_DIR/counter_actor_v2.test-hooks.cwasm" \
    ALAKIR_COUNTER_V3_CWASM="$TEST_TARGET_DIR/counter_actor_v3.test-hooks.cwasm" \
    ALAKIR_CORE_RAFT_CWASM="$BASE_TARGET_DIR/core_raft.cwasm" \
    ALAKIR_MINI_NEON_CWASM="$BASE_TARGET_DIR/mini_neon.cwasm" \
        cargo build --offline -p alakir-wasm-sys --features test-hooks $CARGO_FLAG
    CARGO_TARGET_DIR="$TEST_TARGET_DIR" \
        cargo build --offline -p alakir-netd --features test-hooks $CARGO_FLAG
    CARGO_TARGET_DIR="$TEST_TARGET_DIR" \
    ALAKIR_INIT_ELF="$BIN_DIR/alakir-init" \
    ALAKIR_SUPERVISOR_ELF="$BIN_DIR/alakir-supervisor" \
    ALAKIR_BLKD_ELF="$BIN_DIR/alakir-blkd" \
    ALAKIR_CLIENT_ELF="$BIN_DIR/alakir-client" \
    ALAKIR_NETD_ELF="$BIN_DIR/alakir-netd" \
    ALAKIR_WASM_SYS_ELF="$BIN_DIR/alakir-wasm-sys" \
    ALAKIR_TLSD_ELF="$BIN_DIR/alakir-tlsd" \
    ALAKIR_WASM_WORKER_ELF="$BIN_DIR/alakir-wasm-worker" \
    ALAKIR_INGRESSD_ELF="$BIN_DIR/alakir-ingressd" \
        cargo build --offline -p alakir-kernel --features test-hooks $CARGO_FLAG

    echo "==> Building & Ed25519-signing external user-worker Wasm bundles (NOT embedded in OS)..."
    cargo build --offline --manifest-path actors/user-worker/Cargo.toml \
        --target wasm32-unknown-unknown --release
    "$BASE_TARGET_DIR/$HOST_TRIPLE/release/wasm-aot" --sign "$PKI_DIR/deploy.key" demo 1 \
        "$BASE_TARGET_DIR/wasm32-unknown-unknown/release/user_worker.wasm" \
        "$BASE_TARGET_DIR/user_worker_v1.bundle"
    cargo build --offline --manifest-path actors/user-worker/Cargo.toml \
        --target wasm32-unknown-unknown --features v2 --release
    "$BASE_TARGET_DIR/$HOST_TRIPLE/release/wasm-aot" --sign "$PKI_DIR/deploy.key" demo 2 \
        "$BASE_TARGET_DIR/wasm32-unknown-unknown/release/user_worker.wasm" \
        "$BASE_TARGET_DIR/user_worker_v2.bundle"
    cargo build --offline --manifest-path actors/user-worker/Cargo.toml \
        --target wasm32-unknown-unknown --features v3-broken --release
    "$BASE_TARGET_DIR/$HOST_TRIPLE/release/wasm-aot" --sign "$PKI_DIR/deploy.key" demo 3 \
        "$BASE_TARGET_DIR/wasm32-unknown-unknown/release/user_worker.wasm" \
        "$BASE_TARGET_DIR/user_worker_v3_broken.bundle"
    # Signed ALKRWM01 bundle targeting app `multi` at v9 (used to prove ALKRAP01 -> ALKRWM01 downgrade rejection).
    "$BASE_TARGET_DIR/$HOST_TRIPLE/release/wasm-aot" --sign "$PKI_DIR/deploy.key" multi 9 \
        "$BASE_TARGET_DIR/wasm32-unknown-unknown/release/user_worker.wasm" \
        "$BASE_TARGET_DIR/multi_wm01_v9.bundle"

    echo "==> Building alakir-deploy CLI & ALKRAP01 multi-app bundles (v1, v2, v3-broken)..."
    cargo build --offline --manifest-path tools/alakir-deploy/Cargo.toml \
        --target "$HOST_TRIPLE" --release
    ALAKIR_DEPLOY_BIN="$BASE_TARGET_DIR/$HOST_TRIPLE/release/alakir-deploy"
    "$ALAKIR_DEPLOY_BIN" check --manifest "$ROOT_DIR/actors/multi-app/alakir.toml"
    "$ALAKIR_DEPLOY_BIN" build --manifest "$ROOT_DIR/actors/multi-app/alakir.toml" \
        --key "$PKI_DIR/deploy.key" --version 1 --out "$BASE_TARGET_DIR/multi_v1.alkrap"

    # Build multi-app v2 and v3-broken feature variants into self-contained manifest dirs (`wasm = "..."` mode).
    mkdir -p "$BASE_TARGET_DIR/multi-v2" "$BASE_TARGET_DIR/multi-v3-broken"
    cargo build --offline --manifest-path actors/multi-app/Cargo.toml \
        --target wasm32-unknown-unknown --features v2 --release
    cp "$BASE_TARGET_DIR/wasm32-unknown-unknown/release/multi_app.wasm" "$BASE_TARGET_DIR/multi-v2/multi_app.wasm"
    cat > "$BASE_TARGET_DIR/multi-v2/alakir.toml" <<'TOML'
schema = 1
app = "multi"

[db.main]
idle_suspend_ms = 60_000

[worker.edge]
wasm = "multi_app.wasm"
export = "edge"
limits = { max_fuel = 2_000_000, max_memory_kib = 256, max_turns = 4, reply_timeout_ms = 2_000 }
caps.db = ["main:ro"]
caps.egress = ["api.stripe.com"]

[worker.restricted]
wasm = "multi_app.wasm"
export = "restricted"
limits = { max_fuel = 2_000_000, max_memory_kib = 256, max_turns = 4, reply_timeout_ms = 2_000 }
TOML
    "$ALAKIR_DEPLOY_BIN" build --manifest "$BASE_TARGET_DIR/multi-v2/alakir.toml" \
        --key "$PKI_DIR/deploy.key" --version 2 --out "$BASE_TARGET_DIR/multi_v2.alkrap"

    cargo build --offline --manifest-path actors/multi-app/Cargo.toml \
        --target wasm32-unknown-unknown --features v3-broken --release
    cp "$BASE_TARGET_DIR/wasm32-unknown-unknown/release/multi_app.wasm" "$BASE_TARGET_DIR/multi-v3-broken/multi_app.wasm"
    cp "$BASE_TARGET_DIR/multi-v2/alakir.toml" "$BASE_TARGET_DIR/multi-v3-broken/alakir.toml"
    "$ALAKIR_DEPLOY_BIN" build --manifest "$BASE_TARGET_DIR/multi-v3-broken/alakir.toml" \
        --key "$PKI_DIR/deploy.key" --version 3 --out "$BASE_TARGET_DIR/multi_v3_broken.alkrap"

    # Slice 17a + 17b-1 + 17b-2: `schema = 2` granular CapGate + full HTTP v2 envelope + > 320 KiB
    # multi-chunk bundle (`> DEPLOY_SHM_MAX_BUNDLE` = 248 KiB!) (`multi` v3, rolling upgrade from v2!)
    mkdir -p "$BASE_TARGET_DIR/multi-v3-capv2"
    cargo build --offline --manifest-path actors/multi-app/Cargo.toml \
        --target wasm32-unknown-unknown --features v2,large-io,big-bundle,billing-do --release
    cp "$BASE_TARGET_DIR/wasm32-unknown-unknown/release/multi_app.wasm" "$BASE_TARGET_DIR/multi-v3-capv2/multi_app.wasm"
    cat > "$BASE_TARGET_DIR/multi-v3-capv2/alakir.toml" <<'TOML'
schema = 2
app = "multi"
secrets = ["JWT_SECRET", "GEMINI_API_KEY"]

[db.main]
idle_suspend_ms = 60_000

[worker.edge]
wasm = "multi_app.wasm"
export = "edge"
routes = [
  { host = "app.alakir.test", path_prefix = "/echo-large" },
  { host = "app.alakir.test", path_prefix = "/headers" },
  { host = "app.alakir.test", path_prefix = "/hello" },
]
limits = { max_fuel = 4_000_000, max_memory_kib = 2048, max_turns = 4, reply_timeout_ms = 3_500 }
caps.secrets = ["JWT_SECRET"]
caps.db = [
  { db = "main", table = "items", ops = ["ddl", "select", "insert", "update", "delete"], max_rows = 2 },
  { db = "main", table = "ledger", ops = ["ddl", "select"] },
  { db = "main", table = "revenue_events", ops = ["ddl", "select", "insert"] },
  { db = "main", table = "sessions", ops = ["ddl", "insert"] },
  { db = "main", table = "sessions", ops = ["select"], columns = ["id", "rev"] },
]
caps.dos = [
  "billing/bad_ro_write:ro@acct/*",
  "billing/get_entitlement:ro@acct/*",
  "billing/read_ledger:ro@acct/*",
  "billing/trap:ro@acct/*",
  { target = "billing", methods = ["credit", "spoof_ledger"], mode = "rw", key = "acct/*", create = true },
]
caps.egress = [
  { host = "appleid.apple.com", methods = ["GET", "HEAD"], paths = ["/auth/keys"] },
  { host = "generativelanguage.googleapis.com", methods = ["POST"], paths = ["/v1beta/models/*"], inject_secret = { header = "x-goog-api-key", secret = "GEMINI_API_KEY" } },
]

[worker.restricted]
wasm = "multi_app.wasm"
export = "restricted"
routes = [
  { host = "app.alakir.test", path_prefix = "/bump" },
]
limits = { max_fuel = 2_000_000, max_memory_kib = 2048, max_turns = 4, reply_timeout_ms = 2_000 }

[do.billing]
wasm = "multi_app.wasm"
export = "billing"
limits = { max_fuel = 2_000_000, max_memory_kib = 2048, max_turns = 4, reply_timeout_ms = 2_000 }
caps.db = [
  { db = "main", table = "ledger", ops = ["select", "insert"], row_scope = { col = "acct_id", bind = "$self" } },
]
TOML
    "$ALAKIR_DEPLOY_BIN" check --manifest "$BASE_TARGET_DIR/multi-v3-capv2/alakir.toml"
    "$ALAKIR_DEPLOY_BIN" build --manifest "$BASE_TARGET_DIR/multi-v3-capv2/alakir.toml" \
        --key "$PKI_DIR/deploy.key" --version 3 --out "$BASE_TARGET_DIR/multi_v3_capv2.alkrap"
    # Signed v4 schema=1 bundle to verify `AP02 -> AP01` format downgrade is rejected with 409!
    "$ALAKIR_DEPLOY_BIN" build --manifest "$BASE_TARGET_DIR/multi-v2/alakir.toml" \
        --key "$PKI_DIR/deploy.key" --version 4 --out "$BASE_TARGET_DIR/multi_v4_schema1_downgrade.alkrap"
    # Slice 21: Signed separate app `hijack` claiming `(app.alakir.test, /headers)` to prove 409 cross-app route exclusivity!
    mkdir -p "$BASE_TARGET_DIR/hijack-v1"
    cp "$BASE_TARGET_DIR/wasm32-unknown-unknown/release/multi_app.wasm" "$BASE_TARGET_DIR/hijack-v1/multi_app.wasm"
    cat > "$BASE_TARGET_DIR/hijack-v1/alakir.toml" <<'TOML'
schema = 2
app = "hijack"

[worker.edge]
wasm = "multi_app.wasm"
export = "edge"
routes = [
  { host = "app.alakir.test", path_prefix = "/headers" },
]
limits = { max_fuel = 2_000_000, max_memory_kib = 2048, max_turns = 4, reply_timeout_ms = 2_000 }

[worker.restricted]
wasm = "multi_app.wasm"
export = "restricted"
limits = { max_fuel = 2_000_000, max_memory_kib = 2048, max_turns = 4, reply_timeout_ms = 2_000 }

[do.billing]
wasm = "multi_app.wasm"
export = "billing"
limits = { max_fuel = 2_000_000, max_memory_kib = 2048, max_turns = 4, reply_timeout_ms = 2_000 }
TOML
    "$ALAKIR_DEPLOY_BIN" check --manifest "$BASE_TARGET_DIR/hijack-v1/alakir.toml"
    "$ALAKIR_DEPLOY_BIN" build --manifest "$BASE_TARGET_DIR/hijack-v1/alakir.toml" \
        --key "$PKI_DIR/deploy.key" --version 1 --out "$BASE_TARGET_DIR/hijack_v1.alkrap"
fi

KERNEL_ELF="$BIN_DIR/alakir-kernel"

DISK_IMG="$(mktemp)"
trap 'rm -f "$DISK_IMG"' EXIT

# Create fresh 1 MiB raw block disk (zero filesystem).
dd if=/dev/zero of="$DISK_IMG" bs=4096 count=256 status=none

python3 - "$KERNEL_ELF" "$DISK_IMG" "$PKI_DIR" "$BASE_TARGET_DIR" "$HOST_TRIPLE" "$ROOT_DIR" <<'PY'
import concurrent.futures
import http.client
import re
import shutil
import socket
import ssl
import subprocess
import sys
import struct
import threading
import time

kernel_elf, disk_img, pki_dir, bundle_dir, host_triple, root_dir = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5], sys.argv[6]
alakir_deploy_bin = f"{bundle_dir}/{host_triple}/release/alakir-deploy"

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
) -> tuple[int, str]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        resp_body = resp.read().decode("utf-8", errors="replace")
        return resp.status, resp_body
    finally:
        conn.close()

def http_req_full(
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
        resp_hdrs = {k.lower(): v for k, v in resp.getheaders()}
        resp_body = resp.read()
        return resp.status, resp_hdrs, resp_body
    finally:
        conn.close()

def raw_http(port: int, payload: bytes) -> str:
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        s.sendall(payload)
        chunks = []
        while True:
            data = s.recv(4096)
            if not data:
                break
            chunks.append(data)
        return b"".join(chunks).decode("utf-8", errors="replace")

def barrier_http_req(port: int, path: str, barrier: threading.Barrier) -> tuple[int, str]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.connect()
        barrier.wait(timeout=5)
        conn.request("GET", path)
        resp = conn.getresponse()
        body = resp.read().decode("utf-8", errors="replace")
        return resp.status, body
    finally:
        conn.close()

def https_mtls_req(
    port: int,
    method: str,
    path: str,
    cert_pem: str | None = None,
    key_pem: str | None = None,
    body: bytes = b"",
    extra_headers: list[str] | None = None,
) -> tuple[int, str]:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(cafile=f"{pki_dir}/ca.pem")
    if cert_pem and key_pem:
        ctx.load_cert_chain(certfile=cert_pem, keyfile=key_pem)
    raw = socket.create_connection(("127.0.0.1", port), timeout=5)
    try:
        with ctx.wrap_socket(raw, server_hostname="node-1.alakir.internal") as tls:
            hdrs = [f"Host: node-1.alakir.internal", "Connection: close"]
            if body:
                hdrs.append(f"Content-Length: {len(body)}")
            if extra_headers:
                hdrs.extend(extra_headers)
            req = f"{method} {path} HTTP/1.1\r\n" + "\r\n".join(hdrs) + "\r\n\r\n"
            tls.sendall(req.encode("ascii") + body)
            chunks = []
            while True:
                data = tls.recv(4096)
                if not data:
                    break
                chunks.append(data)
        raw_resp = b"".join(chunks).decode("utf-8", errors="replace")
        if "\r\n\r\n" not in raw_resp:
            raise ssl.SSLError(f"incomplete TLS HTTP response: {raw_resp!r}")
        head, resp_body = raw_resp.split("\r\n\r\n", 1)
        status = int(head.split(" ", 2)[1])
        return status, resp_body
    finally:
        raw.close()

class MockSigV4S3Server:
    """Minimal TLS 1.3 HTTPS server verifying real AWS Signature Version 4 (AWS4-HMAC-SHA256)."""
    ACCESS_KEY = "AKIAALAKIRTEST000001"
    SECRET_KEY = "alakir-dev-s3-secret-key-0000000000000000"

    def __init__(
        self,
        cert_pem: str,
        key_pem: str,
        region: str = "us-east-1",
        access_key: str | None = None,
        secret_key: str | None = None,
    ):
        import hashlib, hmac
        self.hashlib = hashlib
        self.hmac = hmac
        self.region = region
        self.access_key = access_key if access_key is not None else self.ACCESS_KEY
        self.secret_key = secret_key if secret_key is not None else self.SECRET_KEY
        self.store: dict[str, bytes] = {}
        self.hosts: list[str] = []
        self.verified_requests = 0
        self.fail_next_put_status: int | None = None
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        self.ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        self.ctx.load_cert_chain(certfile=cert_pem, keyfile=key_pem)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.sock.listen(8)
        self.sock.settimeout(0.2)
        self.stop_evt = threading.Event()
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _verify_sigv4(self, method: str, path: str, headers: dict[str, str], body: bytes) -> bool:
        amz_date = headers.get("x-amz-date", "")
        content_hash = headers.get("x-amz-content-sha256", "")
        auth = headers.get("authorization", "")
        host = headers.get("host", "")
        if len(amz_date) < 8:
            return False
        date_stamp = amz_date[:8]
        actual_hash = self.hashlib.sha256(body).hexdigest()
        if content_hash != actual_hash:
            return False
        def hm(k: bytes, m: str) -> bytes:
            return self.hmac.new(k, m.encode("utf-8"), self.hashlib.sha256).digest()
        kd = hm(("AWS4" + self.secret_key).encode("utf-8"), date_stamp)
        kr = hm(kd, self.region)
        ks = hm(kr, "s3")
        krq = hm(ks, "aws4_request")
        uri, query = (path.split("?", 1) + [""])[:2]
        canon = (
            f"{method}\n{uri}\n{query}\n"
            f"host:{host}\nx-amz-content-sha256:{content_hash}\nx-amz-date:{amz_date}\n\n"
            f"host;x-amz-content-sha256;x-amz-date\n{content_hash}"
        )
        scope = f"{date_stamp}/{self.region}/s3/aws4_request"
        sts = f"AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{self.hashlib.sha256(canon.encode()).hexdigest()}"
        expected_sig = self.hmac.new(krq, sts.encode("utf-8"), self.hashlib.sha256).hexdigest()
        expected_auth = f"AWS4-HMAC-SHA256 Credential={self.access_key}/{scope}, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature={expected_sig}"
        return self.hmac.compare_digest(auth, expected_auth)

    def _handle(self, conn: socket.socket):
        try:
            conn.settimeout(15.0)
            with self.ctx.wrap_socket(conn, server_side=True) as tls:
                buf = b""
                while b"\r\n\r\n" not in buf and len(buf) < 4096:
                    chunk = tls.recv(4096)
                    if not chunk:
                        return
                    buf += chunk
                if b"\r\n\r\n" not in buf:
                    return
                head, rest = buf.split(b"\r\n\r\n", 1)
                lines = head.decode("utf-8", errors="replace").split("\r\n")
                method, path, _ = lines[0].split(" ", 2)
                headers = {}
                for ln in lines[1:]:
                    if ":" in ln:
                        k, v = ln.split(":", 1)
                        headers[k.strip().lower()] = v.strip()
                cl = int(headers.get("content-length", "0"))
                while len(rest) < cl:
                    chunk = tls.recv(16384)
                    if not chunk:
                        break
                    rest += chunk
                body = rest[:cl]
                if not self._verify_sigv4(method, path, headers, body):
                    resp_body = b"sigv4 mismatch\n"
                    tls.sendall(f"HTTP/1.1 403 Forbidden\r\nContent-Length: {len(resp_body)}\r\nConnection: close\r\n\r\n".encode() + resp_body)
                    return
                self.verified_requests += 1
                self.hosts.append(headers.get("host", ""))
                if method == "PUT":
                    if self.fail_next_put_status is not None:
                        st = self.fail_next_put_status
                        self.fail_next_put_status = None
                        resp_body = b"injected s3 failure\n"
                        tls.sendall(f"HTTP/1.1 {st} Internal Server Error\r\nContent-Length: {len(resp_body)}\r\nConnection: close\r\n\r\n".encode() + resp_body)
                    else:
                        self.store[path] = body
                        resp_body = b"stored\n"
                        tls.sendall(f"HTTP/1.1 200 OK\r\nContent-Length: {len(resp_body)}\r\nConnection: close\r\n\r\n".encode() + resp_body)
                elif method == "GET":
                    if path in self.store:
                        resp_body = self.store[path]
                        tls.sendall(f"HTTP/1.1 200 OK\r\nContent-Length: {len(resp_body)}\r\nConnection: close\r\n\r\n".encode() + resp_body)
                    else:
                        resp_body = b"no such key\n"
                        tls.sendall(f"HTTP/1.1 404 Not Found\r\nContent-Length: {len(resp_body)}\r\nConnection: close\r\n\r\n".encode() + resp_body)
                else:
                    tls.sendall(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def _serve(self):
        while not self.stop_evt.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def close(self):
        self.stop_evt.set()
        try:
            self.sock.close()
        except Exception:
            pass
        self.thread.join(timeout=2)

class MockUserHttpsServer:
    """TLS 1.3 HTTPS test server for Slice 18 user `caps.egress` + opaque `inject_secret` E2E."""
    def __init__(self, cert_pem: str, key_pem: str, responder):
        self.responder = responder
        self.requests: list[tuple[str, str, dict[str, str], bytes]] = []
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        self.ctx.load_cert_chain(certfile=cert_pem, keyfile=key_pem)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.sock.listen(8)
        self.sock.settimeout(0.2)
        self.stop_evt = threading.Event()
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _handle(self, conn: socket.socket):
        try:
            conn.settimeout(10.0)
            with self.ctx.wrap_socket(conn, server_side=True) as tls:
                buf = b""
                while b"\r\n\r\n" not in buf and len(buf) < 4096:
                    chunk = tls.recv(4096)
                    if not chunk:
                        return
                    buf += chunk
                if b"\r\n\r\n" not in buf:
                    return
                head, rest = buf.split(b"\r\n\r\n", 1)
                lines = head.decode("utf-8", errors="replace").split("\r\n")
                method, path, _ = lines[0].split(" ", 2)
                headers = {}
                for ln in lines[1:]:
                    if ":" in ln:
                        k, v = ln.split(":", 1)
                        headers[k.strip().lower()] = v.strip()
                cl = int(headers.get("content-length", "0"))
                while len(rest) < cl:
                    chunk = tls.recv(16384)
                    if not chunk:
                        break
                    rest += chunk
                body = rest[:cl]
                self.requests.append((method, path, headers, body))
                res = self.responder(method, path, headers, body)
                if res is None:
                    # Simulate a stalled upstream that never replies until closed.
                    time.sleep(5.0)
                    return
                if isinstance(res, bytes):
                    tls.sendall(res)
                else:
                    status, resp_body = res
                    tls.sendall(
                        f"HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {len(resp_body)}\r\nConnection: close\r\n\r\n".encode()
                        + resp_body
                    )
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def _serve(self):
        while not self.stop_evt.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def close(self):
        self.stop_evt.set()
        try:
            self.sock.close()
        except Exception:
            pass
        self.thread.join(timeout=2)

class PgClient:
    """Minimal native PostgreSQL v3 wire-protocol client (SSLRequest -> Startup -> Simple Query)."""
    import struct

    def __init__(self, port: int, database: str = "main", timeout: float = 8.0):
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=timeout)
        self.sock.settimeout(timeout)
        # 1. Standard libpq/psql SSLRequest -> server replies 'N' (plain TCP).
        self.sock.sendall(self.struct.pack("!II", 8, 80877103))
        ssl_ans = self._recv_exact(1)
        assert ssl_ans == b"N", f"expected PG SSLRequest 'N', got {ssl_ans!r}"
        # 2. StartupMessage (protocol 3.0) with user + database (branch name).
        params = f"user\0alakir\0database\0{database}\0\0".encode("utf-8")
        startup = self.struct.pack("!II", 8 + len(params), 0x00030000) + params
        self.sock.sendall(startup)
        got_auth = False
        while True:
            tag, payload = self._read_msg()
            if tag == b"R":
                assert payload == b"\x00\x00\x00\x00", f"unexpected auth payload {payload!r}"
                got_auth = True
            elif tag == b"S":
                pass
            elif tag == b"Z":
                assert got_auth and payload == b"I", f"bad PG ready state: auth={got_auth} payload={payload!r}"
                break
            elif tag == b"E":
                raise RuntimeError(f"PG startup error: {self._parse_error(payload)}")

    def _recv_exact(self, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise EOFError("PG connection closed unexpectedly")
            buf.extend(chunk)
        return bytes(buf)

    def _read_msg(self) -> tuple[bytes, bytes]:
        hdr = self._recv_exact(5)
        tag = hdr[:1]
        length = self.struct.unpack("!I", hdr[1:5])[0]
        assert length >= 4, f"invalid PG message len {length}"
        payload = self._recv_exact(length - 4)
        return tag, payload

    @staticmethod
    def _parse_error(payload: bytes) -> dict[str, str]:
        fields = {}
        pos = 0
        while pos < len(payload) and payload[pos] != 0:
            code = chr(payload[pos])
            end = payload.index(0, pos + 1)
            fields[code] = payload[pos + 1 : end].decode("utf-8", errors="replace")
            pos = end + 1
        return fields

    def query(self, sql: str) -> tuple[list[tuple[str, ...]], str | None, dict[str, str] | None]:
        raw = sql.encode("utf-8") + b"\0"
        self.sock.sendall(b"Q" + self.struct.pack("!I", 4 + len(raw)) + raw)
        rows: list[tuple[str, ...]] = []
        tag_str: str | None = None
        err: dict[str, str] | None = None
        while True:
            tag, payload = self._read_msg()
            if tag == b"T":
                pass
            elif tag == b"D":
                ncols = self.struct.unpack("!H", payload[:2])[0]
                pos = 2
                vals = []
                for _ in range(ncols):
                    vlen = self.struct.unpack("!i", payload[pos : pos + 4])[0]
                    pos += 4
                    if vlen < 0:
                        vals.append(None)
                    else:
                        vals.append(payload[pos : pos + vlen].decode("utf-8", errors="replace"))
                        pos += vlen
                rows.append(tuple(vals))
            elif tag == b"C":
                tag_str = payload.rstrip(b"\0").decode("utf-8", errors="replace")
            elif tag == b"E":
                err = self._parse_error(payload)
            elif tag == b"Z":
                return rows, tag_str, err

    def close(self):
        try:
            self.sock.sendall(b"X" + self.struct.pack("!I", 4))
        except Exception:
            pass
        try:
            self.sock.close()
        except Exception:
            pass

def run_boot(
    boot_num: int,
    client_prev: int,
    client_next: int,
    expected_http_counts: list[int],
    run_dos_checks: bool = False,
    smp_cpus: int = 4,
    neon_s3: MockSigV4S3Server | None = None,
):
    port = free_port()
    pub_http_port = free_port()
    pub_https_port = free_port()
    admin_port = free_port()
    pg_port = free_port()
    print(f"==> QEMU Boot #{boot_num} (gic-v3, smp={smp_cpus}, http :{port}->:8080, pub80 :{pub_http_port}->:80, pub443 :{pub_https_port}->:443, mTLS admin :{admin_port}->:8443, pg :{pg_port}->:5432)...", flush=True)
    cmd = [
        "qemu-system-aarch64",
        "-machine", "virt,gic-version=3",
        "-cpu", "cortex-a72",
        "-smp", str(smp_cpus),
        "-accel", "tcg,thread=multi" if smp_cpus > 1 else "tcg,thread=single",
        "-m", "128M",
        "-nographic",
        "-serial", "mon:stdio",
        "-drive", f"if=none,format=raw,file={disk_img},id=hd0",
        "-device", "virtio-blk-pci,drive=hd0,disable-legacy=on,disable-modern=off",
        "-device", "virtio-rng-pci,disable-legacy=on,disable-modern=off",
        "-netdev", f"user,id=n0,hostfwd=tcp:127.0.0.1:{port}-:8080,hostfwd=tcp:127.0.0.1:{pub_http_port}-:80,hostfwd=tcp:127.0.0.1:{pub_https_port}-:443,hostfwd=tcp:127.0.0.1:{admin_port}-:8443,hostfwd=tcp:127.0.0.1:{pg_port}-:5432",
        "-device", "virtio-net-pci,netdev=n0,disable-legacy=on,disable-modern=off",
        "-kernel", kernel_elf,
    ]
    proc = subprocess.Popen(
        cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT
    )

    lines: list[str] = []
    ready_evt = threading.Event()

    def reader():
        assert proc.stdout is not None
        # Read binary stream and split strictly on LF (`\n`) so bare CR (`\r`) can never
        # forge `^EL1:` lines via Python universal-newline translation.
        pending = b""
        while True:
            chunk = proc.stdout.read1(4096) if hasattr(proc.stdout, "read1") else proc.stdout.read(256)
            if not chunk:
                break
            pending += chunk
            while b"\n" in pending:
                raw_line, pending = pending.split(b"\n", 1)
                line = raw_line.decode("utf-8", errors="replace") + "\n"
                sys.stdout.write(line)
                sys.stdout.flush()
                lines.append(line)
                if "U| EL0[netd]: dhcpv4 up" in line and "listening on :8080" in line:
                    ready_evt.set()
        if pending:
            line = pending.decode("utf-8", errors="replace")
            sys.stdout.write(line)
            sys.stdout.flush()
            lines.append(line)

    t = threading.Thread(target=reader, daemon=True)
    t.start()

    try:
        if not ready_evt.wait(timeout=15):
            raise RuntimeError("timed out waiting for EL0[netd] DHCPv4 + :8080")

        if run_dos_checks:
            # 1. 5x connect-and-close without sending data (must reclaim CloseWait slots).
            for _ in range(5):
                with socket.create_connection(("127.0.0.1", port), timeout=5):
                    pass

            # 2. >4 KiB header (`MAX_HTTP_HEADER_BYTES`) must return 431 and free the slot.
            st, _ = http_req(port, "GET", "/", headers={"X-Pad": "A" * 4200})
            print(f"    HTTP oversize header (>4 KiB) -> {st}", flush=True)
            assert st == 431, f"expected 431 on >4 KiB header, got {st}"

            # 3. Malformed HTTP requests (bad version, Content-Length, whitespace before :, TE, bare LF) -> 400.
            for label, payload in [
                ("HTTP/2.0", b"GET / HTTP/2.0\r\nHost: x\r\n\r\n"),
                ("Content-Length: 5", b"GET / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\n"),
                ("Content-Length : 5", b"GET / HTTP/1.1\r\nHost: x\r\nContent-Length : 5\r\n\r\n"),
                ("Transfer-Encoding", b"GET / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n"),
                ("bare LF", b"GET / HTTP/1.1\r\nHost: x\nContent-Length: 5\r\n\r\n"),
                ("missing colon", b"GET / HTTP/1.1\r\nHost: x\r\nBadHeaderLine\r\n\r\n"),
                ("HTTP/1.1 missing Host", b"GET / HTTP/1.1\r\nUser-Agent: x\r\n\r\n"),
            ]:
                r = raw_http(port, payload)
                assert r.startswith("HTTP/1.1 400 "), f"expected 400 on {label}, got {r!r}"
            print("    HTTP malformed requests (7 RFC 9112 variants) -> 400", flush=True)

            # 4. Unknown path -> 404, unsupported method -> 405 without mutating counter.
            st, _ = http_req(port, "GET", "/favicon.ico")
            print(f"    HTTP GET /favicon.ico -> {st}", flush=True)
            assert st == 404, f"expected 404 on /favicon.ico, got {st}"

            st, _ = http_req(port, "PUT", "/")
            print(f"    HTTP PUT / -> {st}", flush=True)
            assert st == 405, f"expected 405 on PUT /, got {st}"

            # 5. Repeated Wasmtime OutOfFuel traps (5x) prove zero heap leak across Store resets.
            for i in range(5):
                st, body = http_req(port, "GET", "/loop")
                assert st == 500 and body == "wasm trap\n", f"loop #{i} got {st} {body!r}"
            print("    HTTP 5x GET /loop -> 500 'wasm trap' (OutOfFuel)", flush=True)

            # 6. Hostile Wasm sandbox boundary probes: unreachable, OOM grow, bad cmd, turn cap, OOB ptr,
            #    calibrated guest->host CopyOutOfFuel DoS guard (paired with /copy-dos-ok control!),
            #    reply flood (forged req_ids), superblock LBA-4 write denial, and S3 egress cap denial.
            st, body = http_req(port, "GET", "/copy-dos-ok")
            print(f"    HTTP GET /copy-dos-ok (control) -> {st} {body.strip()!r}", flush=True)
            assert st == 200 and body == "copy-ok\n", f"/copy-dos-ok control failed: {st} {body!r}"
            for route, expected_body in [
                ("/trap", "wasm trap\n"),
                ("/oom", "oom denied\n"),
                ("/bad-cmd", "bad actor cmd\n"),
                ("/many-turns", "too many turns\n"),
                ("/bad-ptr", "wasm bounds\n"),
                ("/copy-dos", "copy fuel\n"),
                ("/reply-flood", "bad req id\n"),
                ("/bad-lba", "bad lba\n"),
                ("/bad-egress", "bad actor cmd\n"),
            ]:
                st, body = http_req(port, "GET", route)
                print(f"    HTTP GET {route} -> {st} {body.strip()!r}", flush=True)
                assert st == 500 and body == expected_body, (
                    f"{route}: expected 500 {expected_body!r}, got {st} {body!r}"
                )

        for idx, expected in enumerate(expected_http_counts):
            status, body = http_req(port, "GET", "/")
            print(f"    HTTP GET / -> {status} {body.strip()!r}", flush=True)
            assert status == 200, f"expected 200, got {status}"
            expected_str = (
                f"alakir-os wasm counter={expected}\n"
                if run_dos_checks
                else f"alakir-os wasm-v2 counter={expected} (swaps=1)\n"
            )
            assert body == expected_str, f"expected {expected_str!r}, got {body!r}"
            # Mid-run trap after counter=1 proves trap recovery preserves persisted disk state.
            if run_dos_checks and idx == 0:
                st, t_body = http_req(port, "GET", "/loop")
                assert st == 500 and t_body == "wasm trap\n"

        if run_dos_checks:
            # 7. Slice 05b: 8-way barrier-synchronized parallel GET / burst -> proves group-commit
            #    concurrency with ZERO lost updates (exact set counter=3..10)!
            b1 = threading.Barrier(8)
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
                futs = [ex.submit(barrier_http_req, port, "/", b1) for _ in range(8)]
                results = [f.result() for f in futs]
            assert all(st == 200 for st, _ in results), f"parallel GET / failed: {results}"
            bodies = sorted(b.strip() for _, b in results)
            expected_bodies = sorted(f"alakir-os wasm counter={n}" for n in range(3, 11))
            print(f"    HTTP 8x parallel GET / -> {bodies}", flush=True)
            assert bodies == expected_bodies, f"lost/dup updates: got {bodies}, expected {expected_bodies}"

            # 8. Slice 05b: 8-way barrier-synchronized multi-LBA (/slot/1..3) + /health burst ->
            #    exercises concurrent VirtIO-Blk DMA queue depth >= 2 and non-blocking /health!
            paths = ["/slot/1", "/slot/2", "/slot/3", "/health", "/slot/1", "/slot/2", "/slot/3", "/health"]
            b2 = threading.Barrier(len(paths))
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
                futs = [ex.submit(barrier_http_req, port, p, b2) for p in paths]
                mres = [f.result() for f in futs]
            assert all(st == 200 for st, _ in mres), f"parallel multi-LBA failed: {mres}"
            mbodies = sorted(b.strip() for _, b in mres)
            expected_mbodies = sorted([
                "ok", "ok",
                "alakir-os wasm slot1=1", "alakir-os wasm slot1=2",
                "alakir-os wasm slot2=1", "alakir-os wasm slot2=2",
                "alakir-os wasm slot3=1", "alakir-os wasm slot3=2",
            ])
            print(f"    HTTP 8x parallel multi-LBA + /health -> {mbodies}", flush=True)
            assert mbodies == expected_mbodies, f"unexpected multi-LBA replies: {mbodies}"

            # 8b. Parallel GET /slot/3 + GET /trap -> exercises reset quiesce under live in-flight
            #     block I/O and proves post-reset disk consistency!
            b_rst = threading.Barrier(2)
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
                f_slot = ex.submit(barrier_http_req, port, "/slot/3", b_rst)
                f_trap = ex.submit(barrier_http_req, port, "/trap", b_rst)
                st_slot, body_slot = f_slot.result()
                st_trap, body_trap = f_trap.result()
            assert st_trap == 500 and body_trap == "wasm trap\n", f"parallel trap got {st_trap} {body_trap!r}"
            assert st_slot in (200, 500), f"parallel /slot/3 got unexpected {st_slot} {body_slot!r}"
            st_after, body_after = http_req(port, "GET", "/slot/3")
            print(f"    HTTP parallel /slot/3 + /trap -> ({st_slot}, {st_trap}), follow-up {body_after.strip()!r}", flush=True)
            if st_slot == 200:
                assert st_after == 200 and body_after == "alakir-os wasm slot3=4\n", (
                    f"committed /slot/3 must advance to 4, got {st_after} {body_after!r}"
                )
            else:
                assert st_after == 200 and body_after in ("alakir-os wasm slot3=3\n", "alakir-os wasm slot3=4\n"), (
                    f"aborted /slot/3 post-quiesce got {st_after} {body_after!r}"
                )

            # 9. Slice 09c: Admin control plane MUST reject unauthenticated HTTP (:8080),
            #    missing client cert (:8443), and rogue-CA client cert (:8443)!
            st, _ = http_req(port, "POST", "/admin/upgrade/v2")
            print(f"    Plain HTTP POST /admin/upgrade/v2 -> {st} (must be 403)", flush=True)
            assert st == 403, f"plain HTTP must reject /admin/upgrade with 403, got {st}"

            for label, cert, key in [
                ("no client cert", None, None),
                ("rogue CA cert", f"{pki_dir}/rogue.pem", f"{pki_dir}/rogue.key.pem"),
                ("cross-role node-2 cert", f"{pki_dir}/node2.pem", f"{pki_dir}/node2.key.pem"),
            ]:
                rejected = False
                try:
                    https_mtls_req(admin_port, "POST", "/admin/upgrade/v2", cert, key)
                except (ssl.SSLError, OSError):
                    rejected = True
                print(f"    mTLS :8443 ({label}) -> rejected={rejected}", flush=True)
                assert rejected, f"mTLS :8443 must reject {label}"

            admin_cert = f"{pki_dir}/admin.pem"
            admin_key = f"{pki_dir}/admin.key.pem"
            # CSRF & RFC 9112 header validation on :8443 Admin mTLS
            st, _ = https_mtls_req(admin_port, "POST", "/admin/upgrade/v2", admin_cert, admin_key, extra_headers=["Origin: https://evil.example"])
            print(f"    mTLS :8443 cross-site Origin -> {st}", flush=True)
            assert st == 403, f"expected 403 CSRF rejection on :8443, got {st}"

            st, _ = https_mtls_req(admin_port, "GET", "/admin/status", admin_cert, admin_key, extra_headers=["Transfer-Encoding: chunked"])
            print(f"    mTLS :8443 Transfer-Encoding -> {st}", flush=True)
            assert st == 400, f"expected 400 RFC 9112 rejection on :8443, got {st}"

            st, body = https_mtls_req(admin_port, "GET", "/admin/status", admin_cert, admin_key)
            print(f"    mTLS :8443 GET /admin/status -> {st} {body.strip()!r}", flush=True)
            assert st == 200 and body == "release=v1\n", f"admin status failed: {st} {body!r}"

            # Live Erlang hot code upgrade v1 -> v2 over TLS 1.3 mTLS :8443!
            st, body = https_mtls_req(admin_port, "POST", "/admin/upgrade/v2", admin_cert, admin_key)
            print(f"    mTLS :8443 POST /admin/upgrade/v2 -> {st} {body.strip()!r}", flush=True)
            assert st == 200 and body == "upgraded to v2\n", f"v2 upgrade failed: {st} {body!r}"

            st, body = http_req(port, "GET", "/")
            print(f"    HTTP GET / (after v2 live swap) -> {st} {body.strip()!r}", flush=True)
            assert st == 200 and body == "alakir-os wasm-v2 counter=11 (swaps=1)\n", f"post-v2 got {body!r}"

            # 10. Slice 07+09c: Broken v3 release traps in watchdog healthcheck -> automatic rollback to v2!
            st, body = https_mtls_req(admin_port, "POST", "/admin/upgrade/v3", admin_cert, admin_key)
            print(f"    mTLS :8443 POST /admin/upgrade/v3 -> {st} {body.strip()!r}", flush=True)
            assert st == 500 and body == "upgrade rolled back to v2\n", f"v3 rollback failed: {st} {body!r}"

            st, body = http_req(port, "GET", "/")
            print(f"    HTTP GET / (after v3 rollback) -> {st} {body.strip()!r}", flush=True)
            assert st == 200 and body == "alakir-os wasm-v2 counter=12 (swaps=1)\n", f"post-rollback got {body!r}"

            # 11. Slice 08: Resident core-raft Wasm actor (alakir-core::raft + Chubby leases + CAS-KV)
            st, body = http_req(port, "GET", "/raft/status")
            print(f"    HTTP GET /raft/status -> {st} {body.strip()!r}", flush=True)
            assert st == 200 and "role=Leader term=1 " in body and "node=1 kv=0 leases=0" in body, f"bad raft status: {st} {body!r}"

            st, body = http_req(port, "POST", "/raft/kv/cluster/alakir-os?cas=0")
            print(f"    HTTP POST /raft/kv/cluster/alakir-os?cas=0 -> {st} {body.strip()!r}", flush=True)
            assert st == 200 and body.startswith("kv key=cluster val=alakir-os ver=1 "), f"kv create failed: {st} {body!r}"

            st, body = http_req(port, "POST", "/raft/kv/cluster/wrong?cas=0")
            assert st == 409 and body == "conflict\n", f"expected CAS conflict, got {st} {body!r}"

            st, body = http_req(port, "POST", "/raft/kv/cluster/v2?cas=1")
            assert st == 200 and body.startswith("kv key=cluster val=v2 ver=2 "), f"kv cas update failed: {st} {body!r}"

            st, body = http_req(port, "GET", "/raft/kv/cluster")
            assert st == 200 and body == "kv key=cluster val=v2 ver=2\n", f"kv get failed: {st} {body!r}"

            # Chubby leases with strictly monotonic fencing tokens & generation high-water marks
            st, body = http_req(port, "POST", "/raft/lease/acquire/pg-main/node-1/60000/10")
            print(f"    HTTP POST /raft/lease/acquire (gen=10) -> {st} {body.strip()!r}", flush=True)
            assert st == 200 and "lease name=pg-main holder=node-1 fence=1 " in body, f"lease1 failed: {st} {body!r}"

            st, body = http_req(port, "POST", "/raft/lease/acquire/pg-main/node-2/60000/11")
            assert st == 409 and body == "conflict\n", f"expected lease conflict, got {st} {body!r}"

            st, body = http_req(port, "POST", "/raft/lease/release/pg-main/node-1/1")
            assert st == 200 and body.startswith("released idx="), f"lease release failed: {st} {body!r}"

            st, body = http_req(port, "POST", "/raft/lease/acquire/pg-main/node-2/60000/9")
            assert st == 409 and body == "stale hwm=10\n", f"expected stale hwm=10, got {st} {body!r}"

            st, body = http_req(port, "POST", "/raft/lease/acquire/pg-main/node-2/60000/11")
            print(f"    HTTP POST /raft/lease/acquire (gen=11) -> {st} {body.strip()!r}", flush=True)
            assert st == 200 and "lease name=pg-main holder=node-2 fence=2 " in body, f"lease2 failed: {st} {body!r}"

            # 12. Slice 10 / 16b-1: HTTP request bodies on :8080 (JSON KV write + 413 oversize body > 16 KiB)
            st, _ = http_req(port, "POST", "/raft/kv/huge?cas=0", body=b"X" * 17000)
            print(f"    HTTP POST /raft/kv/huge (17000B body) -> {st}", flush=True)
            assert st == 413, f"expected 413 on >16 KiB request body, got {st}"

            json_payload = b'{"engine":"alakir-os","tls":"1.3"}'
            st, body = http_req(port, "POST", "/raft/kv/doc?cas=0", body=json_payload)
            print(f"    HTTP POST /raft/kv/doc (JSON body) -> {st} {body.strip()!r}", flush=True)
            assert st == 200 and 'kv key=doc val={"engine":"alakir-os","tls":"1.3"} ver=1 ' in body, f"body kv failed: {st} {body!r}"

            # 13. Slice 10: Outbound TLS 1.3 + AWS SigV4 S3 Egress (fail-closed -> configured -> rogue CA rejected)
            st, body = http_req(port, "GET", "/raft/s3/snap1")
            print(f"    HTTP GET /raft/s3/snap1 (unconfigured) -> {st} {body.strip()!r}", flush=True)
            assert st == 502, f"unconfigured S3 must fail closed with 502, got {st} {body!r}"

            s3_srv = MockSigV4S3Server(f"{pki_dir}/s3.pem", f"{pki_dir}/s3.key.pem")
            rogue_s3 = MockSigV4S3Server(f"{pki_dir}/rogue.pem", f"{pki_dir}/rogue.key.pem")
            try:
                cfg_body = f"10.0.2.2:{s3_srv.port}".encode("ascii")
                st, body = https_mtls_req(admin_port, "POST", "/admin/egress/s3", admin_cert, admin_key, body=cfg_body)
                print(f"    mTLS :8443 POST /admin/egress/s3 ({cfg_body.decode()}) -> {st} {body.strip()!r}", flush=True)
                assert st == 200 and body == "s3 configured\n", f"s3 cfg failed: {st} {body!r}"

                st, body = http_req(port, "POST", "/raft/s3/snap1", body=b"alakir-wal-snapshot-v1")
                print(f"    S3 PUT /alakir-os/snap1 (TLS 1.3 + AWS SigV4) -> {st} {body.strip()!r}", flush=True)
                assert st == 200 and body == "stored\n", f"s3 put failed: {st} {body!r}"

                st, body = http_req(port, "GET", "/raft/s3/snap1")
                print(f"    S3 GET /alakir-os/snap1 (TLS 1.3 + AWS SigV4) -> {st} {body.strip()!r}", flush=True)
                assert st == 200 and body == "alakir-wal-snapshot-v1", f"s3 get failed: {st} {body!r}"

                # Slice 16b-1 + 16b-2: 12 KiB S3 PUT+GET over chunked TLS 1.3 + `SHM_TLS_WASM` slab pools
                # + `core-raft` dynamic `alakir_io_alloc`/`alakir_io_free` (>8 KiB)!
                st, body = http_req(port, "PUT", "/raft/s3/slab1", body=b"A" * 12000)
                print(f"    S3 PUT /alakir-os/slab1 (12000B TLS+SHM_TLS_WASM+dynamic-IO) -> {st} {body.strip()!r}", flush=True)
                assert st == 200 and body == "stored\n", f"s3 slab put failed: {st} {body!r}"
                st, body = http_req(port, "GET", "/raft/s3/slab1")
                print(f"    S3 GET /alakir-os/slab1 (12000B TLS+SHM_TLS_WASM+dynamic-IO) -> {st} len={len(body)}", flush=True)
                assert st == 200 and body == ("A" * 12000), f"s3 slab get failed: {st} len={len(body)}"
                assert s3_srv.verified_requests == 4, f"expected 4 SigV4-verified S3 requests, got {s3_srv.verified_requests}"

                # Negative S3 server-cert verification: rogue CA server MUST be rejected by tlsd!
                rogue_body = f"10.0.2.2:{rogue_s3.port}".encode("ascii")
                st, _ = https_mtls_req(admin_port, "POST", "/admin/egress/s3", admin_cert, admin_key, body=rogue_body)
                assert st == 200
                st, body = http_req(port, "GET", "/raft/s3/snap1")
                print(f"    S3 GET against rogue-CA server -> {st} {body.strip()!r}", flush=True)
                assert st == 502 and rogue_s3.verified_requests == 0, f"tlsd must reject rogue S3 cert: {st} {body!r}"
            finally:
                s3_srv.close()
                rogue_s3.close()
            # Point S3 egress at persistent `neon_s3` before user-app deploys so BOTH `demo` and `multi`
            # bundles are durably persisted to S3 CAS for Boot #2 verified cold-reboot auto-reload!
            assert neon_s3 is not None
            cfg_body = f"10.0.2.2:{neon_s3.port}".encode("ascii")
            st, body = https_mtls_req(admin_port, "POST", "/admin/egress/s3", admin_cert, admin_key, body=cfg_body)
            assert st == 200 and body == "s3 configured\n", f"neon s3 cfg failed: {st} {body!r}"

            # 14. Slice 13: Multi-core EL0 wasm-worker pool + Ed25519-signed dynamic user Wasm deploy!
            st, body = http_req(port, "GET", "/w/demo/hello")
            print(f"    HTTP GET /w/demo/hello (pre-deploy) -> {st} {body.strip()!r}", flush=True)
            assert st == 404 and body == "app not deployed\n", f"expected 404 pre-deploy, got {st} {body!r}"

            with open(f"{bundle_dir}/user_worker_v1.bundle", "rb") as f:
                v1_bundle = f.read()
            with open(f"{bundle_dir}/user_worker_v2.bundle", "rb") as f:
                v2_bundle = f.read()
            with open(f"{bundle_dir}/user_worker_v3_broken.bundle", "rb") as f:
                v3_bundle = f.read()

            # Negative check: plain HTTP :8080 deploy MUST be rejected with 403!
            st, _ = http_req(port, "POST", "/admin/deploy/demo", body=b"plain")
            assert st == 403, f"plain HTTP deploy must fail with 403, got {st}"

            # Negative check: 1-byte tampered bundle MUST be rejected with 403 BEFORE deserialization!
            tampered = bytearray(v1_bundle)
            tampered[-1] ^= 0x01
            st, body = https_mtls_req(
                admin_port, "POST", "/admin/deploy/demo", admin_cert, admin_key, body=bytes(tampered)
            )
            print(f"    mTLS :8443 POST /admin/deploy/demo (tampered sig) -> {st} {body.strip()!r}", flush=True)
            assert st == 403 and "invalid deploy signature" in body, f"tampered deploy must 403: {st} {body!r}"

            # Negative check: cross-app signature replay (`demo` bundle deployed to `/admin/deploy/other`) -> 403!
            st, body = https_mtls_req(
                admin_port, "POST", "/admin/deploy/other", admin_cert, admin_key, body=v1_bundle
            )
            print(f"    mTLS :8443 POST /admin/deploy/other (cross-app sig replay) -> {st} {body.strip()!r}", flush=True)
            assert st == 403 and "invalid deploy signature" in body, f"cross-app replay must 403: {st} {body!r}"

            # Live signed deploy of external user-worker v1 across BOTH isolated EL0 workers!
            st, body = https_mtls_req(
                admin_port, "POST", "/admin/deploy/demo", admin_cert, admin_key, body=v1_bundle
            )
            print(f"    mTLS :8443 POST /admin/deploy/demo (v1, {len(v1_bundle)}B) -> {st} {body.strip()!r}", flush=True)
            assert st == 200 and body == "deployed demo v1 seq=1 workers=2\n", f"v1 deploy failed: {st} {body!r}"

            st, body = http_req(port, "GET", "/w/demo/hello")
            assert st == 200 and body == "user-worker v1\n", f"v1 hello failed: {st} {body!r}"

            st, body = http_req(port, "POST", "/w/demo/echo", body=b"hello-smp")
            print(f"    HTTP POST /w/demo/echo -> {st} {body.strip()!r}", flush=True)
            assert st == 200 and body == "echo:hello-smp\n", f"v1 echo failed: {st} {body!r}"

            # 8x parallel CPU-bound requests across BOTH isolated EL0 workers (`wasm-worker-0` & `wasm-worker-1`)!
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
                futs = [ex.submit(http_req, port, "GET", "/w/demo/cpu/20000") for _ in range(8)]
                cpu_res = [f.result() for f in futs]
            assert all(st == 200 and b.startswith("cpu n=20000 digest=") for st, b in cpu_res), f"parallel cpu failed: {cpu_res}"
            assert len({b for _, b in cpu_res}) == 1, f"nondeterministic cpu digests: {cpu_res}"

            st, wstat = https_mtls_req(admin_port, "GET", "/admin/workers", admin_cert, admin_key)
            print(f"    mTLS :8443 GET /admin/workers (after 8x parallel cpu) -> {st} {wstat.strip()!r}", flush=True)
            assert st == 200
            wm = dict(tok.split("=", 1) for tok in wstat.strip().split())
            assert int(wm["w0_reqs"]) > 0 and int(wm["w1_reqs"]) > 0, f"expected BOTH workers active: {wm}"
            assert int(wm["w0_apps"]) == 1 and int(wm["w1_apps"]) == 1, f"expected 1 app per worker: {wm}"

            # Isolation checks: trap, OutOfFuel loop, and forbidden BlockRead command -> 500 without affecting OS!
            for bad_path, exp_body in (
                ("/w/demo/trap", "worker trap\n"),
                ("/w/demo/loop", "worker trap\n"),
                ("/w/demo/bad-cmd", "worker bad cmd\n"),
            ):
                st, body = http_req(port, "GET", bad_path)
                print(f"    HTTP GET {bad_path} -> {st} {body.strip()!r}", flush=True)
                assert st == 500 and body == exp_body, f"expected 500 {exp_body!r} on {bad_path}, got {st} {body!r}"

            st, body = http_req(port, "GET", "/w/demo/hello")
            assert st == 200 and body == "user-worker v1\n", f"post-trap worker recovery failed: {st} {body!r}"
            st, body = http_req(port, "GET", "/raft/status")
            assert st == 200 and "role=Leader" in body, f"raft impacted by user worker trap: {st} {body!r}"
            st, wstat = https_mtls_req(admin_port, "GET", "/admin/workers", admin_cert, admin_key)
            wm = dict(tok.split("=", 1) for tok in wstat.strip().split())
            assert int(wm["w0_traps"]) + int(wm["w1_traps"]) >= 3, f"expected >=3 worker traps logged: {wm}"

            # Live upgrade v1 -> v2 across both workers, then broken v3 healthcheck rollback leaving v2 live!
            st, body = https_mtls_req(
                admin_port, "POST", "/admin/deploy/demo", admin_cert, admin_key, body=v2_bundle
            )
            print(f"    mTLS :8443 POST /admin/deploy/demo (v2) -> {st} {body.strip()!r}", flush=True)
            assert st == 200 and body == "deployed demo v2 seq=2 workers=2\n", f"v2 deploy failed: {st} {body!r}"
            for _ in range(4):
                st, body = http_req(port, "GET", "/w/demo/hello")
                assert st == 200 and body == "user-worker v2\n", f"expected v2 on all workers, got {st} {body!r}"

            # Anti-downgrade check: replaying valid signed v1 bundle after v2 is live MUST be rejected with 409!
            st, body = https_mtls_req(
                admin_port, "POST", "/admin/deploy/demo", admin_cert, admin_key, body=v1_bundle
            )
            print(f"    mTLS :8443 POST /admin/deploy/demo (v1 downgrade replay) -> {st} {body.strip()!r}", flush=True)
            assert st == 409 and "stale app version" in body, f"v1 downgrade must 409: {st} {body!r}"

            st, body = https_mtls_req(
                admin_port, "POST", "/admin/deploy/demo", admin_cert, admin_key, body=v3_bundle
            )
            print(f"    mTLS :8443 POST /admin/deploy/demo (v3-broken) -> {st} {body.strip()!r}", flush=True)
            assert st == 500 and "deploy failed demo v3" in body, f"v3 rollback failed: {st} {body!r}"
            for _ in range(4):
                st, body = http_req(port, "GET", "/w/demo/hello")
                assert st == 200 and body == "user-worker v2\n", f"v2 must remain live after v3 rollback: {st} {body!r}"

            # 15. Slice 14: Mini-Neon Separated Storage & Native PostgreSQL v3 Wire Protocol (:5432)!
            assert neon_s3 is not None
            cfg_body = f"10.0.2.2:{neon_s3.port}".encode("ascii")
            st, body = https_mtls_req(admin_port, "POST", "/admin/egress/s3", admin_cert, admin_key, body=cfg_body)
            assert st == 200 and body == "s3 configured\n", f"neon s3 cfg failed: {st} {body!r}"

            # Untrusted public HTTP :8080 MUST NEVER reach /pg/* or /admin/pg/* control endpoints!
            st, body = http_req(port, "GET", "/pg/status")
            assert st == 403, f"public :8080 /pg/status must 403, got {st} {body!r}"
            st, body = http_req(port, "POST", "/pg/sql", body=b"FENCE 999")
            assert st == 403, f"public :8080 /pg/sql must 403, got {st} {body!r}"

            pg = PgClient(pg_port, database="main")
            try:
                _, tag, err = pg.query("CREATE TABLE users (id INT, name TEXT)")
                assert err is None and tag == "CREATE TABLE", f"pg create failed: {tag} {err}"
                _, tag, err = pg.query("INSERT INTO users VALUES (1, 'alice')")
                assert err is None and tag == "INSERT 0 1", f"pg insert1 failed: {tag} {err}"
                _, tag, err = pg.query("INSERT INTO users VALUES (2, 'bob')")
                assert err is None and tag == "INSERT 0 1", f"pg insert2 failed: {tag} {err}"
                rows, tag, err = pg.query("SELECT * FROM users")
                print(f"    PG :5432 SELECT * FROM users (main) -> {rows} ({tag})", flush=True)
                assert err is None and rows == [("1", "alice"), ("2", "bob")], f"pg select failed: {rows} {err}"

                # Slice 16b-1 + 16b-2: 8.1 KiB SQL query exercises 32 KiB SlabPool + `mini-neon` dynamic `alakir_io_alloc`/`alakir_io_free`!
                rows, tag, err = pg.query((" " * 8080) + "SELECT * FROM users")
                print(f"    PG :5432 8.1KiB slab-IPC+dynamic-IO SELECT -> {rows} ({tag})", flush=True)
                assert err is None and rows == [("1", "alice"), ("2", "bob")], f"pg slab select failed: {rows} {err}"

                # Slice 16b-1 + 16b-2: 12 KiB HTTP POST body (SQ slab) + 12 KiB reply (CQ slab) on `netd <-> wasm-worker`!
                st, body = http_req(port, "POST", "/w/demo/len", body=b"x" * 12000)
                print(f"    HTTP POST /w/demo/len (12000B SQ slab-IPC+dynamic-IO) -> {st} {body.strip()!r}", flush=True)
                assert st == 200 and body == "len=12000\n", f"worker SQ slab POST failed: {st} {body!r}"

                st, body = http_req(port, "GET", "/w/demo/big-reply")
                print(f"    HTTP GET /w/demo/big-reply (12000B CQ slab-IPC+dynamic-IO) -> {st} len={len(body)}", flush=True)
                assert st == 200 and body == ("B" * 12000), f"worker CQ slab GET failed: {st} len={len(body)}"

                # Untrusted :5432 client MUST be rejected (SQLSTATE 42501) on privileged control ops!
                for priv_sql in ("FENCE 99", "BRANCH evil", "FLUSH S3", "EVICT CACHE"):
                    _, _, err = pg.query(priv_sql)
                    assert err is not None and err.get("C") == "42501", f"expected 42501 on :5432 {priv_sql!r}: {err}"

                # Verify netd-side PG error framing (exact ErrorResponse length) + Extended Query Parse/Sync recovery!
                pg.sock.sendall(b"P" + pg.struct.pack("!I", 7) + b"\x00\x00\x00" + b"S" + pg.struct.pack("!I", 4))
                t1, p1 = pg._read_msg()
                t2, p2 = pg._read_msg()
                assert t1 == b"E" and pg._parse_error(p1).get("C") == "0A000", f"bad ext-query err: {t1} {p1!r}"
                assert t2 == b"Z" and p2 == b"I", f"bad ext-query sync ready: {t2} {p2!r}"

                # Chubby compute fencing via mTLS :8443 /admin/pg/sql: advance fence=5,
                # then reject BOTH stale fence=4 AND omitted fence on :5432 (SQLSTATE 40001)!
                st, body = https_mtls_req(admin_port, "POST", "/admin/pg/sql", admin_cert, admin_key, body=b"FENCE 5")
                assert st == 200 and "FENCE 5" in body, f"admin fence failed: {st} {body!r}"
                _, _, err = pg.query("WITH FENCE 4 INSERT INTO users VALUES (9, 'zombie')")
                print(f"    PG :5432 zombie write (fence=4 < 5) -> SQLSTATE {err}", flush=True)
                assert err is not None and err.get("C") == "40001", f"expected 40001 fencing rejection: {err}"
                _, _, err = pg.query("INSERT INTO users VALUES (9, 'no_fence')")
                assert err is not None and err.get("C") == "40001", f"expected 40001 for omitted fence: {err}"

                # O(1) Copy-on-Write Branching (`BRANCH dev` via mTLS admin) + cross-branch isolation!
                st, body = https_mtls_req(admin_port, "POST", "/admin/pg/sql", admin_cert, admin_key, body=b"BRANCH dev")
                assert st == 200 and "BRANCH dev" in body, f"admin branch failed: {st} {body!r}"
                pg_dev = PgClient(pg_port, database="dev")
                try:
                    _, tag, err = pg_dev.query("WITH FENCE 5 UPDATE users SET name = 'bobby' WHERE id = 2")
                    assert err is None and tag == "UPDATE 1", f"pg dev update failed: {tag} {err}"
                    _, tag, err = pg_dev.query("WITH FENCE 5 INSERT INTO users VALUES (3, 'carol')")
                    assert err is None and tag == "INSERT 0 1", f"pg dev insert failed: {tag} {err}"
                    dev_rows, _, err = pg_dev.query("SELECT * FROM users")
                    print(f"    PG :5432 SELECT * FROM users (branch=dev) -> {dev_rows}", flush=True)
                    assert err is None and dev_rows == [("1", "alice"), ("2", "bobby"), ("3", "carol")], f"dev rows bad: {dev_rows}"
                    # Slice 16c: multi-page table (4 x 1500B rows -> 2 slotted pages) + multi-block NEONWL02
                    # WAL record (UPDATE across both pages > 4 KiB) recovered from raw VirtIO-Blk WAL on Boot 2!
                    _, tag, err = pg_dev.query("WITH FENCE 5 CREATE TABLE blobs (id INT, body TEXT)")
                    assert err is None and tag == "CREATE TABLE", f"dev blobs create failed: {tag} {err}"
                    b_init = "M" * 1500
                    for bi in range(1, 5):
                        _, tag, err = pg_dev.query(f"WITH FENCE 5 INSERT INTO blobs VALUES ({bi}, '{b_init}')")
                        assert err is None and tag == "INSERT 0 1", f"dev blobs insert {bi} failed: {tag} {err}"
                    b_upd = "W" * 1500
                    _, tag, err = pg_dev.query(f"WITH FENCE 5 UPDATE blobs SET body = '{b_upd}'")
                    print(f"    PG :5432 multi-page+multi-block WAL UPDATE blobs (dev) -> {tag}", flush=True)
                    assert err is None and tag == "UPDATE 4", f"dev blobs multi-block update failed: {tag} {err}"
                finally:
                    pg_dev.close()

                # Main branch MUST remain completely untouched by `dev` mutations!
                main_rows, _, err = pg.query("SELECT * FROM users")
                assert err is None and main_rows == [("1", "alice"), ("2", "bob")], f"main mutated by dev: {main_rows}"

                # Time-travel GetPage@LSN: at LSN 2, only alice existed!
                tt_rows, _, err = pg.query("SELECT * FROM users AT LSN 2")
                print(f"    PG :5432 time-travel AT LSN 2 -> {tt_rows}", flush=True)
                assert err is None and tt_rows == [("1", "alice")], f"time-travel bad: {tt_rows}"

                # Slice 16c: 4 KiB slotted pages + variable-length TEXT (>14B and 1.2 KiB) + multi-block WAL!
                _, tag, err = pg.query("WITH FENCE 5 CREATE TABLE notes (id INT PRIMARY KEY, body TEXT)")
                assert err is None and tag == "CREATE TABLE", f"notes create failed: {tag} {err}"
                _, tag, err = pg.query("WITH FENCE 5 INSERT INTO notes VALUES (1, 'hello from psql')")
                assert err is None and tag == "INSERT 0 1", f"notes insert1 failed: {tag} {err}"
                _, tag, err = pg.query("WITH FENCE 5 INSERT INTO notes VALUES (2, 'stored in virtio-blk wal')")
                assert err is None and tag == "INSERT 0 1", f"notes insert2 failed: {tag} {err}"
                long_note = "N" * 1200
                _, tag, err = pg.query(f"WITH FENCE 5 INSERT INTO notes VALUES (3, '{long_note}')")
                assert err is None and tag == "INSERT 0 1", f"notes insert3 (1200B) failed: {tag} {err}"
                note_rows, _, err = pg.query("SELECT * FROM notes")
                print(f"    PG :5432 SELECT * FROM notes (slotted 4KiB + 1200B row) -> {len(note_rows)} rows", flush=True)
                assert err is None and note_rows == [
                    ("1", "hello from psql"),
                    ("2", "stored in virtio-blk wal"),
                    ("3", long_note),
                ], f"notes select failed: {note_rows} {err}"

                # Slice 16d: `psql` pg_catalog introspection + 8 KiB fuel-safety + real NULL encoding!
                # 8 KiB adversarial `:5432` SELECT MUST complete cleanly without OutOfFuel actor reset!
                _, _, err = pg.query("SELECT * FROM notes WHERE body = '" + ("a" * 7900) + "'")
                assert err is None, f"8 KiB SELECT must not trap/error: {err}"

                psql_d_sql = (
                    'SELECT n.nspname as "Schema", c.relname as "Name", '
                    "CASE c.relkind WHEN 'r' THEN 'table' END as \"Type\", "
                    'pg_catalog.pg_get_userbyid(c.relowner) as "Owner" '
                    "FROM pg_catalog.pg_class c "
                    "LEFT JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
                    "WHERE c.relkind IN ('r','p','v','m','S','f','') "
                    "AND n.nspname <> 'pg_catalog' AND pg_catalog.pg_table_is_visible(c.oid) "
                    "ORDER BY 1,2;"
                )
                cat_rows, _, err = pg.query(psql_d_sql)
                print(f"    PG :5432 psql \\d (main) -> {cat_rows}", flush=True)
                assert err is None and cat_rows == [
                    ("public", "notes", "table", "alakir"),
                    ("public", "users", "table", "alakir"),
                ], f"psql \\d failed: {cat_rows} {err}"

                oid_rows, _, err = pg.query(
                    "SELECT c.oid, n.nspname, c.relname FROM pg_catalog.pg_class c "
                    "LEFT JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
                    "WHERE c.relname OPERATOR(pg_catalog.~) '^(notes)$' COLLATE pg_catalog.default "
                    "AND pg_catalog.pg_table_is_visible(c.oid) ORDER BY 2, 3;"
                )
                assert err is None and len(oid_rows) == 1 and oid_rows[0][2] == "notes", f"\\d notes oid failed: {oid_rows} {err}"
                notes_oid = oid_rows[0][0]
                attr_rows, _, err = pg.query(
                    "SELECT a.attname, pg_catalog.format_type(a.atttypid, a.atttypmod), "
                    "(SELECT pg_catalog.pg_get_expr(d.adbin, d.adrelid, true) FROM pg_catalog.pg_attrdef d "
                    " WHERE d.adrelid = a.attrelid AND d.adnum = a.attnum AND a.atthasdef), "
                    "a.attnotnull, "
                    "(SELECT c.collname FROM pg_catalog.pg_collation c, pg_catalog.pg_type t "
                    " WHERE c.oid = a.attcollation AND t.oid = a.atttypid AND a.attcollation <> t.typcollation) AS attcollation, "
                    "a.attidentity, a.attgenerated "
                    f"FROM pg_catalog.pg_attribute a WHERE a.attrelid = '{notes_oid}' "
                    "AND a.attnum > 0 AND NOT a.attisdropped ORDER BY a.attnum;"
                )
                print(f"    PG :5432 psql \\d notes -> {[(r[0], r[1], r[2]) for r in attr_rows]}", flush=True)
                # Verify real PG v3 SQL NULL (`None`, wire `-1`) on `adsrc` (index 2) and `attcollation` (index 4)!
                assert err is None and [(r[0], r[1], r[2], r[4]) for r in attr_rows] == [
                    ("id", "integer", None, None),
                    ("body", "text", None, None),
                ], f"\\d notes attrs failed: {attr_rows} {err}"

                # Fail-closed checks over `:5432`: unsupported catalog projection, bad SET, branch privacy!
                _, _, err = pg.query("SELECT count(*) FROM pg_catalog.pg_class")
                assert err is not None and err.get("C") == "0A000", f"expected 0A000 on count(*): {err}"
                _, _, err = pg.query("SET default_transaction_read_only = on")
                assert err is not None and err.get("C") == "0A000", f"expected 0A000 on bad SET: {err}"

                # If real `psql` CLI is installed on the host, verify EACH meta-command individually!
                psql_bin = shutil.which("psql")
                if psql_bin:
                    dsn = f"postgresql://127.0.0.1:{pg_port}/main?sslmode=disable"
                    def run_psql(cmd: str, expect_ok: bool = True):
                        r = subprocess.run(
                            [psql_bin, dsn, "-v", "ON_ERROR_STOP=1", "-c", cmd],
                            capture_output=True, text=True, timeout=15,
                        )
                        if expect_ok:
                            assert r.returncode == 0, f"psql {cmd!r} failed: rc={r.returncode} out={r.stdout!r} err={r.stderr!r}"
                        else:
                            assert r.returncode != 0, f"psql {cmd!r} unexpectedly succeeded: out={r.stdout!r}"
                        return r.stdout, r.stderr

                    out_d, _ = run_psql(r"\d")
                    assert "public" in out_d and "notes" in out_d and "users" in out_d, f"bad \\d: {out_d!r}"
                    out_dtp, _ = run_psql(r"\dt+")
                    assert "permanent" in out_dtp and "heap" in out_dtp, f"bad \\dt+: {out_dtp!r}"
                    out_dn_tbl, _ = run_psql(r"\d notes")
                    assert "integer" in out_dn_tbl and "text" in out_dn_tbl, f"bad \\d notes: {out_dn_tbl!r}"
                    out_dnp_tbl, _ = run_psql(r"\d+ notes")
                    assert "plain" in out_dnp_tbl and "extended" in out_dnp_tbl and "Access method: heap" in out_dnp_tbl, f"bad \\d+ notes: {out_dnp_tbl!r}"
                    _, err_ab = run_psql(r'\d "a.b"', expect_ok=False)
                    assert "Did not find any relation" in err_ab, f"E'...' filter dropped on \\d \"a.b\": {err_ab!r}"
                    out_l, _ = run_psql(r"\l")
                    assert "main" in out_l and "dev" not in out_l, f"\\l must respect branch privacy: {out_l!r}"
                    out_lp, _ = run_psql(r"\l+")
                    assert "main" in out_lp and "pg_default" in out_lp, f"bad \\l+: {out_lp!r}"
                    out_schp, _ = run_psql(r"\dn+")
                    assert "public" in out_schp and "standard public schema" in out_schp, f"bad \\dn+: {out_schp!r}"
                    out_du, _ = run_psql(r"\du")
                    assert "alakir" in out_du and "Superuser" in out_du, f"bad \\du: {out_du!r}"
                    out_dup, _ = run_psql(r"\du+")
                    assert "alakir" in out_dup and "Bypass RLS" in out_dup, f"bad \\du+: {out_dup!r}"
                    out_scs, _ = run_psql("SHOW standard_conforming_strings;")
                    assert "on" in out_scs, f"bad SHOW standard_conforming_strings: {out_scs!r}"
                    out_set, _ = run_psql("SET application_name = 'qemu;test';")
                    assert "SET" in out_set, f"bad safe SET: {out_set!r}"
                    _, err_bad_set = run_psql("SET default_transaction_read_only = on;", expect_ok=False)
                    assert "not supported" in err_bad_set, f"expected not supported on bad SET: {err_bad_set!r}"
                    print("    Real psql CLI (13 commands incl. \\l+, \\du+, \\dn+, \\d+ notes, E'...', fail-closed SET) PASS", flush=True)

                # Real TLS 1.3 + AWS SigV4 S3 DeltaLayer upload (`FLUSH S3` via mTLS) + cache eviction + cold GET hydration!
                st, ftag = https_mtls_req(admin_port, "POST", "/admin/pg/sql", admin_cert, admin_key, body=b"FLUSH S3")
                print(f"    mTLS :8443 FLUSH S3 (TLS 1.3 + SigV4 PUT) -> {st} {ftag.strip()!r}", flush=True)
                assert st == 200 and ftag.startswith("FLUSHED "), f"s3 flush failed: {st} {ftag!r}"
                neon_layers = [k for k in neon_s3.store if k.startswith("/alakir-os/neon/")]
                assert neon_s3.verified_requests >= 1 and len(neon_layers) == 1, f"expected 1 SigV4 S3 neon layer: {neon_s3.store.keys()}"

                st, _ = https_mtls_req(admin_port, "POST", "/admin/pg/sql", admin_cert, admin_key, body=b"EVICT CACHE")
                assert st == 200, f"evict failed: {st}"
                cold_rows, _, err = pg.query("SELECT * FROM users")
                print(f"    PG :5432 cold S3 hydrated SELECT -> {cold_rows}", flush=True)
                assert err is None and cold_rows == [("1", "alice"), ("2", "bob")], f"cold s3 read failed: {cold_rows} {err}"
                assert neon_s3.verified_requests >= 2, f"expected SigV4 S3 GET hydration, got {neon_s3.verified_requests}"

                st, pg_st = https_mtls_req(admin_port, "GET", "/admin/pg/status", admin_cert, admin_key)
                print(f"    mTLS :8443 GET /admin/pg/status -> {st} {pg_st.strip()!r}", flush=True)
                assert st == 200 and "main\t8\t8\t5\t1\t1\t" in pg_st and pg_st.strip().endswith("\t1\t1"), f"bad /admin/pg/status: {pg_st!r}"
            finally:
                pg.close()

            # 16. Slice 15: Declarative App Manifest (`alakir.toml`), ALKRAP01, Per-Object Caps & `alakir-deploy` CLI!
            with open(f"{bundle_dir}/multi_v1.alkrap", "rb") as f:
                multi_v1 = f.read()
            with open(f"{bundle_dir}/multi_v2.alkrap", "rb") as f:
                multi_v2 = f.read()
            with open(f"{bundle_dir}/multi_v3_broken.alkrap", "rb") as f:
                multi_v3_broken = f.read()
            with open(f"{bundle_dir}/multi_wm01_v9.bundle", "rb") as f:
                multi_wm01_v9 = f.read()

            # Proof (1): Tampered capability inside ALKRAP01 ManifestBody -> 403 BEFORE deserialization!
            tampered_cap = bytearray(multi_v1)
            cap_idx = tampered_cap.find(b"api.stripe.com")
            assert cap_idx > 76, "expected api.stripe.com inside ALKRAP01 manifest"
            tampered_cap[cap_idx] = ord("b")
            st, body = https_mtls_req(
                admin_port, "POST", "/admin/deploy/multi", admin_cert, admin_key, body=bytes(tampered_cap)
            )
            print(f"    mTLS :8443 ALKRAP01 tampered-cap -> {st} {body.strip()!r}", flush=True)
            assert st == 403 and "invalid deploy signature" in body, f"tampered cap must 403: {st} {body!r}"

            # Proof (2): Wrong `pulley_abi_hash` inside ALKRAP01 ManifestBody -> 422!
            bad_abi = bytearray(multi_v1)
            # Header (76) + format_version(2) + flags(2) + app_len(1) + "multi"(5) + version(8) = 94
            bad_abi[76 + 2 + 2 + 1 + 5 + 8] ^= 0x01
            st, body = https_mtls_req(
                admin_port, "POST", "/admin/deploy/multi", admin_cert, admin_key, body=bytes(bad_abi)
            )
            print(f"    mTLS :8443 ALKRAP01 wrong pulley_abi_hash -> {st} {body.strip()!r}", flush=True)
            assert st == 422 and "pulley abi hash mismatch" in body, f"wrong pulley_abi_hash must 422: {st} {body!r}"

            # Proof (3): Concurrent deploy upload -> 429 BEFORE allocating 2nd 248 KiB buffer, clean release on close!
            ctx_up = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx_up.minimum_version = ssl.TLSVersion.TLSv1_3
            ctx_up.load_verify_locations(cafile=f"{pki_dir}/ca.pem")
            ctx_up.load_cert_chain(certfile=admin_cert, keyfile=admin_key)
            ctx_up.check_hostname = True
            raw_up = socket.create_connection(("127.0.0.1", admin_port), timeout=5.0)
            raw_up.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            tls_up = ctx_up.wrap_socket(raw_up, server_hostname="node-1.alakir.internal")
            try:
                partial_req = (
                    b"POST /admin/deploy/multi HTTP/1.1\r\n"
                    b"Host: node-1.alakir.internal\r\n"
                    b"Content-Length: 200000\r\n"
                    b"Connection: close\r\n\r\n"
                    + b"X" * 1024
                )
                tls_up.sendall(partial_req)
                time.sleep(0.15)
                st_429, body_429 = https_mtls_req(
                    admin_port, "POST", "/admin/deploy/multi", admin_cert, admin_key, body=multi_v1
                )
                print(f"    mTLS :8443 concurrent deploy upload -> {st_429} {body_429.strip()!r}", flush=True)
                assert st_429 == 429, f"concurrent deploy upload must return 429, got {st_429} {body_429!r}"
            finally:
                tls_up.close()
            time.sleep(0.15)

            # Proof (4): Real `alakir-deploy deploy` CLI auto-versioning (404 -> v1) & per-object routing!
            cli_v1 = subprocess.run(
                [
                    alakir_deploy_bin, "deploy",
                    "--manifest", f"{root_dir}/actors/multi-app/alakir.toml",
                    "--key", f"{pki_dir}/deploy.key",
                    "--endpoint", f"https://127.0.0.1:{admin_port}",
                    "--ca", f"{pki_dir}/ca.pem",
                    "--cert", admin_cert,
                    "--cert-key", admin_key,
                ],
                capture_output=True, text=True, timeout=60,
            )
            print(f"    alakir-deploy deploy (multi v1) rc={cli_v1.returncode}: {cli_v1.stdout.strip()}", flush=True)
            assert cli_v1.returncode == 0 and "deployed multi v1" in cli_v1.stdout, (
                f"alakir-deploy v1 failed: rc={cli_v1.returncode} out={cli_v1.stdout!r} err={cli_v1.stderr!r}"
            )

            # Verify BOTH objects route across BOTH SMP workers and unknown object returns 404!
            for _ in range(4):
                st, b = http_req(port, "GET", "/w/multi/edge/hello")
                assert st == 200 and b == "edge v1\n", f"edge v1 bad: {st} {b!r}"
                st, b = http_req(port, "GET", "/w/multi/restricted/hello")
                assert st == 200 and b == "restricted v1\n", f"restricted v1 bad: {st} {b!r}"
            st, _ = http_req(port, "GET", "/w/multi/unknown/hello")
            assert st == 404, f"unknown object must 404, got {st}"
            st, _ = http_req(port, "GET", "/w/multi")
            assert st == 404, f"bare /w/multi on ALKRAP01 must 404, got {st}"

            # Proof (5): Sibling memory & trap isolation across separate Wasmtime Stores!
            # Bump `edge` 6 times (guarantees BOTH worker-0 and worker-1 have edge bump_counter >= 1).
            edge_counts = []
            for _ in range(6):
                st, b = http_req(port, "GET", "/w/multi/edge/bump")
                assert st == 200 and b.startswith("edge count="), f"edge bump failed: {st} {b!r}"
                edge_counts.append(int(b.strip().split("=")[1]))
            assert max(edge_counts) >= 2, f"expected edge counter persistence: {edge_counts}"
            # Bump `restricted`, then trap `restricted` twice (resets `restricted` on worker(s))!
            st, b = http_req(port, "GET", "/w/multi/restricted/bump")
            assert st == 200 and b.startswith("restricted count="), f"restricted bump failed: {st} {b!r}"
            for _ in range(2):
                st, b = http_req(port, "GET", "/w/multi/restricted/trap")
                assert st == 500 and b == "worker trap\n", f"restricted trap failed: {st} {b!r}"
            # `edge` MUST NOT have been reset by `restricted`'s trap: subsequent bumps stay >= 2!
            after_edge = []
            for _ in range(4):
                st, b = http_req(port, "GET", "/w/multi/edge/bump")
                assert st == 200 and b.startswith("edge count="), f"post-trap edge bump failed: {st} {b!r}"
                after_edge.append(int(b.strip().split("=")[1]))
            print(f"    Sibling isolation: edge before={edge_counts} after restricted trap={after_edge}", flush=True)
            assert min(after_edge) >= 2, f"edge Store was reset by sibling trap! {after_edge}"

            # Slice 16b-2: 10 KiB POST to `multi.edge` (GuestIoBufs<8192>) MUST return 413 cleanly
            # WITHOUT resetting `edge`'s Store (bump counter stays >= 3)!
            st, _ = http_req(port, "POST", "/w/multi/edge/hello", body=b"Z" * 10240)
            print(f"    HTTP POST /w/multi/edge/hello (10 KiB > 8 KiB guest cap) -> {st}", flush=True)
            assert st == 413, f"expected 413 on 10 KiB POST to 8 KiB guest, got {st}"
            st, b = http_req(port, "GET", "/w/multi/edge/bump")
            assert st == 200 and b.startswith("edge count="), f"post-413 edge bump failed: {st} {b!r}"
            post_413_count = int(b.strip().split("=")[1])
            assert post_413_count >= 3, f"edge Store was reset by 413 InputTooLarge! count={post_413_count}"

            # Proof (6): Per-object capability enforcement (live DB vs CapDenied vs BlockRead 500)!
            # Point live UDP DNS at a local NXDOMAIN responder during offline CapGate checks so
            # `/egress-ok` (`api.stripe.com`) and `/v2-egress-get` (`appleid.apple.com`) stay
            # deterministic offline & online without contacting real internet APIs!
            import struct as _nx_struct
            _nx_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            _nx_sock.bind(("127.0.0.1", 0))
            _nx_port = _nx_sock.getsockname()[1]
            _nx_sock.settimeout(0.2)
            _nx_stop = [False]
            def _nx_loop():
                while not _nx_stop[0]:
                    try:
                        data, addr = _nx_sock.recvfrom(512)
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    if len(data) >= 12:
                        hdr = data[0:2] + _nx_struct.pack("!HHHHH", 0x8183, 1, 0, 0, 0)
                        _nx_sock.sendto(hdr + data[12:], addr)
            _nx_thr = threading.Thread(target=_nx_loop, daemon=True)
            _nx_thr.start()
            assert https_mtls_req(admin_port, "POST", "/admin/dns", admin_cert, admin_key, body=f"10.0.2.2:{_nx_port}".encode())[0] == 200
            cap_checks = [
                ("/w/multi/edge/db-ok", 200, 'db main ro: Ok(200)={"cols":["?column?"],"rows":[["1"]]}\n'),
                ("/w/multi/edge/db-denied", 200, "db other ro: CapDenied\n"),
                ("/w/multi/edge/db-rw-denied", 200, "db main rw: CapDenied\n"),
                ("/w/multi/edge/egress-ok", 200, "egress stripe: IoErr\n"),
                ("/w/multi/edge/egress-denied", 200, "egress evil: CapDenied\n"),
                ("/w/multi/restricted/db-ok", 200, "db main ro: CapDenied\n"),
                ("/w/multi/restricted/egress-ok", 200, "egress stripe: CapDenied\n"),
                ("/w/multi/restricted/bad-sys", 500, "worker bad cmd\n"),
            ]
            for cpath, exp_st, exp_b in cap_checks:
                st, b = http_req(port, "GET", cpath)
                print(f"    HTTP GET {cpath} -> {st} {b.strip()!r}", flush=True)
                assert st == exp_st and b == exp_b, f"{cpath}: expected ({exp_st}, {exp_b!r}), got ({st}, {b!r})"

            # Proof (7): Auto-versioned v2 via `alakir-deploy deploy`, replay 409, WM01 downgrade 409,
            #            public :8080 /_internal/* 403, AND idempotent v2 same-hash redeploy 200!
            cli_v2 = subprocess.run(
                [
                    alakir_deploy_bin, "deploy",
                    "--manifest", f"{bundle_dir}/multi-v2/alakir.toml",
                    "--key", f"{pki_dir}/deploy.key",
                    "--endpoint", f"https://127.0.0.1:{admin_port}",
                    "--ca", f"{pki_dir}/ca.pem",
                    "--cert", admin_cert,
                    "--cert-key", admin_key,
                ],
                capture_output=True, text=True, timeout=60,
            )
            print(f"    alakir-deploy deploy (multi v2 auto-ver) rc={cli_v2.returncode}: {cli_v2.stdout.strip()}", flush=True)
            assert cli_v2.returncode == 0 and "deployed multi v2" in cli_v2.stdout, (
                f"alakir-deploy v2 failed: rc={cli_v2.returncode} out={cli_v2.stdout!r} err={cli_v2.stderr!r}"
            )
            for _ in range(4):
                st, b = http_req(port, "GET", "/w/multi/edge/hello")
                assert st == 200 and b == "edge v2\n", f"expected edge v2: {st} {b!r}"

            st, b = https_mtls_req(admin_port, "POST", "/admin/deploy/multi", admin_cert, admin_key, body=multi_v1)
            print(f"    mTLS :8443 multi v1 replay after v2 -> {st} {b.strip()!r}", flush=True)
            assert st == 409, f"multi v1 replay must 409, got {st} {b!r}"

            st, b = https_mtls_req(admin_port, "POST", "/admin/deploy/multi", admin_cert, admin_key, body=multi_wm01_v9)
            print(f"    mTLS :8443 ALKRAP01 -> ALKRWM01 v9 downgrade -> {st} {b.strip()!r}", flush=True)
            assert st == 409 and "downgrade" in b, f"ALKRWM01 downgrade must 409, got {st} {b!r}"

            st, b = http_req(port, "GET", "/_internal/app-floor/multi")
            assert st == 403, f"public :8080 GET /_internal/app-floor/multi must 403, got {st} {b!r}"
            st, b = http_req(port, "POST", "/_internal/app-floor/multi", body=b"X" * 41)
            assert st == 403, f"public :8080 POST /_internal/app-floor/multi must 403, got {st} {b!r}"
            # Dual-review H1 regression: even authenticated :8443 admin.pem MUST NOT mutate `/_internal/app-floor/*`!
            poison_floor = struct.pack("<QB32s", 999999, 2, b"\x00" * 32)
            st, b = https_mtls_req(
                admin_port, "POST", "/_internal/app-floor/multi", admin_cert, admin_key, body=poison_floor
            )
            print(f"    mTLS :8443 POST /_internal/app-floor/multi (admin.pem bypass attempt) -> {st} {b.strip()!r}", flush=True)
            assert st == 403, f"admin.pem :8443 POST /_internal/app-floor/* must 403, got {st} {b!r}"

            # Idempotent same-hash v2 redeploy -> 200!
            st, b = https_mtls_req(admin_port, "POST", "/admin/deploy/multi", admin_cert, admin_key, body=multi_v2)
            print(f"    mTLS :8443 idempotent multi v2 redeploy -> {st} {b.strip()!r}", flush=True)
            assert st == 200 and "deployed multi v2" in b, f"idempotent v2 failed: {st} {b!r}"

            # Proof (8): Partial v3-broken healthcheck failure rolls back ALL objects atomically without burning v3!
            st, b = https_mtls_req(admin_port, "POST", "/admin/deploy/multi", admin_cert, admin_key, body=multi_v3_broken)
            print(f"    mTLS :8443 multi v3-broken partial healthcheck -> {st} {b.strip()!r}", flush=True)
            assert st == 500 and "healthcheck" in b, f"v3-broken must 500 healthcheck, got {st} {b!r}"
            for _ in range(4):
                st, b = http_req(port, "GET", "/w/multi/edge/hello")
                assert st == 200 and b == "edge v2\n", f"edge must remain v2 after v3 rollback: {st} {b!r}"
                st, b = http_req(port, "GET", "/w/multi/restricted/hello")
                assert st == 200 and b == "restricted v2\n", f"restricted must remain v2 after v3 rollback: {st} {b!r}"

            st, app_info = https_mtls_req(admin_port, "GET", "/admin/apps/multi", admin_cert, admin_key)
            print(f"    mTLS :8443 GET /admin/apps/multi -> {st} {app_info.strip()!r}", flush=True)
            assert st == 200
            am = dict(tok.split("=", 1) for tok in app_info.strip().split())
            assert int(am["floor_version"]) == 2, f"v3 must NOT be burned on failed PREPARE: {am}"
            assert int(am["w0_ver"]) == 2 and int(am["w1_ver"]) == 2, f"both workers must stay on v2: {am}"
            assert int(am["w0_objs"]) == 2 and int(am["w1_objs"]) == 2, f"both workers must report 2 objects: {am}"
            assert int(am["caps_denied"]) >= 6, f"expected >=6 caps_denied telemetry: {am}"

            # Proof (9) — Slice 17a + 17b-2:
            #   (a) Internal `GET /_internal/app-floors` MUST be blocked with 403 on BOTH :8080 and :8443!
            #   (b) S3 CAS PUT 500 failure MUST abort deploy cleanly (502 + DEPLOY_OP_ABORT + live v2 & AppFloor untouched)!
            #   (c) Live rolling upgrade `schema=1 (v2)` -> `schema=2 (v3)` with > 320 KiB multi-chunk
            #       `DeployShm` (`> 248 KiB`) + S3 CAS persistence!
            st_int_8080, _ = http_req(port, "GET", "/_internal/app-floors")
            st_int_8443, _ = https_mtls_req(admin_port, "GET", "/_internal/app-floors", admin_cert, admin_key)
            print(f"    GET /_internal/app-floors -> :8080={st_int_8080} :8443={st_int_8443} (both must be 403)", flush=True)
            assert st_int_8080 == 403 and st_int_8443 == 403, f"/_internal/app-floors leaked: 8080={st_int_8080} 8443={st_int_8443}"

            with open(f"{bundle_dir}/multi_v3_capv2.alkrap", "rb") as f:
                multi_v3_capv2 = f.read()
            assert len(multi_v3_capv2) > 248 * 1024, (
                f"multi_v3_capv2 must exceed 248 KiB DEPLOY_SHM_MAX_BUNDLE to exercise chunked deploy: {len(multi_v3_capv2)}"
            )
            neon_s3.fail_next_put_status = 500
            st_fail, b_fail = https_mtls_req(admin_port, "POST", "/admin/deploy/multi", admin_cert, admin_key, body=multi_v3_capv2)
            print(f"    mTLS :8443 multi v3 (injected S3 CAS PUT 500) -> {st_fail} {b_fail.strip()!r}", flush=True)
            assert st_fail == 502 and "s3 bundle upload failed" in b_fail, f"expected 502 S3 PUT abort: {st_fail} {b_fail!r}"
            st_chk, info_chk = https_mtls_req(admin_port, "GET", "/admin/apps/multi", admin_cert, admin_key)
            assert st_chk == 200 and "floor_version=2 " in info_chk and "w0_ver=2 " in info_chk and "w1_ver=2 " in info_chk, (
                f"S3 PUT 500 abort must leave floor & workers on v2: {st_chk} {info_chk!r}"
            )
            st_live, b_live = http_req(port, "GET", "/w/multi/edge/hello")
            assert st_live == 200 and b_live == "edge v2\n", f"live multi v2 broken after S3 PUT abort: {st_live} {b_live!r}"

            st, b = https_mtls_req(admin_port, "POST", "/admin/deploy/multi", admin_cert, admin_key, body=multi_v3_capv2)
            print(f"    mTLS :8443 multi v3 (schema=2 + {len(multi_v3_capv2)}B multi-chunk DeployShm + S3 CAS) -> {st} {b.strip()!r}", flush=True)
            assert st == 200 and "deployed multi v3" in b, f"multi v3 capv2 deploy failed: {st} {b!r}"
            # Verify BOTH `demo` v2 and `multi` v3 (> 248 KiB) were persisted to S3 CAS!
            assert any(k.startswith("/alakir-os/apps/demo/2-") for k in neon_s3.store), f"demo v2 missing from S3 CAS: {list(neon_s3.store)}"
            assert any(k.startswith("/alakir-os/apps/multi/3-") for k in neon_s3.store), f"multi v3 missing from S3 CAS: {list(neon_s3.store)}"
            # Initialize `revenue_events` and `sessions` in `multi`'s isolated Mini-Neon timeline
            # (`u/multi/main/main`) so Proof (9) exercises live DB/DO capabilities alongside denials!
            for init_path, exp_init in (
                ("/w/multi/edge/v2-db-init-rev", 'v2 db init rev: Ok(200)={"tag":"CREATE TABLE","affected":0}\n'),
                ("/w/multi/edge/v2-db-init-sess", 'v2 db init sess: Ok(200)={"tag":"CREATE TABLE","affected":0}\n'),
                ("/w/multi/edge/v2-db-ins-sess", 'v2 db ins sess: Ok(200)={"tag":"INSERT 0 1","affected":1}\n'),
            ):
                st, b = http_req(port, "GET", init_path)
                assert st == 200 and b == exp_init, f"{init_path} failed: {st} {b!r}"

            v2_cap_checks = [
                ("/w/multi/edge/v2-rev-insert", 200, 'v2 rev insert: Ok(200)={"tag":"INSERT 0 1","affected":1}\n'),
                ("/w/multi/edge/v2-rev-delete", 200, "v2 rev delete: CapDenied\n"),
                ("/w/multi/edge/v2-rev-spoof", 200, "v2 rev spoof: CapDenied\n"),
                ("/w/multi/edge/v2-sess-ok", 200, 'v2 sess ok: Ok(200)={"cols":["id","rev"],"rows":[["1","7"]]}\n'),
                ("/w/multi/edge/v2-sess-star-spoof", 200, "v2 sess star spoof: CapDenied\n"),
                ("/w/multi/edge/v2-sess-col-spoof", 200, "v2 sess col spoof: CapDenied\n"),
                ("/w/multi/edge/v2-do-ro-ok", 200, "v2 do ro ok: NotFound\n"),
                ("/w/multi/edge/v2-do-rw-denied", 200, "v2 do rw denied: CapDenied\n"),
                ("/w/multi/edge/v2-do-key-denied", 200, "v2 do key denied: CapDenied\n"),
                ("/w/multi/edge/v2-egress-get", 200, "v2 egress get: IoErr\n"),
                ("/w/multi/edge/v2-egress-post", 200, "v2 egress post: CapDenied\n"),
                ("/w/multi/edge/v2-egress-badpath", 200, "v2 egress badpath: CapDenied\n"),
                ("/w/multi/edge/v2-egress-gemini", 200, "v2 egress gemini: NotFound\n"),
                ("/w/multi/edge/v2-secret-jwt", 200, "v2 secret jwt: NotFound\n"),
                ("/w/multi/edge/v2-secret-gemini", 200, "v2 secret gemini: CapDenied\n"),
                ("/w/multi/restricted/v2-rev-insert", 200, "v2 rev insert: CapDenied\n"),
                ("/w/multi/restricted/v2-secret-jwt", 200, "v2 secret jwt: CapDenied\n"),
            ]
            for cpath, exp_st, exp_b in v2_cap_checks:
                st, b = http_req(port, "GET", cpath)
                print(f"    HTTP GET {cpath} -> {st} {b.strip()!r}", flush=True)
                assert st == exp_st and b == exp_b, f"{cpath}: expected ({exp_st}, {exp_b!r}), got ({st}, {b!r})"

            # Proof (11) — Slice 18: Real PL031 UTC wall-clock, hardware VirtIO-RNG CSPRNG,
            #              live `caps.secrets` (direct read vs inject-only), & live TLS 1.3 `caps.egress`
            #              with opaque `inject_secret` + SSRF/SAN negative checks!
            import json as _json
            st_c1, _, b_c1 = http_req_full(port, "GET", "/w/multi/edge/runtime-ctx")
            st_c2, _, b_c2 = http_req_full(port, "GET", "/w/multi/edge/runtime-ctx")
            assert st_c1 == 200 and st_c2 == 200, f"runtime-ctx failed: {st_c1} {st_c2}"
            ctx1 = _json.loads(b_c1.decode())
            ctx2 = _json.loads(b_c2.decode())
            host_now_ms = int(time.time() * 1000)
            print(f"    Slice 18 /runtime-ctx -> utc_ms={ctx1['now_unix_ms']} (host={host_now_ms}) rand1={ctx1['rand_hex'][:16]}.. rand2={ctx2['rand_hex'][:16]}..", flush=True)
            assert abs(ctx1["now_unix_ms"] - host_now_ms) < 120_000, f"PL031 UTC clock skewed: guest={ctx1['now_unix_ms']} host={host_now_ms}"
            assert ctx2["now_unix_ms"] >= ctx1["now_unix_ms"], f"wall clock went backwards: {ctx1} -> {ctx2}"
            assert len(ctx1["rand_hex"]) == 64 and len(ctx2["rand_hex"]) == 64
            assert ctx1["rand_hex"] != "0" * 64 and ctx1["rand_hex"] != ctx2["rand_hex"], f"CSPRNG not fresh: {ctx1} {ctx2}"

            # Negative secret & SSRF checks (full CIDR matrix + /admin/egress/s3 parity)!
            st_sec_http, _ = http_req(port, "PUT", "/admin/secrets/multi/JWT_SECRET", body=b"plain")
            assert st_sec_http == 403, f"plain HTTP secret PUT must 403: {st_sec_http}"
            st_sec_res, _ = https_mtls_req(admin_port, "PUT", "/admin/secrets/multi/ALAKIR_INTERNAL", admin_cert, admin_key, body=b"x")
            assert st_sec_res == 400, f"ALAKIR_* secret must 400: {st_sec_res}"
            for bad_ssrf in (
                b"127.0.0.1:443",
                b"169.254.169.254:80",
                b"0.0.0.0:443",
                b"10.0.2.15:443",
                b"100.100.100.200:80",
                b"172.16.0.1:443",
                b"192.168.1.1:443",
            ):
                st_ssrf, b_ssrf = https_mtls_req(admin_port, "POST", "/admin/egress/host/appleid.apple.com", admin_cert, admin_key, body=bad_ssrf)
                assert st_ssrf == 400 and "forbidden egress ip" in b_ssrf, f"SSRF {bad_ssrf!r} must 400: {st_ssrf} {b_ssrf!r}"
            st_s3_ssrf, _ = https_mtls_req(admin_port, "POST", "/admin/egress/s3", admin_cert, admin_key, body=b"169.254.169.254:80")
            assert st_s3_ssrf == 400, f"S3 SSRF must 400: {st_s3_ssrf}"

            # Store direct-read JWT_SECRET & inject-only GEMINI_API_KEY in Ring-3 tlsd!
            st_s1, b_s1 = https_mtls_req(admin_port, "PUT", "/admin/secrets/multi/JWT_SECRET", admin_cert, admin_key, body=b"super-jwt-key-18")
            st_s2, b_s2 = https_mtls_req(admin_port, "PUT", "/admin/secrets/multi/GEMINI_API_KEY", admin_cert, admin_key, body=b"opaque-gemini-secret-99")
            assert st_s1 == 200 and st_s2 == 200, f"secret PUT failed: {st_s1} {b_s1!r} / {st_s2} {b_s2!r}"
            st_sl, b_sl = https_mtls_req(admin_port, "GET", "/admin/secrets/multi", admin_cert, admin_key)
            assert st_sl == 200 and b_sl == "GEMINI_API_KEY\nJWT_SECRET\n", f"secret list must expose names ONLY: {st_sl} {b_sl!r}"
            # Secret VALUES must NEVER be readable over `:8443`!
            st_sv, _ = https_mtls_req(admin_port, "GET", "/admin/secrets/multi/JWT_SECRET", admin_cert, admin_key)
            assert st_sv == 400, f"GET /admin/secrets/multi/JWT_SECRET must 400, got {st_sv}"

            st_jwt, b_jwt = http_req(port, "GET", "/w/multi/edge/v2-secret-jwt")
            print(f"    Slice 18 live ReadSecret JWT_SECRET -> {st_jwt} {b_jwt.strip()!r}", flush=True)
            assert st_jwt == 200 and b_jwt == "v2 secret jwt: Ok(200)=super-jwt-key-18\n", f"live JWT secret failed: {st_jwt} {b_jwt!r}"
            # Inject-only secret MUST remain CapDenied to direct Wasm read, and restricted object MUST remain CapDenied!
            st_gsec, b_gsec = http_req(port, "GET", "/w/multi/edge/v2-secret-gemini")
            assert st_gsec == 200 and b_gsec == "v2 secret gemini: CapDenied\n", f"inject-only secret leaked! {st_gsec} {b_gsec!r}"
            st_rsec, b_rsec = http_req(port, "GET", "/w/multi/restricted/v2-secret-jwt")
            assert st_rsec == 200 and b_rsec == "v2 secret jwt: CapDenied\n", f"restricted object read secret! {st_rsec} {b_rsec!r}"

            # Live TLS 1.3 user egress (`appleid.apple.com` GET + HEAD + negative chunked/oversize/timeout,
            # & `generativelanguage.googleapis.com` POST with opaque `x-goog-api-key` + CRLF smuggling guard)!
            apple_mode = ["ok"]
            def apple_responder(m, p, h, b):
                mode = apple_mode[0]
                if mode == "stall":
                    return None
                if mode == "chunked":
                    return b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\nok\r\n0\r\n\r\n"
                if mode == "smuggle":
                    return b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\nok\r\n0\r\n\r\n"
                if mode == "oversize":
                    big = b"X" * (25 * 1024)
                    return f"HTTP/1.1 200 OK\r\nContent-Length: {len(big)}\r\nConnection: close\r\n\r\n".encode() + big
                if m == "HEAD":
                    return b"HTTP/1.1 200 OK\r\nContent-Length: 999999\r\nConnection: close\r\n\r\n"
                return (200, b'{"keys":["apple-k1"]}')

            apple_srv = MockUserHttpsServer(
                f"{pki_dir}/appleid.pem",
                f"{pki_dir}/appleid.key.pem",
                apple_responder,
            )
            gemini_srv = MockUserHttpsServer(
                f"{pki_dir}/gemini.pem",
                f"{pki_dir}/gemini.key.pem",
                lambda m, p, h, b: (
                    200,
                    b'{"ok":true,"key_ok":true}' if h.get("x-goog-api-key") == "opaque-gemini-secret-99" else b'{"ok":false}',
                ),
            )
            try:
                st_h1, _ = https_mtls_req(admin_port, "POST", "/admin/egress/host/appleid.apple.com", admin_cert, admin_key, body=f"10.0.2.2:{apple_srv.port}".encode())
                st_h2, _ = https_mtls_req(admin_port, "POST", "/admin/egress/host/generativelanguage.googleapis.com", admin_cert, admin_key, body=f"10.0.2.2:{gemini_srv.port}".encode())
                assert st_h1 == 200 and st_h2 == 200
                st_hl, b_hl = https_mtls_req(admin_port, "GET", "/admin/egress/hosts", admin_cert, admin_key)
                assert st_hl == 200 and b_hl == "appleid.apple.com\ngenerativelanguage.googleapis.com\n", f"egress hosts list bad: {st_hl} {b_hl!r}"

                st_eg1, b_eg1 = http_req(port, "GET", "/w/multi/edge/v2-egress-get")
                print(f"    Slice 18 live TLS 1.3 egress appleid.apple.com -> {st_eg1} {b_eg1.strip()!r}", flush=True)
                assert st_eg1 == 200 and b_eg1 == 'v2 egress get: Ok(200)={"keys":["apple-k1"]}\n', f"appleid egress failed: {st_eg1} {b_eg1!r}"

                # RFC 9110 §9.3.2 HEAD egress with Content-Length: 999999 + 0 wire body -> MUST succeed!
                st_head, b_head = http_req(port, "GET", "/w/multi/edge/v2-egress-head")
                print(f"    Slice 18 live TLS 1.3 HEAD egress (CL=999999, 0B body) -> {st_head} {b_head.strip()!r}", flush=True)
                assert st_head == 200 and b_head == "v2 egress head: Ok(200)=\n", f"HEAD egress failed: {st_head} {b_head!r}"

                st_eg2, b_eg2 = http_req(port, "GET", "/w/multi/edge/v2-egress-gemini")
                print(f"    Slice 18 live TLS 1.3 egress gemini (opaque x-goog-api-key) -> {st_eg2} {b_eg2.strip()!r}", flush=True)
                assert st_eg2 == 200 and b_eg2 == 'v2 egress gemini: Ok(200)={"ok":true,"key_ok":true}\n', f"gemini opaque inject failed: {st_eg2} {b_eg2!r}"
                assert len(gemini_srv.requests) == 1 and gemini_srv.requests[0][2].get("x-goog-api-key") == "opaque-gemini-secret-99"

                # Secret CRLF smuggling MUST fail closed inside tlsd with 0 upstream requests sent!
                st_crlf, _ = https_mtls_req(admin_port, "PUT", "/admin/secrets/multi/GEMINI_API_KEY", admin_cert, admin_key, body=b"bad\r\nX-Smuggled: 1")
                assert st_crlf == 200
                st_eg_crlf, b_eg_crlf = http_req(port, "GET", "/w/multi/edge/v2-egress-gemini")
                print(f"    Slice 18 negative CRLF secret injection -> {st_eg_crlf} {b_eg_crlf.strip()!r} (upstream_reqs={len(gemini_srv.requests)})", flush=True)
                assert st_eg_crlf == 200 and b_eg_crlf == "v2 egress gemini: IoErr\n", f"CRLF secret must fail closed: {st_eg_crlf} {b_eg_crlf!r}"
                assert len(gemini_srv.requests) == 1, f"CRLF secret reached upstream! reqs={len(gemini_srv.requests)}"
                # Restore valid secret for any subsequent test.
                assert https_mtls_req(admin_port, "PUT", "/admin/secrets/multi/GEMINI_API_KEY", admin_cert, admin_key, body=b"opaque-gemini-secret-99")[0] == 200

                # Valid RFC 9112 chunked upstream MUST decode cleanly; CL+TE smuggling & oversize (>24 KiB) MUST fail closed (IoErr)!
                apple_mode[0] = "chunked"
                st_ch, b_ch = http_req(port, "GET", "/w/multi/edge/v2-egress-get")
                assert st_ch == 200 and b_ch == "v2 egress get: Ok(200)=ok\n", f"valid chunked upstream must decode: {st_ch} {b_ch!r}"
                apple_mode[0] = "smuggle"
                st_sm, b_sm = http_req(port, "GET", "/w/multi/edge/v2-egress-get")
                assert st_sm == 200 and b_sm == "v2 egress get: IoErr\n", f"CL+TE smuggling must IoErr: {st_sm} {b_sm!r}"
                apple_mode[0] = "oversize"
                st_ov, b_ov = http_req(port, "GET", "/w/multi/edge/v2-egress-get")
                assert st_ov == 200 and b_ov == "v2 egress get: IoErr\n", f"oversize upstream must IoErr: {st_ov} {b_ov!r}"

                # Negative hanging upstream -> MUST return Timeout cleanly and recover immediately!
                apple_mode[0] = "stall"
                st_to, b_to = http_req(port, "GET", "/w/multi/edge/v2-egress-get")
                print(f"    Slice 18 negative hanging upstream -> {st_to} {b_to.strip()!r}", flush=True)
                assert st_to == 200 and b_to == "v2 egress get: Timeout\n", f"hanging upstream must Timeout: {st_to} {b_to!r}"
                # Immediate recovery after timeout: both ReadSecret and fresh egress MUST succeed!
                apple_mode[0] = "ok"
                st_rec_sec, b_rec_sec = http_req(port, "GET", "/w/multi/edge/v2-secret-jwt")
                assert st_rec_sec == 200 and b_rec_sec == "v2 secret jwt: Ok(200)=super-jwt-key-18\n", f"post-timeout secret failed: {st_rec_sec} {b_rec_sec!r}"
                st_rec_eg, b_rec_eg = http_req(port, "GET", "/w/multi/edge/v2-egress-get")
                assert st_rec_eg == 200 and b_rec_eg == 'v2 egress get: Ok(200)={"keys":["apple-k1"]}\n', f"post-timeout egress failed: {st_rec_eg} {b_rec_eg!r}"

                # Negative TLS SAN check: point appleid.apple.com at gemini_srv (wrong SAN!) -> MUST fail closed with IoErr!
                st_hmis, _ = https_mtls_req(admin_port, "POST", "/admin/egress/host/appleid.apple.com", admin_cert, admin_key, body=f"10.0.2.2:{gemini_srv.port}".encode())
                assert st_hmis == 200
                st_eg_bad, b_eg_bad = http_req(port, "GET", "/w/multi/edge/v2-egress-get")
                print(f"    Slice 18 negative TLS SAN mismatch appleid->gemini -> {st_eg_bad} {b_eg_bad.strip()!r}", flush=True)
                assert st_eg_bad == 200 and b_eg_bad == "v2 egress get: IoErr\n", f"SAN mismatch must fail closed: {st_eg_bad} {b_eg_bad!r}"

                # DELETE egress host -> removed cleanly (404 on second delete)!
                st_dh1, _ = https_mtls_req(admin_port, "DELETE", "/admin/egress/host/appleid.apple.com", admin_cert, admin_key)
                st_dh2, _ = https_mtls_req(admin_port, "DELETE", "/admin/egress/host/appleid.apple.com", admin_cert, admin_key)
                assert st_dh1 == 200 and st_dh2 == 404, f"egress host delete bad: {st_dh1} {st_dh2}"
            finally:
                apple_srv.close()
                gemini_srv.close()

            # Delete secret -> zeroized and immediately returns NotFound!
            st_del, _ = https_mtls_req(admin_port, "DELETE", "/admin/secrets/multi/JWT_SECRET", admin_cert, admin_key)
            assert st_del == 200
            st_jwt_after, b_jwt_after = http_req(port, "GET", "/w/multi/edge/v2-secret-jwt")
            assert st_jwt_after == 200 and b_jwt_after == "v2 secret jwt: NotFound\n", f"deleted secret must return NotFound: {st_jwt_after} {b_jwt_after!r}"
            # Proof (10) — Slice 17b-1: Full HTTP v2 envelope (headers, DELETE, PATCH, HEAD zero-body,
            #              204 No Content, underscore X_Alakir_* + Connection-nominated stripping,
            #              256 KiB 9-chunk > 8-slab backpressure echo, duplicate Content-Type &
            #              Content-Length smuggling rejection, 3-way concurrency, and mid-upload RST recovery)!
            st, rh, rb = http_req_full(
                port,
                "GET",
                "/w/multi/edge/headers",
                headers={
                    "Host": "api.katari.test",
                    "Authorization": "Bearer jwt-slice-17b",
                    "X-Admin-Key": "adm-99",
                    "X-Alakir-Spoof": "evil",
                    "X_Alakir_Spoof": "evil-underscore",
                    "Connection": "close, X-Hop-Secret",
                    "X-Hop-Secret": "must-strip",
                },
            )
            print(f"    HTTP v2 GET /w/multi/edge/headers -> {st} ct={rh.get('content-type')!r} body={rb.decode()!r}", flush=True)
            assert st == 200, f"headers probe failed: {st} {rb!r}"
            assert rh.get("content-type") == "application/json", f"bad content-type: {rh}"
            assert rh.get("cache-control") == "no-store", f"bad cache-control: {rh}"
            assert rh.get("x-app-trace") == "trace-17b", f"bad x-app-trace: {rh}"
            expected_hdr_json = (
                b'{"auth":"Bearer jwt-slice-17b","admin":"adm-99","host":"api.katari.test",'
                b'"proto":"","spoof":false,"uspoof":false,"hop":false}'
            )
            assert rb == expected_hdr_json, f"unexpected headers JSON: {rb!r}"

            # HEAD must preserve Content-Length in headers while transmitting ZERO body bytes on the wire!
            st, rh, rb = http_req_full(
                port,
                "HEAD",
                "/w/multi/edge/headers",
                headers={"Host": "api.katari.test", "Authorization": "Bearer head-tok"},
            )
            print(f"    HTTP v2 HEAD /w/multi/edge/headers -> {st} cl={rh.get('content-length')!r} wire_body={len(rb)}", flush=True)
            assert st == 200 and int(rh.get("content-length", "0")) > 0 and rb == b"", (
                f"HEAD must emit 0 wire body bytes: st={st} rh={rh} rb={rb!r}"
            )

            # 204 No Content via ReplyHttpV2 (custom header preserved, no Content-Length, 0 body bytes).
            st, rh, rb = http_req_full(port, "GET", "/w/multi/edge/no-content")
            print(f"    HTTP v2 GET /w/multi/edge/no-content -> {st} trace={rh.get('x-app-trace')!r} body={len(rb)}", flush=True)
            assert st == 204 and rh.get("x-app-trace") == "204-ok" and "content-length" not in rh and rb == b"", (
                f"204 No Content failed: st={st} rh={rh} rb={rb!r}"
            )

            st, rh, rb = http_req_full(
                port,
                "DELETE",
                "/w/multi/edge/account",
                headers={"Authorization": "Bearer del-tok", "Content-Type": "application/json"},
                body=b'{"reason":"user_request"}',
            )
            print(f"    HTTP v2 DELETE /w/multi/edge/account -> {st} {rb.decode()!r}", flush=True)
            assert st == 200 and rh.get("content-type") == "application/json", f"DELETE failed: {st} {rh}"
            assert rb == b'{"deleted":true,"auth":"Bearer del-tok","bytes":25}', f"DELETE body: {rb!r}"

            st, rh, rb = http_req_full(
                port,
                "PATCH",
                "/w/multi/edge/item",
                headers={"Content-Type": "application/json"},
                body=b'{"delta":42}',
            )
            print(f"    HTTP v2 PATCH /w/multi/edge/item -> {st} {rb.decode()!r}", flush=True)
            assert st == 200 and rb == b'{"patched":true,"bytes":12}', f"PATCH failed: {st} {rb!r}"

            # 256 KiB (262,144 B = 9 x 32 KiB chunks > NET_SLAB_COUNT = 8!) full bidirectional echo!
            big_payload = bytes(((i * 37) ^ 0x5A) & 0xFF for i in range(262_144))
            st, rh, rb = http_req_full(
                port,
                "POST",
                "/w/multi/edge/echo-large",
                headers={"Content-Type": "application/octet-stream"},
                body=big_payload,
                timeout=20.0,
            )
            print(
                f"    HTTP v2 POST /w/multi/edge/echo-large (256 KiB / 9 chunks > 8 slabs) -> {st} len={len(rb)} x-echo-len={rh.get('x-echo-len')!r}",
                flush=True,
            )
            assert st == 200, f"256 KiB echo failed: {st} {rb[:128]!r}"
            assert rh.get("content-type") == "application/octet-stream", f"bad ct: {rh}"
            assert rh.get("x-echo-len") == "262144", f"bad x-echo-len: {rh}"
            assert rb == big_payload, f"256 KiB echo mismatch: got {len(rb)}B"

            # 5-way concurrent large 256 KiB requests: exercises bounded `LARGE_HTTP_SLOTS = 4`
            # (all complete cleanly with 200 or 503, zero stuck sockets or slot leaks!).
            b_big = threading.Barrier(5)
            def _run_big():
                b_big.wait(timeout=10.0)
                return http_req_full(
                    port,
                    "POST",
                    "/w/multi/edge/echo-large",
                    headers={"Content-Type": "application/octet-stream"},
                    body=big_payload,
                    timeout=20.0,
                )
            with concurrent.futures.ThreadPoolExecutor(max_workers=5) as ex:
                big_res = [f.result() for f in [ex.submit(_run_big) for _ in range(5)]]
            big_statuses = sorted(st for st, _, _ in big_res)
            print(f"    HTTP v2 5x parallel 256 KiB echo -> statuses={big_statuses}", flush=True)
            assert all(st in (200, 503) for st in big_statuses) and big_statuses.count(200) >= 3, (
                f"5x parallel 256 KiB bad statuses: {big_statuses}"
            )
            for st_i, _, rb_i in big_res:
                if st_i == 200:
                    assert rb_i == big_payload, f"concurrent 256 KiB mismatch: len={len(rb_i)}"

            # Mid-upload client TCP RST recovery: send 40 KiB of a 256 KiB POST (allocating a `large_slot`),
            # abruptly RST the socket, then confirm a follow-up 256 KiB echo still succeeds (zero slot leak!).
            for _ in range(2):
                s_rst = socket.create_connection(("127.0.0.1", port), timeout=5.0)
                s_rst.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                s_rst.sendall(
                    b"POST /w/multi/edge/echo-large HTTP/1.1\r\n"
                    b"Host: 127.0.0.1\r\n"
                    b"Content-Length: 262144\r\n\r\n" + (b"R" * 40_000)
                )
                s_rst.close()
            st, rh, rb = http_req_full(
                port,
                "POST",
                "/w/multi/edge/echo-large",
                headers={"Content-Type": "application/octet-stream"},
                body=big_payload,
                timeout=20.0,
            )
            print(f"    HTTP v2 post-RST 256 KiB recovery echo -> {st} len={len(rb)}", flush=True)
            assert st == 200 and rb == big_payload, f"post-RST 256 KiB echo failed: {st} len={len(rb)}"

            # Guest attempting to smuggle `content-length: 0` or duplicate `content-type` via ReplyHttpV2
            # MUST abort with 500 & recover cleanly!
            for bad_v2_path in ("/w/multi/edge/bad-resp-hdr", "/w/multi/edge/dup-ct"):
                st, b = http_req(port, "GET", bad_v2_path)
                print(f"    HTTP v2 GET {bad_v2_path} (smuggle attempt) -> {st} {b.strip()!r}", flush=True)
                assert st == 500, f"{bad_v2_path} must 500, got {st} {b!r}"
                st, b = http_req(port, "GET", "/w/multi/edge/hello")
                assert st == 200 and b == "edge v2\n", f"edge must recover after {bad_v2_path}: {st} {b!r}"

            # Proof (12) — Slice 19: Live `caps.db` (per-app Mini-Neon timeline `u/multi/main/main`,
            #              DDL/INSERT/SELECT/ORDER BY/LIMIT/max_rows/multi-SET UPDATE/DELETE,
            #              cross-timeline isolation) & Live `caps.dos` (strongly consistent CAS DO
            #              state across SMP workers, `$self` row_scope isolation, RO write denial,
            #              and DO trap isolation)!
            for db_path, exp_db in (
                ("/w/multi/edge/v2-db-init-items", 'v2 db init items: Ok(200)={"tag":"CREATE TABLE","affected":0}\n'),
                ("/w/multi/edge/v2-db-ins-items-1", 'v2 db ins item1: Ok(200)={"tag":"INSERT 0 1","affected":1}\n'),
                ("/w/multi/edge/v2-db-ins-items-2", 'v2 db ins item2: Ok(200)={"tag":"INSERT 0 1","affected":1}\n'),
                ("/w/multi/edge/v2-db-ins-items-3", 'v2 db ins item3: Ok(200)={"tag":"INSERT 0 1","affected":1}\n'),
                # `max_rows = 2` on `items` caps `ORDER BY id DESC` to the top 2 rows (3, 2)!
                (
                    "/w/multi/edge/v2-db-sel-items",
                    'v2 db sel items: Ok(200)={"cols":["id","name","qty"],"rows":[["3","gamma","30"],["2","beta","20"]]}\n',
                ),
                ("/w/multi/edge/v2-db-upd-item", 'v2 db upd item: Ok(200)={"tag":"UPDATE 1","affected":1}\n'),
                ("/w/multi/edge/v2-db-del-item", 'v2 db del item: Ok(200)={"tag":"DELETE 1","affected":1}\n'),
                (
                    "/w/multi/edge/v2-db-sel-items-asc",
                    'v2 db sel items asc: Ok(200)={"cols":["id","name","qty"],"rows":[["2","beta2","25"],["3","gamma","30"]]}\n',
                ),
                ("/w/multi/edge/v2-db-init-ledger", 'v2 db init ledger: Ok(200)={"tag":"CREATE TABLE","affected":0}\n'),
            ):
                st, b = http_req(port, "GET", db_path)
                print(f"    Slice 19 live caps.db {db_path} -> {st} {b.strip()!r}", flush=True)
                assert st == 200 and b == exp_db, f"{db_path}: expected {exp_db!r}, got {st} {b!r}"

            # Cross-timeline isolation & `:5432` privacy:
            # - `:5432` `main` MUST NOT see `multi`'s `items`/`ledger` tables
            # - `:5432` MUST reject connecting to `_do` or `u/multi/main/main` (3D000)
            # - `:5432` `\l` (`pg_database`) MUST NEVER expose `_do` or `u/...` timelines!
            pg_iso = PgClient(pg_port, database="main")
            try:
                _, _, err_iso = pg_iso.query("SELECT * FROM items")
                assert err_iso is not None and err_iso.get("C") == "42P01", f"main saw multi's items table! {err_iso}"
                db_rows, _, err_db = pg_iso.query("SELECT * FROM pg_catalog.pg_database")
                assert err_db is None and [r[1] for r in db_rows] == ["main"], f":5432 pg_database leaked internal timelines! {db_rows} {err_db}"
            finally:
                pg_iso.close()
            for priv_db in ("_do", "u/multi/main/main"):
                rejected_3d = False
                try:
                    pg_priv = PgClient(pg_port, database=priv_db)
                    try:
                        _, _, err_p = pg_priv.query("SELECT 1")
                        rejected_3d = err_p is not None and err_p.get("C") == "3D000"
                    finally:
                        pg_priv.close()
                except RuntimeError as exc:
                    rejected_3d = "'3D000'" in str(exc)
                assert rejected_3d, f":5432 must reject {priv_db!r} with 3D000"

            # Live `caps.dos`: 4 sequential credits to `acct/1` -> `10 -> 20 -> 30 -> 40`,
            # followed by a 4-way BARRIER-SYNCHRONIZED CONCURRENT SMP BURST across BOTH workers ->
            # exact set `{50, 60, 70, 80}` with ZERO lost updates and ZERO ledger split-brain!
            for expected_bal in (10, 20, 30, 40):
                st, b = http_req(port, "GET", "/w/multi/edge/v2-do-credit-1")
                print(f"    Slice 19 live DO credit acct/1 -> {st} {b.strip()!r}", flush=True)
                assert st == 200 and b == f"v2 do credit 1: Ok(200)=bal={expected_bal}\n", f"credit acct/1 bad: {st} {b!r}"

            b_do = threading.Barrier(4)
            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
                futs = [ex.submit(barrier_http_req, port, "/w/multi/edge/v2-do-credit-1", b_do) for _ in range(4)]
                do_burst = [f.result() for f in futs]
            burst_bodies = sorted(b.strip() for _, b in do_burst)
            print(f"    Slice 19 4x CONCURRENT SMP DO credits acct/1 -> {burst_bodies}", flush=True)
            assert all(st == 200 for st, _ in do_burst), f"concurrent DO burst failed: {do_burst}"
            assert burst_bodies == [
                "v2 do credit 1: Ok(200)=bal=50",
                "v2 do credit 1: Ok(200)=bal=60",
                "v2 do credit 1: Ok(200)=bal=70",
                "v2 do credit 1: Ok(200)=bal=80",
            ], f"concurrent SMP DO lost/split-brain updates: {burst_bodies}"

            st, b = http_req(port, "GET", "/w/multi/edge/v2-do-credit-2")
            print(f"    Slice 19 live DO credit acct/2 -> {st} {b.strip()!r}", flush=True)
            assert st == 200 and b == "v2 do credit 2: Ok(200)=bal=25\n", f"credit acct/2 bad: {st} {b!r}"

            # RO reads across both keys verify cross-key state isolation!
            for rpath, rexp in (
                ("/w/multi/edge/v2-do-ro-ok", "v2 do ro ok: Ok(200)=bal=80\n"),
                ("/w/multi/edge/v2-do-ro-2", "v2 do ro 2: Ok(200)=bal=25\n"),
            ):
                st, b = http_req(port, "GET", rpath)
                assert st == 200 and b == rexp, f"{rpath}: expected {rexp!r}, got {st} {b!r}"

            # `$self` row_scope enforcement inside `do.billing`:
            # - `acct/1` sees ONLY its exact 8 ledger rows (zero split-brain, zero `acct/2` rows!);
            # - `acct/2` sees ONLY its 1 row;
            # - `spoof_ledger` (acct/1 inserting `acct/999`) MUST be rejected with 403!
            st, b_l1 = http_req(port, "GET", "/w/multi/edge/v2-do-ledger-1")
            st2, b_l2 = http_req(port, "GET", "/w/multi/edge/v2-do-ledger-2")
            print(f"    Slice 19 $self row_scope ledger acct/1={b_l1.strip()!r} acct/2={b_l2.strip()!r}", flush=True)
            assert st == 200 and b_l1.count('["acct/1","10"]') == 8 and "acct/2" not in b_l1, (
                f"row_scope leak or split-brain in acct/1: {b_l1!r}"
            )
            assert st2 == 200 and b_l2 == 'v2 do ledger 2: Ok(200)={"cols":["acct_id","delta"],"rows":[["acct/2","25"]]}\n', f"row_scope leak in acct/2: {b_l2!r}"

            st_sp, b_sp = http_req(port, "GET", "/w/multi/edge/v2-do-spoof-1")
            print(f"    Slice 19 $self row_scope cross-tenant INSERT spoof -> {st_sp} {b_sp.strip()!r}", flush=True)
            assert st_sp == 200 and b_sp == "v2 do spoof 1: Ok(403)=spoof_status=403\n", f"row_scope spoof not blocked: {st_sp} {b_sp!r}"

            # `DO_MODE_RO` write prohibition: `bad_ro_write` MUST return CapDenied & preserve `bal=80`!
            st_ro, b_ro = http_req(port, "GET", "/w/multi/edge/v2-do-bad-ro")
            print(f"    Slice 19 DO_MODE_RO write attempt -> {st_ro} {b_ro.strip()!r}", flush=True)
            assert st_ro == 200 and b_ro == "v2 do bad ro: CapDenied\n", f"RO write not denied: {st_ro} {b_ro!r}"
            st_ro2, b_ro2 = http_req(port, "GET", "/w/multi/edge/v2-do-ro-ok")
            assert st_ro2 == 200 and b_ro2 == "v2 do ro ok: Ok(200)=bal=80\n", f"RO write corrupted DO state: {b_ro2!r}"

            # Operator mTLS `FLUSH S3` + `EVICT CACHE` on `_do` & `u/multi/main/main` + cold S3 hydration!
            for tl_flush in ("_do", "u/multi/main/main"):
                st_fl, b_fl = https_mtls_req(
                    admin_port, "POST", f"/admin/pg/sql?branch={tl_flush}", admin_cert, admin_key, body=b"FLUSH S3"
                )
                print(f"    Slice 19 mTLS FLUSH S3 branch={tl_flush} -> {st_fl} {b_fl.strip()!r}", flush=True)
                assert st_fl == 200 and b_fl.startswith("FLUSHED "), f"FLUSH S3 on {tl_flush} failed: {st_fl} {b_fl!r}"
            assert https_mtls_req(admin_port, "POST", "/admin/pg/sql", admin_cert, admin_key, body=b"EVICT CACHE")[0] == 200
            st_hyd_do, b_hyd_do = http_req(port, "GET", "/w/multi/edge/v2-do-ro-ok")
            assert st_hyd_do == 200 and b_hyd_do == "v2 do ro ok: Ok(200)=bal=80\n", f"cold S3 DO hydration failed: {b_hyd_do!r}"

            # DO trap isolation: trapping `do.billing` MUST reset ONLY `do.billing` Store while
            # leaving `worker.edge`'s in-memory `bump_counter` on BOTH workers and persisted DO state untouched!
            edge_pre_counts = []
            for _ in range(4):
                st_b, b_b = http_req(port, "GET", "/w/multi/edge/bump")
                assert st_b == 200 and b_b.startswith("edge count=")
                edge_pre_counts.append(int(b_b.strip().split("=")[1]))
            st_tr, b_tr = http_req(port, "GET", "/w/multi/edge/v2-do-trap")
            print(f"    Slice 19 DO trap isolation -> {st_tr} {b_tr.strip()!r}", flush=True)
            assert st_tr == 200 and b_tr == "v2 do trap: IoErr\n", f"DO trap unexpected reply: {st_tr} {b_tr!r}"
            edge_post_counts = []
            for _ in range(4):
                st_b, b_b = http_req(port, "GET", "/w/multi/edge/bump")
                assert st_b == 200 and b_b.startswith("edge count=")
                edge_post_counts.append(int(b_b.strip().split("=")[1]))
            assert min(edge_post_counts) > min(edge_pre_counts) and max(edge_post_counts) > max(edge_pre_counts), (
                f"worker.edge Store was reset by DO trap! pre={edge_pre_counts} post={edge_post_counts}"
            )
            st_after_tr, b_after_tr = http_req(port, "GET", "/w/multi/edge/v2-do-ro-ok")
            assert st_after_tr == 200 and b_after_tr == "v2 do ro ok: Ok(200)=bal=80\n", f"DO state lost after DO trap: {b_after_tr!r}"

            # Dual-review H1: `schema = 2 (v3, AP02)` -> `schema = 1 (v4, AP01)` format downgrade MUST return 409!
            with open(f"{bundle_dir}/multi_v4_schema1_downgrade.alkrap", "rb") as f:
                multi_v4_schema1 = f.read()
            st, b = https_mtls_req(admin_port, "POST", "/admin/deploy/multi", admin_cert, admin_key, body=multi_v4_schema1)
            print(f"    mTLS :8443 AP02 (v3) -> AP01 (v4) downgrade -> {st} {b.strip()!r}", flush=True)
            assert st == 409 and "downgrade" in b, f"AP02->AP01 downgrade must 409, got {st} {b!r}"
            st, app_info_v3 = https_mtls_req(admin_port, "GET", "/admin/apps/multi", admin_cert, admin_key)
            am3 = dict(tok.split("=", 1) for tok in app_info_v3.strip().split())
            assert int(am3["floor_version"]) == 3 and int(am3["floor_format"]) == 3, f"expected v3 AP02 floor: {am3}"
            st, apps_list = https_mtls_req(admin_port, "GET", "/admin/apps", admin_cert, admin_key)
            assert st == 200 and "app=demo " in apps_list and "app=multi " in apps_list, f"bad /admin/apps: {apps_list!r}"

            # Slice 21: Public Ingress Router (`alakir-ingressd`) + Public SNI TLS 1.3 (:443) + :80 ACME/308!
            def public_https_req(
                sni_host: str,
                method: str,
                path: str,
                host_hdr: str | None = None,
                extra_headers: dict[str, str] | None = None,
                body: bytes = b"",
                timeout: float = 10.0,
            ) -> tuple[int, dict[str, str], bytes]:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.minimum_version = ssl.TLSVersion.TLSv1_3
                ctx.maximum_version = ssl.TLSVersion.TLSv1_3
                ctx.load_verify_locations(cafile=f"{pki_dir}/ca.pem")
                ctx.check_hostname = True
                raw = socket.create_connection(("127.0.0.1", pub_https_port), timeout=timeout)
                tls = ctx.wrap_socket(raw, server_hostname=sni_host)
                try:
                    hdrs = [
                        f"{method} {path} HTTP/1.1",
                        f"Host: {host_hdr if host_hdr is not None else sni_host}",
                    ]
                    if body:
                        hdrs.append(f"Content-Length: {len(body)}")
                    for k, v in (extra_headers or {}).items():
                        hdrs.append(f"{k}: {v}")
                    hdrs.append("Connection: close")
                    wire = ("\r\n".join(hdrs) + "\r\n\r\n").encode("ascii") + body
                    tls.sendall(wire)
                    chunks = []
                    while True:
                        c = tls.recv(16384)
                        if not c:
                            break
                        chunks.append(c)
                    raw_resp = b"".join(chunks)
                finally:
                    tls.close()
                sep = raw_resp.find(b"\r\n\r\n")
                assert sep != -1, f"malformed HTTPS response: {raw_resp[:200]!r}"
                head_lines = raw_resp[:sep].decode("ascii", errors="replace").split("\r\n")
                code = int(head_lines[0].split(" ", 2)[1])
                rh = {}
                for ln in head_lines[1:]:
                    if ":" in ln:
                        k, v = ln.split(":", 1)
                        rh[k.strip().lower()] = v.strip()
                return code, rh, raw_resp[sep + 4 :]

            with open(f"{pki_dir}/app_test.pem", "rb") as f:
                app_cert_pem = f.read()
            with open(f"{pki_dir}/app_test.key.pem", "rb") as f:
                app_key_pem = f.read()
            with open(f"{pki_dir}/katari_api.key.pem", "rb") as f:
                wrong_key_pem = f.read()

            # 1. Cert store starts empty; SAN mismatch and key mismatch MUST return 400!
            st_c0, b_c0 = https_mtls_req(admin_port, "GET", "/admin/certs", admin_cert, admin_key)
            assert st_c0 == 200 and b_c0 == "", f"expected empty cert list: {st_c0} {b_c0!r}"
            st_san, b_san = https_mtls_req(
                admin_port, "PUT", "/admin/certs/wrong.alakir.test", admin_cert, admin_key,
                body=app_cert_pem + app_key_pem,
            )
            assert st_san == 400 and "san mismatch" in b_san, f"SAN mismatch must 400: {st_san} {b_san!r}"
            st_km, b_km = https_mtls_req(
                admin_port, "PUT", "/admin/certs/app.alakir.test", admin_cert, admin_key,
                body=app_cert_pem + wrong_key_pem,
            )
            assert st_km == 400 and "does not match" in b_km, f"key mismatch must 400: {st_km} {b_km!r}"

            # 2. Install valid Ed25519 cert for `app.alakir.test` & verify GET /admin/certs never leaks private key!
            st_ci, b_ci = https_mtls_req(
                admin_port, "PUT", "/admin/certs/app.alakir.test", admin_cert, admin_key,
                body=app_cert_pem + app_key_pem,
            )
            print(f"    Slice 21 PUT /admin/certs/app.alakir.test -> {st_ci} {b_ci.strip()!r}", flush=True)
            assert st_ci == 200 and b_ci == "cert installed\n", f"cert install failed: {st_ci} {b_ci!r}"
            st_cl, b_cl = https_mtls_req(admin_port, "GET", "/admin/certs", admin_cert, admin_key)
            assert st_cl == 200 and b_cl == "app.alakir.test\n" and "PRIVATE KEY" not in b_cl

            # 3. Unknown SNI on :443 MUST fail TLS handshake cleanly!
            unknown_sni_failed = False
            try:
                public_https_req("unknown.alakir.test", "GET", "/hello")
            except (ssl.SSLError, OSError, AssertionError):
                unknown_sni_failed = True
            print(f"    Slice 21 :443 unknown SNI rejected -> {unknown_sni_failed}", flush=True)
            assert unknown_sni_failed, "unknown SNI must fail TLS handshake!"

            # 4. :80 ACME HTTP-01 challenge + 308 redirect (routed host) + 404 (unrouted host, anti-open-redirect)!
            st_ac, _ = https_mtls_req(
                admin_port, "PUT", "/admin/acme/tok-slice21_ok", admin_cert, admin_key,
                body=b"tok-slice21_ok.thumbprint_xyz",
            )
            assert st_ac == 200
            st_a80, _, b_a80 = http_req_full(pub_http_port, "GET", "/.well-known/acme-challenge/tok-slice21_ok", headers={"Host": "app.alakir.test"})
            print(f"    Slice 21 :80 ACME HTTP-01 -> {st_a80} {b_a80!r}", flush=True)
            assert st_a80 == 200 and b_a80 == b"tok-slice21_ok.thumbprint_xyz"
            st_ad, _ = https_mtls_req(admin_port, "DELETE", "/admin/acme/tok-slice21_ok", admin_cert, admin_key)
            assert st_ad == 200
            st_a80_del, _, _ = http_req_full(pub_http_port, "GET", "/.well-known/acme-challenge/tok-slice21_ok", headers={"Host": "app.alakir.test"})
            assert st_a80_del == 404, f"deleted ACME token must 404, got {st_a80_del}"

            st_308, rh_308, _ = http_req_full(pub_http_port, "GET", "/headers?foo=bar", headers={"Host": "APP.ALAKIR.TEST:80"})
            print(f"    Slice 21 :80 routed Host -> {st_308} Location={rh_308.get('location')!r}", flush=True)
            assert st_308 == 308 and rh_308.get("location") == "https://app.alakir.test/headers?foo=bar"
            st_404_80, _, _ = http_req_full(pub_http_port, "GET", "/phish", headers={"Host": "evil.example"})
            print(f"    Slice 21 :80 unrouted Host -> {st_404_80} (must be 404)", flush=True)
            assert st_404_80 == 404, f"unrouted :80 host must 404 (no open redirect!), got {st_404_80}"

            # 5. Public :443 TLS 1.3 -> ingressd -> wasm-worker: headers, x-forwarded-proto spoof strip, multi-object, segment boundary, 64 KiB chunked echo!
            st_h443, rh_h443, rb_h443 = public_https_req(
                "app.alakir.test", "GET", "/headers",
                host_hdr="APP.ALAKIR.TEST:443",
                extra_headers={
                    "Authorization": "Bearer pub-443-tok",
                    "X-Forwarded-Proto": "http",
                    "X-Forwarded_Proto": "http",
                    "X-Forwarded-For": "1.2.3.4",
                    "X-Alakir-Spoof": "evil",
                },
            )
            print(f"    Slice 21 :443 GET /headers -> {st_h443} {rb_h443.decode('utf-8', 'replace')!r}", flush=True)
            assert st_h443 == 200 and rh_h443.get("content-type") == "application/json"
            assert b'"auth":"Bearer pub-443-tok"' in rb_h443
            assert b'"proto":"https"' in rb_h443, f"expected authoritative x-forwarded-proto=https: {rb_h443!r}"
            assert b'"spoof":false' in rb_h443, f"x-alakir-spoof was not stripped: {rb_h443!r}"

            # Multi-object routing (`/bump` -> `multi.restricted`), segment boundary (`/bump2` -> 404),
            # and dot-segment path traversal (`/hello/../bump` -> 400)!
            st_b443, _, rb_b443 = public_https_req("app.alakir.test", "GET", "/bump")
            print(f"    Slice 21 :443 GET /bump -> {st_b443} {rb_b443.decode('utf-8', 'replace').strip()!r}", flush=True)
            assert st_b443 == 200 and rb_b443.startswith(b"restricted count="), f"expected restricted worker: {rb_b443!r}"
            st_seg, _, _ = public_https_req("app.alakir.test", "GET", "/bump2")
            print(f"    Slice 21 :443 segment boundary GET /bump2 -> {st_seg} (must be 404)", flush=True)
            assert st_seg == 404, f"/bump2 must NOT match /bump prefix: got {st_seg}"
            st_dot, _, _ = public_https_req("app.alakir.test", "GET", "/hello/../bump")
            print(f"    Slice 21 :443 dot-segment GET /hello/../bump -> {st_dot} (must be 400)", flush=True)
            assert st_dot == 400, f"dot-segment traversal must return 400, got {st_dot}"

            # Cert admin host hygiene: `:port` and `.internal` hosts MUST 400!
            st_cport, _ = https_mtls_req(
                admin_port, "PUT", "/admin/certs/app.alakir.test:443", admin_cert, admin_key,
                body=app_cert_pem + app_key_pem,
            )
            st_cint, _ = https_mtls_req(
                admin_port, "PUT", "/admin/certs/node.alakir.internal", admin_cert, admin_key,
                body=app_cert_pem + app_key_pem,
            )
            assert st_cport == 400 and st_cint == 400, f"bad cert hosts must 400: port={st_cport} internal={st_cint}"

            # Half-close DoS resistance (`TLS_NET_RX_EOF`): 8 connect+FINs (> slot caps!) on :80 and :443
            # must reclaim slots immediately without starving subsequent legitimate requests!
            for _ in range(8):
                with socket.create_connection(("127.0.0.1", pub_http_port), timeout=5.0) as s80:
                    s80.shutdown(socket.SHUT_WR)
                    _ = s80.recv(16)
            st_80_after, _, _ = http_req_full(pub_http_port, "GET", "/hello", headers={"Host": "app.alakir.test"})
            assert st_80_after == 308, f":80 starved after half-close storm: {st_80_after}"
            for _ in range(8):
                with socket.create_connection(("127.0.0.1", pub_https_port), timeout=5.0) as s443:
                    s443.shutdown(socket.SHUT_WR)
                    _ = s443.recv(16)
            st_443_after, _, rb_443_after = public_https_req("app.alakir.test", "GET", "/hello")
            print(f"    Slice 21 half-close storm recovery -> :80={st_80_after} :443={st_443_after}", flush=True)
            assert st_443_after == 200 and rb_443_after == b"edge v2\n", f":443 starved after half-close storm: {st_443_after} {rb_443_after!r}"

            # Large 64 KiB chunked POST roundtrip over public :443 TLS 1.3 -> tlsd -> ingressd -> wasm-worker!
            big_pub = bytes((i * 17) & 0xFF for i in range(65536))
            st_e443, rh_e443, rb_e443 = public_https_req("app.alakir.test", "POST", "/echo-large", body=big_pub)
            print(f"    Slice 21 :443 POST /echo-large (64 KiB) -> {st_e443} len={len(rb_e443)}", flush=True)
            assert st_e443 == 200 and rb_e443 == big_pub and rh_e443.get("x-echo-len") == "65536"

            # 6. Anti-domain-fronting (`SNI != Host`) -> 421 Misdirected Request!
            st_421, _, rb_421 = public_https_req("app.alakir.test", "GET", "/hello", host_hdr="evil.example")
            print(f"    Slice 21 :443 domain fronting (SNI!=Host) -> {st_421} {rb_421.decode('utf-8', 'replace').strip()!r}", flush=True)
            assert st_421 == 421, f"domain fronting must return 421 Misdirected Request, got {st_421}"

            # 7. Cross-app route exclusivity: deploying `hijack` claiming `(app.alakir.test, /headers)` MUST 409!
            with open(f"{bundle_dir}/hijack_v1.alkrap", "rb") as f:
                hijack_v1 = f.read()
            st_hj, b_hj = https_mtls_req(admin_port, "POST", "/admin/deploy/hijack", admin_cert, admin_key, body=hijack_v1)
            print(f"    Slice 21 cross-app route hijack deploy -> {st_hj} {b_hj.strip()!r}", flush=True)
            assert st_hj == 409 and "route" in b_hj, f"cross-app route hijack must 409: {st_hj} {b_hj!r}"

            # 18. Slice 22: Live UDP DNS (with CNAME chasing & SSRF rebinding block) + ECDSA P-256
            #               WebPKI verification + Full RFC 8555 ACME HTTP-01 automatic cert issuance!
            import base64 as _b64, hashlib as _hashlib, struct as _struct, tempfile as _tempfile

            def _b64u_dec(s):
                pad = "=" * ((4 - len(s) % 4) % 4)
                return _b64.urlsafe_b64decode(s + pad)

            def _b64u_enc(b):
                return _b64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")

            class MockDnsServer:
                def __init__(self, records):
                    self.records = records
                    self.queries = []
                    self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    self.sock.bind(("127.0.0.1", 0))
                    self.port = self.sock.getsockname()[1]
                    self.sock.settimeout(0.2)
                    self._stop = False
                    self._thr = threading.Thread(target=self._loop, daemon=True)
                    self._thr.start()

                def _parse_qname(self, pkt):
                    pos = 12
                    labels = []
                    while pos < len(pkt):
                        ln = pkt[pos]
                        pos += 1
                        if ln == 0:
                            break
                        labels.append(pkt[pos:pos + ln].decode("ascii", "ignore").lower())
                        pos += ln
                    return ".".join(labels), pos + 4

                def _loop(self):
                    while not self._stop:
                        try:
                            data, addr = self.sock.recvfrom(512)
                        except socket.timeout:
                            continue
                        except OSError:
                            break
                        if len(data) < 12:
                            continue
                        txid = data[0:2]
                        qname, qend = self._parse_qname(data)
                        self.queries.append(qname)
                        rec = self.records.get(qname)
                        if not rec:
                            # NXDOMAIN
                            hdr = txid + _struct.pack("!HHHHH", 0x8183, 1, 0, 0, 0)
                            self.sock.sendto(hdr + data[12:qend], addr)
                            continue
                        cname, ip_str = rec
                        ip_bytes = socket.inet_aton(ip_str)
                        ans = bytearray()
                        ancount = 0
                        owner_ptr = b"\xc0\x0c"
                        if cname:
                            wire_cn = b"".join(bytes([len(l)]) + l.encode("ascii") for l in cname.split(".")) + b"\x00"
                            ans += owner_ptr + _struct.pack("!HHIH", 5, 1, 60, len(wire_cn))
                            cn_off = qend + len(ans)
                            ans += wire_cn
                            owner_ptr = _struct.pack("!H", 0xC000 | cn_off)
                            ancount += 1
                        ans += owner_ptr + _struct.pack("!HHIH", 1, 1, 60, 4) + ip_bytes
                        ancount += 1
                        hdr = txid + _struct.pack("!HHHHH", 0x8180, 1, ancount, 0, 0)
                        self.sock.sendto(hdr + data[12:qend] + bytes(ans), addr)

                def close(self):
                    self._stop = True
                    self.sock.close()
                    self._thr.join(timeout=2)

            class MockAcmeServer:
                def __init__(self, cert_path, key_path, ca_pem_path, ca_key_path, http80_port):
                    self.ca_pem_path = ca_pem_path
                    self.ca_key_path = ca_key_path
                    self.http80_port = http80_port
                    self.token = "slice22_acme_tok_ok"
                    self.thumbprint = None
                    self.order_host = None
                    self.order_status = "pending"
                    self.issued_cert_pem = None
                    self.http01_verified = False
                    self.bad_nonce_injected = False
                    self.nonce_seq = 0
                    self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    self.srv.bind(("127.0.0.1", 0))
                    self.port = self.srv.getsockname()[1]
                    self.srv.listen(8)
                    self.srv.settimeout(0.2)
                    self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                    self.ctx.minimum_version = ssl.TLSVersion.TLSv1_3
                    self.ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
                    self._stop = False
                    self._thr = threading.Thread(target=self._loop, daemon=True)
                    self._thr.start()

                def _next_nonce(self):
                    self.nonce_seq += 1
                    return f"nonce-slice22-{self.nonce_seq}"

                def _base(self):
                    return f"https://acme.alakir.test:{self.port}"

                def _sign_csr_with_openssl(self, csr_der):
                    with _tempfile.TemporaryDirectory() as td:
                        csr_p = f"{td}/req.csr.der"
                        crt_p = f"{td}/leaf.pem"
                        srl_p = f"{td}/ca.srl"
                        with open(csr_p, "wb") as f:
                            f.write(csr_der)
                        # Verify CSR signature first!
                        subprocess.run(
                            ["openssl", "req", "-inform", "DER", "-in", csr_p, "-verify", "-noout"],
                            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                        )
                        subprocess.run(
                            [
                                "openssl", "x509", "-req", "-inform", "DER", "-in", csr_p,
                                "-CA", self.ca_pem_path, "-CAkey", self.ca_key_path,
                                "-CAcreateserial", "-CAserial", srl_p,
                                "-copy_extensions", "copy", "-days", "30", "-out", crt_p,
                            ],
                            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                        )
                        with open(crt_p, "rb") as f:
                            return f.read()

                def _send_resp(self, conn, status, body, extra_hdrs=None, chunked=False):
                    hdrs = [
                        f"HTTP/1.1 {status} OK",
                        f"Replay-Nonce: {self._next_nonce()}",
                        "Connection: close",
                    ]
                    if extra_hdrs:
                        hdrs.extend(extra_hdrs)
                    if chunked:
                        hdrs.append("Transfer-Encoding: chunked")
                        head = ("\r\n".join(hdrs) + "\r\n\r\n").encode("ascii")
                        wire = bytearray(head)
                        for i in range(0, len(body), 128):
                            ch = body[i:i + 128]
                            wire += f"{len(ch):x}\r\n".encode("ascii") + ch + b"\r\n"
                        wire += b"0\r\n\r\n"
                        conn.sendall(bytes(wire))
                    else:
                        hdrs.append(f"Content-Length: {len(body)}")
                        head = ("\r\n".join(hdrs) + "\r\n\r\n").encode("ascii")
                        conn.sendall(head + body)

                def _handle(self, raw_conn):
                    try:
                        with self.ctx.wrap_socket(raw_conn, server_side=True) as conn:
                            conn.settimeout(5.0)
                            buf = b""
                            while b"\r\n\r\n" not in buf:
                                ch = conn.recv(4096)
                                if not ch:
                                    return
                                buf += ch
                            he = buf.index(b"\r\n\r\n") + 4
                            head_lines = buf[:he - 4].decode("latin1").split("\r\n")
                            method, path, _ = head_lines[0].split(" ", 2)
                            cl = 0
                            for ln in head_lines[1:]:
                                if ln.lower().startswith("content-length:"):
                                    cl = int(ln.split(":", 1)[1].strip())
                            while len(buf) < he + cl:
                                ch = conn.recv(4096)
                                if not ch:
                                    break
                                buf += ch
                            body = buf[he:he + cl]
                            base = self._base()
                            if method == "GET" and path == "/dir":
                                d = _json.dumps({
                                    "newNonce": f"{base}/nonce",
                                    "newAccount": f"{base}/new-acct",
                                    "newOrder": f"{base}/new-order",
                                }).encode()
                                self._send_resp(conn, 200, d)
                            elif method == "HEAD" and path == "/nonce":
                                hdrs = (
                                    f"HTTP/1.1 200 OK\r\nReplay-Nonce: {self._next_nonce()}\r\n"
                                    "Content-Length: 0\r\nConnection: close\r\n\r\n"
                                ).encode("ascii")
                                conn.sendall(hdrs)
                            elif method == "POST" and path == "/new-acct":
                                jws = _json.loads(body.decode())
                                prot = _json.loads(_b64u_dec(jws["protected"]).decode())
                                assert prot["alg"] == "ES256" and prot["jwk"]["crv"] == "P-256"
                                jwk = prot["jwk"]
                                canon = _json.dumps(
                                    {"crv": jwk["crv"], "kty": jwk["kty"], "x": jwk["x"], "y": jwk["y"]},
                                    separators=(",", ":"),
                                ).encode("ascii")
                                self.thumbprint = _b64u_enc(_hashlib.sha256(canon).digest())
                                self._send_resp(conn, 201, b'{"status":"valid"}', [f"Location: {base}/acct/1"])
                            elif method == "POST" and path == "/new-order":
                                if not self.bad_nonce_injected:
                                    self.bad_nonce_injected = True
                                    self._send_resp(
                                        conn,
                                        400,
                                        b'{"type":"urn:ietf:params:acme:error:badNonce","detail":"stale nonce"}',
                                    )
                                    return
                                jws = _json.loads(body.decode())
                                pay = _json.loads(_b64u_dec(jws["payload"]).decode())
                                self.order_host = pay["identifiers"][0]["value"]
                                self.order_status = "pending"
                                d = _json.dumps({
                                    "status": "pending",
                                    "authorizations": [f"{base}/authz/1"],
                                    "finalize": f"{base}/finalize/1",
                                }).encode()
                                self._send_resp(conn, 201, d, [f"Location: {base}/order/1"])
                            elif method == "POST" and path == "/authz/1":
                                d = _json.dumps({
                                    "status": "pending",
                                    "challenges": [{
                                        "type": "http-01",
                                        "url": f"{base}/chall/1",
                                        "token": self.token,
                                    }],
                                }).encode()
                                self._send_resp(conn, 200, d)
                            elif method == "POST" and path == "/chall/1":
                                # Real HTTP-01 callback against AlakirOS `alakir-ingressd` `:80`!
                                st80, _, b80 = http_req_full(
                                    self.http80_port, "GET",
                                    f"/.well-known/acme-challenge/{self.token}",
                                    headers={"Host": self.order_host},
                                )
                                expected_ka = f"{self.token}.{self.thumbprint}".encode("ascii")
                                if st80 == 200 and b80 == expected_ka:
                                    self.http01_verified = True
                                    self.order_status = "ready"
                                    self._send_resp(conn, 200, b'{"status":"valid"}')
                                else:
                                    self.order_status = "invalid"
                                    self._send_resp(conn, 400, b'{"status":"invalid"}')
                            elif method == "POST" and path == "/order/1":
                                obj = {"status": self.order_status}
                                if self.issued_cert_pem:
                                    obj["certificate"] = f"{base}/cert/1"
                                self._send_resp(conn, 200, _json.dumps(obj).encode())
                            elif method == "POST" and path == "/finalize/1":
                                jws = _json.loads(body.decode())
                                pay = _json.loads(_b64u_dec(jws["payload"]).decode())
                                csr_der = _b64u_dec(pay["csr"])
                                self.issued_cert_pem = self._sign_csr_with_openssl(csr_der)
                                self.order_status = "valid"
                                d = _json.dumps({
                                    "status": "valid",
                                    "certificate": f"{base}/cert/1",
                                }).encode()
                                self._send_resp(conn, 200, d)
                            elif method == "POST" and path == "/cert/1":
                                # Deliver PEM chain with chunked transfer encoding to exercise RFC 9112 chunked decoder!
                                self._send_resp(conn, 200, self.issued_cert_pem, chunked=True)
                            else:
                                self._send_resp(conn, 404, b"not found")
                    except Exception:
                        pass

                def _loop(self):
                    while not self._stop:
                        try:
                            c, _ = self.srv.accept()
                        except socket.timeout:
                            continue
                        except OSError:
                            break
                        threading.Thread(target=self._handle, args=(c,), daemon=True).start()

                def close(self):
                    self._stop = True
                    self.srv.close()
                    self._thr.join(timeout=2)

            dns_srv = MockDnsServer({
                "acme.alakir.test": ("edge.acme.alakir.test", "10.0.2.2"),
                "ssrf-rebind.alakir.test": (None, "169.254.169.254"),
            })
            acme_srv = MockAcmeServer(
                f"{pki_dir}/acme.pem",
                f"{pki_dir}/acme.key.pem",
                f"{pki_dir}/ca.pem",
                f"{pki_dir}/ca.key.pem",
                pub_http_port,
            )
            try:
                # 1. Configure live UDP DNS server on `netd` via mTLS `/admin/dns`!
                st_dns, b_dns = https_mtls_req(
                    admin_port, "POST", "/admin/dns", admin_cert, admin_key,
                    body=f"10.0.2.2:{dns_srv.port}".encode("ascii"),
                )
                assert st_dns == 200 and b_dns == "dns configured\n", f"dns cfg failed: {st_dns} {b_dns!r}"
                st_dg, b_dg = https_mtls_req(admin_port, "GET", "/admin/dns", admin_cert, admin_key)
                assert st_dg == 200 and f"server=10.0.2.2:{dns_srv.port}" in b_dg

                # 2. Prove live DNS SSRF/rebinding (`169.254.169.254`) is blocked fail-closed by `tlsd`!
                st_sr, _ = https_mtls_req(
                    admin_port, "POST", "/admin/acme/issue/app.alakir.test", admin_cert, admin_key,
                    body=b"https://ssrf-rebind.alakir.test:14000/dir",
                )
                assert st_sr == 202, f"ssrf acme start failed: {st_sr}"
                ssrf_blocked = False
                for _ in range(40):
                    st_as, b_as = https_mtls_req(admin_port, "GET", "/admin/acme/status", admin_cert, admin_key)
                    if st_as == 200 and "dns ssrf blocked" in b_as:
                        ssrf_blocked = True
                        break
                    time.sleep(0.1)
                print(f"    Slice 22 live DNS SSRF rebind block (169.254.169.254) -> blocked={ssrf_blocked}", flush=True)
                assert ssrf_blocked, "DNS SSRF rebinding to 169.254.169.254 MUST fail closed!"

                # 3. Remove static Ed25519 cert for `app.alakir.test`, then issue a fresh ECDSA P-256 cert
                #    via live UDP DNS (with CNAME) + ECDSA P-256 TLS + RFC 8555 ACME HTTP-01!
                st_delc, _ = https_mtls_req(admin_port, "DELETE", "/admin/certs/app.alakir.test", admin_cert, admin_key)
                assert st_delc == 200
                st_iss, _ = https_mtls_req(
                    admin_port, "POST", "/admin/acme/issue/app.alakir.test", admin_cert, admin_key,
                    body=f"https://acme.alakir.test:{acme_srv.port}/dir".encode("ascii"),
                )
                assert st_iss == 202, f"acme issue start failed: {st_iss}"
                acme_ok = False
                last_acme = ""
                for _ in range(80):
                    st_as, b_as = https_mtls_req(admin_port, "GET", "/admin/acme/status", admin_cert, admin_key)
                    last_acme = b_as
                    if st_as == 200 and b_as == "ok host=app.alakir.test\n":
                        acme_ok = True
                        break
                    if st_as == 200 and b_as.startswith("error "):
                        break
                    time.sleep(0.1)
                print(f"    Slice 22 RFC 8555 ACME HTTP-01 issuance -> status={last_acme.strip()!r} http01_verified={acme_srv.http01_verified} badNonce_retried={acme_srv.bad_nonce_injected} dns_queries={dns_srv.queries}", flush=True)
                assert acme_ok and acme_srv.http01_verified and acme_srv.bad_nonce_injected, f"ACME HTTP-01 failed: {last_acme!r}"
                assert "acme.alakir.test" in dns_srv.queries, f"expected live UDP DNS query for acme.alakir.test: {dns_srv.queries}"

                # 4. Verify temporary ACME HTTP-01 challenge token was automatically cleaned up from `ingressd`!
                st_cln, _, _ = http_req_full(
                    pub_http_port, "GET", f"/.well-known/acme-challenge/{acme_srv.token}",
                    headers={"Host": "app.alakir.test"},
                )
                assert st_cln == 404, f"ACME token leaked after issuance: got {st_cln}"

                # 5. Serve live public HTTPS `:443` using the brand-new ACME-issued ECDSA P-256 certificate!
                st_p256, _, rb_p256 = public_https_req("app.alakir.test", "GET", "/hello")
                print(f"    Slice 22 :443 GET /hello with ACME-issued ECDSA P-256 cert -> {st_p256} {rb_p256!r}", flush=True)
                assert st_p256 == 200 and rb_p256 == b"edge v2\n", f"ACME P-256 :443 failed: {st_p256} {rb_p256!r}"

                # 6. Slice 28: Cloud S3 / Hetzner Object Storage (HOS) mode via COLD live UDP DNS + SigV4 (`fsn1`)
                #    + path-style `/<bucket>/...` + non-secret `GET /admin/egress/s3` + `405` on PUT +
                #    SSRF rebinding fail-closed + `DELETE` fail-closed (without wedging BootReloadState)!
                hos_s3 = MockSigV4S3Server(
                    f"{pki_dir}/acme.pem",
                    f"{pki_dir}/acme.key.pem",
                    region="fsn1",
                    access_key="HOSKEYTEST99",
                    secret_key="hos-secret=base64+test/key==",
                )
                try:
                    # Negative: invalid bucket / unknown key MUST 400; PUT MUST 405 (never leak across SHM); DELETE with body MUST 400
                    st_bad, _ = https_mtls_req(
                        admin_port, "POST", "/admin/egress/s3", admin_cert, admin_key,
                        body=b"endpoint=acme.alakir.test\nbucket=BAD_BUCKET\nregion=fsn1\naccess_key=HOSKEYTEST99\nsecret_key=hos-secret=base64+test/key==\n",
                    )
                    assert st_bad == 400, f"bad HOS bucket must 400, got {st_bad}"
                    st_put405, _ = https_mtls_req(
                        admin_port, "PUT", "/admin/egress/s3", admin_cert, admin_key,
                        body=b"secret_key=must-never-reach-wasm-sys\n",
                    )
                    assert st_put405 == 405, f"PUT /admin/egress/s3 must 405, got {st_put405}"
                    st_del400, _ = https_mtls_req(
                        admin_port, "DELETE", "/admin/egress/s3", admin_cert, admin_key,
                        body=b"unexpected",
                    )
                    assert st_del400 == 400, f"DELETE /admin/egress/s3 with body must 400, got {st_del400}"

                    # Flush DnsCache by re-POSTing /admin/dns so the first HOS S3 PUT MUST execute cold async `PendingDnsKind::S3Egress`!
                    st_df, _ = https_mtls_req(
                        admin_port, "POST", "/admin/dns", admin_cert, admin_key,
                        body=f"10.0.2.2:{dns_srv.port}\n".encode("ascii"),
                    )
                    assert st_df == 200, f"DNS cache flush failed: {st_df}"
                    st_dg, b_dg = https_mtls_req(admin_port, "GET", "/admin/dns", admin_cert, admin_key)
                    assert st_dg == 200 and "cache=0" in b_dg, f"expected cache=0 after DNS flush: {st_dg} {b_dg!r}"
                    dns_q_before = len(dns_srv.queries)

                    hos_cfg = (
                        f"endpoint=acme.alakir.test\n"
                        f"port={hos_s3.port}\n"
                        f"bucket=alakir-hos-test\n"
                        f"region=fsn1\n"
                        f"access_key=HOSKEYTEST99\n"
                        f"secret_key=hos-secret=base64+test/key==\n"
                    ).encode("ascii")
                    st_hc, b_hc = https_mtls_req(admin_port, "POST", "/admin/egress/s3", admin_cert, admin_key, body=hos_cfg)
                    assert st_hc == 200 and b_hc == "s3 configured\n", f"HOS S3 cfg failed: {st_hc} {b_hc!r}"

                    st_hs, b_hs = https_mtls_req(admin_port, "GET", "/admin/egress/s3", admin_cert, admin_key)
                    assert st_hs == 200 and f"endpoint=acme.alakir.test:{hos_s3.port} bucket=alakir-hos-test region=fsn1 tls=webpki mode=dns" in b_hs, (
                        f"unexpected GET /admin/egress/s3: {st_hs} {b_hs!r}"
                    )
                    assert "HOSKEYTEST99" not in b_hs and "hos-secret" not in b_hs, f"S3 secrets leaked in GET /admin/egress/s3: {b_hs!r}"

                    # PUT through COLD live UDP DNS (`PendingDnsKind::S3Egress`) + SigV4 (`region=fsn1`) + path-style `/alakir-hos-test/...`!
                    st_hp, b_hp = http_req(port, "POST", "/raft/s3/hos-live-check", body=b"hetzner-object-storage-ok")
                    assert st_hp == 200, f"HOS S3 PUT failed: {st_hp} {b_hp!r}"
                    dns_q_after_put = len(dns_srv.queries)
                    assert dns_q_after_put == dns_q_before + 1, (
                        f"expected exactly +1 cold UDP DNS query for HOS S3 PUT (before={dns_q_before}, after={dns_q_after_put}, queries={dns_srv.queries})"
                    )
                    assert any(k.startswith("/alakir-hos-test/") and k.endswith("/hos-live-check") for k in hos_s3.store), (
                        f"expected path-style bucket key in hos_s3.store, got {list(hos_s3.store.keys())}"
                    )
                    assert f"acme.alakir.test:{hos_s3.port}" in hos_s3.hosts, (
                        f"expected Host acme.alakir.test:{hos_s3.port}, got {hos_s3.hosts}"
                    )
                    # Follow-up GET hits DnsCache (+0 new UDP DNS queries)!
                    st_hg, b_hg = http_req(port, "GET", "/raft/s3/hos-live-check")
                    assert st_hg == 200 and b_hg == "hetzner-object-storage-ok", f"HOS S3 GET failed: {st_hg} {b_hg!r}"
                    assert len(dns_srv.queries) == dns_q_after_put, (
                        f"expected DnsCache hit (+0 DNS queries) on second HOS S3 GET, got {len(dns_srv.queries)} vs {dns_q_after_put}"
                    )
                    print(f"    Slice 28 Cloud S3/HOS (COLD UDP DNS + DnsCache hit + SigV4 fsn1 + path-style /alakir-hos-test/...) -> verified={hos_s3.verified_requests} keys={list(hos_s3.store.keys())}", flush=True)

                    # Negative: S3 DNS SSRF rebinding (`ssrf-rebind.alakir.test` -> `169.254.169.254`) MUST fail closed (502)!
                    ssrf_cfg = (
                        f"endpoint=ssrf-rebind.alakir.test\n"
                        f"port={hos_s3.port}\n"
                        f"bucket=alakir-hos-test\n"
                        f"region=fsn1\n"
                        f"access_key=HOSKEYTEST99\n"
                        f"secret_key=hos-secret=base64+test/key==\n"
                    ).encode("ascii")
                    st_sc, _ = https_mtls_req(admin_port, "POST", "/admin/egress/s3", admin_cert, admin_key, body=ssrf_cfg)
                    assert st_sc == 200, f"SSRF S3 endpoint cfg failed: {st_sc}"
                    verified_before_ssrf = hos_s3.verified_requests
                    st_ssrf, _ = http_req(port, "GET", "/raft/s3/hos-live-check")
                    assert st_ssrf in (502, 503), f"S3 DNS SSRF rebinding must fail closed, got {st_ssrf}"
                    assert hos_s3.verified_requests == verified_before_ssrf, "SSRF S3 request must never dial mock S3"

                    # DELETE /admin/egress/s3 clears config, fails closed, and MUST NOT wedge BootReloadState (no 409 on deploy)!
                    st_hd, b_hd = https_mtls_req(admin_port, "DELETE", "/admin/egress/s3", admin_cert, admin_key)
                    assert st_hd == 200 and b_hd == "s3 cleared\n", f"DELETE /admin/egress/s3 failed: {st_hd} {b_hd!r}"
                    st_hs2, b_hs2 = https_mtls_req(admin_port, "GET", "/admin/egress/s3", admin_cert, admin_key)
                    assert st_hs2 == 200 and b_hs2 == "unconfigured\n", f"expected unconfigured after DELETE: {st_hs2} {b_hs2!r}"
                    st_hg2, _ = http_req(port, "GET", "/raft/s3/hos-live-check")
                    assert st_hg2 in (502, 503), f"S3 GET after DELETE must fail closed, got {st_hg2}"
                    st_dep_chk, _ = https_mtls_req(admin_port, "POST", "/admin/deploy/probe", admin_cert, admin_key, body=b"bad")
                    assert st_dep_chk != 409, f"DELETE /admin/egress/s3 wedged BootReloadState (deploy returned 409)!"
                finally:
                    hos_s3.close()
            finally:
                _nx_stop[0] = True
                _nx_sock.close()
                acme_srv.close()
                dns_srv.close()
        else:
            # Boot 2: Verify core-raft recovered HardState (term=2) + full WAL + KV + JSON body + Chubby leases!
            st, body = http_req(port, "GET", "/raft/status")
            print(f"    HTTP GET /raft/status (after reboot) -> {st} {body.strip()!r}", flush=True)
            assert st == 200 and "role=Leader term=2 " in body and "kv=2 leases=1" in body, f"reboot raft status bad: {st} {body!r}"

            st, body = http_req(port, "GET", "/raft/kv/doc")
            print(f"    HTTP GET /raft/kv/doc (after reboot) -> {st} {body.strip()!r}", flush=True)
            assert st == 200 and body == 'kv key=doc val={"engine":"alakir-os","tls":"1.3"} ver=1\n', f"reboot doc kv lost: {st} {body!r}"

            st, body = http_req(port, "GET", "/raft/kv/cluster")
            print(f"    HTTP GET /raft/kv/cluster (after reboot) -> {st} {body.strip()!r}", flush=True)
            assert st == 200 and body == "kv key=cluster val=v2 ver=2\n", f"reboot kv lost: {st} {body!r}"

            st, body = http_req(port, "GET", "/raft/lease/pg-main")
            print(f"    HTTP GET /raft/lease/pg-main (after reboot) -> {st} {body.strip()!r}", flush=True)
            assert st == 200 and "lease name=pg-main holder=node-2 fence=2 " in body, f"reboot lease lost: {st} {body!r}"

            st, body = http_req(port, "POST", "/raft/lease/acquire/pg-main/node-3/60000/10")
            assert st == 409 and body == "stale hwm=11\n", f"reboot hwm lost: {st} {body!r}"

            st, body = http_req(port, "POST", "/raft/lease/release/pg-main/node-2/2")
            assert st == 200 and body.startswith("released idx="), f"reboot release failed: {st} {body!r}"

            st, body = http_req(port, "POST", "/raft/lease/acquire/pg-main/node-3/60000/12")
            print(f"    HTTP POST /raft/lease/acquire (reboot gen=12) -> {st} {body.strip()!r}", flush=True)
            assert st == 200 and "lease name=pg-main holder=node-3 fence=3 " in body, f"reboot monotonic fence failed: {st} {body!r}"

            # Boot 2: Verify Mini-Neon AND Slice 17b-2 verified cold-reboot app auto-reload from S3 CAS!
            # First confirm cold workers have zero apps before S3 is configured.
            assert neon_s3 is not None
            st_pre, _ = http_req(port, "GET", "/w/multi/edge/hello")
            assert st_pre == 404, f"expected 404 pre-reload on cold boot, got {st_pre}"

            # Negative S3 CAS tamper proof: corrupt 1 byte of `demo` v2 in S3 CAS while keeping
            # `multi` v3 (> 320 KiB multi-chunk!) intact -> `tlsd` MUST reject `demo` fail-closed
            # AND auto-reload `multi` v3 cleanly on S3 configuration!
            demo_s3_key = next(k for k in neon_s3.store if k.startswith("/alakir-os/apps/demo/2-"))
            orig_demo_bundle = neon_s3.store[demo_s3_key]
            tampered_demo = bytearray(orig_demo_bundle)
            tampered_demo[-1] ^= 0xFF
            neon_s3.store[demo_s3_key] = bytes(tampered_demo)

            admin_cert = f"{pki_dir}/admin.pem"
            admin_key = f"{pki_dir}/admin.key.pem"
            cfg_body = f"10.0.2.2:{neon_s3.port}".encode("ascii")
            st, body = https_mtls_req(admin_port, "POST", "/admin/egress/s3", admin_cert, admin_key, body=cfg_body)
            assert st == 200 and body == "s3 configured\n", f"reboot neon s3 cfg failed: {st} {body!r}"

            # Wait up to 15 s for cold-reboot auto-reload of multi v3 (> 320 KiB) from S3 CAS!
            reloaded_multi = False
            for _ in range(75):
                st_m, b_m = http_req(port, "GET", "/w/multi/edge/hello")
                if st_m == 200 and b_m == "edge v2\n":
                    reloaded_multi = True
                    break
                time.sleep(0.2)
            print(f"    Boot #2 cold-reboot auto-reload GET /w/multi/edge/hello -> reloaded={reloaded_multi}", flush=True)
            assert reloaded_multi, "multi v3 (>320 KiB) failed to auto-reload from S3 CAS on cold reboot!"
            # Verify HTTP v2 headers work immediately after cold-reboot reload!
            st_h, rh_h, rb_h = http_req_full(
                port, "GET", "/w/multi/edge/headers", headers={"Authorization": "Bearer boot2-tok"}
            )
            assert st_h == 200 and rh_h.get("content-type") == "application/json" and b"boot2-tok" in rb_h, (
                f"Boot #2 reloaded multi headers failed: {st_h} {rh_h} {rb_h!r}"
            )
            # Tampered `demo` v2 MUST STILL be 404 (rejected fail-closed before deserialization)!
            st_d, _ = http_req(port, "GET", "/w/demo/hello")
            print(f"    Boot #2 tampered S3 CAS `demo` v2 GET /w/demo/hello -> {st_d} (must be 404)", flush=True)
            assert st_d == 404, f"tampered S3 CAS bundle must never load! got {st_d}"

            # Valid-Ed25519 wrong-version S3 CAS swap: place validly-signed `demo` v1 bundle at
            # `demo` v2's S3 CAS key -> MUST still fail closed on `AppFloorWire` version/hash mismatch!
            with open(f"{bundle_dir}/user_worker_v1.bundle", "rb") as f:
                valid_demo_v1 = f.read()
            neon_s3.store[demo_s3_key] = valid_demo_v1
            st, _ = https_mtls_req(admin_port, "POST", "/admin/egress/s3", admin_cert, admin_key, body=cfg_body)
            assert st == 200
            time.sleep(1.0)
            st_swap, _ = http_req(port, "GET", "/w/demo/hello")
            print(f"    Boot #2 valid-Ed25519 wrong-version S3 CAS swap GET /w/demo/hello -> {st_swap} (must be 404)", flush=True)
            assert st_swap == 404, f"valid-Ed25519 wrong-version S3 CAS swap must fail closed! got {st_swap}"

            # Now restore intact `demo` v2 in S3 CAS and re-trigger reload -> `demo` v2 comes online!
            neon_s3.store[demo_s3_key] = orig_demo_bundle
            st, body = https_mtls_req(admin_port, "POST", "/admin/egress/s3", admin_cert, admin_key, body=cfg_body)
            assert st == 200
            reloaded_demo = False
            for _ in range(50):
                st_d2, b_d2 = http_req(port, "GET", "/w/demo/hello")
                if st_d2 == 200 and b_d2 == "user-worker v2\n":
                    reloaded_demo = True
                    break
                time.sleep(0.2)
            print(f"    Boot #2 restored S3 CAS `demo` v2 GET /w/demo/hello -> reloaded={reloaded_demo}", flush=True)
            assert reloaded_demo, "restored demo v2 failed to auto-reload from S3 CAS!"

            # Slice 18 Boot #2: verify cold-reboot S3 CAS auto-reload restored `AppCapPolicy` for `multi` v3!
            assert https_mtls_req(admin_port, "PUT", "/admin/secrets/multi/JWT_SECRET", admin_cert, admin_key, body=b"reboot-jwt-key")[0] == 200
            st_rb_sec, b_rb_sec = http_req(port, "GET", "/w/multi/edge/v2-secret-jwt")
            print(f"    Boot #2 cold-reboot AppCapPolicy ReadSecret -> {st_rb_sec} {b_rb_sec.strip()!r}", flush=True)
            assert st_rb_sec == 200 and b_rb_sec == "v2 secret jwt: Ok(200)=reboot-jwt-key\n", (
                f"Boot #2 AppCapPolicy not restored on cold-reboot reload: {st_rb_sec} {b_rb_sec!r}"
            )

            # Slice 19 Boot #2: verify BOTH `multi`'s isolated Mini-Neon tables (`u/multi/main/main`)
            # AND `do.billing` persisted state (`_do` timeline) survived cold reboot via VirtIO-Blk WAL!
            for rb_path, rb_exp in (
                (
                    "/w/multi/edge/v2-db-sel-items-asc",
                    'v2 db sel items asc: Ok(200)={"cols":["id","name","qty"],"rows":[["2","beta2","25"],["3","gamma","30"]]}\n',
                ),
                (
                    "/w/multi/edge/v2-sess-ok",
                    'v2 sess ok: Ok(200)={"cols":["id","rev"],"rows":[["1","7"]]}\n',
                ),
                ("/w/multi/edge/v2-do-ro-ok", "v2 do ro ok: Ok(200)=bal=80\n"),
                ("/w/multi/edge/v2-do-ro-2", "v2 do ro 2: Ok(200)=bal=25\n"),
                (
                    "/w/multi/edge/v2-do-ledger-2",
                    'v2 do ledger 2: Ok(200)={"cols":["acct_id","delta"],"rows":[["acct/2","25"]]}\n',
                ),
            ):
                st_rb, b_rb = http_req(port, "GET", rb_path)
                print(f"    Boot #2 Slice 19 cold-reboot {rb_path} -> {st_rb} {b_rb.strip()!r}", flush=True)
                assert st_rb == 200 and b_rb == rb_exp, f"Boot #2 Slice 19 lost data on {rb_path}: expected {rb_exp!r}, got {st_rb} {b_rb!r}"

            pg_main = PgClient(pg_port, database="main")
            try:
                # Slice 16d: run `\d` FIRST on cold reboot (empty cache) to prove S3 hydration of CATALOG_PAGE!
                cat_rows, _, err = pg_main.query(
                    'SELECT n.nspname as "Schema", c.relname as "Name", '
                    "CASE c.relkind WHEN 'r' THEN 'table' END as \"Type\", "
                    'pg_catalog.pg_get_userbyid(c.relowner) as "Owner" '
                    "FROM pg_catalog.pg_class c "
                    "LEFT JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
                    "WHERE c.relkind IN ('r','p','v','m','S','f','') "
                    "AND n.nspname <> 'pg_catalog' AND pg_catalog.pg_table_is_visible(c.oid) "
                    "ORDER BY 1,2;"
                )
                print(f"    PG :5432 reboot psql \\d (main, cold S3 hydration) -> {cat_rows}", flush=True)
                assert err is None and cat_rows == [
                    ("public", "notes", "table", "alakir"),
                    ("public", "users", "table", "alakir"),
                ], f"reboot cold \\d failed: {cat_rows} {err}"
                rows, _, err = pg_main.query("SELECT * FROM users")
                print(f"    PG :5432 reboot SELECT (main, S3 cold hydration) -> {rows}", flush=True)
                assert err is None and rows == [("1", "alice"), ("2", "bob")], f"reboot main lost data: {rows} {err}"
                note_rows, _, err = pg_main.query("SELECT * FROM notes")
                print(f"    PG :5432 reboot SELECT notes (slotted 4KiB S3 hydration) -> {len(note_rows)} rows", flush=True)
                assert err is None and note_rows == [
                    ("1", "hello from psql"),
                    ("2", "stored in virtio-blk wal"),
                    ("3", "N" * 1200),
                ], f"reboot notes lost data: {note_rows} {err}"
            finally:
                pg_main.close()

            pg_dev = PgClient(pg_port, database="dev")
            try:
                rows, _, err = pg_dev.query("SELECT * FROM users")
                print(f"    PG :5432 reboot SELECT (dev, raw VirtIO-Blk WAL) -> {rows}", flush=True)
                assert err is None and rows == [("1", "alice"), ("2", "bobby"), ("3", "carol")], f"reboot dev lost data: {rows} {err}"
                blob_rows, _, err = pg_dev.query("SELECT * FROM blobs")
                print(f"    PG :5432 reboot SELECT blobs (dev, multi-page + multi-block NEONWL02 WAL) -> {len(blob_rows)} rows", flush=True)
                assert err is None and blob_rows == [(str(i), "W" * 1500) for i in range(1, 5)], (
                    f"reboot dev multi-block WAL blobs lost: len={len(blob_rows)} err={err}"
                )
            finally:
                pg_dev.close()

            # Boot 2: Verify `core-raft` AppFloor survived cold reboot (ALKRCS02) at v3, workers reloaded v3, and v1 replay STILL 409s!
            st, app_info = https_mtls_req(admin_port, "GET", "/admin/apps/multi", admin_cert, admin_key)
            print(f"    mTLS :8443 GET /admin/apps/multi (after reboot) -> {st} {app_info.strip()!r}", flush=True)
            assert st == 200 and "floor_version=3 " in app_info and "w0_ver=3 " in app_info and "w1_ver=3 " in app_info, (
                f"AppFloor or reloaded workers bad after reboot: {st} {app_info!r}"
            )
            with open(f"{bundle_dir}/multi_v1.alkrap", "rb") as f:
                multi_v1 = f.read()
            st, b = https_mtls_req(admin_port, "POST", "/admin/deploy/multi", admin_cert, admin_key, body=multi_v1)
            print(f"    mTLS :8443 multi v1 replay (after reboot) -> {st} {b.strip()!r}", flush=True)
            assert st == 409, f"rebooted node must STILL reject v1 replay with 409: {st} {b!r}"

            # Slice 21 Boot #2: verify cold-reboot S3 CAS reload automatically re-synced `multi` v3's
            # public routes into `alakir-ingressd`! Re-install cert & hit :443 `https://app.alakir.test/hello`.
            with open(f"{pki_dir}/app_test.pem", "rb") as f:
                app_cert_pem = f.read()
            with open(f"{pki_dir}/app_test.key.pem", "rb") as f:
                app_key_pem = f.read()
            st_rb_c, _ = https_mtls_req(
                admin_port, "PUT", "/admin/certs/app.alakir.test", admin_cert, admin_key,
                body=app_cert_pem + app_key_pem,
            )
            assert st_rb_c == 200
            ctx_rb = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx_rb.minimum_version = ssl.TLSVersion.TLSv1_3
            ctx_rb.load_verify_locations(cafile=f"{pki_dir}/ca.pem")
            ctx_rb.check_hostname = True
            with socket.create_connection(("127.0.0.1", pub_https_port), timeout=10.0) as raw_rb:
                with ctx_rb.wrap_socket(raw_rb, server_hostname="app.alakir.test") as tls_rb:
                    tls_rb.sendall(b"GET /hello HTTP/1.1\r\nHost: app.alakir.test\r\nConnection: close\r\n\r\n")
                    rb_resp = b""
                    while True:
                        ch = tls_rb.recv(4096)
                        if not ch:
                            break
                        rb_resp += ch
            print(f"    Slice 21 Boot #2 cold-reboot :443 GET /hello -> {rb_resp.splitlines()[0]!r}", flush=True)
            assert rb_resp.startswith(b"HTTP/1.1 200 OK\r\n") and rb_resp.endswith(b"\r\n\r\nedge v2\n"), (
                f"Boot #2 :443 route reload failed: {rb_resp!r}"
            )

        status, body = http_req(port, "POST", "/shutdown")
        print(f"    HTTP POST /shutdown -> {status} {body.strip()!r}", flush=True)
        assert status == 200 and body == "bye\n", f"unexpected shutdown response: {status} {body!r}"

        rc = proc.wait(timeout=10)
        t.join(timeout=2)
        assert rc == 0, f"QEMU exited with code {rc}"
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()

    out = "".join(lines)
    # Unforgeable anchored EL1 assertions (EL0 output is always prefixed with "U| ")
    assert re.search(r"^EL1: strict 4 KiB W\^X TTBR1_EL1 \+ GICv3 active", out, re.M)
    assert re.search(r"^EL1: trapped EL0 kernel-read fault \(pid=2, ec=0x24", out, re.M)
    assert re.search(r"^EL1: trapped EL0 W\^X violation \(pid=3, ec=0x24", out, re.M)
    assert re.search(r"^EL1: GICv3 \+ ARM timer preemption verified \(preempt_irqs=[1-9]\d*, quantum_ms=5\)", out, re.M)
    assert re.search(r"^EL1: SYS_MAP_ANON/SYS_UNMAP_ANON \+ quota \+ zero-leak verified \(free_4k_frames=[1-9]\d*\)$", out, re.M)
    assert re.search(r"^EL1: PMM zero-leak verified \(1000x spawn/exit, free_4k_frames=[1-9]\d* unchanged\)$", out, re.M)
    assert re.search(rf"^EL1: GICv3 SMP active \({smp_cpus}/{smp_cpus} CPUs online via PSCI CPU_ON,", out, re.M)

    blk_m = re.search(r"^EL1: discovered virtio-blk-pci BAR at (0x[0-9a-f]+)", out, re.M)
    net_m = re.search(r"^EL1: discovered virtio-net-pci BAR at (0x[0-9a-f]+)", out, re.M)
    assert blk_m and net_m, "missing PCIe BAR discovery logs"
    assert blk_m.group(1) != net_m.group(1), f"BARs must be distinct: {blk_m.group(1)}"

    assert re.search(r"^U\| EL0: hello from ring 3 \(uptime_ms=\d+, bad_ptr_rejected=true\)", out, re.M)
    assert re.search(r"^U\| EL0\[blkd\]: virtio-blk-pci ready in ring 3 \(async queue_depth=8, mode=(raw|gpt),", out, re.M)
    assert re.search(
        rf"^U\| EL0\[client\]: persisted counter={client_next} \(prev={client_prev}, cap_checks=ok\)",
        out,
        re.M,
    )
    assert re.search(r"^EL1: virtio-rng-pci hardware entropy ready \(SYS_GETRANDOM active\)$", out, re.M)
    assert re.search(r"^EL1: trusted cluster identity derived from PCI NIC \(node=1, cluster=1\)$", out, re.M)
    assert re.search(r"^U\| EL0\[tlsd\]: rustls 0\.23 TLS 1\.3 mTLS ready in ring 3 \(zero MMIO, zero DMA, zero #blk\)$", out, re.M)
    assert re.search(r"^U\| EL0\[tlsd\]: mTLS PKI loaded \(node-1\.alakir\.internal, cluster=1, hw-rng=ok\)$", out, re.M)
    assert re.search(r"^U\| EL0\[ingressd\]: heapless public HTTP/HTTPS router ready in ring 3 \(zero alloc, zero MMIO, zero keys, zero #blk\)$", out, re.M)
    assert re.search(r"^U\| EL0\[wasm-sys\]: wasmtime pulley64 ready in ring 3 \(release=v[12], seq=\d+, swaps=\d+, disk_blocks=\d+, neon_blocks=\d+, actors=counter\+core-raft\+mini-neon, zero MMIO, cap_checks=ok, async-rings\+mtls\)", out, re.M)
    assert re.search(r"^U\| EL0\[wasm-worker-0\]: ready in ring 3 \(pulley64, ALKRAP01\+ALKRWM01 Ed25519 verified, per-object Store isolation\)$", out, re.M)
    assert re.search(r"^U\| EL0\[wasm-worker-1\]: ready in ring 3 \(pulley64, ALKRAP01\+ALKRWM01 Ed25519 verified, per-object Store isolation\)$", out, re.M)
    if run_dos_checks:
        assert re.search(r"^U\| EL0\[tlsd\]: rejected unsigned/tampered deploy bundle$", out, re.M)
        assert re.search(r"^U\| EL0\[tlsd\]: rejected unsigned/tampered ALKRAP01 bundle$", out, re.M)
        assert re.search(r"^U\| EL0\[wasm-worker-0\]: loaded user app 'demo' v1 \(ALKRWM01, objects=1\)$", out, re.M)
        assert re.search(r"^U\| EL0\[wasm-worker-1\]: loaded user app 'demo' v1 \(ALKRWM01, objects=1\)$", out, re.M)
        assert re.search(r"^U\| EL0\[wasm-worker-0\]: loaded user app 'demo' v2 \(ALKRWM01, objects=1\)$", out, re.M)
        assert re.search(r"^U\| EL0\[wasm-worker-1\]: loaded user app 'demo' v2 \(ALKRWM01, objects=1\)$", out, re.M)
        assert re.search(r"^U\| EL0\[wasm-worker-0\]: loaded user app 'multi' v1 \(ALKRAP01, objects=2\)$", out, re.M)
        assert re.search(r"^U\| EL0\[wasm-worker-1\]: loaded user app 'multi' v1 \(ALKRAP01, objects=2\)$", out, re.M)
        assert re.search(r"^U\| EL0\[wasm-worker-0\]: loaded user app 'multi' v2 \(ALKRAP01, objects=2\)$", out, re.M)
        assert re.search(r"^U\| EL0\[wasm-worker-1\]: loaded user app 'multi' v2 \(ALKRAP01, objects=2\)$", out, re.M)
        assert re.search(r"^U\| EL0\[wasm-worker-0\]: idempotent commit 'multi' v2 \(unchanged\)$", out, re.M)
        assert re.search(r"^U\| EL0\[wasm-worker-1\]: idempotent commit 'multi' v2 \(unchanged\)$", out, re.M)
        assert re.search(r"^U\| EL0\[wasm-worker-[01]\]: app 'demo\.default' v1 aborted \(Unreachable\) -- resetting Store$", out, re.M)
        assert re.search(r"^U\| EL0\[wasm-worker-[01]\]: app 'demo\.default' v1 aborted \(OutOfFuel\) -- resetting Store$", out, re.M)
        assert re.search(r"^U\| EL0\[wasm-worker-[01]\]: app 'demo\.default' v1 aborted \(ForbiddenSysCmd\) -- resetting Store$", out, re.M)
        assert re.search(r"^U\| EL0\[wasm-worker-[01]\]: app 'multi\.restricted' v1 aborted \(ForbiddenSysCmd\) -- resetting Store$", out, re.M)
        assert re.search(r"^U\| EL0\[wasm-worker-0\]: deploy 'demo' v3 failed healthcheck -- rolled back$", out, re.M)
        assert re.search(r"^U\| EL0\[wasm-worker-1\]: deploy 'demo' v3 failed healthcheck -- rolled back$", out, re.M)
        assert re.search(r"^U\| EL0\[wasm-worker-0\]: ALKRAP01 'multi\.restricted' v3 failed healthcheck -- rolled back$", out, re.M)
        assert re.search(r"^U\| EL0\[wasm-worker-1\]: ALKRAP01 'multi\.restricted' v3 failed healthcheck -- rolled back$", out, re.M)
        assert re.search(r"^U\| EL0\[blkd\]: concurrent VirtIO-Blk queue depth >= 2 active$", out, re.M)
        assert re.search(r"^U\| EL0\[wasm-sys\]: Wasm actor aborted \(OutOfFuel\) -- resetting Store", out, re.M)
        assert re.search(r"^U\| EL0\[wasm-sys\]: Wasm actor aborted \(UnreachableCodeReached\) -- resetting Store", out, re.M)
        assert re.search(r"^U\| EL0\[wasm-sys\]: Wasm actor aborted \(BadCmd\) -- resetting Store", out, re.M)
        assert re.search(r"^U\| EL0\[wasm-sys\]: Wasm actor aborted \(TooManyTurns\) -- resetting Store", out, re.M)
        assert re.search(r"^U\| EL0\[wasm-sys\]: Wasm actor aborted \(Bounds\) -- resetting Store", out, re.M)
        assert re.search(r"^U\| EL0\[wasm-sys\]: Wasm actor aborted \(BadReqId\) -- resetting Store", out, re.M)
        assert re.search(r"^U\| EL0\[wasm-sys\]: Wasm actor aborted \(BadLba\) -- resetting Store", out, re.M)
        assert re.search(r"^U\| EL0\[wasm-sys\]: hot-upgrade committed \(v1 -> v2, seq=1, swaps=1\)$", out, re.M)
        assert re.search(r"^U\| EL0\[wasm-sys\]: hot-upgrade to v3 rejected -- rolled back to v2 \(state preserved\)$", out, re.M)
    else:
        assert re.search(r"^U\| EL0\[wasm-sys\]: wasmtime pulley64 ready in ring 3 \(release=v2, seq=1, swaps=1,", out, re.M)
        assert re.search(r"^U\| EL0\[tlsd\]: rejected tampered/mismatched S3 CAS bundle for 'demo' v2 \(fail-closed\)$", out, re.M)
        assert re.search(r"^U\| EL0\[tlsd\]: cold-reboot reloaded 'multi' v3 from S3 CAS \(verified Ed25519 \+ AppFloor SHA-256, workers=2\)$", out, re.M)
        assert re.search(r"^U\| EL0\[tlsd\]: cold-reboot reloaded 'demo' v2 from S3 CAS \(verified Ed25519 \+ AppFloor SHA-256, workers=2\)$", out, re.M)
    assert re.search(r"^U\| EL0\[netd\]: dhcpv4 up ip=", out, re.M)
    assert re.search(r"^U\| EL0\[supervisor\]: netd exited cleanly \(code=0\)", out, re.M)
    m_pass = re.search(
        r"^EL1: ALL SLICE 11 CHECKS PASSED \(online_cpus=(\d+), smp_active_cpus=(\d+), total_preempt_irqs=(\d+), total_ipis=(\d+)\)$",
        out,
        re.M,
    )
    assert m_pass, f"missing Slice 11 pass summary line"
    assert int(m_pass.group(1)) == smp_cpus, f"expected online_cpus={smp_cpus}, got {m_pass.group(1)}"
    if smp_cpus > 1:
        assert int(m_pass.group(2)) >= 2, f"expected >=2 active EL0 CPUs under SMP, got {m_pass.group(2)}"
        assert int(m_pass.group(4)) >= 1, f"expected >=1 cross-core SGI IPI under SMP, got {m_pass.group(4)}"
    assert int(m_pass.group(3)) >= 1, f"expected >=1 timer preemption IRQ, got {m_pass.group(3)}"
    assert not re.search(r"^EL1 (FATAL|PANIC)", out, re.M)
    assert "FAIL" not in out

neon_s3 = MockSigV4S3Server(f"{pki_dir}/s3.pem", f"{pki_dir}/s3.key.pem")
try:
    run_boot(1, client_prev=0, client_next=1, expected_http_counts=[1, 2], run_dos_checks=True, smp_cpus=4, neon_s3=neon_s3)
    run_boot(2, client_prev=1, client_next=2, expected_http_counts=[13], run_dos_checks=False, smp_cpus=1, neon_s3=neon_s3)
finally:
    neon_s3.close()

print("==> PASS: AlakirOS Slice 01..11 (GICv3 + AArch64 SMP + Async Rings + Hot Upgrades + Core-Raft + Ring-3 TLS 1.3 mTLS + AWS SigV4 S3 Egress) verified in QEMU!")
PY
