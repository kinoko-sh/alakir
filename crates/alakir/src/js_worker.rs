//! Multiplexed JS/TS Durable Object & Worker execution engine (`WorkerRuntime::Js`) for `DoRuntime`.
//!
//! Runs one warm local `bun` child process per content-addressed `CasDigest` communicating over
//! `id`-correlated NDJSON on stdin/stdout:
//! - Host -> Guest: `{"id":1,"op":"step","input":<StepInput>}` | `{"id":2,"op":"view","input":<ViewInput>}`
//! - Guest -> Host (optional mid-step cross-object RPC):
//!   `{"host_call":{"id":7,"step_id":1,"target":{worker,class,id},"payload":[...],"timeout_ms":5000}}`
//! - Host -> Guest: `{"host_res":{"id":7,"ok":[...]}}` | `{"host_res":{"id":7,"err":"..."}}`
//! - Guest -> Host: `{"id":1,"ok":<StepOutput>}` | `{"id":1,"err":"..."}`
//!
//! Multiplexing allows concurrent DO steps in the same Bun process and deadlock-free re-entrant
//! cross-object calls (e.g. `@alchemy.run/domain` Aggregate -> View event delivery across DO Shards).

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use alakir_core::do_shard::ObjectKey;
use alakir_core::types::{CasDigest, WorkerName};
use alakir_sdk::{StepInput, StepOutput, ViewInput, ViewOutput};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, Command};
use tokio::sync::{Mutex, mpsc, oneshot};

use crate::do_runtime::WasmExecError;
use crate::runtime::resolve_bin;
use crate::wal::atomic_write_file;

const DEFAULT_JS_STEP_TIMEOUT: Duration = Duration::from_secs(30);

/// Inbound cross-object RPC emitted by a running JS worker step for `DoRuntime` to execute.
pub struct JsHostCall {
    pub target: ObjectKey,
    pub payload: Vec<u8>,
    pub timeout_ms: Option<u64>,
    pub reply: oneshot::Sender<Result<Vec<u8>, String>>,
}

#[derive(Serialize)]
#[serde(tag = "op", rename_all = "lowercase")]
enum JsWorkerReq<'a> {
    Step { id: u64, input: &'a StepInput },
    View { id: u64, input: &'a ViewInput },
}

#[derive(Serialize)]
struct HostResEnvelope {
    host_res: HostResBody,
}

#[derive(Serialize)]
#[serde(untagged)]
enum HostResBody {
    Ok { id: u64, ok: Vec<u8> },
    Err { id: u64, err: String },
}

#[derive(Deserialize)]
struct HostCallWireTarget {
    worker: String,
    class: String,
    id: String,
}

#[derive(Deserialize)]
struct HostCallWire {
    id: u64,
    step_id: u64,
    target: HostCallWireTarget,
    #[serde(default)]
    payload: Vec<u8>,
    #[serde(default)]
    timeout_ms: Option<u64>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum GuestLine {
    HostCall { host_call: HostCallWire },
    StepOk { id: u64, ok: serde_json::Value },
    StepErr { id: u64, err: String },
}

type PendingStepReplies =
    Arc<Mutex<BTreeMap<u64, oneshot::Sender<Result<serde_json::Value, WasmExecError>>>>>;
type HostCallSenders = Arc<Mutex<BTreeMap<u64, mpsc::UnboundedSender<JsHostCall>>>>;

struct LiveMultiplex {
    _child: Child,
    stdin: Arc<Mutex<ChildStdin>>,
    pending: PendingStepReplies,
    host_callers: HostCallSenders,
    alive: Arc<std::sync::atomic::AtomicBool>,
}

impl Drop for LiveMultiplex {
    fn drop(&mut self) {
        let _ = self._child.start_kill();
    }
}

struct JsWorkerProcess {
    bundle_path: PathBuf,
    next_id: AtomicU64,
    live: Mutex<Option<Arc<LiveMultiplex>>>,
}

impl JsWorkerProcess {
    fn new(bundle_path: PathBuf) -> Self {
        Self {
            bundle_path,
            next_id: AtomicU64::new(1),
            live: Mutex::new(None),
        }
    }

    async fn get_or_spawn(&self) -> Result<Arc<LiveMultiplex>, WasmExecError> {
        let mut guard = self.live.lock().await;
        if let Some(existing) = guard.as_ref()
            && existing.alive.load(Ordering::Acquire)
        {
            return Ok(existing.clone());
        }

        let allow_unsafe = std::env::var("ALAKIR_ALLOW_UNSAFE_JS_WORKERS")
            .ok()
            .is_some_and(|v| matches!(v.as_str(), "1" | "true" | "yes"));
        if !allow_unsafe {
            return Err(WasmExecError::Compile(
                "JS workers run unsandboxed via Bun as the daemon user and are disabled by default; \
                 set ALAKIR_ALLOW_UNSAFE_JS_WORKERS=1 only on trusted single-tenant clusters"
                    .into(),
            ));
        }

        let bun = resolve_bin("bun");
        let path_env = std::env::var("PATH").unwrap_or_default();
        let mut child = Command::new(&bun)
            .arg("run")
            .arg(&self.bundle_path)
            .env_clear()
            .env("PATH", path_env)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| {
                WasmExecError::Compile(format!("spawn '{}' for JS worker: {e}", bun.display()))
            })?;

        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| WasmExecError::Compile("JS worker stdin missing".into()))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| WasmExecError::Compile("JS worker stdout missing".into()))?;

        let stdin = Arc::new(Mutex::new(stdin));
        let pending: PendingStepReplies = Arc::new(Mutex::new(BTreeMap::new()));
        let host_callers: HostCallSenders = Arc::new(Mutex::new(BTreeMap::new()));
        let alive = Arc::new(std::sync::atomic::AtomicBool::new(true));

        let stdin_bg = stdin.clone();
        let pending_bg = pending.clone();
        let host_callers_bg = host_callers.clone();
        let alive_bg = alive.clone();

        tokio::spawn(async move {
            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            loop {
                line.clear();
                match reader.read_line(&mut line).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        let trimmed = line.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        let parsed: Result<GuestLine, _> = serde_json::from_str(trimmed);
                        match parsed {
                            Ok(GuestLine::StepOk { id, ok }) => {
                                if let Some(tx) = pending_bg.lock().await.remove(&id) {
                                    let _ = tx.send(Ok(ok));
                                }
                            }
                            Ok(GuestLine::StepErr { id, err }) => {
                                if let Some(tx) = pending_bg.lock().await.remove(&id) {
                                    let _ = tx.send(Err(WasmExecError::Trap(err)));
                                }
                            }
                            Ok(GuestLine::HostCall { host_call }) => {
                                let caller = host_callers_bg
                                    .lock()
                                    .await
                                    .get(&host_call.step_id)
                                    .cloned();
                                let stdin_write = stdin_bg.clone();
                                tokio::spawn(async move {
                                    let result = match caller {
                                        Some(tx) => {
                                            let (rtx, rrx) = oneshot::channel();
                                            let key = ObjectKey {
                                                worker: WorkerName(host_call.target.worker),
                                                class: host_call.target.class,
                                                id: host_call.target.id,
                                            };
                                            if tx
                                                .send(JsHostCall {
                                                    target: key,
                                                    payload: host_call.payload,
                                                    timeout_ms: host_call.timeout_ms,
                                                    reply: rtx,
                                                })
                                                .is_err()
                                            {
                                                Err("step cancelled before host_call".into())
                                            } else {
                                                rrx.await.unwrap_or_else(|_| {
                                                    Err("host_call cancelled".into())
                                                })
                                            }
                                        }
                                        None => Err(format!(
                                            "no host_call handler for step {}",
                                            host_call.step_id
                                        )),
                                    };
                                    let env = HostResEnvelope {
                                        host_res: match result {
                                            Ok(bytes) => HostResBody::Ok {
                                                id: host_call.id,
                                                ok: bytes,
                                            },
                                            Err(err) => HostResBody::Err {
                                                id: host_call.id,
                                                err,
                                            },
                                        },
                                    };
                                    if let Ok(mut buf) = serde_json::to_vec(&env) {
                                        buf.push(b'\n');
                                        let mut w = stdin_write.lock().await;
                                        let _ = w.write_all(&buf).await;
                                        let _ = w.flush().await;
                                    }
                                });
                            }
                            Err(e) => {
                                eprintln!(
                                    "alakir js_worker: ignoring non-protocol stdout line ({e}): {trimmed}"
                                );
                            }
                        }
                    }
                }
            }
            alive_bg.store(false, Ordering::Release);
            let mut pend = pending_bg.lock().await;
            for (_, tx) in std::mem::take(&mut *pend) {
                let _ = tx.send(Err(WasmExecError::Trap(
                    "JS worker exited unexpectedly (EOF)".into(),
                )));
            }
        });

        let mux = Arc::new(LiveMultiplex {
            _child: child,
            stdin,
            pending,
            host_callers,
            alive,
        });
        *guard = Some(mux.clone());
        Ok(mux)
    }

    async fn call<'a, T: for<'de> Deserialize<'de>>(
        &self,
        make_req: impl FnOnce(u64) -> JsWorkerReq<'a>,
        host_tx: Option<mpsc::UnboundedSender<JsHostCall>>,
        timeout: Duration,
    ) -> Result<T, WasmExecError> {
        let mux = self.get_or_spawn().await?;
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let req = make_req(id);
        let mut line = serde_json::to_vec(&req)
            .map_err(|e| WasmExecError::InvalidOutput(format!("encode JS worker req: {e}")))?;
        line.push(b'\n');

        let (tx, rx) = oneshot::channel();
        mux.pending.lock().await.insert(id, tx);
        if let Some(htx) = host_tx {
            mux.host_callers.lock().await.insert(id, htx);
        }

        let write_res = {
            let mut w = mux.stdin.lock().await;
            match w.write_all(&line).await {
                Ok(()) => w.flush().await,
                Err(e) => Err(e),
            }
        };
        if let Err(e) = write_res {
            mux.pending.lock().await.remove(&id);
            mux.host_callers.lock().await.remove(&id);
            mux.alive.store(false, Ordering::Release);
            return Err(WasmExecError::Trap(format!("JS worker stdin write: {e}")));
        }

        let waited = tokio::time::timeout(timeout, rx).await;
        mux.host_callers.lock().await.remove(&id);
        match waited {
            Ok(Ok(Ok(val))) => serde_json::from_value(val)
                .map_err(|e| WasmExecError::InvalidOutput(format!("decode JS worker output: {e}"))),
            Ok(Ok(Err(e))) => Err(e),
            Ok(Err(_)) => Err(WasmExecError::Trap(
                "JS worker response channel dropped".into(),
            )),
            Err(_) => {
                mux.pending.lock().await.remove(&id);
                Err(WasmExecError::Trap(format!(
                    "JS worker timed out after {}ms",
                    timeout.as_millis()
                )))
            }
        }
    }
}

/// Shared pool of warm multiplexed Bun processes keyed by immutable `CasDigest`.
pub struct JsWorkerEngine {
    bundles_dir: PathBuf,
    procs: Mutex<BTreeMap<CasDigest, Arc<JsWorkerProcess>>>,
}

impl JsWorkerEngine {
    pub fn new() -> Self {
        let mut nonce = [0u8; 6];
        let _ = getrandom::getrandom(&mut nonce);
        let hex: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
        let bundles_dir =
            std::env::temp_dir().join(format!("alakir-js-workers-{}-{hex}", std::process::id()));
        let _ = crate::tls::create_private_dir(&bundles_dir);
        Self {
            bundles_dir,
            procs: Mutex::new(BTreeMap::new()),
        }
    }

    pub async fn has_cached(&self, digest: &CasDigest) -> bool {
        self.procs.lock().await.contains_key(digest)
    }

    async fn ensure_loaded(
        &self,
        digest: &CasDigest,
        bytes: &[u8],
    ) -> Result<Arc<JsWorkerProcess>, WasmExecError> {
        let mut guard = self.procs.lock().await;
        if let Some(existing) = guard.get(digest) {
            return Ok(existing.clone());
        }
        let hex = digest
            .hex()
            .ok_or_else(|| WasmExecError::Compile(format!("invalid JS bundle digest: {digest}")))?;
        fs::create_dir_all(&self.bundles_dir)
            .map_err(|e| WasmExecError::Compile(format!("create js bundles dir: {e}")))?;
        let filename = format!("{hex}.mjs");
        let path = self.bundles_dir.join(&filename);
        if !path.is_file() {
            atomic_write_file(&self.bundles_dir, &filename, bytes)
                .map_err(|e| WasmExecError::Compile(format!("write JS bundle: {e}")))?;
        }
        let proc = Arc::new(JsWorkerProcess::new(path));
        guard.insert(digest.clone(), proc.clone());
        Ok(proc)
    }

    async fn get_loaded(&self, digest: &CasDigest) -> Option<Arc<JsWorkerProcess>> {
        self.procs.lock().await.get(digest).cloned()
    }

    pub async fn run_step(
        &self,
        digest: &CasDigest,
        bytes_if_cold: Option<&[u8]>,
        input: &StepInput,
        host_tx: Option<mpsc::UnboundedSender<JsHostCall>>,
        timeout: Option<Duration>,
    ) -> Result<StepOutput, WasmExecError> {
        let proc = match self.get_loaded(digest).await {
            Some(p) => p,
            None => {
                let bytes = bytes_if_cold.ok_or_else(|| {
                    WasmExecError::Compile("JS worker bundle bytes not loaded".into())
                })?;
                self.ensure_loaded(digest, bytes).await?
            }
        };
        proc.call(
            |id| JsWorkerReq::Step { id, input },
            host_tx,
            timeout.unwrap_or(DEFAULT_JS_STEP_TIMEOUT),
        )
        .await
    }

    pub async fn run_view(
        &self,
        digest: &CasDigest,
        bytes_if_cold: Option<&[u8]>,
        input: &ViewInput,
        timeout: Option<Duration>,
    ) -> Result<ViewOutput, WasmExecError> {
        let proc = match self.get_loaded(digest).await {
            Some(p) => p,
            None => {
                let bytes = bytes_if_cold.ok_or_else(|| {
                    WasmExecError::Compile("JS worker bundle bytes not loaded".into())
                })?;
                self.ensure_loaded(digest, bytes).await?
            }
        };
        proc.call(
            |id| JsWorkerReq::View { id, input },
            None,
            timeout.unwrap_or(DEFAULT_JS_STEP_TIMEOUT),
        )
        .await
    }
}

impl Default for JsWorkerEngine {
    fn default() -> Self {
        Self::new()
    }
}
