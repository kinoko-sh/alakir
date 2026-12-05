//! Local child-process `UnitRuntime` for macOS & non-systemd dev clusters (`--local-exec`).
//!
//! Spawns real OS processes (`bun`, `node`, native binaries) with `HOST`, `PORT`, `ALAKIR_SOCK`,
//! `ALAKIR_BUNDLE`, and decrypted `secret_env`, captures stdout/stderr logs in memory, and uses
//! the exact same `probe_health` checks as `SystemdRuntime`.

use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::process::Stdio;
use std::sync::{Arc, Mutex};

use alakir_core::types::{Alloc, AllocId, AllocKind, SecretName};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};

use super::health::probe_health;
use super::{BoxFuture, UnitRuntime, UnitState, resolve_exec_argv};

const MAX_LOG_LINES: usize = 500;

struct RunningUnit {
    child: Child,
    logs: Arc<Mutex<VecDeque<String>>>,
    is_oneshot: bool,
    exited: Option<UnitState>,
}

#[derive(Default)]
pub struct LocalProcessRuntime {
    units: Mutex<BTreeMap<AllocId, RunningUnit>>,
}

impl LocalProcessRuntime {
    pub fn new() -> Self {
        Self::default()
    }
}

fn push_log(logs: &Arc<Mutex<VecDeque<String>>>, line: String) {
    let mut guard = logs.lock().unwrap();
    if guard.len() >= MAX_LOG_LINES {
        guard.pop_front();
    }
    guard.push_back(line);
}

impl Drop for LocalProcessRuntime {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.units.lock() {
            for unit in guard.values_mut() {
                let _ = unit.child.start_kill();
            }
            guard.clear();
        }
    }
}

impl UnitRuntime for LocalProcessRuntime {
    fn list_units(&self) -> BoxFuture<'_, io::Result<BTreeMap<AllocId, UnitState>>> {
        Box::pin(async move {
            let mut guard = self.units.lock().unwrap();
            let mut out = BTreeMap::new();
            for (&id, unit) in guard.iter_mut() {
                if let Some(st) = &unit.exited {
                    out.insert(id, st.clone());
                    continue;
                }
                match unit.child.try_wait() {
                    Ok(Some(status)) => {
                        let st = if status.success() && unit.is_oneshot {
                            UnitState::Succeeded
                        } else if status.success() {
                            UnitState::Inactive
                        } else {
                            UnitState::Failed(format!("exited with {status}"))
                        };
                        unit.exited = Some(st.clone());
                        out.insert(id, st);
                    }
                    Ok(None) => {
                        out.insert(id, UnitState::Active);
                    }
                    Err(e) => {
                        out.insert(id, UnitState::Failed(format!("wait failed: {e}")));
                    }
                }
            }
            Ok(out)
        })
    }

    fn start_unit<'a>(
        &'a self,
        alloc: &'a Alloc,
        secrets: &'a BTreeMap<SecretName, Vec<u8>>,
        bind_host: &'a str,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let (bin, argv) = resolve_exec_argv(alloc)?;
            let is_oneshot = matches!(alloc.kind, AllocKind::OneShot { .. });

            let mut cmd = Command::new(&bin);
            if argv.len() > 1 {
                cmd.args(&argv[1..]);
            }
            cmd.env("HOST", "127.0.0.1");
            let _ = bind_host;
            if !is_oneshot {
                cmd.env("PORT", alloc.port.to_string());
            }
            for (k, v) in &alloc.spec.env {
                cmd.env(k, v);
            }
            for (env_var, sec_name) in alloc.spec.effective_secret_env() {
                if let Some(bytes) = secrets.get(&sec_name)
                    && let Ok(val) = std::str::from_utf8(bytes)
                {
                    cmd.env(env_var, val);
                }
            }
            cmd.stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true);

            let mut child = cmd
                .spawn()
                .map_err(|e| io::Error::other(format!("spawn '{bin}': {e}")))?;

            let logs = Arc::new(Mutex::new(VecDeque::with_capacity(64)));
            if let Some(stdout) = child.stdout.take() {
                let logs = logs.clone();
                tokio::spawn(async move {
                    let mut lines = BufReader::new(stdout).lines();
                    while let Ok(Some(line)) = lines.next_line().await {
                        push_log(&logs, line);
                    }
                });
            }
            if let Some(stderr) = child.stderr.take() {
                let logs = logs.clone();
                tokio::spawn(async move {
                    let mut lines = BufReader::new(stderr).lines();
                    while let Ok(Some(line)) = lines.next_line().await {
                        push_log(&logs, format!("[stderr] {line}"));
                    }
                });
            }

            let mut guard = self.units.lock().unwrap();
            if let Some(mut old) = guard.insert(
                alloc.id,
                RunningUnit {
                    child,
                    logs,
                    is_oneshot,
                    exited: None,
                },
            ) {
                let _ = old.child.start_kill();
            }
            Ok(())
        })
    }

    fn stop_unit(&self, id: AllocId) -> BoxFuture<'_, io::Result<()>> {
        Box::pin(async move {
            let removed = self.units.lock().unwrap().remove(&id);
            if let Some(mut unit) = removed {
                let _ = unit.child.start_kill();
                let _ = unit.child.wait().await;
            }
            Ok(())
        })
    }

    fn probe_unit<'a>(
        &'a self,
        alloc: &'a Alloc,
        bind_host: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let _ = bind_host;
            probe_health(
                "127.0.0.1",
                alloc.port,
                alloc.spec.healthcheck.as_ref(),
                std::time::Duration::from_secs(2),
            )
            .await
        })
    }

    fn read_logs(&self, id: AllocId, lines: usize) -> BoxFuture<'_, io::Result<String>> {
        Box::pin(async move {
            let guard = self.units.lock().unwrap();
            let Some(unit) = guard.get(&id) else {
                return Ok(String::new());
            };
            let buf = unit.logs.lock().unwrap();
            let skip = buf.len().saturating_sub(lines);
            let joined = buf
                .iter()
                .skip(skip)
                .cloned()
                .collect::<Vec<_>>()
                .join("\n");
            Ok(joined)
        })
    }
}
