# Slice 29: Timed `SYS_IPC_RECV_TIMEOUT`, `#net` Wake Endpoint & Adaptive NAPI Idle Sleep

Previously, `alakir-netd` ran in unconditional DPDK-style busy-poll mode (`stack.poll(...)` + `user::yield_now()`), keeping 1 EL0 process permanently `Runnable` and pinning 1 full vCPU at 100% (25% of a 4-vCPU Hetzner CAX21) even when the cluster was completely idle, while the other 3 cores slept cleanly in ARM64 `wfi`.

Slice 29 introduces bounded kernel-timed IPC receive (`SYS_IPC_RECV_TIMEOUT`), an async `#net` wake endpoint across all peer daemons, and adaptive NAPI-style idle sleep in `alakir-netd` — dropping idle CPU from 100% of 1 vCPU to **< 1% across all 4 cores** while keeping zero added latency during active traffic bursts.

## Architecture

1. **Bounded Timed IPC Receive (`SYS_IPC_RECV_TIMEOUT = 22`, `SysError::TimedOut = -9`):**
   - `os/crates/alakir-syscall`: exposes `user::ipc_recv_timeout(cap, timeout_ms)` (`1..=60_000` ms) alongside `#net` endpoint slots/badges (`NETD_CAP_EP`, `{WASM,TLSD,INGRESS,WORKER}_CAP_NET_EP`).
   - `os/crates/alakir-kernel::proc`: generalizes `ProcState::BlockedRecv { deadline_ticks: Option<u64> }` using hardware `CNTVCT_EL0` ticks (no sub-ms truncation early wakeups), keeps timed waiters alive in `any_active()` / `has_other_active()`, wakes expired timers with `Err(SysError::TimedOut)` across `run_cpu_loop`, `el0_sync_handler`, and `el0_irq_handler`, and enforces **single-CPU idle timer ownership** (`idle_timer_cpu` / `idle_timer_deadline_ticks` under `SCHED_LOCK`): at most one idle core arms its EL1 Virtual Timer (`CNTV_*_EL0`, PPI 27) and disarms level-triggered PPI 27 BEFORE `gic::drain_pending()`, while sibling cores stay in deep uninterrupted `wfi`.
2. **Instant TX Wakeup via `#net` Endpoint (`supervisor`, `wasm-sys`, `tlsd`, `ingressd`, `wasm-worker`):**
   - `supervisor` creates `NETD_CAP_EP`, verifies unbadged `notify(SUP_CAP_NET_EP)` rejection, and grants badged `RIGHT_SEND` capabilities (`{WASM,TLSD,INGRESS,WORKER0,WORKER1}_NETD_BADGE`) to every peer daemon.
   - Pushing any outbound reply, TLS ciphertext/control record, or `:80` response/close to `netd`'s CQ notifies `#net` immediately, waking `netd` in microseconds if asleep.
3. **Adaptive NAPI-Style Idle Sleep (`alakir-netd`):**
   - Tracks real forward progress (`NET_IO_EVENTS` VirtIO RX/TX frames and peer notifications sent) — never spinning 100% CPU on remote TCP `ZeroWindow` stalled TX stashes or stale `notify_word` badges.
   - Stays in zero-latency `yield_now()` spin mode for `10 ms` while client sockets/DNS are active (zero latency hit on bursts, TLS handshakes, and benchmarks) and `2 ms` for idle peer-only Raft heartbeats, plus during initial DHCP bring-up and shutdown.
   - When idle beyond the spin window, parks in `user::ipc_recv_timeout(NETD_CAP_EP, sleep_ms)` (`5 ms` completely idle, `2 ms` while non-peer client/DNS/stalled-TX sockets are open, capped to the `50 ms` Raft tick schedule on 3-node clusters).

## Verification

- `alakir-init` (`INIT_MODE_HELLO` on every boot): verifies `SYS_IPC_RECV_TIMEOUT` rejects `0` and `> 60_000` with `SysError::InvalidArg`, blocks in EL1 `wfi` for `10 ms`, wakes cleanly via PPI 27 with `Err(SysError::TimedOut)`, and verifies elapsed time `>= 8 ms`.
- All 7 sequential QEMU/HVF E2E suites (`test-qemu.sh`, `test-qemu-hetzner.sh`, `test-qemu-uefi.sh`, `test-qemu-dynamic-sizing.sh`, `bench-katari.sh`, `test-qemu-cluster.sh`, `stress-smp.sh`).
- Live deployment to the 3-node Hetzner CAX21 cluster via `--tofu-dir os/infra/hetzner --auto-rescue --s3-env`.
