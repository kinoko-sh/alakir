//! Layer 2 Deterministic Simulation Testing (DST) for AlakirOS.
//!
//! Runs the **exact precompiled AOT Pulley64 `.cwasm` actors** (`core_raft.cwasm` and
//! `counter_actor*.cwasm`) inside the exact `wasmtime` Pulley64 configuration of `alakir-wasm-sys`
//! across a simulated 3-node cluster with:
//! - Write-back disk caches + 512 B sector-granular torn writes on power loss + transient I/O errors
//! - Network latency, reordering, drops, duplicates, asymmetric/symmetric partitions, and heals
//! - Per-node clock skew & simulated S3 egress faults
//! - Swarm fault profiles across deterministic replayable seeds
//! - Safety, CAS-KV linearizability, Chubby lease fencing/mutual-exclusion, hot-upgrade rollback,
//!   post-heal liveness/catch-up, and mandatory coverage oracles.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::PathBuf;

use alakir_os_abi::{
    ActorCmd, BLOCK_SIZE, CmdBatchIter, MAX_ACTOR_IO_LEN, ReleaseSuperblock, SUPERBLOCK_LBA_A,
    SUPERBLOCK_LBA_B, TAG_IN_BLK_FLUSH_DONE, TAG_IN_BLK_WRITE_DONE, encode_blk_read_done,
    encode_blk_status_done, encode_cluster_cfg, encode_egress_done, encode_http_input,
    encode_peer_msg, encode_tick_input,
};
use wasmtime::{Config, Engine, Instance, Memory, Module, Store, StoreLimits, StoreLimitsBuilder, TypedFunc};

const DISK_BLOCKS: usize = 128; // 0..64: counter + superblocks, 64..128: core-raft WAL
const CORE_RAFT_LBA_BASE: u64 = 64;
const CORE_RAFT_LBA_LEN: u64 = 64;
const COUNTER_LBA_LEN: u64 = 64;

const COUNTER_STEP_FUEL: u64 = 500_000;
const COUNTER_MAX_MEM_BYTES: usize = 256 * 1024; // Matches `alakir-wasm-sys` exactly
const CORE_RAFT_STEP_FUEL: u64 = 4_000_000;
const CORE_RAFT_MAX_MEM_BYTES: usize = 2 * 1024 * 1024;
const STATE_SNAPSHOT_LEN: usize = 48;
const REQ_TIMEOUT_MS: u64 = 4_000;
pub const DEFAULT_STEPS: usize = 800;

/// Deterministic SplitMix64 PRNG so every seed replays bit-for-bit identically.
#[derive(Clone)]
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed ^ 0xA1A8_0512_DEAD_BEEFu64)
    }

    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub fn range(&mut self, bound: u64) -> u64 {
        if bound == 0 {
            0
        } else {
            self.next_u64() % bound
        }
    }

    pub fn chance(&mut self, num: u64, den: u64) -> bool {
        self.range(den) < num
    }
}

/// Precompiled production `.cwasm` artifacts loaded once and shared across all seeds.
pub struct Artifacts {
    pub engine: Engine,
    pub core_raft: Module,
    pub counter_v1: Module,
    pub counter_v2: Module,
    pub counter_v3_broken: Module,
}

impl Artifacts {
    pub fn load() -> Result<Self, String> {
        let mut cfg = Config::new();
        cfg.target("pulley64").map_err(|e| e.to_string())?;
        cfg.consume_fuel(true);
        cfg.signals_based_traps(false);
        cfg.memory_reservation(0);
        cfg.memory_reservation_for_growth(0);
        cfg.memory_guard_size(0);
        cfg.memory_init_cow(false);
        cfg.memory_may_move(true);
        cfg.wasm_multi_memory(false);
        cfg.max_wasm_stack(64 * 1024);
        let engine = Engine::new(&cfg).map_err(|e| e.to_string())?;

        let os_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .map_err(|e| e.to_string())?;
        let target = os_root.join("target");

        let load_mod = |rel: &str| -> Result<Module, String> {
            let p = target.join(rel);
            let bytes = std::fs::read(&p)
                .map_err(|e| format!("missing {} (build OS artifacts first): {e}", p.display()))?;
            // Safety: `.cwasm` files are compiled by matching `wasmtime =42.0.2` (`wasm-aot`).
            unsafe { Module::deserialize(&engine, &bytes) }
                .map_err(|e| format!("deserialize {}: {e}", p.display()))
        };

        Ok(Self {
            core_raft: load_mod("core_raft.cwasm")?,
            counter_v1: load_mod("counter_actor.cwasm")?,
            counter_v2: load_mod("counter_actor_v2.cwasm")?,
            counter_v3_broken: load_mod("test-hooks/counter_actor_v3.test-hooks.cwasm")?,
            engine,
        })
    }
}

struct PulleyActor {
    store: Store<StoreLimits>,
    memory: Memory,
    alloc_fn: TypedFunc<u32, u32>,
    step_fn: TypedFunc<(u32, u32), u64>,
    export_fn: TypedFunc<(), u64>,
    import_fn: TypedFunc<(u32, u32), u32>,
    health_fn: TypedFunc<(), u32>,
    step_fuel: u64,
}

impl PulleyActor {
    fn instantiate(
        engine: &Engine,
        module: &Module,
        max_mem_bytes: usize,
        step_fuel: u64,
    ) -> Result<Self, String> {
        let limits = StoreLimitsBuilder::new()
            .memory_size(max_mem_bytes)
            .memories(1)
            .tables(4)
            .table_elements(1024)
            .instances(1)
            .build();
        let mut store = Store::new(engine, limits);
        store.limiter(|l| l);
        store.set_fuel(step_fuel).map_err(|e| e.to_string())?;
        let instance = Instance::new(&mut store, module, &[]).map_err(|e| e.to_string())?;
        let memory = instance
            .get_memory(&mut store, "memory")
            .ok_or_else(|| "missing memory".to_string())?;
        let alloc_fn = instance
            .get_typed_func::<u32, u32>(&mut store, "alakir_alloc")
            .map_err(|e| e.to_string())?;
        let step_fn = instance
            .get_typed_func::<(u32, u32), u64>(&mut store, "alakir_step")
            .map_err(|e| e.to_string())?;
        let export_fn = instance
            .get_typed_func::<(), u64>(&mut store, "alakir_export_state")
            .map_err(|e| e.to_string())?;
        let import_fn = instance
            .get_typed_func::<(u32, u32), u32>(&mut store, "alakir_import_state")
            .map_err(|e| e.to_string())?;
        let health_fn = instance
            .get_typed_func::<(), u32>(&mut store, "alakir_healthcheck")
            .map_err(|e| e.to_string())?;
        Ok(Self {
            store,
            memory,
            alloc_fn,
            step_fn,
            export_fn,
            import_fn,
            health_fn,
            step_fuel,
        })
    }

    fn step(&mut self, in_buf: &[u8]) -> Result<Vec<u8>, String> {
        self.store
            .set_fuel(self.step_fuel)
            .map_err(|e| e.to_string())?;
        let in_ptr = self
            .alloc_fn
            .call(&mut self.store, in_buf.len() as u32)
            .map_err(|e| format!("alakir_alloc trap: {e}"))?;
        if in_ptr == 0 {
            return Err("alakir_alloc returned 0".into());
        }
        self.memory
            .write(&mut self.store, in_ptr as usize, in_buf)
            .map_err(|e| format!("memory write: {e}"))?;
        let packed = self
            .step_fn
            .call(&mut self.store, (in_ptr, in_buf.len() as u32))
            .map_err(|e| format!("alakir_step trap: {e}"))?;
        let out_ptr = (packed >> 32) as usize;
        let out_len = (packed & 0xFFFF_FFFF) as usize;
        if out_len > MAX_ACTOR_IO_LEN {
            return Err(format!("out_len {out_len} > MAX_ACTOR_IO_LEN"));
        }
        let mut out = vec![0u8; out_len];
        self.memory
            .read(&self.store, out_ptr, &mut out)
            .map_err(|e| format!("memory read: {e}"))?;
        Ok(out)
    }

    fn export_state(&mut self) -> Result<[u8; STATE_SNAPSHOT_LEN], String> {
        self.store
            .set_fuel(self.step_fuel)
            .map_err(|e| e.to_string())?;
        let packed = self
            .export_fn
            .call(&mut self.store, ())
            .map_err(|e| format!("export trap: {e}"))?;
        let ptr = (packed >> 32) as usize;
        let len = (packed & 0xFFFF_FFFF) as usize;
        if len != STATE_SNAPSHOT_LEN {
            return Err(format!("bad snapshot len {len}"));
        }
        let mut snap = [0u8; STATE_SNAPSHOT_LEN];
        self.memory
            .read(&self.store, ptr, &mut snap)
            .map_err(|e| e.to_string())?;
        Ok(snap)
    }

    fn import_state(&mut self, snap: &[u8; STATE_SNAPSHOT_LEN]) -> Result<(), String> {
        self.store
            .set_fuel(self.step_fuel)
            .map_err(|e| e.to_string())?;
        let ptr = self
            .alloc_fn
            .call(&mut self.store, STATE_SNAPSHOT_LEN as u32)
            .map_err(|e| e.to_string())?;
        if ptr == 0 {
            return Err("alloc 0".into());
        }
        self.memory
            .write(&mut self.store, ptr as usize, snap)
            .map_err(|e| e.to_string())?;
        let ok = self
            .import_fn
            .call(&mut self.store, (ptr, STATE_SNAPSHOT_LEN as u32))
            .map_err(|e| e.to_string())?;
        if ok == 1 {
            Ok(())
        } else {
            Err("import rejected".into())
        }
    }

    fn healthcheck(&mut self) -> Result<(), String> {
        self.store
            .set_fuel(self.step_fuel)
            .map_err(|e| e.to_string())?;
        let ok = self
            .health_fn
            .call(&mut self.store, ())
            .map_err(|e| e.to_string())?;
        if ok == 1 {
            Ok(())
        } else {
            Err("healthcheck failed".into())
        }
    }
}

/// Write-back disk with 512 B sector-granular torn writes on power loss.
struct SimDisk {
    durable: Vec<[u8; BLOCK_SIZE]>,
    dirty: BTreeMap<usize, [u8; BLOCK_SIZE]>,
}

impl SimDisk {
    fn new() -> Self {
        Self {
            durable: vec![[0u8; BLOCK_SIZE]; DISK_BLOCKS],
            dirty: BTreeMap::new(),
        }
    }

    fn read(&self, lba: usize) -> [u8; BLOCK_SIZE] {
        self.dirty
            .get(&lba)
            .copied()
            .unwrap_or_else(|| self.durable[lba])
    }

    fn write(&mut self, lba: usize, data: &[u8; BLOCK_SIZE]) {
        self.dirty.insert(lba, *data);
    }

    fn flush(&mut self) {
        let pending = std::mem::take(&mut self.dirty);
        for (lba, blk) in pending {
            self.durable[lba] = blk;
        }
    }

    /// Simulate sudden power loss: each dirty block is randomly dropped, persisted, or torn
    /// at 512 B sector granularity (returning `(had_unflushed, torn_blocks)`).
    fn power_loss(&mut self, rng: &mut Rng, allow_tears: bool) -> (bool, usize) {
        let had_unflushed = !self.dirty.is_empty();
        let mut torn_blocks = 0usize;
        let pending = std::mem::take(&mut self.dirty);
        for (lba, blk) in pending {
            let roll = rng.range(100);
            if roll < 40 {
                // Lost completely in volatile device cache.
            } else if roll < 70 || !allow_tears {
                // Survived into durable media.
                self.durable[lba] = blk;
            } else {
                // 512 B sector-granular torn write!
                let mut mask = (rng.next_u64() & 0xFF) as u8;
                if mask == 0 || mask == 0xFF {
                    mask = 0x0F;
                }
                for sec in 0..8usize {
                    if (mask & (1 << sec)) != 0 {
                        self.durable[lba][sec * 512..(sec + 1) * 512]
                            .copy_from_slice(&blk[sec * 512..(sec + 1) * 512]);
                    }
                }
                torn_blocks += 1;
            }
        }
        (had_unflushed, torn_blocks)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ActorSlot {
    CoreRaft,
    Counter,
}

#[derive(Clone)]
struct PendingDiskOp {
    deliver_at_ms: u64,
    actor: ActorSlot,
    io_id: u64,
    kind: DiskOpKind,
}

#[derive(Clone)]
enum DiskOpKind {
    Read { lba: u64 },
    Write { lba: u64, data: Box<[u8; BLOCK_SIZE]> },
    Flush,
}

struct PendingNetMsg {
    deliver_at_ms: u64,
    from: u64,
    to: u64,
    payload: Vec<u8>,
}

struct PendingEgressReply {
    deliver_at_ms: u64,
    node_id: u64,
    io_id: u64,
    status: u16,
    body: Vec<u8>,
}

#[derive(Clone, Debug, Default)]
pub struct NodeStatus {
    pub role: String,
    pub term: u64,
    pub leader: u64,
    pub commit: u64,
    pub applied: u64,
    pub snap: u64,
    pub kv: usize,
    pub leases: usize,
    pub hash: String,
}

struct SimNode {
    disk: SimDisk,
    core_raft: PulleyActor,
    counter: PulleyActor,
    counter_release: u32, // 1 or 2
    superblock_seq: u64,
    hot_swaps: u32,
    uptime_ms: u64,
    clock_skew_ms: u64,
    crashed_until_ms: Option<u64>,
    disk_ops: VecDeque<PendingDiskOp>,
    inflight_http: BTreeMap<u64, u64>, // req_id -> deadline_ms
    max_term_seen: u64,
    last_status: Option<NodeStatus>,
}

impl SimNode {
    fn boot(artifacts: &Artifacts, disk: SimDisk, clock_skew_ms: u64) -> Result<Self, String> {
        let sb_a = ReleaseSuperblock::decode(&disk.durable[SUPERBLOCK_LBA_A as usize]);
        let sb_b = ReleaseSuperblock::decode(&disk.durable[SUPERBLOCK_LBA_B as usize]);
        let (release, seq, swaps) = match ReleaseSuperblock::pick_latest(sb_a, sb_b) {
            Some(sb) if sb.release_id == 2 => (2, sb.seq, sb.hot_swaps),
            Some(sb) => (1, sb.seq, sb.hot_swaps),
            None => (1, 0, 0),
        };
        let counter_mod = if release == 2 {
            &artifacts.counter_v2
        } else {
            &artifacts.counter_v1
        };
        let core_raft = PulleyActor::instantiate(
            &artifacts.engine,
            &artifacts.core_raft,
            CORE_RAFT_MAX_MEM_BYTES,
            CORE_RAFT_STEP_FUEL,
        )?;
        let counter = PulleyActor::instantiate(
            &artifacts.engine,
            counter_mod,
            COUNTER_MAX_MEM_BYTES,
            COUNTER_STEP_FUEL,
        )?;
        Ok(Self {
            disk,
            core_raft,
            counter,
            counter_release: release,
            superblock_seq: seq,
            hot_swaps: swaps,
            uptime_ms: 0,
            clock_skew_ms,
            crashed_until_ms: None,
            disk_ops: VecDeque::new(),
            inflight_http: BTreeMap::new(),
            max_term_seen: 0,
            last_status: None,
        })
    }

    fn reboot(&mut self, artifacts: &Artifacts) -> Result<(), String> {
        let sb_a = ReleaseSuperblock::decode(&self.disk.durable[SUPERBLOCK_LBA_A as usize]);
        let sb_b = ReleaseSuperblock::decode(&self.disk.durable[SUPERBLOCK_LBA_B as usize]);
        let (release, seq, swaps) = match ReleaseSuperblock::pick_latest(sb_a, sb_b) {
            Some(sb) if sb.release_id == 2 => (2, sb.seq, sb.hot_swaps),
            Some(sb) => (1, sb.seq, sb.hot_swaps),
            None => (1, 0, 0),
        };
        let counter_mod = if release == 2 {
            &artifacts.counter_v2
        } else {
            &artifacts.counter_v1
        };
        self.core_raft = PulleyActor::instantiate(
            &artifacts.engine,
            &artifacts.core_raft,
            CORE_RAFT_MAX_MEM_BYTES,
            CORE_RAFT_STEP_FUEL,
        )?;
        self.counter = PulleyActor::instantiate(
            &artifacts.engine,
            counter_mod,
            COUNTER_MAX_MEM_BYTES,
            COUNTER_STEP_FUEL,
        )?;
        self.counter_release = release;
        self.superblock_seq = seq;
        self.hot_swaps = swaps;
        self.uptime_ms = 0; // Cold reboot resets monotonic uptime to 0!
        self.disk_ops.clear();
        self.inflight_http.clear();
        self.last_status = None;
        Ok(())
    }

    fn hot_upgrade(&mut self, artifacts: &Artifacts, target: u32) -> Result<bool, String> {
        let mut snap = self.counter.export_state()?;
        snap[4..8].copy_from_slice(&self.hot_swaps.to_le_bytes());
        let cand_mod = match target {
            1 => &artifacts.counter_v1,
            2 => &artifacts.counter_v2,
            3 => &artifacts.counter_v3_broken,
            _ => return Err("unknown release".into()),
        };
        let mut cand = PulleyActor::instantiate(
            &artifacts.engine,
            cand_mod,
            COUNTER_MAX_MEM_BYTES,
            COUNTER_STEP_FUEL,
        )?;
        if cand.import_state(&snap).is_err() || cand.healthcheck().is_err() {
            // Rollback cleanly (expected for v3-broken!).
            return Ok(false);
        }
        let next_seq = self.superblock_seq + 1;
        let next_swaps = self.hot_swaps + 1;
        let sb = ReleaseSuperblock {
            seq: next_seq,
            release_id: target,
            hot_swaps: next_swaps,
        };
        let mut blk = [0u8; BLOCK_SIZE];
        sb.encode(&mut blk);
        let lba = ReleaseSuperblock::target_lba_for_seq(next_seq) as usize;
        self.disk.write(lba, &blk);
        self.disk.flush();
        self.counter = cand;
        self.counter_release = target;
        self.superblock_seq = next_seq;
        self.hot_swaps = next_swaps;
        Ok(true)
    }
}

/// Swarm testing fault configuration randomly chosen per seed.
#[derive(Clone, Debug)]
pub struct FaultProfile {
    pub drop_pct: u64,
    pub dup_pct: u64,
    pub enable_partitions: bool,
    pub enable_crashes: bool,
    pub enable_torn_sectors: bool,
    pub enable_transient_blk_err: bool,
    pub enable_s3_faults: bool,
    pub heavy_write_burst: bool,
    pub enable_hot_upgrades: bool,
}

impl FaultProfile {
    fn from_rng(seed: u64, rng: &mut Rng) -> Self {
        match seed % 5 {
            // Dedicated heavy compaction + partitioned-follower InstallSnapshot profile.
            0 => Self {
                drop_pct: 4,
                dup_pct: 5,
                enable_partitions: true,
                enable_crashes: true,
                enable_torn_sectors: true,
                enable_transient_blk_err: false,
                enable_s3_faults: true,
                heavy_write_burst: true,
                enable_hot_upgrades: true,
            },
            // Disk-chaos profile (power loss mid-write + 512 B sector tears + transient I/O errors).
            1 => Self {
                drop_pct: 3,
                dup_pct: 3,
                enable_partitions: false,
                enable_crashes: true,
                enable_torn_sectors: true,
                enable_transient_blk_err: true,
                enable_s3_faults: false,
                heavy_write_burst: false,
                enable_hot_upgrades: true,
            },
            // Partition & failover storm.
            2 => Self {
                drop_pct: 12,
                dup_pct: 8,
                enable_partitions: true,
                enable_crashes: true,
                enable_torn_sectors: false,
                enable_transient_blk_err: true,
                enable_s3_faults: true,
                heavy_write_burst: false,
                enable_hot_upgrades: false,
            },
            // Swarm random subset.
            _ => Self {
                drop_pct: rng.range(15),
                dup_pct: rng.range(10),
                enable_partitions: rng.chance(7, 10),
                enable_crashes: rng.chance(8, 10),
                enable_torn_sectors: rng.chance(7, 10),
                enable_transient_blk_err: rng.chance(6, 10),
                enable_s3_faults: rng.chance(6, 10),
                heavy_write_burst: rng.chance(5, 10),
                enable_hot_upgrades: rng.chance(6, 10),
            },
        }
    }
}

/// Cumulative coverage counters asserted across the DST suite so "0 violations" never hides
/// unreached fault/recovery paths.
#[derive(Clone, Debug, Default)]
pub struct Coverage {
    pub elections: usize,
    pub committed_writes: usize,
    pub committed_reads: usize,
    pub cas_conflicts: usize,
    pub snapshots_compacted: usize,
    pub install_snapshots_sent: usize,
    pub install_snapshots_applied: usize,
    pub wal_wraps: usize,
    pub power_losses: usize,
    pub power_losses_with_unflushed: usize,
    pub torn_sectors: usize,
    pub transient_blk_errors: usize,
    pub partition_heals: usize,
    pub lease_acquires: usize,
    pub s3_requests: usize,
    pub hot_upgrades: usize,
    pub v3_rollbacks: usize,
}

impl Coverage {
    pub fn merge(&mut self, other: &Self) {
        self.elections += other.elections;
        self.committed_writes += other.committed_writes;
        self.committed_reads += other.committed_reads;
        self.cas_conflicts += other.cas_conflicts;
        self.snapshots_compacted += other.snapshots_compacted;
        self.install_snapshots_sent += other.install_snapshots_sent;
        self.install_snapshots_applied += other.install_snapshots_applied;
        self.wal_wraps += other.wal_wraps;
        self.power_losses += other.power_losses;
        self.power_losses_with_unflushed += other.power_losses_with_unflushed;
        self.torn_sectors += other.torn_sectors;
        self.transient_blk_errors += other.transient_blk_errors;
        self.partition_heals += other.partition_heals;
        self.lease_acquires += other.lease_acquires;
        self.s3_requests += other.s3_requests;
        self.hot_upgrades += other.hot_upgrades;
        self.v3_rollbacks += other.v3_rollbacks;
    }

    pub fn assert_minimums(&self, min_scale: usize) {
        let s = min_scale.max(1);
        assert!(self.elections >= s, "insufficient elections: {self:?}");
        assert!(self.committed_writes >= 10 * s, "insufficient writes: {self:?}");
        assert!(self.committed_reads >= 2 * s, "insufficient reads: {self:?}");
        assert!(
            self.snapshots_compacted >= 1,
            "insufficient WAL compaction snapshots: {self:?}"
        );
        assert!(
            self.install_snapshots_sent >= 1 && self.install_snapshots_applied >= 1,
            "InstallSnapshot never sent & applied on a follower: {self:?}"
        );
        assert!(
            self.power_losses_with_unflushed >= 1,
            "insufficient power losses with unflushed dirty writes: {self:?}"
        );
        assert!(
            self.torn_sectors >= 1,
            "insufficient 512 B torn sector writes: {self:?}"
        );
        assert!(
            self.transient_blk_errors >= 1,
            "insufficient transient block errors: {self:?}"
        );
        assert!(
            self.partition_heals >= 1,
            "insufficient partition heals: {self:?}"
        );
        assert!(
            self.lease_acquires >= 1,
            "insufficient Chubby lease acquires: {self:?}"
        );
        assert!(
            self.hot_upgrades >= 1 && self.v3_rollbacks >= 1,
            "insufficient hot-upgrades / v3 rollbacks: {self:?}"
        );
    }
}

#[derive(Clone)]
enum TrackedReq {
    Status { node: u64 },
    KvWrite { key: String, val: String, expected_ver: Option<u64> },
    KvRead { key: String },
    LeaseAcquire { name: String, holder: String, ttl_ms: u64, sent_at_sim_ms: u64 },
    LeaseRelease { name: String, holder: String, fence: u64 },
    S3Op,
    CounterGet { node: u64 },
}

#[derive(Default)]
struct KvOracle {
    committed_ver: u64,
    committed_val: Option<String>,
    /// Values proposed with ambiguous outcomes (`503`/`504`) that may have committed.
    ambiguous: Vec<(Option<u64>, String)>,
}

#[derive(Default)]
struct LeaseOracle {
    max_fence: u64,
    holder: Option<String>,
    /// Real simulation wall-clock lower bound (`sent_at_sim_ms + ttl_ms`) until which
    /// another holder MUST NOT be able to acquire this lease unless explicitly released!
    sim_expires_at_ms: u64,
}

struct SimCluster<'a> {
    seed: u64,
    artifacts: &'a Artifacts,
    rng: Rng,
    profile: FaultProfile,
    now_ms: u64,
    nodes: [SimNode; 3],
    net_queue: Vec<PendingNetMsg>,
    egress_queue: Vec<PendingEgressReply>,
    isolated_node: Option<u64>,
    faults_active: bool,
    next_req_id: u64,
    tracked_reqs: BTreeMap<u64, TrackedReq>,
    kv_oracle: BTreeMap<String, KvOracle>,
    lease_oracle: BTreeMap<String, LeaseOracle>,
    leader_by_term: BTreeMap<u64, u64>,
    counter_min: [u64; 3],
    coverage: Coverage,
    seen_snap_max: [u64; 3],
    seen_wrap: [bool; 3],
    last_reply_status: BTreeMap<u64, (u16, String)>,
}

impl<'a> SimCluster<'a> {
    fn new(seed: u64, artifacts: &'a Artifacts) -> Result<Self, String> {
        let mut rng = Rng::new(seed);
        let profile = FaultProfile::from_rng(seed, &mut rng);
        let skews = [rng.range(400), rng.range(400), rng.range(400)];
        let n1 = SimNode::boot(artifacts, SimDisk::new(), skews[0])?;
        let n2 = SimNode::boot(artifacts, SimDisk::new(), skews[1])?;
        let n3 = SimNode::boot(artifacts, SimDisk::new(), skews[2])?;
        let mut c = Self {
            seed,
            artifacts,
            rng,
            profile,
            now_ms: 0,
            nodes: [n1, n2, n3],
            net_queue: Vec::new(),
            egress_queue: Vec::new(),
            isolated_node: None,
            faults_active: true,
            next_req_id: 1,
            tracked_reqs: BTreeMap::new(),
            kv_oracle: BTreeMap::new(),
            lease_oracle: BTreeMap::new(),
            leader_by_term: BTreeMap::new(),
            counter_min: [0; 3],
            coverage: Coverage::default(),
            seen_snap_max: [0; 3],
            seen_wrap: [false; 3],
            last_reply_status: BTreeMap::new(),
        };
        for idx in 0..3 {
            c.send_cluster_cfg(idx)?;
        }
        Ok(c)
    }

    fn send_cluster_cfg(&mut self, idx: usize) -> Result<(), String> {
        let mut buf = [0u8; 32];
        let n = encode_cluster_cfg(&mut buf, (idx + 1) as u64, 3).unwrap();
        self.step_actor(idx, ActorSlot::CoreRaft, &buf[..n])
    }

    fn step_actor(&mut self, idx: usize, slot: ActorSlot, input: &[u8]) -> Result<(), String> {
        let out = match slot {
            ActorSlot::CoreRaft => self.nodes[idx].core_raft.step(input),
            ActorSlot::Counter => self.nodes[idx].counter.step(input),
        }
        .map_err(|e| format!("seed={} node={} actor={:?} trapped: {e}", self.seed, idx + 1, slot))?;

        let iter = CmdBatchIter::new(&out).ok_or_else(|| {
            format!(
                "seed={} node={} actor={:?} emitted invalid CmdBatch",
                self.seed,
                idx + 1,
                slot
            )
        })?;

        let lba_limit = match slot {
            ActorSlot::CoreRaft => CORE_RAFT_LBA_LEN,
            ActorSlot::Counter => COUNTER_LBA_LEN,
        };
        let lba_base = match slot {
            ActorSlot::CoreRaft => CORE_RAFT_LBA_BASE,
            ActorSlot::Counter => 0,
        };

        for cmd in iter {
            match cmd {
                ActorCmd::BlockRead { io_id, lba } => {
                    if lba >= lba_limit {
                        return Err(format!("seed={} BadLba read lba={lba}", self.seed));
                    }
                    let delay = 1 + self.rng.range(4);
                    self.nodes[idx].disk_ops.push_back(PendingDiskOp {
                        deliver_at_ms: self.now_ms + delay,
                        actor: slot,
                        io_id,
                        kind: DiskOpKind::Read { lba: lba_base + lba },
                    });
                }
                ActorCmd::BlockWrite { io_id, lba, data } => {
                    if lba >= lba_limit {
                        return Err(format!("seed={} BadLba write lba={lba}", self.seed));
                    }
                    let delay = 1 + self.rng.range(4);
                    self.nodes[idx].disk_ops.push_back(PendingDiskOp {
                        deliver_at_ms: self.now_ms + delay,
                        actor: slot,
                        io_id,
                        kind: DiskOpKind::Write {
                            lba: lba_base + lba,
                            data: Box::new(*data),
                        },
                    });
                }
                ActorCmd::BlockFlush { io_id } => {
                    let delay = 2 + self.rng.range(6);
                    self.nodes[idx].disk_ops.push_back(PendingDiskOp {
                        deliver_at_ms: self.now_ms + delay,
                        actor: slot,
                        io_id,
                        kind: DiskOpKind::Flush,
                    });
                }
                ActorCmd::SendPeer { to, payload } => {
                    // M4: Decode EVERY AppendReq (tag 3) and SnapshotReq (tag 5) on the wire to
                    // verify strict Raft Election Safety (<=1 Leader per term) instantaneously!
                    if matches!(payload.first(), Some(3 | 5)) && payload.len() >= 17 {
                        let term = u64::from_le_bytes(payload[1..9].try_into().unwrap());
                        let ldr = u64::from_le_bytes(payload[9..17].try_into().unwrap());
                        if let Some(&prev) = self.leader_by_term.get(&term) {
                            if prev != ldr {
                                return Err(format!(
                                    "seed={} WIRE ELECTION SAFETY VIOLATION: term={} leaders {} and {}",
                                    self.seed, term, prev, ldr
                                ));
                            }
                        } else {
                            self.leader_by_term.insert(term, ldr);
                            self.coverage.elections += 1;
                        }
                    }
                    // Tag 5 is `MSG_SNAPSHOT_REQ` in `core-raft/src/rpc.rs`.
                    if payload.first() == Some(&5) {
                        self.coverage.install_snapshots_sent += 1;
                    }
                    let from = (idx + 1) as u64;
                    if (1..=3).contains(&to) && to != from {
                        if self.faults_active && self.rng.chance(self.profile.drop_pct, 100) {
                            continue;
                        }
                        let latency = 5 + self.rng.range(60);
                        self.net_queue.push(PendingNetMsg {
                            deliver_at_ms: self.now_ms + latency,
                            from,
                            to,
                            payload: payload.to_vec(),
                        });
                        if self.faults_active && self.rng.chance(self.profile.dup_pct, 100) {
                            let dup_lat = latency + 5 + self.rng.range(40);
                            self.net_queue.push(PendingNetMsg {
                                deliver_at_ms: self.now_ms + dup_lat,
                                from,
                                to,
                                payload: payload.to_vec(),
                            });
                        }
                    }
                }
                ActorCmd::EgressHttp { io_id, .. } => {
                    self.coverage.s3_requests += 1;
                    let delay = 10 + self.rng.range(80);
                    let (status, body) = if self.faults_active
                        && self.profile.enable_s3_faults
                        && self.rng.chance(35, 100)
                    {
                        if self.rng.chance(1, 2) {
                            (0u16, b"".to_vec()) // transport/TLS error -> 502
                        } else {
                            (503u16, b"s3 throttled".to_vec())
                        }
                    } else {
                        (200u16, b"stored".to_vec())
                    };
                    self.egress_queue.push(PendingEgressReply {
                        deliver_at_ms: self.now_ms + delay,
                        node_id: (idx + 1) as u64,
                        io_id,
                        status,
                        body,
                    });
                }
                ActorCmd::ReplyHttp {
                    req_id,
                    status,
                    body,
                } => {
                    if self.nodes[idx].inflight_http.remove(&req_id).is_some() {
                        let text = String::from_utf8_lossy(body).into_owned();
                        self.on_http_reply(idx, req_id, status, &text)?;
                    }
                }
                ActorCmd::UserCap { .. }
                | ActorCmd::ReplyHttpV2 { .. }
                | ActorCmd::ReplyDo { .. } => {
                    return Err("core-raft emitted unexpected UserCap cmd".into());
                }
            }
        }
        Ok(())
    }

    fn on_http_reply(&mut self, idx: usize, req_id: u64, status: u16, body: &str) -> Result<(), String> {
        self.last_reply_status
            .insert(req_id, (status, body.to_string()));
        let Some(tracked) = self.tracked_reqs.remove(&req_id) else {
            return Ok(());
        };
        match tracked {
            TrackedReq::Status { node } => {
                if status == 200
                    && let Some(st) = parse_status(body)
                {
                    let n = &mut self.nodes[(node - 1) as usize];
                    if st.term < n.max_term_seen {
                        return Err(format!(
                            "seed={} node={} term regressed {} -> {}",
                            self.seed, node, n.max_term_seen, st.term
                        ));
                    }
                    n.max_term_seen = st.term;
                    if st.snap > self.seen_snap_max[(node - 1) as usize] {
                        self.coverage.snapshots_compacted += 1;
                        if st.role == "Follower" {
                            self.coverage.install_snapshots_applied += 1;
                        }
                        self.seen_snap_max[(node - 1) as usize] = st.snap;
                    }
                    if st.applied > 60 && !self.seen_wrap[(node - 1) as usize] {
                        self.seen_wrap[(node - 1) as usize] = true;
                        self.coverage.wal_wraps += 1;
                    }
                    if st.role == "Leader" {
                        if let Some(&prev) = self.leader_by_term.get(&st.term) {
                            if prev != node {
                                return Err(format!(
                                    "seed={} ELECTION SAFETY VIOLATION: term={} had leaders {} and {}",
                                    self.seed, st.term, prev, node
                                ));
                            }
                        } else {
                            self.leader_by_term.insert(st.term, node);
                            self.coverage.elections += 1;
                        }
                    }
                    n.last_status = Some(st);
                }
            }
            TrackedReq::KvWrite {
                key,
                val,
                expected_ver,
            } => {
                let entry = self.kv_oracle.entry(key.clone()).or_default();
                if status == 200 {
                    let ver = parse_kv_ver(body).ok_or_else(|| {
                        format!("seed={} bad KvWrite 200 body: {body:?}", self.seed)
                    })?;
                    if let Some(ev) = expected_ver
                        && ver != ev + 1
                    {
                        return Err(format!(
                            "seed={} CAS VIOLATION on {key}: expected_ver={ev} committed ver={ver}",
                            self.seed
                        ));
                    }
                    if ver <= entry.committed_ver {
                        return Err(format!(
                            "seed={} KV version regression on {key}: {ver} <= {}",
                            self.seed, entry.committed_ver
                        ));
                    }
                    entry.committed_ver = ver;
                    entry.committed_val = Some(val);
                    entry.ambiguous.clear();
                    self.coverage.committed_writes += 1;
                } else if status == 409 {
                    self.coverage.cas_conflicts += 1;
                } else if status == 503 || status == 504 || status == 500 {
                    // Ambiguous outcome: proposal may or may not have committed in Raft.
                    entry.ambiguous.push((expected_ver, val));
                }
            }
            TrackedReq::KvRead { key } => {
                if status == 200 {
                    let (val, ver) = parse_kv_get(body).ok_or_else(|| {
                        format!("seed={} bad KvRead 200 body: {body:?}", self.seed)
                    })?;
                    let entry = self.kv_oracle.entry(key.clone()).or_default();
                    if ver < entry.committed_ver {
                        return Err(format!(
                            "seed={} LINEARIZABILITY VIOLATION on {key}: read stale ver={ver} < committed={}",
                            self.seed, entry.committed_ver
                        ));
                    }
                    if ver == entry.committed_ver {
                        if let Some(ref exp) = entry.committed_val
                            && exp != &val
                        {
                            return Err(format!(
                                "seed={} LINEARIZABILITY VIOLATION on {key} ver={ver}: read {val:?} != committed {exp:?}",
                                self.seed
                            ));
                        }
                    } else {
                        // A previously ambiguous write must have committed!
                        let matched = entry.ambiguous.iter().any(|(_, v)| v == &val);
                        if !matched {
                            return Err(format!(
                                "seed={} PHANTOM VALUE on {key}: read ver={ver} val={val:?} not in committed/ambiguous",
                                self.seed
                            ));
                        }
                        entry.committed_ver = ver;
                        entry.committed_val = Some(val);
                        entry.ambiguous.clear();
                    }
                    self.coverage.committed_reads += 1;
                } else if status == 404
                    && let Some(entry) = self.kv_oracle.get(&key)
                    && entry.committed_ver > 0
                {
                    return Err(format!(
                        "seed={} LOST ACKNOWLEDGED WRITE on {key}: got 404 after committed ver={}",
                        self.seed, entry.committed_ver
                    ));
                }
            }
            TrackedReq::LeaseAcquire {
                name,
                holder,
                ttl_ms,
                sent_at_sim_ms,
            } => {
                if status == 200 {
                    let (fence, _exp) = parse_lease(body).ok_or_else(|| {
                        format!("seed={} bad LeaseAcquire body: {body:?}", self.seed)
                    })?;
                    let oracle = self.lease_oracle.entry(name.clone()).or_default();
                    if fence <= oracle.max_fence {
                        return Err(format!(
                            "seed={} FENCE MONOTONICITY VIOLATION on {name}: fence={fence} <= max={}",
                            self.seed, oracle.max_fence
                        ));
                    }
                    // M6: Check mutual exclusion strictly in REAL SIMULATION WALL-CLOCK TIME
                    // (immune to per-node clock skew!), verifying Chubby failover grace periods!
                    if let Some(ref prev_holder) = oracle.holder
                        && prev_holder != &holder
                        && self.now_ms < oracle.sim_expires_at_ms
                    {
                        return Err(format!(
                            "seed={} REAL-TIME LEASE MUTUAL EXCLUSION VIOLATION on {name}: {holder} acquired at sim_ms={} while {prev_holder} valid until sim_ms={}",
                            self.seed, self.now_ms, oracle.sim_expires_at_ms
                        ));
                    }
                    oracle.max_fence = fence;
                    oracle.holder = Some(holder);
                    oracle.sim_expires_at_ms = sent_at_sim_ms.saturating_add(ttl_ms);
                    self.coverage.lease_acquires += 1;
                }
            }
            TrackedReq::LeaseRelease { name, holder, fence } => {
                if status == 200
                    && let Some(oracle) = self.lease_oracle.get_mut(&name)
                    && oracle.holder.as_deref() == Some(holder.as_str())
                    && oracle.max_fence == fence
                {
                    oracle.holder = None;
                    oracle.sim_expires_at_ms = 0;
                }
            }
            TrackedReq::S3Op => {}
            TrackedReq::CounterGet { node } => {
                if status == 200
                    && let Some(val) = parse_counter_val(body)
                {
                    let slot = (node - 1) as usize;
                    if val < self.counter_min[slot] {
                        return Err(format!(
                            "seed={} node={} COUNTER REGRESSION: {val} < {}",
                            self.seed, node, self.counter_min[slot]
                        ));
                    }
                    self.counter_min[slot] = val;
                }
            }
        }
        let _ = idx;
        Ok(())
    }

    fn send_http(
        &mut self,
        idx: usize,
        slot: ActorSlot,
        method: &str,
        path: &str,
        body: &[u8],
        tracked: TrackedReq,
    ) -> Result<u64, String> {
        let req_id = self.next_req_id;
        self.next_req_id += 1;
        self.tracked_reqs.insert(req_id, tracked);
        self.nodes[idx]
            .inflight_http
            .insert(req_id, self.now_ms + REQ_TIMEOUT_MS);
        let mut in_buf = [0u8; MAX_ACTOR_IO_LEN];
        let n = encode_http_input(&mut in_buf, req_id, method.as_bytes(), path.as_bytes(), body)
            .ok_or_else(|| "encode_http_input overflow".to_string())?;
        self.step_actor(idx, slot, &in_buf[..n])?;
        Ok(req_id)
    }

    fn advance_ms(&mut self, delta_ms: u64) -> Result<(), String> {
        self.now_ms += delta_ms;

        // 1. Reboot nodes whose crash downtime ended.
        for idx in 0..3 {
            if let Some(until) = self.nodes[idx].crashed_until_ms
                && self.now_ms >= until
            {
                self.nodes[idx].crashed_until_ms = None;
                self.nodes[idx].reboot(self.artifacts)?;
                self.send_cluster_cfg(idx)?;
            }
        }

        // 2. Advance per-node monotonic clocks + reap expired host-level HTTP requests.
        for idx in 0..3 {
            if self.nodes[idx].crashed_until_ms.is_some() {
                continue;
            }
            self.nodes[idx].uptime_ms += delta_ms;
            let logical_tick = self.nodes[idx]
                .uptime_ms
                .saturating_add(self.nodes[idx].clock_skew_ms);
            let mut buf = [0u8; 32];
            let n = encode_tick_input(&mut buf, logical_tick).unwrap();
            self.step_actor(idx, ActorSlot::CoreRaft, &buf[..n])?;

            // Host-level `REQ_TIMEOUT_MS` reaper matching `alakir-wasm-sys` (never resets CoreRaft!).
            let expired: Vec<u64> = self.nodes[idx]
                .inflight_http
                .iter()
                .filter(|&(_, &dl)| self.now_ms >= dl)
                .map(|(&rid, _)| rid)
                .collect();
            for rid in expired {
                self.nodes[idx].inflight_http.remove(&rid);
                self.on_http_reply(idx, rid, 504, "host timeout\n")?;
            }
        }

        // 3. Complete due disk ops (with optional transient I/O errors).
        for idx in 0..3 {
            if self.nodes[idx].crashed_until_ms.is_some() {
                continue;
            }
            loop {
                let ready = self.nodes[idx]
                    .disk_ops
                    .front()
                    .is_some_and(|op| op.deliver_at_ms <= self.now_ms);
                if !ready {
                    break;
                }
                let op = self.nodes[idx].disk_ops.pop_front().unwrap();
                let inject_err = self.faults_active
                    && self.profile.enable_transient_blk_err
                    && op.actor == ActorSlot::CoreRaft
                    && self.rng.chance(1, 200);
                if inject_err {
                    self.coverage.transient_blk_errors += 1;
                }
                let mut in_buf = [0u8; MAX_ACTOR_IO_LEN];
                let n = match op.kind {
                    DiskOpKind::Read { lba } => {
                        let data = if inject_err {
                            [0u8; BLOCK_SIZE]
                        } else {
                            self.nodes[idx].disk.read(lba as usize)
                        };
                        encode_blk_read_done(&mut in_buf, op.io_id, !inject_err, &data)
                            .unwrap()
                    }
                    DiskOpKind::Write { lba, data } => {
                        if !inject_err {
                            self.nodes[idx].disk.write(lba as usize, &data);
                        }
                        encode_blk_status_done(
                            &mut in_buf,
                            TAG_IN_BLK_WRITE_DONE,
                            op.io_id,
                            !inject_err,
                        )
                        .unwrap()
                    }
                    DiskOpKind::Flush => {
                        if !inject_err {
                            self.nodes[idx].disk.flush();
                        } else {
                            // M8: Simulate fsyncgate — failed flush may drop dirty cache lines!
                            let _ = self.nodes[idx].disk.power_loss(&mut self.rng, false);
                        }
                        encode_blk_status_done(
                            &mut in_buf,
                            TAG_IN_BLK_FLUSH_DONE,
                            op.io_id,
                            !inject_err,
                        )
                        .unwrap()
                    }
                };
                self.step_actor(idx, op.actor, &in_buf[..n])?;
            }
        }

        // 4. Deliver due peer mTLS Raft frames (respecting partitions & crashes).
        let mut remaining_net = Vec::with_capacity(self.net_queue.len());
        let mut due_net = Vec::new();
        for msg in self.net_queue.drain(..) {
            if msg.deliver_at_ms <= self.now_ms {
                due_net.push(msg);
            } else {
                remaining_net.push(msg);
            }
        }
        self.net_queue = remaining_net;
        for msg in due_net {
            if let Some(iso) = self.isolated_node
                && (msg.from == iso || msg.to == iso)
            {
                continue;
            }
            let to_idx = (msg.to - 1) as usize;
            if self.nodes[to_idx].crashed_until_ms.is_some() {
                continue;
            }
            let mut in_buf = [0u8; MAX_ACTOR_IO_LEN];
            if let Some(n) = encode_peer_msg(&mut in_buf, msg.from, &msg.payload) {
                self.step_actor(to_idx, ActorSlot::CoreRaft, &in_buf[..n])?;
            }
        }

        // 5. Deliver due S3 egress replies.
        let mut remaining_eg = Vec::with_capacity(self.egress_queue.len());
        let mut due_eg = Vec::new();
        for rep in self.egress_queue.drain(..) {
            if rep.deliver_at_ms <= self.now_ms {
                due_eg.push(rep);
            } else {
                remaining_eg.push(rep);
            }
        }
        self.egress_queue = remaining_eg;
        for rep in due_eg {
            let idx = (rep.node_id - 1) as usize;
            if self.nodes[idx].crashed_until_ms.is_some() {
                continue;
            }
            let mut in_buf = [0u8; MAX_ACTOR_IO_LEN];
            if let Some(n) =
                encode_egress_done(&mut in_buf, rep.io_id, rep.status, &rep.body)
            {
                self.step_actor(idx, ActorSlot::CoreRaft, &in_buf[..n])?;
            }
        }

        Ok(())
    }

    fn known_leader(&self) -> Option<usize> {
        let mut best: Option<(u64, usize)> = None;
        for idx in 0..3 {
            if self.nodes[idx].crashed_until_ms.is_some() {
                continue;
            }
            if let Some(ref st) = self.nodes[idx].last_status
                && st.role == "Leader"
                && best.is_none_or(|(t, _)| st.term >= t)
            {
                best = Some((st.term, idx));
            }
        }
        best.map(|(_, i)| i)
    }

    fn poll_all_statuses(&mut self) -> Result<(), String> {
        for idx in 0..3 {
            if self.nodes[idx].crashed_until_ms.is_some() {
                continue;
            }
            let _ = self.send_http(
                idx,
                ActorSlot::CoreRaft,
                "GET",
                "/raft/status",
                b"",
                TrackedReq::Status {
                    node: (idx + 1) as u64,
                },
            )?;
        }
        Ok(())
    }

    fn crash_node(&mut self, idx: usize, downtime_ms: u64) {
        let (had_unflushed, torn) = self.nodes[idx]
            .disk
            .power_loss(&mut self.rng, self.profile.enable_torn_sectors);
        self.coverage.power_losses += 1;
        if had_unflushed {
            self.coverage.power_losses_with_unflushed += 1;
        }
        self.coverage.torn_sectors += torn;
        self.nodes[idx].disk_ops.clear();
        // Treat in-flight HTTP requests on crashed node as ambiguous `504`!
        let inflight: Vec<u64> = self.nodes[idx].inflight_http.keys().copied().collect();
        self.nodes[idx].inflight_http.clear();
        for rid in inflight {
            let _ = self.on_http_reply(idx, rid, 504, "node crashed\n");
        }
        self.nodes[idx].crashed_until_ms = Some(self.now_ms + downtime_ms);
    }

    fn run_workload(&mut self, steps: usize) -> Result<(), String> {
        let keys = ["alpha", "beta", "gamma", "delta"];
        let mut write_seq = 0u64;

        // Initial warm-up until a Leader is elected (5 ms fine-grained ticks).
        for i in 0..400 {
            self.advance_ms(5)?;
            if i % 10 == 0 {
                self.poll_all_statuses()?;
            }
            if self.known_leader().is_some() {
                break;
            }
        }

        // In heavy_write_burst profile, isolate one follower while writing 40 entries so the
        // Leader compacts into A/B Snapshot and must catch up the follower via InstallSnapshot!
        if self.profile.heavy_write_burst
            && let Some(ldr) = self.known_leader()
        {
            let victim = (ldr + 1) % 3;
            self.isolated_node = Some((victim + 1) as u64);
            for _ in 0..40 {
                write_seq += 1;
                let key = keys[(write_seq as usize) % keys.len()];
                let val = format!("w{write_seq}");
                let path = format!("/raft/kv/{key}/{val}");
                self.send_http(
                    ldr,
                    ActorSlot::CoreRaft,
                    "POST",
                    &path,
                    b"",
                    TrackedReq::KvWrite {
                        key: key.to_string(),
                        val,
                        expected_ver: None,
                    },
                )?;
                for _ in 0..14 {
                    self.advance_ms(5)?;
                }
            }
            self.poll_all_statuses()?;
            for _ in 0..4 {
                self.advance_ms(5)?;
            }
            // Heal the follower and let InstallSnapshot + catch-up run!
            self.isolated_node = None;
            self.coverage.partition_heals += 1;
            for _ in 0..160 {
                self.advance_ms(5)?;
            }
            self.poll_all_statuses()?;
        }

        for step in 0..steps {
            self.advance_ms(5)?;

            if step % 15 == 0 {
                self.poll_all_statuses()?;
            }

            // Inject network partitions / heals.
            if self.profile.enable_partitions && step % 180 == 60 {
                if self.isolated_node.is_some() {
                    self.isolated_node = None;
                    self.coverage.partition_heals += 1;
                } else {
                    let target = self
                        .known_leader()
                        .unwrap_or_else(|| self.rng.range(3) as usize);
                    self.isolated_node = Some((target + 1) as u64);
                }
            }

            // Inject power-loss crashes — specifically targeting nodes with unflushed dirty blocks
            // when available so write-back cache loss & 512 B sector tears are heavily exercised!
            if self.profile.enable_crashes && step > 20 {
                let live_count = self
                    .nodes
                    .iter()
                    .filter(|n| n.crashed_until_ms.is_none())
                    .count();
                let dirty_victim = (0..3).find(|&i| {
                    self.nodes[i].crashed_until_ms.is_none() && !self.nodes[i].disk.dirty.is_empty()
                });
                let trigger_dirty = dirty_victim.is_some() && self.rng.chance(1, 25);
                let trigger_periodic = step % 160 == 90;
                if live_count >= 2 && (trigger_dirty || trigger_periodic) {
                    let victim = dirty_victim.unwrap_or_else(|| {
                        let mut v = self.rng.range(3) as usize;
                        if self.nodes[v].crashed_until_ms.is_some() {
                            v = (v + 1) % 3;
                        }
                        v
                    });
                    if self.nodes[victim].crashed_until_ms.is_none() {
                        let downtime = 120 + self.rng.range(250);
                        self.crash_node(victim, downtime);
                    }
                }
            }

            // Client workload against the current known Leader (or a random live node).
            let target = self
                .known_leader()
                .unwrap_or_else(|| self.rng.range(3) as usize);
            if self.nodes[target].crashed_until_ms.is_none() && step % 8 == 0 {
                match self.rng.range(10) {
                    0..=3 => {
                        write_seq += 1;
                        let key = keys[(self.rng.range(keys.len() as u64)) as usize];
                        let val = format!("v{write_seq}");
                        let expected_ver = if self.rng.chance(1, 2) {
                            Some(
                                self.kv_oracle
                                    .get(key)
                                    .map_or(0, |o| o.committed_ver),
                            )
                        } else {
                            None
                        };
                        let path = match expected_ver {
                            Some(ev) => format!("/raft/kv/{key}/{val}?cas={ev}"),
                            None => format!("/raft/kv/{key}/{val}"),
                        };
                        self.send_http(
                            target,
                            ActorSlot::CoreRaft,
                            "POST",
                            &path,
                            b"",
                            TrackedReq::KvWrite {
                                key: key.to_string(),
                                val,
                                expected_ver,
                            },
                        )?;
                    }
                    4..=5 => {
                        let key = keys[(self.rng.range(keys.len() as u64)) as usize];
                        let path = format!("/raft/kv/{key}");
                        self.send_http(
                            target,
                            ActorSlot::CoreRaft,
                            "GET",
                            &path,
                            b"",
                            TrackedReq::KvRead {
                                key: key.to_string(),
                            },
                        )?;
                    }
                    6..=7 => {
                        let name = if self.rng.chance(1, 2) { "pg-a" } else { "pg-b" };
                        let holder = format!("w{}", 1 + self.rng.range(3));
                        let ttl_ms = 120 + self.rng.range(250);
                        let path = format!("/raft/lease/acquire/{name}/{holder}/{ttl_ms}");
                        let sent_at_sim_ms = self.now_ms;
                        self.send_http(
                            target,
                            ActorSlot::CoreRaft,
                            "POST",
                            &path,
                            b"",
                            TrackedReq::LeaseAcquire {
                                name: name.to_string(),
                                holder,
                                ttl_ms,
                                sent_at_sim_ms,
                            },
                        )?;
                    }
                    8 => {
                        let name = "pg-a";
                        if let Some(o) = self.lease_oracle.get(name)
                            && let Some(ref holder) = o.holder
                        {
                            let path = format!(
                                "/raft/lease/release/{name}/{holder}/{}",
                                o.max_fence
                            );
                            let h = holder.clone();
                            let f = o.max_fence;
                            self.send_http(
                                target,
                                ActorSlot::CoreRaft,
                                "POST",
                                &path,
                                b"",
                                TrackedReq::LeaseRelease {
                                    name: name.to_string(),
                                    holder: h,
                                    fence: f,
                                },
                            )?;
                        }
                    }
                    _ => {
                        let path = format!("/raft/s3/snap{}", step % 4);
                        self.send_http(
                            target,
                            ActorSlot::CoreRaft,
                            "POST",
                            &path,
                            b"wal-snap",
                            TrackedReq::S3Op,
                        )?;
                    }
                }
            }

            // Counter actor + live hot-upgrade v1 -> v2 -> v3-rollback -> reboot verification.
            if self.profile.enable_hot_upgrades && step % 160 == 80 {
                let nidx = (step / 160) % 3;
                if self.nodes[nidx].crashed_until_ms.is_none() {
                    self.send_http(
                        nidx,
                        ActorSlot::Counter,
                        "GET",
                        "/",
                        b"",
                        TrackedReq::CounterGet {
                            node: (nidx + 1) as u64,
                        },
                    )?;
                    for _ in 0..6 {
                        self.advance_ms(5)?;
                    }
                    let next_rel = if self.nodes[nidx].counter_release == 1 { 2 } else { 1 };
                    let upgraded = self.nodes[nidx].hot_upgrade(self.artifacts, next_rel)?;
                    if !upgraded {
                        return Err(format!(
                            "seed={} node={} v{next_rel} hot-upgrade unexpectedly failed",
                            self.seed,
                            nidx + 1
                        ));
                    }
                    self.coverage.hot_upgrades += 1;
                    let v3_ok = self.nodes[nidx].hot_upgrade(self.artifacts, 3)?;
                    if v3_ok {
                        return Err(format!(
                            "seed={} node={} broken v3 upgrade was NOT rejected!",
                            self.seed,
                            nidx + 1
                        ));
                    }
                    self.coverage.v3_rollbacks += 1;
                    self.send_http(
                        nidx,
                        ActorSlot::Counter,
                        "GET",
                        "/",
                        b"",
                        TrackedReq::CounterGet {
                            node: (nidx + 1) as u64,
                        },
                    )?;
                }
            }
        }

        // === POST-HEAL LIVENESS & CATCH-UP ORACLE ===
        self.faults_active = false;
        if self.isolated_node.is_some() {
            self.isolated_node = None;
            self.coverage.partition_heals += 1;
        }
        // Bring all crashed nodes back online and clear stale pre-heal status snapshots.
        for idx in 0..3 {
            self.nodes[idx].last_status = None;
            if self.nodes[idx].crashed_until_ms.is_some() {
                self.nodes[idx].crashed_until_ms = None;
                self.nodes[idx].reboot(self.artifacts)?;
                self.send_cluster_cfg(idx)?;
            }
        }

        // Advance clean ticks until a fresh post-heal quorum has a single active Leader.
        let mut leader_idx = None;
        for i in 0..240 {
            self.advance_ms(25)?;
            if i % 4 == 0 {
                self.poll_all_statuses()?;
            }
            let fresh_leaders: Vec<usize> = (0..3)
                .filter(|&idx| {
                    self.nodes[idx]
                        .last_status
                        .as_ref()
                        .is_some_and(|s| s.role == "Leader")
                })
                .collect();
            let all_replied = self.nodes.iter().all(|n| n.last_status.is_some());
            if all_replied && fresh_leaders.len() == 1 {
                leader_idx = Some(fresh_leaders[0]);
                break;
            }
        }
        let ldr = leader_idx.ok_or_else(|| {
            format!("seed={} LIVENESS VIOLATION: no leader elected after heal", self.seed)
        })?;

        // M2: Canary write MUST eventually succeed with 200 OK and the expected value!
        // Allow up to 3 retries on transient 503/504 while a freshly healed Leader finishes
        // 1-entry-per-RTT catch-up replication; 507/4xx/exhausted retries fail immediately!
        let canary_val = format!("heal-ok-{}", self.seed);
        let mut canary_ok = false;
        let mut cur_ldr = ldr;
        for _attempt in 0..8 {
            let canary_req = self.send_http(
                cur_ldr,
                ActorSlot::CoreRaft,
                "POST",
                &format!("/raft/kv/canary/{canary_val}"),
                b"",
                TrackedReq::KvWrite {
                    key: "canary".into(),
                    val: canary_val.clone(),
                    expected_ver: None,
                },
            )?;
            let mut retryable = false;
            for _ in 0..160 {
                self.advance_ms(25)?;
                if let Some((st, body)) = self.last_reply_status.get(&canary_req).cloned() {
                    if st == 200 && body.contains(&format!("val={canary_val} ")) {
                        canary_ok = true;
                        break;
                    }
                    if st == 503 || st == 504 {
                        retryable = true;
                        break;
                    }
                    self.poll_all_statuses()?;
                    for _ in 0..4 {
                        self.advance_ms(25)?;
                    }
                    let dump: Vec<Option<NodeStatus>> =
                        self.nodes.iter().map(|n| n.last_status.clone()).collect();
                    let net_len = self.net_queue.len();
                    let dops: Vec<usize> = self.nodes.iter().map(|n| n.disk_ops.len()).collect();
                    return Err(format!(
                        "seed={} LIVENESS VIOLATION: canary write on node-{} returned {st} {body:?} (net={net_len}, dops={dops:?}, nodes={dump:?})",
                        self.seed,
                        cur_ldr + 1
                    ));
                }
            }
            if canary_ok {
                break;
            }
            if !retryable {
                return Err(format!(
                    "seed={} LIVENESS VIOLATION: canary write did not complete after heal",
                    self.seed
                ));
            }
            // Let in-flight backlog/elections drain cleanly before retrying canary write.
            for _ in 0..15 {
                self.advance_ms(25)?;
            }
            for idx in 0..3 {
                self.nodes[idx].last_status = None;
            }
            for i in 0..120 {
                self.advance_ms(25)?;
                if i % 4 == 0 {
                    self.poll_all_statuses()?;
                }
                if let Some(nl) = self.known_leader() {
                    cur_ldr = nl;
                    break;
                }
            }
        }
        if !canary_ok {
            return Err(format!(
                "seed={} LIVENESS VIOLATION: canary write failed all post-heal retries",
                self.seed
            ));
        }

        // M3: Verify ALL 3 nodes converge to the EXACT same `term`, `commit`, `applied`, `kv`,
        // `leases`, AND full CRC32C state digest (`hash=`)!
        let mut converged = false;
        for _ in 0..240 {
            self.advance_ms(25)?;
            self.poll_all_statuses()?;
            let statuses: Vec<&NodeStatus> = self
                .nodes
                .iter()
                .filter_map(|n| n.last_status.as_ref())
                .collect();
            if statuses.len() == 3 {
                let leaders: BTreeSet<u64> = statuses
                    .iter()
                    .filter(|s| s.role == "Leader")
                    .map(|s| s.leader)
                    .collect();
                let max_commit = statuses.iter().map(|s| s.commit).max().unwrap_or(0);
                if leaders.len() == 1
                    && max_commit > 0
                    && !statuses[0].hash.is_empty()
                    && statuses.iter().all(|s| {
                        s.term == statuses[0].term
                            && s.applied == max_commit
                            && s.kv == statuses[0].kv
                            && s.leases == statuses[0].leases
                            && s.hash == statuses[0].hash
                    })
                {
                    converged = true;
                    break;
                }
            }
        }
        if !converged {
            let dump: Vec<Option<NodeStatus>> =
                self.nodes.iter().map(|n| n.last_status.clone()).collect();
            return Err(format!(
                "seed={} CATCH-UP LIVENESS VIOLATION: nodes did not converge after heal: {dump:?}",
                self.seed
            ));
        }

        // M2: Final linearizable read of every committed key on the Leader MUST return 200 OK!
        let ldr = self.known_leader().unwrap();
        let keys_to_verify: Vec<String> = self
            .kv_oracle
            .iter()
            .filter(|(_, o)| o.committed_ver > 0)
            .map(|(k, _)| k.clone())
            .collect();
        for k in keys_to_verify {
            let rid = self.send_http(
                ldr,
                ActorSlot::CoreRaft,
                "GET",
                &format!("/raft/kv/{k}"),
                b"",
                TrackedReq::KvRead { key: k.clone() },
            )?;
            let mut got_ok = false;
            for _ in 0..80 {
                self.advance_ms(25)?;
                if let Some((st, body)) = self.last_reply_status.get(&rid) {
                    if *st != 200 {
                        return Err(format!(
                            "seed={} FINAL READ VIOLATION on {k}: got {st} {body:?}",
                            self.seed
                        ));
                    }
                    got_ok = true;
                    break;
                }
            }
            if !got_ok {
                return Err(format!(
                    "seed={} FINAL READ TIMEOUT on committed key {k}",
                    self.seed
                ));
            }
        }

        Ok(())
    }
}

pub fn run_seed(seed: u64, steps: usize, artifacts: &Artifacts) -> Result<Coverage, String> {
    let mut sim = SimCluster::new(seed, artifacts)?;
    sim.run_workload(steps)?;
    Ok(sim.coverage)
}

fn parse_status(body: &str) -> Option<NodeStatus> {
    let mut st = NodeStatus::default();
    for tok in body.split_whitespace() {
        let (k, v) = tok.split_once('=')?;
        match k {
            "role" => st.role = v.to_string(),
            "term" => st.term = v.parse().ok()?,
            "leader" => st.leader = v.parse().ok()?,
            "commit" => st.commit = v.parse().ok()?,
            "applied" => st.applied = v.parse().ok()?,
            "snap" => st.snap = v.parse().ok()?,
            "kv" => st.kv = v.parse().ok()?,
            "leases" => st.leases = v.parse().ok()?,
            "hash" => st.hash = v.to_string(),
            _ => {}
        }
    }
    (!st.role.is_empty()).then_some(st)
}

fn parse_kv_ver(body: &str) -> Option<u64> {
    body.split_whitespace()
        .find_map(|t| t.strip_prefix("ver=")?.parse().ok())
}

fn parse_kv_get(body: &str) -> Option<(String, u64)> {
    let mut val = None;
    let mut ver = None;
    for tok in body.split_whitespace() {
        if let Some(v) = tok.strip_prefix("val=") {
            val = Some(v.to_string());
        } else if let Some(v) = tok.strip_prefix("ver=") {
            ver = v.parse().ok();
        }
    }
    Some((val?, ver?))
}

fn parse_lease(body: &str) -> Option<(u64, u64)> {
    let mut fence = None;
    let mut exp = None;
    for tok in body.split_whitespace() {
        if let Some(v) = tok.strip_prefix("fence=") {
            fence = v.parse().ok();
        } else if let Some(v) = tok.strip_prefix("exp=") {
            exp = v.parse().ok();
        }
    }
    Some((fence?, exp?))
}

fn parse_counter_val(body: &str) -> Option<u64> {
    body.split_whitespace()
        .find_map(|t| t.strip_prefix("counter=")?.parse().ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dst_3node_pulley_swarm_chaos_and_coverage() {
        let artifacts = Artifacts::load().expect("load precompiled Pulley .cwasm artifacts");
        if let Ok(seed_str) = std::env::var("ALAKIR_DST_SEED") {
            let seed: u64 = seed_str.parse().expect("valid ALAKIR_DST_SEED");
            let cov = run_seed(seed, DEFAULT_STEPS, &artifacts).expect("replay seed failed");
            eprintln!("DST seed={seed} PASS: {cov:?}");
            return;
        }

        let num_seeds: u64 = std::env::var("ALAKIR_DST_SEEDS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(30);
        let mut total = Coverage::default();
        for seed in 1..=num_seeds {
            let cov = run_seed(seed, DEFAULT_STEPS, &artifacts)
                .unwrap_or_else(|e| panic!("DST FAILURE (replay with ALAKIR_DST_SEED={seed}): {e}"));
            total.merge(&cov);
        }
        eprintln!("DST {num_seeds} seeds PASS! Aggregate coverage: {total:?}");
        total.assert_minimums(num_seeds as usize / 2);
    }
}
