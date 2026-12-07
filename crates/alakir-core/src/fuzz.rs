//! Pure, sans-IO Alakir Fuzzing & Model Checking core:
//! - Canonical [`FuzzReport`] & deterministic [`FuzzMove`] / [`FuzzTraceStep`] wire schema
//!   (shared by the simulator engine, CLI, CI CAS artifacts, HTTP API, and Web UI).
//! - UCB1 Multi-Armed Bandit frontier selector ([`BanditFrontier`]) for state-space-guided
//!   branching across DO + Mini-Neon DB + Streams snapshots.
//!
//! Zero I/O, zero clocks, zero external dependencies.

use std::collections::BTreeMap;

/// Overall verdict of a fuzz run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub enum FuzzStatus {
    Passed,
    Failed,
    Timeout,
}

/// Property temporal class (mirroring Kinoko's `@always`, `@sometimes`, `@eventually`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub enum FuzzPropertyKind {
    Always,
    Sometimes,
    Eventually,
}

/// Evaluation outcome of a single model property over the fuzz run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub enum FuzzPropertyStatus {
    Passed,
    Failed,
    Unreached,
}

/// Summary of one declared property after fuzzing completes.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct FuzzPropertyResult {
    pub id: String,
    pub name: String,
    #[cfg_attr(feature = "serde", serde(default))]
    pub what: String,
    pub kind: FuzzPropertyKind,
    pub status: FuzzPropertyStatus,
    pub hits: u64,
    #[cfg_attr(feature = "serde", serde(default))]
    pub first_hit_step: Option<u64>,
    #[cfg_attr(feature = "serde", serde(default))]
    pub violation: Option<String>,
}

/// One deterministic scheduler decision in a fuzz trace (100% replayable & shrinkable).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub enum FuzzMove {
    /// Invoke a model action with concrete arguments encoded as JSON.
    Action {
        name: String,
        #[cfg_attr(feature = "serde", serde(default))]
        args_json: String,
    },
    /// Finalize an in-flight DO `Cmd` with a real execution against `SimWorld`.
    CompleteCmd {
        cmd_id: u64,
        kind: String,
        source: String,
        target: String,
        created_at_ms: u64,
        completed_at_ms: u64,
    },
    /// Finalize an in-flight DO `Cmd` with an injected failure (optionally `ambiguous`:
    /// side effect committed in DB/Stream/DO before returning the error to the caller).
    FailCmd {
        cmd_id: u64,
        kind: String,
        source: String,
        error: String,
        #[cfg_attr(feature = "serde", serde(default))]
        ambiguous: bool,
    },
    /// Re-deliver / duplicate an at-least-once in-flight `Cmd` (`CastDo`, `StreamAppend`, etc.).
    DuplicateCmd {
        cmd_id: u64,
        kind: String,
        source: String,
    },
    /// Advance virtual clock by `delta_ms` and deliver any due `Alarm`s.
    AdvanceClock {
        delta_ms: u64,
        #[cfg_attr(feature = "serde", serde(default))]
        fired_alarms: Vec<String>,
    },
    /// Evict a DO from memory and cold-wake it from its serialized state bytes.
    EvictDo { key: String },
}

/// Compact per-step snapshot of world changes rendered in the UI counterexample scrubber.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct FuzzStateDiff {
    #[cfg_attr(feature = "serde", serde(default))]
    pub do_changes: Vec<String>,
    #[cfg_attr(feature = "serde", serde(default))]
    pub db_changes: Vec<String>,
    #[cfg_attr(feature = "serde", serde(default))]
    pub stream_changes: Vec<String>,
    #[cfg_attr(feature = "serde", serde(default))]
    pub in_flight_count: u32,
}

/// One step in a minimized failing counterexample trace.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct FuzzTraceStep {
    pub step: u64,
    pub now_ms: u64,
    pub branch_id: u64,
    pub mv: FuzzMove,
    pub steering_key: String,
    #[cfg_attr(feature = "serde", serde(default))]
    pub obs_summary: String,
    #[cfg_attr(feature = "serde", serde(default))]
    pub state_diff: FuzzStateDiff,
}

/// Minimized deterministic reproducer for a violated property.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct FuzzCounterexample {
    pub property_id: String,
    pub property_name: String,
    pub message: String,
    pub seed: u64,
    pub original_steps: u64,
    pub minimized_steps: Vec<FuzzTraceStep>,
}

/// Coverage statistics for one observed steering-dimension bucket.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct ObsBucketStat {
    pub key: String,
    pub visits: u64,
    pub pulls: u64,
    /// Mean bandit reward scaled by 1000 (avoids floating-point instability in wire/UI).
    pub reward_milli: u64,
}

/// Aggregate exploration & fault-injection telemetry for a fuzz run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct FuzzStats {
    pub total_steps: u64,
    pub branches_created: u64,
    pub unique_buckets: u64,
    pub actions_run: u64,
    pub cmds_completed: u64,
    pub cmds_failed: u64,
    pub cmds_ambiguous: u64,
    pub cmds_duplicated: u64,
    pub clock_jumps: u64,
    pub evictions: u64,
    pub elapsed_ms: u64,
    #[cfg_attr(feature = "serde", serde(default))]
    pub top_buckets: Vec<ObsBucketStat>,
}

/// Complete, self-contained report emitted by `alakir fuzz` and stored in S3 CAS by `_ci/Run`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct FuzzReport {
    pub model_name: String,
    pub seed: u64,
    pub status: FuzzStatus,
    pub properties: Vec<FuzzPropertyResult>,
    pub stats: FuzzStats,
    /// Primary counterexample (mirrors `counterexamples[0]` for backward wire compatibility).
    #[cfg_attr(feature = "serde", serde(default))]
    pub counterexample: Option<FuzzCounterexample>,
    /// All distinct property counterexamples discovered during the full fuzz duration (one per violated property).
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Vec::is_empty")
    )]
    pub counterexamples: Vec<FuzzCounterexample>,
}

impl FuzzReport {
    /// Returns true iff every `Always` & `Eventually` property passed and every `Sometimes`
    /// property was reached at least once.
    pub fn all_green(&self) -> bool {
        self.status == FuzzStatus::Passed
            && self.counterexample.is_none()
            && self.counterexamples.is_empty()
            && self
                .properties
                .iter()
                .all(|p| p.status == FuzzPropertyStatus::Passed)
    }

    /// Returns all discovered counterexamples (falling back to legacy `counterexample` if `counterexamples` is empty).
    pub fn all_counterexamples(&self) -> Vec<&FuzzCounterexample> {
        if !self.counterexamples.is_empty() {
            self.counterexamples.iter().collect()
        } else {
            self.counterexample.iter().collect()
        }
    }
}

// ── Pure UCB1 Multi-Armed Bandit Frontier ─────────────────────────────────────

/// Configuration for [`BanditFrontier`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BanditConfig {
    /// Maximum distinct steering buckets retained in the snapshot frontier.
    pub max_buckets: usize,
    /// UCB1 exploration constant `c` (classic default `sqrt(2) ≈ 1.414`).
    pub exploration_c: f64,
}

impl Default for BanditConfig {
    fn default() -> Self {
        Self {
            max_buckets: 64,
            exploration_c: std::f64::consts::SQRT_2,
        }
    }
}

#[derive(Debug, Clone)]
struct BucketArm {
    visits: u64,
    pulls: u64,
    total_reward: f64,
}

/// Deterministic, bounded-memory UCB1 multi-armed bandit over observed state-space buckets.
///
/// Each bucket corresponds to a unique `steering_key` (derived from the model's `obs` dimensions)
/// holding a branchable `SimWorld` snapshot. Unpulled arms are selected first; thereafter arms are
/// scored by `mean_reward + c * sqrt(ln(total_pulls) / pulls)` so rare / high-yield regions of the
/// state space get branched aggressively without starving deep paths.
#[derive(Debug, Clone)]
pub struct BanditFrontier {
    cfg: BanditConfig,
    arms: BTreeMap<String, BucketArm>,
    total_pulls: u64,
}

impl BanditFrontier {
    pub fn new(cfg: BanditConfig) -> Self {
        Self {
            cfg: BanditConfig {
                max_buckets: cfg.max_buckets.max(1),
                exploration_c: cfg.exploration_c.max(0.0),
            },
            arms: BTreeMap::new(),
            total_pulls: 0,
        }
    }

    /// Record visiting `key`. Returns `(is_new_bucket, evicted_key)`.
    pub fn observe(&mut self, key: &str) -> (bool, Option<String>) {
        if let Some(arm) = self.arms.get_mut(key) {
            arm.visits = arm.visits.saturating_add(1);
            return (false, None);
        }
        let evicted = if self.arms.len() >= self.cfg.max_buckets {
            self.evict_most_saturated()
        } else {
            None
        };
        self.arms.insert(
            key.to_string(),
            BucketArm {
                visits: 1,
                pulls: 0,
                total_reward: 0.0,
            },
        );
        (true, evicted)
    }

    fn evict_most_saturated(&mut self) -> Option<String> {
        // Evict the most-pulled, lowest-reward bucket so newly discovered rare states survive.
        let victim = self
            .arms
            .iter()
            .max_by(|(ka, a), (kb, b)| {
                let ra = if a.pulls == 0 {
                    f64::INFINITY
                } else {
                    a.total_reward / (a.pulls as f64)
                };
                let rb = if b.pulls == 0 {
                    f64::INFINITY
                } else {
                    b.total_reward / (b.pulls as f64)
                };
                // Prefer evicting high pulls + low mean reward.
                a.pulls
                    .cmp(&b.pulls)
                    .then_with(|| rb.total_cmp(&ra))
                    .then_with(|| ka.cmp(kb))
            })
            .map(|(k, _)| k.clone())?;
        self.arms.remove(&victim);
        Some(victim)
    }

    /// Select the highest-UCB1 bucket key to branch from next.
    pub fn select(&self) -> Option<&str> {
        let total = (self.total_pulls.max(1)) as f64;
        let ln_total = total.ln();
        let mut best_key: Option<&str> = None;
        let mut best_score = f64::NEG_INFINITY;

        for (key, arm) in &self.arms {
            let score = if arm.pulls == 0 {
                f64::INFINITY
            } else {
                let p = arm.pulls as f64;
                let mean = arm.total_reward / p;
                let explore = self.cfg.exploration_c * (ln_total / p).max(0.0).sqrt();
                mean + explore
            };
            if best_key.is_none() || score > best_score {
                best_score = score;
                best_key = Some(key.as_str());
            }
        }
        best_key
    }

    /// Record the outcome of branching from `key` with scalar `reward >= 0.0`.
    pub fn record_reward(&mut self, key: &str, reward: f64) {
        self.total_pulls = self.total_pulls.saturating_add(1);
        if let Some(arm) = self.arms.get_mut(key) {
            arm.pulls = arm.pulls.saturating_add(1);
            arm.total_reward += reward.max(0.0);
        }
    }

    pub fn len(&self) -> usize {
        self.arms.len()
    }

    pub fn is_empty(&self) -> bool {
        self.arms.is_empty()
    }

    pub fn total_pulls(&self) -> u64 {
        self.total_pulls
    }

    /// Export top buckets sorted by visits descending (capped at `limit`) for `FuzzStats`.
    pub fn top_stats(&self, limit: usize) -> Vec<ObsBucketStat> {
        let mut items: Vec<ObsBucketStat> = self
            .arms
            .iter()
            .map(|(key, arm)| {
                let mean = if arm.pulls == 0 {
                    0.0
                } else {
                    arm.total_reward / (arm.pulls as f64)
                };
                ObsBucketStat {
                    key: key.clone(),
                    visits: arm.visits,
                    pulls: arm.pulls,
                    reward_milli: (mean * 1000.0).round() as u64,
                }
            })
            .collect();
        items.sort_by(|a, b| b.visits.cmp(&a.visits).then_with(|| a.key.cmp(&b.key)));
        items.truncate(limit);
        items
    }
}

/// Deterministic SplitMix64 PRNG shared across pure fuzz core tests and the simulator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeterministicRng {
    state: u64,
}

impl DeterministicRng {
    pub fn new(seed: u64) -> Self {
        Self {
            state: seed ^ 0x9e37_79b9_7f4a_7c15,
        }
    }

    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub fn gen_range(&mut self, upper: usize) -> usize {
        if upper <= 1 {
            return 0;
        }
        (self.next_u64() as usize) % upper
    }

    pub fn gen_bool(&mut self, numerator: u64, denominator: u64) -> bool {
        if denominator == 0 || numerator == 0 {
            return false;
        }
        if numerator >= denominator {
            return true;
        }
        (self.next_u64() % denominator) < numerator
    }
}

/// Default fuzzing duration (15 seconds) when neither `time` nor `time_limit` is specified.
pub const DEFAULT_FUZZ_TIME_MS: u64 = 15_000;

/// Parse a human-friendly duration string into milliseconds.
///
/// Supports compound units (`"500ms"`, `"30s"`, `"5m"`, `"1h30m"`, `"5m30s"`) as well as bare
/// integer seconds (`"30"` -> `30_000`). Rejects empty, zero, or malformed inputs.
pub fn parse_duration_ms(raw: &str) -> Result<u64, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("duration cannot be empty".into());
    }
    if s.bytes().all(|b| b.is_ascii_digit()) {
        let secs: u64 = s
            .parse()
            .map_err(|_| format!("invalid duration '{raw}': integer overflow"))?;
        if secs == 0 {
            return Err(format!("duration must be greater than zero (got '{raw}')"));
        }
        return secs
            .checked_mul(1_000)
            .ok_or_else(|| format!("invalid duration '{raw}': overflow"));
    }

    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut total: u64 = 0;
    while i < bytes.len() {
        let num_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == num_start {
            return Err(format!(
                "invalid duration '{raw}': expected digits before '{}'",
                &s[i..]
            ));
        }
        let value: u64 = s[num_start..i]
            .parse()
            .map_err(|_| format!("invalid duration '{raw}': integer overflow"))?;

        let unit_start = i;
        while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
            i += 1;
        }
        let mult: u64 = match &s[unit_start..i] {
            "ms" => 1,
            "s" => 1_000,
            "m" => 60_000,
            "h" => 3_600_000,
            other => {
                return Err(format!(
                    "invalid duration '{raw}': unknown unit '{other}' (expected ms, s, m, h)"
                ));
            }
        };
        let part = value
            .checked_mul(mult)
            .ok_or_else(|| format!("invalid duration '{raw}': overflow"))?;
        total = total
            .checked_add(part)
            .ok_or_else(|| format!("invalid duration '{raw}': overflow"))?;
    }

    if total == 0 {
        return Err(format!("duration must be greater than zero (got '{raw}')"));
    }
    Ok(total)
}

/// Format milliseconds cleanly for CLI output (`850ms`, `6.5s`, `5m02s`, `1h05m`).
pub fn format_duration_ms(ms: u64) -> String {
    if ms < 1_000 {
        return format!("{ms}ms");
    }
    if ms < 60_000 {
        return format!("{:.1}s", (ms as f64) / 1_000.0);
    }
    let total_s = ms / 1_000;
    if total_s < 3_600 {
        let m = total_s / 60;
        let s = total_s % 60;
        return format!("{m}m{s:02}s");
    }
    let h = total_s / 3_600;
    let m = (total_s % 3_600) / 60;
    format!("{h}h{m:02}m")
}

/// Resolve `(fuzz_time_ms, time_limit_ms)` from optional target fuzzing duration and hard wall-clock
/// limit (which bounds settling + counterexample shrinking).
///
/// - Neither set: 15s fuzzing, 25s hard limit.
/// - Only `time_ms`: adds settling/shrinking grace (`clamp(time/5, 10s, 60s)`).
/// - Only `time_limit_ms`: reserves ~20% (clamped to `1s..=60s`, at most half) for settling.
/// - Both set: hard `time_limit_ms` always caps `time_ms`.
pub fn resolve_time_budget_ms(time_ms: Option<u64>, time_limit_ms: Option<u64>) -> (u64, u64) {
    match (time_ms.filter(|&v| v > 0), time_limit_ms.filter(|&v| v > 0)) {
        (Some(t), Some(limit)) => (t.min(limit), limit),
        (Some(t), None) => {
            let grace = (t / 5).clamp(10_000, 60_000);
            (t, t.saturating_add(grace))
        }
        (None, Some(limit)) => {
            let grace = (limit / 5).clamp(1_000, 60_000).min(limit / 2);
            (limit.saturating_sub(grace).max(1), limit)
        }
        (None, None) => {
            let t = DEFAULT_FUZZ_TIME_MS;
            let grace = (t / 5).clamp(10_000, 60_000);
            (t, t.saturating_add(grace))
        }
    }
}
