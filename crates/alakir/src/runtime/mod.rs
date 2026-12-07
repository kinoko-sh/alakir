pub mod health;
pub mod mock;
pub mod nix;
pub mod process;
#[cfg(target_os = "linux")]
pub mod systemd;

use std::collections::BTreeMap;
use std::future::Future;
use std::io;
use std::pin::Pin;

use alakir_core::types::{Alloc, AllocId, Resources, SecretName};

pub use alakir_api::{HostMetrics, UnitMetrics};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnitState {
    Active,
    Succeeded,
    Failed(String),
    Inactive,
}

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Async handler invoked by in-process mock runtimes for internal `ALAKIR_CI_JOB` one-shot jobs.
pub type CiJobHandler =
    std::sync::Arc<dyn Fn(Alloc) -> BoxFuture<'static, Result<String, String>> + Send + Sync>;

/// Stateless host adapter for managing workload units (`systemd` + Nix on Linux,
/// `MockRuntime` for local/macOS testing).
pub trait UnitRuntime: Send + Sync {
    fn list_units(&self) -> BoxFuture<'_, io::Result<BTreeMap<AllocId, UnitState>>>;

    fn start_unit<'a>(
        &'a self,
        alloc: &'a Alloc,
        secrets: &'a BTreeMap<SecretName, Vec<u8>>,
        bind_host: &'a str,
    ) -> BoxFuture<'a, io::Result<()>>;

    fn stop_unit(&self, id: AllocId) -> BoxFuture<'_, io::Result<()>>;

    fn probe_unit<'a>(
        &'a self,
        alloc: &'a Alloc,
        bind_host: &'a str,
    ) -> BoxFuture<'a, Result<(), String>>;

    fn read_logs(&self, id: AllocId, lines: usize) -> BoxFuture<'_, io::Result<String>>;

    fn unit_metrics(&self, _id: AllocId) -> BoxFuture<'_, io::Result<Option<UnitMetrics>>> {
        Box::pin(async { Ok(None) })
    }

    /// Optional hook for in-process mock runtimes (`--mock-runtime` / macOS E2E) to execute
    /// internal `ALAKIR_CI_JOB` allocations through the daemon's `NixCommandRunner` + CAS.
    fn set_ci_job_handler(&self, _handler: CiJobHandler) {}
}

pub fn unit_name(id: AllocId) -> String {
    format!("alakir-{}.service", id.0)
}

pub fn parse_unit_name(name: &str) -> Option<AllocId> {
    let rest = name.strip_prefix("alakir-")?.strip_suffix(".service")?;
    rest.parse::<u64>().ok().map(AllocId)
}

/// Resolve a system binary (`ip`, `nix`, `journalctl`) across `PATH` plus standard
/// NixOS/Linux locations so `systemd` units with a minimal `PATH` still find them.
pub fn resolve_bin(name: &str) -> std::path::PathBuf {
    let fallback_dirs = [
        "/run/current-system/sw/bin",
        "/usr/sbin",
        "/usr/bin",
        "/sbin",
        "/bin",
    ];
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return candidate;
            }
        }
    }
    for dir in fallback_dirs {
        let candidate = std::path::Path::new(dir).join(name);
        if candidate.is_file() {
            return candidate;
        }
    }
    std::path::PathBuf::from(name)
}

/// Validate that a non-empty Nix `StorePath` strictly lives under `/nix/store/` with a single
/// safe path segment (no `..`, no `/`, no NUL/control chars, no leading `-`).
pub fn validate_store_path(store_path: &str) -> Result<(), &'static str> {
    let Some(entry) = store_path.strip_prefix("/nix/store/") else {
        return Err("store_path must start with /nix/store/");
    };
    if entry.is_empty()
        || entry == "."
        || entry == ".."
        || entry.starts_with('-')
        || entry.contains('/')
        || entry.contains('\\')
        || entry
            .bytes()
            .any(|b| b == 0 || b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err("store_path must be a single valid /nix/store/<entry> path");
    }
    Ok(())
}

/// Validate that a relative `exec[0]` path contains only normal path segments (no leading `/`,
/// no `..`, no `.`, no NUL/control chars).
pub fn validate_relative_exec_bin(rel_bin: &str) -> Result<(), &'static str> {
    if rel_bin.is_empty()
        || rel_bin
            .bytes()
            .any(|b| b == 0 || b == b'\\' || b.is_ascii_control())
    {
        return Err("exec[0] contains forbidden characters");
    }
    let p = std::path::Path::new(rel_bin);
    if p.is_absolute() {
        return Err("exec[0] must be relative to store_path");
    }
    let mut has_normal = false;
    for comp in p.components() {
        match comp {
            std::path::Component::Normal(_) => has_normal = true,
            _ => return Err("exec[0] must not contain '.', '..', or root path components"),
        }
    }
    if !has_normal {
        return Err("exec[0] must name a binary relative to store_path");
    }
    Ok(())
}

/// Resolve the executable path and expanded argv for `alloc`, supporting both Nix store paths
/// (`store_path != ""`) and CAS-bundled host runtimes (`store_path == ""`, `$ALAKIR_BUNDLE`).
pub fn resolve_exec_argv(alloc: &Alloc) -> io::Result<(String, Vec<String>)> {
    let Some(rel_bin) = alloc.spec.exec.first() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "service spec has empty exec",
        ));
    };
    let bin_path = if alloc.spec.store_path.0.is_empty() {
        if alloc.is_internal_ci() && std::path::Path::new(rel_bin).is_absolute() {
            rel_bin.clone()
        } else {
            validate_relative_exec_bin(rel_bin)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            resolve_bin(rel_bin).to_string_lossy().into_owned()
        }
    } else {
        validate_store_path(&alloc.spec.store_path.0)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        validate_relative_exec_bin(rel_bin)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let base = std::path::Path::new(&alloc.spec.store_path.0);
        let joined = base.join(rel_bin);
        if let (Ok(canon_base), Ok(canon_bin)) = (base.canonicalize(), joined.canonicalize())
            && !canon_bin.starts_with(&canon_base)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "resolved exec[0] escapes store_path",
            ));
        }
        joined.to_string_lossy().into_owned()
    };
    let bundle_path = alloc.spec.env.get("ALAKIR_BUNDLE").map(String::as_str);
    let mut argv = vec![bin_path.clone()];
    for arg in alloc.spec.exec.iter().skip(1) {
        if arg == "$ALAKIR_BUNDLE"
            && let Some(p) = bundle_path
        {
            argv.push(p.to_string());
        } else {
            argv.push(arg.clone());
        }
    }
    Ok((bin_path, argv))
}

/// Detect host allocatable CPU & memory (90% of RAM on Linux `/proc/meminfo`).
pub fn detect_host_capacity() -> Resources {
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(2);
    let cpu_millicores = cpus.saturating_mul(1000);
    let memory_mb = detect_memory_mb().unwrap_or(4096);
    Resources::new(memory_mb, cpu_millicores)
}

fn detect_memory_mb() -> Option<u64> {
    let (total_bytes, _) = read_meminfo_bytes()?;
    // Reserve 10% for OS / kernel.
    Some((total_bytes / (1024 * 1024)) * 9 / 10)
}

/// Collect live host memory, load average, and uptime from Linux `/proc`.
pub fn collect_host_metrics() -> HostMetrics {
    let cpu_cores = std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(1);
    let (mem_total_bytes, mem_used_bytes) = read_meminfo_bytes().unwrap_or((0, 0));
    let load_avg = std::fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|s| {
            let mut it = s.split_whitespace();
            Some([
                it.next()?.parse().ok()?,
                it.next()?.parse().ok()?,
                it.next()?.parse().ok()?,
            ])
        })
        .unwrap_or([0.0; 3]);
    let uptime_secs = std::fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| s.split_whitespace().next()?.parse::<f64>().ok())
        .map(|v| v as u64)
        .unwrap_or(0);
    let cpu_usage_pct = sample_host_cpu_pct();
    HostMetrics {
        mem_total_bytes,
        mem_used_bytes,
        load_avg,
        uptime_secs,
        cpu_cores,
        cpu_usage_pct,
    }
}

/// Parse aggregate `(busy_jiffies, total_jiffies)` from Linux `/proc/stat`.
///
/// Uses the first 8 columns (`user nice system idle iowait irq softirq steal`); `guest` and
/// `guest_nice` are already accounted for inside `user`/`nice` by the Linux kernel.
pub fn parse_proc_stat_cpu(contents: &str) -> Option<(u64, u64)> {
    let line = contents.lines().find(|l| l.starts_with("cpu "))?;
    let cols: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .take(8)
        .map(|s| s.parse::<u64>().ok())
        .collect::<Option<Vec<_>>>()?;
    if cols.len() < 4 {
        return None;
    }
    let idle = cols[3].saturating_add(cols.get(4).copied().unwrap_or(0));
    let total: u64 = cols.iter().copied().fold(0u64, u64::saturating_add);
    let busy = total.saturating_sub(idle);
    Some((busy, total))
}

/// Compute rounded host CPU usage percentage (`0.0..=100.0`) from two `(busy, total)` samples.
pub fn cpu_pct_from_samples(prev: (u64, u64), cur: (u64, u64)) -> Option<f64> {
    let dt = cur.1.saturating_sub(prev.1);
    if dt == 0 {
        return None;
    }
    let db = cur.0.saturating_sub(prev.0).min(dt);
    let pct = ((db as f64 / dt as f64) * 100.0 * 10.0).round() / 10.0;
    Some(pct.clamp(0.0, 100.0))
}

struct CpuStatBaseline {
    sample: (u64, u64),
    at: std::time::Instant,
    last_pct: Option<f64>,
}

fn sample_host_cpu_pct() -> Option<f64> {
    static BASELINE: std::sync::OnceLock<std::sync::Mutex<Option<CpuStatBaseline>>> =
        std::sync::OnceLock::new();
    let raw = std::fs::read_to_string("/proc/stat").ok()?;
    let cur = parse_proc_stat_cpu(&raw)?;
    let now = std::time::Instant::now();
    let lock = BASELINE.get_or_init(|| std::sync::Mutex::new(None));
    let mut guard = lock.lock().ok()?;
    match guard.as_mut() {
        None => {
            *guard = Some(CpuStatBaseline {
                sample: cur,
                at: now,
                last_pct: None,
            });
            None
        }
        Some(prev) => {
            if now.duration_since(prev.at) < std::time::Duration::from_millis(500) {
                return prev.last_pct;
            }
            let pct = cpu_pct_from_samples(prev.sample, cur).or(prev.last_pct);
            prev.sample = cur;
            prev.at = now;
            prev.last_pct = pct;
            pct
        }
    }
}

fn read_meminfo_bytes() -> Option<(u64, u64)> {
    let meminfo = std::fs::read_to_string("/proc/meminfo").ok()?;
    let mut total_kb = None;
    let mut avail_kb = None;
    for line in meminfo.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total_kb = rest.split_whitespace().next()?.parse::<u64>().ok();
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            avail_kb = rest.split_whitespace().next()?.parse::<u64>().ok();
        }
    }
    let total = total_kb? * 1024;
    let used = total.saturating_sub(avail_kb.unwrap_or(0) * 1024);
    Some((total, used))
}

/// Parse POSIX `df -Pk <path>` output into `(total_bytes, used_bytes, avail_bytes, mount)`.
pub fn parse_df_pk(output: &str) -> Option<(u64, u64, u64, String)> {
    let line = output.lines().nth(1)?;
    let cols: Vec<&str> = line.split_whitespace().collect();
    if cols.len() < 6 {
        return None;
    }
    let total_kb: u64 = cols[1].parse().ok()?;
    let used_kb: u64 = cols[2].parse().ok()?;
    let avail_kb: u64 = cols[3].parse().ok()?;
    let mount = cols[5..].join(" ");
    Some((
        total_kb.saturating_mul(1024),
        used_kb.saturating_mul(1024),
        avail_kb.saturating_mul(1024),
        mount,
    ))
}

/// Parse POSIX `du -sk <path>` output into exact allocated bytes (hardlinks deduplicated).
pub fn parse_du_sk(output: &str) -> Option<u64> {
    let kb: u64 = output.split_whitespace().next()?.parse().ok()?;
    Some(kb.saturating_mul(1024))
}

fn dir_disk_bytes(path: &std::path::Path) -> u64 {
    if !path.exists() {
        return 0;
    }
    std::process::Command::new(resolve_bin("du"))
        .arg("-sk")
        .arg(path)
        .output()
        .ok()
        .and_then(|o| {
            // `du` may exit 1 if a transient temp file vanishes mid-scan while still printing the total.
            let text = String::from_utf8_lossy(&o.stdout);
            parse_du_sk(&text)
        })
        .unwrap_or(0)
}

/// Collect filesystem capacity and a per-subsystem disk usage breakdown.
///
/// Runs blocking `df`/`du` subprocesses so callers must execute this off the async runtime
/// (e.g., via `tokio::task::spawn_blocking` on a periodic background timer).
pub fn collect_disk_metrics(
    data_dir: &std::path::Path,
    cas_cap_bytes: u64,
    nix_cache_cap_bytes: u64,
    include_system_paths: bool,
) -> crate::api::NodeDiskMetrics {
    let sampled_at_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);

    let (total_bytes, used_bytes, avail_bytes, mount) =
        std::process::Command::new(resolve_bin("df"))
            .arg("-Pk")
            .arg(data_dir)
            .output()
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| parse_df_pk(&String::from_utf8_lossy(&o.stdout)))
            .unwrap_or((0, 0, 0, "/".to_string()));

    let usage_pct = if total_bytes == 0 {
        0.0
    } else {
        ((used_bytes as f64 / total_bytes as f64) * 100.0 * 10.0).round() / 10.0
    };

    let mut breakdown = Vec::new();
    let mut accounted: u64 = 0;

    if include_system_paths {
        let nix_store = std::path::Path::new("/nix/store");
        if nix_store.exists() {
            let bytes = dir_disk_bytes(nix_store);
            accounted = accounted.saturating_add(bytes);
            breakdown.push(crate::api::DiskCategory {
                id: "nix-store".into(),
                label: "Nix Store".into(),
                path: "/nix/store".into(),
                bytes,
                cap_bytes: None,
                note: Some("packages, CI builds, NixOS profiles (auto GC)".into()),
            });
        }
    }

    let data_total = dir_disk_bytes(data_dir);
    let nix_cache_dir = data_dir.join("nix-cache-nar");
    let cas_dir = data_dir.join("cas");
    let do_dir = data_dir.join("do-shards");
    let neon_dir = data_dir.join("neon");

    let nix_cache_bytes = dir_disk_bytes(&nix_cache_dir);
    let cas_bytes = dir_disk_bytes(&cas_dir);
    let do_bytes = dir_disk_bytes(&do_dir);
    let neon_bytes = dir_disk_bytes(&neon_dir);
    let sub_sum = nix_cache_bytes
        .saturating_add(cas_bytes)
        .saturating_add(do_bytes)
        .saturating_add(neon_bytes);
    let raft_and_meta_bytes = data_total.saturating_sub(sub_sum);

    breakdown.push(crate::api::DiskCategory {
        id: "nix-cache".into(),
        label: "Nix Binary Cache".into(),
        path: nix_cache_dir.display().to_string(),
        bytes: nix_cache_bytes,
        cap_bytes: (nix_cache_cap_bytes > 0).then_some(nix_cache_cap_bytes),
        note: Some("local NAR LRU cache".into()),
    });
    breakdown.push(crate::api::DiskCategory {
        id: "cas".into(),
        label: "CAS Blob Cache".into(),
        path: cas_dir.display().to_string(),
        bytes: cas_bytes,
        cap_bytes: (cas_cap_bytes > 0).then_some(cas_cap_bytes),
        note: Some("local S3 CAS LRU cache".into()),
    });
    breakdown.push(crate::api::DiskCategory {
        id: "do-shards".into(),
        label: "DO Shards".into(),
        path: do_dir.display().to_string(),
        bytes: do_bytes,
        cap_bytes: None,
        note: Some("Multi-Raft DO WAL & snapshots".into()),
    });
    breakdown.push(crate::api::DiskCategory {
        id: "neon-pg".into(),
        label: "Mini-Neon PG".into(),
        path: neon_dir.display().to_string(),
        bytes: neon_bytes,
        cap_bytes: None,
        note: Some("Postgres WAL & PageServer cache".into()),
    });
    breakdown.push(crate::api::DiskCategory {
        id: "raft-wal".into(),
        label: "Core Raft & State".into(),
        path: data_dir.display().to_string(),
        bytes: raft_and_meta_bytes,
        cap_bytes: None,
        note: Some("Core Raft WAL, snapshots, certs, config".into()),
    });
    accounted = accounted.saturating_add(data_total.max(sub_sum));

    if include_system_paths {
        let journal_dir = std::path::Path::new("/var/log/journal");
        if journal_dir.exists() {
            let bytes = dir_disk_bytes(journal_dir);
            accounted = accounted.saturating_add(bytes);
            breakdown.push(crate::api::DiskCategory {
                id: "journald".into(),
                label: "Systemd Journal".into(),
                path: "/var/log/journal".into(),
                bytes,
                cap_bytes: Some(500 * 1024 * 1024),
                note: Some("service & CI logs (SystemMaxUse)".into()),
            });
        }
    }

    let other_bytes = used_bytes.saturating_sub(accounted);
    breakdown.push(crate::api::DiskCategory {
        id: "os-other".into(),
        label: "OS & Other".into(),
        path: mount.clone(),
        bytes: other_bytes,
        cap_bytes: None,
        note: Some("base OS, /var, /tmp, kernel".into()),
    });

    crate::api::NodeDiskMetrics {
        mount,
        total_bytes,
        used_bytes,
        avail_bytes,
        usage_pct,
        sampled_at_ms,
        breakdown,
    }
}

#[cfg(test)]
mod disk_metrics_tests {
    use super::*;

    #[test]
    fn parses_df_pk_and_du_sk_outputs() {
        let df_out = "Filesystem     1024-blocks      Used Available Capacity Mounted on\n\
                      /dev/vda2         51290444  16450120  32215620      35% /\n";
        let (total, used, avail, mount) = parse_df_pk(df_out).expect("parse df");
        assert_eq!(total, 51_290_444 * 1024);
        assert_eq!(used, 16_450_120 * 1024);
        assert_eq!(avail, 32_215_620 * 1024);
        assert_eq!(mount, "/");

        assert_eq!(parse_du_sk("16384\t/nix/store\n"), Some(16_384 * 1024));
        assert_eq!(parse_du_sk("0\t/tmp/empty\n"), Some(0));
    }

    #[test]
    fn collect_disk_metrics_breaks_down_data_dir_without_double_counting() {
        let tmp = std::env::temp_dir().join(format!("alakir-disk-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(tmp.join("cas")).unwrap();
        std::fs::create_dir_all(tmp.join("nix-cache-nar")).unwrap();
        std::fs::create_dir_all(tmp.join("do-shards")).unwrap();
        std::fs::write(tmp.join("cas/blob"), vec![0u8; 32 * 1024]).unwrap();
        std::fs::write(tmp.join("wal.log"), vec![0u8; 16 * 1024]).unwrap();

        let m = collect_disk_metrics(&tmp, 512 * 1024 * 1024, 512 * 1024 * 1024, false);
        assert!(m.total_bytes > 0);
        let ids: Vec<&str> = m.breakdown.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "nix-cache",
                "cas",
                "do-shards",
                "neon-pg",
                "raft-wal",
                "os-other"
            ]
        );
        let cas_cat = m.breakdown.iter().find(|c| c.id == "cas").unwrap();
        assert!(cas_cat.bytes >= 32 * 1024);
        assert_eq!(cas_cat.cap_bytes, Some(512 * 1024 * 1024));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn validate_store_path_and_exec_bin_blocks_traversal() {
        assert!(validate_store_path("/nix/store/abc123-my-app-1.0").is_ok());
        assert!(validate_store_path("/bin").is_err());
        assert!(validate_store_path("/nix/store/../bin").is_err());
        assert!(validate_store_path("/nix/store/a/b").is_err());
        assert!(validate_store_path("/nix/store/-flag").is_err());

        assert!(validate_relative_exec_bin("bin/server").is_ok());
        assert!(validate_relative_exec_bin("/bin/sh").is_err());
        assert!(validate_relative_exec_bin("../../../bin/sh").is_err());
        assert!(validate_relative_exec_bin("./bin/sh").is_err());
    }

    #[test]
    fn parse_proc_stat_cpu_and_delta() {
        let s1 = "cpu  100 10 40 800 50 0 0 0 0 0\ncpu0 50 5 20 400 25 0 0 0\n";
        let s2 = "cpu  190 10 50 800 50 0 0 0 0 0\n";
        let p1 = parse_proc_stat_cpu(s1).expect("parse s1");
        let p2 = parse_proc_stat_cpu(s2).expect("parse s2");
        assert_eq!(p1, (150, 1000));
        assert_eq!(p2, (250, 1100));
        // 100 busy / 100 total delta => 100.0%
        assert_eq!(cpu_pct_from_samples(p1, p2), Some(100.0));
        assert_eq!(cpu_pct_from_samples(p1, p1), None);
        assert_eq!(cpu_pct_from_samples((100, 1000), (125, 1100)), Some(25.0));
    }
}
