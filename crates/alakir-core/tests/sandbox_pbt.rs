//! Deterministic property-based tests for `alakir-core::sandbox` validators, SSRF/path guards,
//! capability graph validation, and `SandboxPoolState` concurrency/idle invariants.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use alakir_core::capabilities::{
    Capabilities, CapabilityGraph, CasOp, KnownResources, validate_capabilities,
};
use alakir_core::sandbox::{
    MAX_LAYERS_PER_SANDBOX, SandboxCapability, SandboxDbAttach, SandboxExecRequest,
    SandboxPoolState, SandboxSessionMeta, SandboxStartRequest, is_forbidden_egress_host,
    is_forbidden_egress_ip, validate_exec_request, validate_link_target, validate_relative_path,
    validate_start_request, validate_store_path,
};
use alakir_core::state::ClusterState;
use alakir_core::types::{
    AllocId, BranchName, CasDigest, DbName, Resources, ServiceName, ServiceSpec, StorePath,
};

struct Rng(u64);
impl Rng {
    fn next_u64(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0
    }
    fn usize(&mut self, n: usize) -> usize {
        (self.next_u64() >> 33) as usize % n
    }
}

fn base_caps() -> Capabilities {
    Capabilities {
        cas: vec![CasOp::Read, CasOp::Write],
        sandbox: Some(SandboxCapability {
            max_concurrent: 4,
            max_memory_mb: 1024,
            max_cpu_millicores: 2000,
            max_timeout_ms: 30_000,
            max_disk_mb: 256,
            allow_capture_layer: true,
            egress: vec!["registry.npmjs.org".into(), "*.golang.org".into()],
            databases: vec![DbName("previews".into())],
        }),
        ..Default::default()
    }
}

#[test]
fn pbt_path_and_link_traversal_always_fail_closed() {
    for ok in ["a.ts", "src/a/b.ts", "node_modules/.bin/tsc", ".env"] {
        assert!(validate_relative_path(ok).is_ok(), "should accept {ok}");
    }
    for bad in [
        "",
        "/etc/passwd",
        "../secret",
        "a/../../secret",
        "a//b",
        "a/",
        "./a",
        "a/./b",
        "a\\b",
        "a\0b",
    ] {
        assert!(validate_relative_path(bad).is_err(), "must reject {bad:?}");
    }

    // Symlinks staying inside root succeed; escaping symlinks/hardlinks always fail.
    assert!(validate_link_target("node_modules/.bin/a", "../a/bin.js", false).is_ok());
    assert!(validate_link_target("node_modules/b.js", "node_modules/a/bin.js", true).is_ok());
    for (entry, target, hard) in [
        ("node_modules/x", "/etc/passwd", false),
        ("node_modules/x", "../../etc/passwd", false),
        ("x", "../y", false),
        ("node_modules/x", "../../../x", true),
        ("node_modules/x", "/etc/passwd", true),
        ("a/b", "c\0d", false),
    ] {
        assert!(
            validate_link_target(entry, target, hard).is_err(),
            "must reject escaping link {entry} -> {target} (hard={hard})"
        );
    }

    assert!(validate_store_path(&StorePath("/nix/store/abc123-nodejs-24".into())).is_ok());
    for bad in [
        "/usr/bin",
        "/nix/store/",
        "/nix/store/a/b",
        "/nix/store/..evil",
        "/nix/store/bad space",
    ] {
        assert!(
            validate_store_path(&StorePath(bad.into())).is_err(),
            "must reject store_path {bad}"
        );
    }
}

#[test]
fn pbt_ssrf_and_egress_allowlist_always_block_internal_targets() {
    for forbidden in [
        "localhost",
        "sub.localhost",
        "127.0.0.1",
        "127.1.2.3",
        "169.254.169.254",
        "10.0.0.1",
        "10.100.0.1",
        "10.101.0.5",
        "172.16.0.1",
        "192.168.1.1",
        "100.64.0.1",
        "0.0.0.0",
        "::1",
        "[::1]",
        "::ffff:169.254.169.254",
        "fe80::1",
        "fc00::1",
        "fd12::1",
        "alakir.internal",
        "backend.alakir",
        "foo.local",
        "metadata.google.internal",
    ] {
        assert!(
            is_forbidden_egress_host(forbidden),
            "must forbid host {forbidden}"
        );
    }

    // Even wildcard `*` egress MUST NEVER allow forbidden private/IMDS/loopback hosts!
    let wildcard_cap = SandboxCapability {
        egress: vec!["*".into()],
        ..Default::default()
    };
    assert!(!wildcard_cap.allows_egress_host("169.254.169.254"));
    assert!(!wildcard_cap.allows_egress_host("127.0.0.1"));
    assert!(!wildcard_cap.allows_egress_host("10.100.0.1"));
    assert!(!wildcard_cap.allows_egress_host("svc.alakir"));
    assert!(wildcard_cap.allows_egress_host("registry.npmjs.org"));

    // Public global IPs are allowed by IP classifier, private/loopback/link-local are not.
    assert!(!is_forbidden_egress_ip(IpAddr::V4(Ipv4Addr::new(
        1, 1, 1, 1
    ))));
    assert!(is_forbidden_egress_ip(IpAddr::V4(Ipv4Addr::new(
        169, 254, 169, 254
    ))));
    assert!(is_forbidden_egress_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
}

#[test]
fn pbt_exec_and_start_capability_validation() {
    let caps = base_caps();
    let valid_digest = CasDigest::from_hex("a".repeat(64)).unwrap();

    let good = SandboxExecRequest {
        cmd: vec!["node".into(), "--test".into()],
        layers: vec![valid_digest.clone()],
        files: BTreeMap::from([("test/a.test.ts".into(), "export {}".into())]),
        db: Some(SandboxDbAttach {
            db: DbName("previews".into()),
            branch: BranchName("run-1".into()),
        }),
        egress: vec!["registry.npmjs.org".into(), "proxy.golang.org".into()],
        capture_layer: true,
        timeout_ms: Some(10_000),
        memory_mb: Some(512),
        cpu_millicores: Some(1000),
        disk_mb: Some(128),
        ..Default::default()
    };
    let resolved = validate_exec_request(&good, Some(&caps)).unwrap();
    assert_eq!(resolved.memory_mb, 512);
    assert_eq!(resolved.timeout_ms, 10_000);

    // No capabilities or no sandbox block -> denied.
    assert!(validate_exec_request(&good, None).is_err());
    assert!(validate_exec_request(&good, Some(&Capabilities::default())).is_err());

    // Exceeding memory/cpu/timeout/disk bounds -> denied.
    assert!(
        validate_exec_request(
            &SandboxExecRequest {
                memory_mb: Some(2048),
                ..good.clone()
            },
            Some(&caps)
        )
        .is_err()
    );
    assert!(
        validate_exec_request(
            &SandboxExecRequest {
                timeout_ms: Some(60_000),
                ..good.clone()
            },
            Some(&caps)
        )
        .is_err()
    );
    assert!(
        validate_exec_request(
            &SandboxExecRequest {
                egress: vec!["evil.example.com".into()],
                ..good.clone()
            },
            Some(&caps)
        )
        .is_err()
    );
    assert!(
        validate_exec_request(
            &SandboxExecRequest {
                db: Some(SandboxDbAttach {
                    db: DbName("prod".into()),
                    branch: BranchName::main(),
                }),
                ..good.clone()
            },
            Some(&caps)
        )
        .is_err()
    );

    // capture_layer requires BOTH allow_capture_layer AND capabilities.cas write.
    let mut no_cas_write = caps.clone();
    no_cas_write.cas = vec![CasOp::Read];
    assert!(validate_exec_request(&good, Some(&no_cas_write)).is_err());

    // Too many layers -> denied.
    assert!(
        validate_exec_request(
            &SandboxExecRequest {
                layers: vec![valid_digest; MAX_LAYERS_PER_SANDBOX + 1],
                ..good.clone()
            },
            Some(&caps)
        )
        .is_err()
    );

    // Start request requires port != 0.
    let mut start = SandboxStartRequest {
        cmd: vec!["node".into(), "server.js".into()],
        port: 0,
        idle_timeout_ms: 60_000,
        ..Default::default()
    };
    assert!(validate_start_request(&start, Some(&caps)).is_err());
    start.port = 3000;
    assert!(validate_start_request(&start, Some(&caps)).is_ok());

    // Deploy-time capability validation checks sandbox.databases & forbidden sandbox.egress.
    let mut known = KnownResources::default();
    let errs = validate_capabilities("service:conclave", None, &caps, [], [], &known);
    assert!(
        errs.iter()
            .any(|e| e.contains("missing database 'previews'")),
        "expected missing sandbox db error: {errs:?}"
    );
    known.add_database(DbName("previews".into()));
    assert!(validate_capabilities("service:conclave", None, &caps, [], [], &known).is_empty());

    // CapabilityGraph emits sandbox, sandbox:database, and sandbox:egress edges.
    let mut st = ClusterState::default();
    st.services.insert(
        ServiceName("conclave".into()),
        alakir_core::types::Service {
            name: ServiceName("conclave".into()),
            generation: 1,
            spec: ServiceSpec {
                name: ServiceName("conclave".into()),
                store_path: StorePath("/nix/store/abc-conclave".into()),
                exec: vec!["bin/conclave".into()],
                replicas: 1,
                routes: vec![],
                healthcheck: None,
                resources: Resources::new(256, 500),
                env: BTreeMap::new(),
                secrets: vec![],
                secret_env: BTreeMap::new(),
                databases: vec![],
                placement: BTreeMap::new(),
                strategy: Default::default(),
                internal_port: None,
                pre_deploy: None,
                capabilities: Some(caps),
                internal_ci: false,
                bundle_digest: None,
                app: None,
                environment: None,
            },
            history: vec![],
            failed_attempts: 0,
        },
    );
    let g = CapabilityGraph::from_state(&st);
    assert!(
        g.edges
            .iter()
            .any(|e| e.from == "service:conclave" && e.capability == "sandbox:exec+layer")
    );
    assert!(
        g.edges
            .iter()
            .any(|e| e.from == "service:conclave" && e.to == "db:previews")
    );
}

#[test]
fn pbt_sandbox_pool_concurrency_isolation_and_idle_reaping() {
    let mut rng = Rng(0x5A4D_B007);
    let node_cap = 6u32;
    let alloc_cap = 3u32;
    let mut pool = SandboxPoolState::new(node_cap);
    let mut now_ms = 1_000u64;
    let mut seq = 0u64;

    for _ in 0..300 {
        now_ms += (rng.usize(400) as u64) + 1;
        let alloc = AllocId((rng.usize(3) + 1) as u64);
        match rng.usize(5) {
            0 => {
                let before_total = pool.total_active();
                let before_alloc = pool.alloc_active(alloc);
                let res = pool.try_acquire_exec(alloc, alloc_cap);
                if before_total >= node_cap || before_alloc >= alloc_cap {
                    assert!(res.is_err());
                } else {
                    assert!(res.is_ok());
                }
            }
            1 => {
                pool.release_exec(alloc);
            }
            2 => {
                seq += 1;
                let id = format!("sb-{seq}");
                let meta = SandboxSessionMeta {
                    id: id.clone(),
                    alloc_id: alloc,
                    port: 3000,
                    last_used_ms: now_ms,
                    idle_timeout_ms: 1_000,
                };
                if pool.try_register_session(meta, alloc_cap).is_ok() {
                    // Cross-allocation isolation: another alloc MUST NOT touch or remove this session!
                    let other = AllocId((alloc.0 % 3) + 1);
                    assert!(pool.touch_session(&id, other, now_ms).is_none());
                    assert!(pool.remove_session(&id, other).is_none());
                    assert_eq!(pool.touch_session(&id, alloc, now_ms), Some(3000));
                }
            }
            3 => {
                let reaped = pool.reap_idle(now_ms);
                for id in &reaped {
                    assert!(!pool.sessions.contains_key(id));
                }
            }
            _ => {
                let _ = pool.drain_alloc(alloc);
                assert_eq!(pool.alloc_active(alloc), 0);
            }
        }
        // Global and per-allocation concurrency bounds NEVER exceeded.
        assert!(pool.total_active() <= node_cap);
        for a in 1..=3 {
            assert!(pool.alloc_active(AllocId(a)) <= alloc_cap);
        }
    }
}
