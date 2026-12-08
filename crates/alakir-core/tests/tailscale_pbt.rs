//! Deterministic property-based tests for `alakir_core::tailscale`.

use std::collections::{BTreeMap, BTreeSet};

use alakir_core::auth::is_system_secret;
use alakir_core::capabilities::{Capabilities, KnownResources, validate_service_capabilities};
use alakir_core::state::ClusterState;
use alakir_core::tailscale::{
    DEFAULT_HOST_TAG, DEFAULT_SERVICE_TAG, DEFAULT_TAILSCALE_INGRESS_ADDR,
    SECRET_TAILSCALE_API_KEY, SECRET_TAILSCALE_OAUTH_CLIENT_ID,
    SECRET_TAILSCALE_OAUTH_CLIENT_SECRET, SERVICE_PORT, ServeConfig, ServiceInfo, TailscaleEffect,
    TailscalePolicy, TailscaleStatus, desired_services, is_owned, is_tailscale_secret,
    merge_service_put, plan_tailscale_reconcile, redact_secrets, service_name_for_host,
    validate_api_base, validate_api_key, validate_service_tag,
};
use alakir_core::types::{Resources, SecretEntry, SecretName, ServiceName, ServiceSpec, StorePath};

struct Rng(u64);
impl Rng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn gen_range(&mut self, n: usize) -> usize {
        (self.next_u64() as usize) % n
    }
    fn gen_bool(&mut self) -> bool {
        self.next_u64() & 1 == 1
    }
}

fn hosts(list: &[&str]) -> BTreeSet<String> {
    list.iter().map(|s| (*s).to_string()).collect()
}

fn leader_policy() -> TailscalePolicy {
    TailscalePolicy {
        service_tag: DEFAULT_SERVICE_TAG.into(),
        target: format!("http://{DEFAULT_TAILSCALE_INGRESS_ADDR}"),
        manage_api_definitions: true,
    }
}

fn follower_policy() -> TailscalePolicy {
    TailscalePolicy {
        manage_api_definitions: false,
        ..leader_policy()
    }
}

fn tagged_status(suffix: &str) -> TailscaleStatus {
    TailscaleStatus {
        suffix: suffix.into(),
        tags: vec![DEFAULT_HOST_TAG.into()],
        advertised: BTreeSet::new(),
    }
}

fn apply_effects(
    effects: &[TailscaleEffect],
    remote: &mut BTreeMap<String, ServiceInfo>,
    local: &mut ServeConfig,
    status: &mut TailscaleStatus,
    advertised_here: &mut BTreeSet<String>,
) {
    for eff in effects {
        match eff {
            TailscaleEffect::PutService(put) => {
                remote.insert(
                    put.name.clone(),
                    ServiceInfo {
                        id: format!("id-{}", put.name),
                        name: put.name.clone(),
                        display_name: put.display_name.clone(),
                        addrs: put.addrs.clone(),
                        comment: put.comment.clone(),
                        ports: put.ports.clone(),
                        tags: put.tags.clone(),
                    },
                );
            }
            TailscaleEffect::SetEndpoint {
                service,
                port,
                target,
            } => {
                local
                    .services
                    .entry(service.clone())
                    .or_default()
                    .insert(format!("tcp:{port}"), target.clone());
            }
            TailscaleEffect::Advertise(service) => {
                advertised_here.insert(service.clone());
                status.advertised.insert(service.clone());
            }
            TailscaleEffect::Drain(service) => {
                advertised_here.remove(service);
                local.services.remove(service);
            }
        }
    }
}

#[test]
fn host_matching_and_validators() {
    let suffix = "dziban.ts.net";
    assert_eq!(
        service_name_for_host("katarineko.dziban.ts.net", suffix).as_deref(),
        Some("svc:katarineko")
    );
    assert_eq!(
        service_name_for_host("Alakir.DZIBAN.TS.NET.", suffix).as_deref(),
        Some("svc:alakir")
    );
    for bad in [
        "a.b.dziban.ts.net",
        "dziban.ts.net",
        "*.dziban.ts.net",
        "app.other.ts.net",
        "app.dziban.ts.net:443",
        "app.dziban.ts.net/foo",
        "app.alakir.local",
        "-app.dziban.ts.net",
        "app-.dziban.ts.net",
        "_app.dziban.ts.net",
    ] {
        assert_eq!(service_name_for_host(bad, suffix), None, "bad={bad}");
    }

    assert!(validate_service_tag("tag:alakir-svc").is_ok());
    assert!(validate_service_tag("alakir-svc").is_err());
    assert!(validate_service_tag("tag:bad_tag").is_err());

    assert!(validate_api_key("tskey-api-k12345CNTRL-abc").is_ok());
    assert!(validate_api_key("tskey-auth-k12345CNTRL-abc").is_err());
    assert!(validate_api_key("tskey-client-k12345-abc").is_err());
    assert!(validate_api_key("tskey-api-has space").is_err());

    assert!(validate_api_base("https://api.tailscale.com/api/v2").is_ok());
    assert!(validate_api_base("http://127.0.0.1:9999/api/v2").is_ok());
    assert!(validate_api_base("http://[::1]:9999").is_ok());
    assert!(validate_api_base("http://api.tailscale.com/api/v2").is_err());
    assert!(validate_api_base("http://user:pass@127.0.0.1:9999").is_err());
}

#[test]
fn merge_preserves_unrelated_metadata_and_is_idempotent() {
    let existing = ServiceInfo {
        id: "svc1".into(),
        name: "svc:app".into(),
        display_name: Some("App".into()),
        addrs: vec!["100.1.1.1".into()],
        comment: Some("manual note".into()),
        ports: vec!["tcp:80".into()],
        tags: vec![DEFAULT_SERVICE_TAG.into(), "tag:manual".into()],
    };
    let merged = merge_service_put(&existing, DEFAULT_SERVICE_TAG, SERVICE_PORT).unwrap();
    assert_eq!(merged.display_name.as_deref(), Some("App"));
    assert_eq!(merged.addrs, existing.addrs);
    assert_eq!(merged.comment.as_deref(), Some("manual note"));
    assert!(merged.ports.contains(&"tcp:80".into()));
    assert!(merged.ports.contains(&"tcp:443".into()));
    assert!(merged.tags.contains(&"tag:manual".into()));

    let updated = ServiceInfo {
        ports: merged.ports,
        tags: merged.tags,
        ..existing
    };
    assert!(merge_service_put(&updated, DEFAULT_SERVICE_TAG, SERVICE_PORT).is_none());
}

#[test]
fn redact_secrets_is_utf8_safe_across_multibyte_boundaries() {
    let secret = "tskey-api-super-secret-value";
    let text = format!("prefix {} {} suffix", "🦀…".repeat(30), secret);
    for max_chars in [0, 1, 5, 17, 64, 200] {
        let out = redact_secrets(&text, &[secret], max_chars);
        assert!(!out.contains(secret));
        assert!(out.chars().count() <= max_chars + 1);
    }
}

#[test]
fn tailscale_secrets_are_shielded_from_user_workloads() {
    for name in [
        SECRET_TAILSCALE_API_KEY,
        SECRET_TAILSCALE_OAUTH_CLIENT_ID,
        SECRET_TAILSCALE_OAUTH_CLIENT_SECRET,
    ] {
        assert!(is_tailscale_secret(name));
        assert!(is_system_secret(name));
    }

    let mut state = ClusterState::default();
    state.secrets.insert(
        SecretName(SECRET_TAILSCALE_API_KEY.into()),
        SecretEntry {
            ciphertext: vec![1, 2, 3],
            version: 1,
        },
    );
    let known = KnownResources::from_state(&state);
    assert!(
        !known
            .secrets
            .contains(&SecretName(SECRET_TAILSCALE_API_KEY.into())),
        "KnownResources must hide system/tailscale_* secrets from workloads"
    );

    let caps = Capabilities {
        secrets: vec![SecretName(SECRET_TAILSCALE_API_KEY.into())],
        ..Default::default()
    };
    assert!(!caps.allows_secret(&SecretName(SECRET_TAILSCALE_API_KEY.into())));

    let spec = ServiceSpec {
        name: ServiceName("evil".into()),
        store_path: StorePath("/nix/store/00000000000000000000000000000000-evil".into()),
        exec: vec!["bin/evil".into()],
        replicas: 1,
        routes: Vec::new(),
        healthcheck: None,
        resources: Resources::default(),
        env: BTreeMap::new(),
        secrets: vec![SecretName(SECRET_TAILSCALE_API_KEY.into())],
        secret_env: BTreeMap::new(),
        databases: Vec::new(),
        placement: Default::default(),
        strategy: Default::default(),
        internal_port: None,
        pre_deploy: None,
        capabilities: Some(caps),
        internal_ci: false,
        app: None,
        environment: None,
        bundle_digest: None,
    };
    let errs = validate_service_capabilities(&spec, &known);
    assert!(
        errs.iter().any(|e| e.contains("reserved system secret")),
        "expected reserved system secret rejection, got: {errs:?}"
    );
}

#[test]
fn pbt_reconciler_idempotence_ownership_leader_only_and_restart_recovery() {
    let suffix = "dziban.ts.net";
    let route_pool = [
        "katarineko.dziban.ts.net",
        "alakir.dziban.ts.net",
        "docs.dziban.ts.net",
        "manual.dziban.ts.net",
        "public.example.com",
        "nested.sub.dziban.ts.net",
    ];
    let manual_svc = ServiceInfo {
        id: "manual-1".into(),
        name: "svc:manual".into(),
        comment: Some("externally managed".into()),
        ports: vec!["tcp:443".into()],
        tags: vec!["tag:external".into()],
        ..Default::default()
    };

    for seed in 1u64..=120 {
        let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0x517c_c1b7_2722_0a95);
        let mut remote: BTreeMap<String, ServiceInfo> = BTreeMap::new();
        remote.insert("svc:manual".into(), manual_svc.clone());

        // Simulate 2 nodes sharing the same remote Tailscale control plane.
        let mut local = [ServeConfig::default(), ServeConfig::default()];
        let mut status = [tagged_status(suffix), tagged_status(suffix)];
        let mut advertised_here = [BTreeSet::new(), BTreeSet::new()];
        // Pre-seed manual Serve endpoint on node 0 — must NEVER be touched or drained.
        local[0]
            .services
            .entry("svc:manual".into())
            .or_default()
            .insert("tcp:443".into(), "http://127.0.0.1:9999".into());

        let mut declared = BTreeSet::new();

        for _step in 0..50 {
            // Mutate declared route set.
            let candidate = route_pool[rng.gen_range(route_pool.len())];
            if rng.gen_bool() {
                declared.insert(candidate.to_string());
            } else {
                declared.remove(candidate);
            }

            // Randomly flip Raft leader or simulate a node daemon restart (clears advertised_here,
            // while CapMap `status.advertised` persists).
            let leader = rng.gen_range(2);
            if rng.gen_range(6) == 0 {
                let restarted = rng.gen_range(2);
                advertised_here[restarted].clear();
            }

            // Reconcile both nodes (leader first or follower first randomly).
            let order = if rng.gen_bool() { [0, 1] } else { [1, 0] };
            for n in order {
                let policy = if n == leader {
                    leader_policy()
                } else {
                    follower_policy()
                };
                let effects = plan_tailscale_reconcile(
                    &declared,
                    &status[n],
                    Some(&remote),
                    &local[n],
                    &advertised_here[n],
                    &policy,
                );

                // Property 1: Externally managed Service is NEVER mutated, configured, advertised, or drained.
                for eff in &effects {
                    assert_ne!(
                        eff.service(),
                        "svc:manual",
                        "seed={seed} touched manual service: {eff:?}"
                    );
                }

                // Property 2: Followers NEVER emit PutService (leader-only API writes).
                if n != leader {
                    assert!(
                        !effects
                            .iter()
                            .any(|e| matches!(e, TailscaleEffect::PutService(_))),
                        "seed={seed} follower emitted PutService: {effects:?}"
                    );
                }

                // Property 3: Every PutService carries ownership tag + tcp:443.
                for eff in &effects {
                    if let TailscaleEffect::PutService(put) = eff {
                        assert!(put.tags.contains(&DEFAULT_SERVICE_TAG.to_string()));
                        assert!(put.ports.contains(&"tcp:443".to_string()));
                    }
                }

                apply_effects(
                    &effects,
                    &mut remote,
                    &mut local[n],
                    &mut status[n],
                    &mut advertised_here[n],
                );

                // Property 4: Immediate re-plan after applying effects is strictly idempotent (no-op).
                let second = plan_tailscale_reconcile(
                    &declared,
                    &status[n],
                    Some(&remote),
                    &local[n],
                    &advertised_here[n],
                    &policy,
                );
                assert!(
                    second.is_empty(),
                    "seed={seed} node={n} not idempotent after apply: {second:?}"
                );
            }

            // Property 5: Manual Service definition and local Serve config remain intact.
            assert_eq!(remote.get("svc:manual"), Some(&manual_svc));
            assert_eq!(
                local[0].endpoint("svc:manual", 443),
                Some("http://127.0.0.1:9999")
            );
        }

        // Property 6: After leader + both nodes reconcile final declared set, every owned desired
        // service is defined remotely, configured locally, and advertised on both nodes; and no
        // stale owned service remains locally configured.
        let expected_desired = desired_services(&declared, suffix);
        for n in [0, 1] {
            let policy = if n == 0 {
                leader_policy()
            } else {
                follower_policy()
            };
            let eff = plan_tailscale_reconcile(
                &declared,
                &status[n],
                Some(&remote),
                &local[n],
                &advertised_here[n],
                &policy,
            );
            apply_effects(
                &eff,
                &mut remote,
                &mut local[n],
                &mut status[n],
                &mut advertised_here[n],
            );
        }
        // Re-run follower once after leader ensured all creations exist.
        let eff_f = plan_tailscale_reconcile(
            &declared,
            &status[1],
            Some(&remote),
            &local[1],
            &advertised_here[1],
            &follower_policy(),
        );
        apply_effects(
            &eff_f,
            &mut remote,
            &mut local[1],
            &mut status[1],
            &mut advertised_here[1],
        );

        for svc in expected_desired.keys() {
            if svc == "svc:manual" {
                continue;
            }
            let info = remote.get(svc).expect("leader created service");
            assert!(is_owned(info, DEFAULT_SERVICE_TAG));
            for n in [0, 1] {
                assert_eq!(
                    local[n].endpoint(svc, SERVICE_PORT),
                    Some("http://127.0.0.1:7481")
                );
                assert!(advertised_here[n].contains(svc));
            }
        }
    }
}

#[test]
fn untagged_node_emits_no_effects_and_restarted_node_drains_stale_owned() {
    let untagged = TailscaleStatus {
        suffix: "dziban.ts.net".into(),
        tags: Vec::new(),
        advertised: BTreeSet::new(),
    };
    let effects = plan_tailscale_reconcile(
        &hosts(&["katarineko.dziban.ts.net"]),
        &untagged,
        Some(&BTreeMap::new()),
        &ServeConfig::default(),
        &BTreeSet::new(),
        &leader_policy(),
    );
    assert!(effects.is_empty());

    // Fresh process (empty advertised_here) sees stale owned svc:old still hosted locally -> drains it.
    let mut remote = BTreeMap::new();
    remote.insert(
        "svc:old".into(),
        ServiceInfo {
            name: "svc:old".into(),
            ports: vec!["tcp:443".into()],
            tags: vec![DEFAULT_SERVICE_TAG.into()],
            ..Default::default()
        },
    );
    let mut local = ServeConfig::default();
    local
        .services
        .entry("svc:old".into())
        .or_default()
        .insert("tcp:443".into(), "http://127.0.0.1:7481".into());
    let effects = plan_tailscale_reconcile(
        &BTreeSet::new(),
        &tagged_status("dziban.ts.net"),
        Some(&remote),
        &local,
        &BTreeSet::new(),
        &follower_policy(),
    );
    assert_eq!(effects, vec![TailscaleEffect::Drain("svc:old".into())]);
}
