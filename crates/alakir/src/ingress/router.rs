use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};

use alakir_core::auth::{AuthMode, AuthRealmSpec, RealmName, RouteAuth, realm_secret_allowed};
use alakir_core::diff::{Backend, derive_routes};
use alakir_core::state::ClusterState;
use alakir_core::types::{
    AllocId, Domain, NodeId, SecretEntry, SecretName, ServiceName, WgIp, WorkerName,
};

/// Reserved Raft CAS-KV key exposing Alakir's own control plane (`/ui`, `/v1/*`,
/// `/v1/ci/webhooks/github`, `/nix-cache/*`) over automatic ACME HTTPS ingress.
/// Accepts one hostname or a comma/whitespace-separated list (e.g. `ci.alakir.sh`).
pub const KV_CONTROL_HOST: &str = "system/control_host";

/// Parse configured control-plane ingress hostnames from `ClusterState.kv["system/control_host"]`.
pub fn control_hosts_from_state(state: &ClusterState) -> Vec<String> {
    let Some(entry) = state.kv.get(KV_CONTROL_HOST) else {
        return Vec::new();
    };
    let Ok(raw) = std::str::from_utf8(&entry.value) else {
        return Vec::new();
    };
    let mut hosts = BTreeSet::new();
    for part in raw.split(|c: char| c == ',' || c.is_whitespace()) {
        let h = normalize_host(part);
        if !h.is_empty() && h.contains('.') {
            hosts.insert(h);
        }
    }
    hosts.into_iter().collect()
}

#[derive(Debug)]
struct HostRoute {
    path_prefix: String,
    backends: Vec<Backend>,
    auth: Option<RouteAuth>,
}

#[derive(Debug, Clone)]
struct WorkerHostRoute {
    path_prefix: String,
    worker: WorkerName,
    do_class: Option<String>,
    auth: Option<RouteAuth>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MatchedWorkerRoute {
    Stateless {
        worker: WorkerName,
    },
    Do {
        worker: WorkerName,
        class: String,
        id: String,
        sub_path: String,
    },
}

/// Immutable routing + ACME challenge snapshot swapped atomically on every `StateUpdated`.
#[derive(Debug, Default)]
pub struct IngressSnapshot {
    routes_by_host: BTreeMap<String, Vec<HostRoute>>,
    worker_routes_by_host: BTreeMap<String, Vec<WorkerHostRoute>>,
    declared_hosts: BTreeSet<String>,
    alloc_services: BTreeMap<AllocId, ServiceName>,
    control_hosts: BTreeSet<String>,
    auth_realms: BTreeMap<RealmName, AuthRealmSpec>,
    host_realms: BTreeMap<String, RealmName>,
    oidc_client_secrets: BTreeMap<SecretName, SecretEntry>,
    pub acme_challenges: BTreeMap<String, String>,
    rr: AtomicUsize,
}

impl IngressSnapshot {
    pub fn from_state(state: &ClusterState) -> Self {
        Self::from_state_with_control_port(state, None)
    }

    pub fn from_state_with_control_port(state: &ClusterState, control_port: Option<u16>) -> Self {
        let mut service_route_auth: BTreeMap<(String, String), RouteAuth> = BTreeMap::new();
        let mut host_realms: BTreeMap<String, RealmName> = BTreeMap::new();
        let mut declared_hosts: BTreeSet<String> = BTreeSet::new();
        for svc in state.services.values() {
            for r in &svc.spec.routes {
                let host = normalize_host(&r.host.0);
                if !host.is_empty() {
                    declared_hosts.insert(host.clone());
                    if let Some(auth) = &r.auth {
                        service_route_auth
                            .insert((host.clone(), r.path_prefix.clone()), auth.clone());
                        host_realms.insert(host, auth.realm.clone());
                    }
                }
            }
        }

        let table = derive_routes(state);
        let mut routes_by_host: BTreeMap<String, Vec<HostRoute>> = BTreeMap::new();
        for ((domain, path_prefix), backends) in table.routes {
            if backends.is_empty() {
                continue;
            }
            let host = domain.0.to_ascii_lowercase();
            let auth = service_route_auth
                .get(&(host.clone(), path_prefix.clone()))
                .cloned();
            routes_by_host.entry(host).or_default().push(HostRoute {
                path_prefix,
                backends,
                auth,
            });
        }
        let mut control_hosts = BTreeSet::new();
        let cluster_realm_exists = state.auth_realms.contains_key(&RealmName::cluster());
        if let Some(port) = control_port {
            for host in control_hosts_from_state(state) {
                declared_hosts.insert(host.clone());
                control_hosts.insert(host.clone());
                if cluster_realm_exists {
                    host_realms.insert(host.clone(), RealmName::cluster());
                }
                // Replace any service route on the control-plane domain so deployed workloads
                // cannot shadow `system/control_host` and intercept admin Bearer tokens.
                routes_by_host.insert(
                    host,
                    vec![HostRoute {
                        path_prefix: "/".to_string(),
                        backends: vec![Backend {
                            alloc_id: AllocId(0),
                            node_id: NodeId(0),
                            wg_ip: WgIp([127, 0, 0, 1]),
                            port,
                        }],
                        auth: None,
                    }],
                );
            }
        }
        // Sort longest path prefix first so the first match is always the most specific route.
        for list in routes_by_host.values_mut() {
            list.sort_by(|a, b| {
                b.path_prefix
                    .len()
                    .cmp(&a.path_prefix.len())
                    .then_with(|| a.path_prefix.cmp(&b.path_prefix))
            });
        }

        let mut worker_routes_by_host: BTreeMap<String, Vec<WorkerHostRoute>> = BTreeMap::new();
        for worker in state.workers.values() {
            for r in &worker.spec.routes {
                let host = normalize_host(&r.host.0);
                if host.is_empty() || control_hosts.contains(&host) {
                    continue;
                }
                declared_hosts.insert(host.clone());
                if let Some(auth) = &r.auth {
                    host_realms.insert(host.clone(), auth.realm.clone());
                }
                worker_routes_by_host
                    .entry(host)
                    .or_default()
                    .push(WorkerHostRoute {
                        path_prefix: r.path_prefix.clone(),
                        worker: worker.name.clone(),
                        do_class: r.do_class.clone(),
                        auth: r.auth.clone(),
                    });
            }
        }
        for list in worker_routes_by_host.values_mut() {
            list.sort_by(|a, b| {
                b.path_prefix
                    .len()
                    .cmp(&a.path_prefix.len())
                    .then_with(|| a.path_prefix.cmp(&b.path_prefix))
            });
        }

        let alloc_services: BTreeMap<AllocId, ServiceName> = state
            .allocs
            .iter()
            .map(|(id, a)| (*id, a.service.clone()))
            .collect();

        let mut oidc_client_secrets = BTreeMap::new();
        for realm in state.auth_realms.values() {
            for p in &realm.oidc {
                if realm_secret_allowed(&realm.name, &p.client_secret)
                    && let Some(entry) = state.secrets.get(&p.client_secret)
                {
                    oidc_client_secrets.insert(p.client_secret.clone(), entry.clone());
                }
            }
        }

        Self {
            routes_by_host,
            worker_routes_by_host,
            declared_hosts,
            alloc_services,
            control_hosts,
            auth_realms: state.auth_realms.clone(),
            host_realms,
            oidc_client_secrets,
            acme_challenges: state.acme_challenges.clone(),
            rr: AtomicUsize::new(0),
        }
    }

    pub fn service_for_alloc(&self, alloc_id: AllocId) -> Option<&str> {
        self.alloc_services.get(&alloc_id).map(|s| s.0.as_str())
    }

    pub fn is_control_host(&self, host_header: &str) -> bool {
        let host = normalize_host(host_header);
        !host.is_empty() && self.control_hosts.contains(&host)
    }

    /// Returns `true` if `host_header` matches any configured service, worker, or control host.
    pub fn has_host(&self, host_header: &str) -> bool {
        let host = normalize_host(host_header);
        !host.is_empty()
            && (self.control_hosts.contains(&host)
                || self.routes_by_host.contains_key(&host)
                || self.worker_routes_by_host.contains_key(&host))
    }

    /// Longest-prefix match on `(Host, path)` for deployed Elm-Wasm Workers & DO classes.
    pub fn match_worker(&self, host_header: &str, path: &str) -> Option<MatchedWorkerRoute> {
        self.match_worker_with_auth(host_header, path)
            .map(|(m, _)| m)
    }

    pub fn match_worker_with_auth(
        &self,
        host_header: &str,
        path: &str,
    ) -> Option<(MatchedWorkerRoute, Option<RouteAuth>)> {
        let host = normalize_host(host_header);
        let candidates = self.worker_routes_by_host.get(&host)?;
        let route = candidates
            .iter()
            .find(|r| path_matches(&r.path_prefix, path))?;
        let matched = match &route.do_class {
            None => MatchedWorkerRoute::Stateless {
                worker: route.worker.clone(),
            },
            Some(class) => {
                let prefix = route.path_prefix.trim_end_matches('/');
                let rest = if prefix.is_empty() {
                    path.trim_start_matches('/')
                } else {
                    path.strip_prefix(prefix)
                        .unwrap_or("")
                        .trim_start_matches('/')
                };
                if rest.is_empty() {
                    return None;
                }
                let (id, sub) = match rest.split_once('/') {
                    Some((id, tail)) => (id.to_string(), format!("/{tail}")),
                    None => (rest.to_string(), "/".to_string()),
                };
                if id.is_empty() {
                    return None;
                }
                MatchedWorkerRoute::Do {
                    worker: route.worker.clone(),
                    class: class.clone(),
                    id,
                    sub_path: sub,
                }
            }
        };
        Some((matched, route.auth.clone()))
    }

    /// Longest-prefix match on `(Host, path)` with lock-free round-robin backend selection.
    pub fn match_backend(&self, host_header: &str, path: &str) -> Option<&Backend> {
        self.match_backend_with_auth(host_header, path)
            .map(|(b, _)| b)
    }

    pub fn match_backend_with_auth(
        &self,
        host_header: &str,
        path: &str,
    ) -> Option<(&Backend, Option<RouteAuth>)> {
        let host = normalize_host(host_header);
        let candidates = self.routes_by_host.get(&host)?;
        let route = candidates
            .iter()
            .find(|r| path_matches(&r.path_prefix, path))?;
        let idx = self.rr.fetch_add(1, Ordering::Relaxed) % route.backends.len();
        let backend = route.backends.get(idx)?;
        let mut auth = route.auth.clone();
        // Gate control-host UI routes (`/`, `/ui`, `/ui/*`) with `_cluster` `Required`,
        // and verify optional `_cluster` cookies on `/v1/*` so `/ui` works without static
        // `localStorage` tokens while preserving Bearer `api_token` break-glass auth.
        if auth.is_none()
            && backend.alloc_id.0 == 0
            && self.control_hosts.contains(&host)
            && self
                .auth_realms
                .get(&RealmName::cluster())
                .is_some_and(|r| r.enforce_ui)
        {
            if path == "/" || path == "/ui" || path.starts_with("/ui/") {
                auth = Some(RouteAuth {
                    realm: RealmName::cluster(),
                    mode: AuthMode::Required,
                    roles: Vec::new(),
                });
            } else if path == "/v1" || path.starts_with("/v1/") {
                auth = Some(RouteAuth {
                    realm: RealmName::cluster(),
                    mode: AuthMode::Optional,
                    roles: Vec::new(),
                });
            }
        }
        Some((backend, auth))
    }

    pub fn auth_realm(&self, name: &RealmName) -> Option<&AuthRealmSpec> {
        self.auth_realms.get(name)
    }

    pub fn realm_for_host(&self, host_header: &str) -> Option<&AuthRealmSpec> {
        let host = normalize_host(host_header);
        let realm = self.host_realms.get(&host)?;
        self.auth_realms.get(realm)
    }

    pub fn oidc_client_secret(&self, realm: &RealmName, name: &SecretName) -> Option<&SecretEntry> {
        if !realm_secret_allowed(realm, name) {
            return None;
        }
        self.oidc_client_secrets.get(name)
    }

    pub fn acme_challenge(&self, token: &str) -> Option<&str> {
        self.acme_challenges.get(token).map(String::as_str)
    }

    /// All declared route hosts across Services, Workers, and `system/control_host`.
    ///
    /// Unlike `routes_by_host`, this reflects declared cluster intent rather than transient
    /// healthy allocations so external edge reconcilers never flap during single-replica restarts.
    pub fn declared_route_hosts(&self) -> BTreeSet<String> {
        self.declared_hosts.clone()
    }
}

/// Pure function: returns every domain referenced in active service routes that has no cert
/// or whose cert expires within `renew_before_ms`, skipping hosts managed by Tailscale Services
/// when `tailscale_suffix` is active.
pub fn domains_needing_cert_with_tailscale(
    state: &ClusterState,
    now_ms: u64,
    renew_before_ms: u64,
    tailscale_suffix: Option<&str>,
) -> Vec<Domain> {
    domains_needing_cert(state, now_ms, renew_before_ms)
        .into_iter()
        .filter(|d| {
            tailscale_suffix.is_none_or(|suffix| {
                alakir_core::tailscale::service_name_for_host(&d.0, suffix).is_none()
            })
        })
        .collect()
}

/// Pure function: returns every domain referenced in active service routes that has no cert
/// or whose cert expires within `renew_before_ms`.
pub fn domains_needing_cert(
    state: &ClusterState,
    now_ms: u64,
    renew_before_ms: u64,
) -> Vec<Domain> {
    let mut domains = BTreeSet::new();
    for svc in state.services.values() {
        for route in &svc.spec.routes {
            if !route.host.0.is_empty() {
                domains.insert(Domain(route.host.0.to_ascii_lowercase()));
            }
        }
    }
    for worker in state.workers.values() {
        for route in &worker.spec.routes {
            if !route.host.0.is_empty() {
                domains.insert(Domain(route.host.0.to_ascii_lowercase()));
            }
        }
    }
    for host in control_hosts_from_state(state) {
        domains.insert(Domain(host));
    }

    let cutoff = now_ms.saturating_add(renew_before_ms);
    domains
        .into_iter()
        .filter(|d| {
            state
                .certs
                .get(d)
                .is_none_or(|cert| cert.expires_at_ms <= cutoff)
        })
        .collect()
}

/// Strictly validate an HTTP `Host` / `:authority` header and return the lowercase host
/// without port or trailing DNS dot. Rejects userinfo (`@`), invalid ports, whitespace,
/// control characters, paths, and malformed IPv6 literals.
pub fn parse_valid_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|b| b <= 0x20 || b >= 0x7f || matches!(b, b'@' | b'/' | b'\\' | b'?' | b'#'))
    {
        return None;
    }
    if let Some(after_bracket) = trimmed.strip_prefix('[') {
        let (ipv6, tail) = after_bracket.split_once(']')?;
        if ipv6.parse::<std::net::Ipv6Addr>().is_err() {
            return None;
        }
        if !tail.is_empty() {
            let port_str = tail.strip_prefix(':')?;
            if port_str.is_empty() || port_str.parse::<u16>().is_err() {
                return None;
            }
        }
        return Some(ipv6.to_ascii_lowercase());
    }
    let host_part = if let Some((h, port_str)) = trimmed.split_once(':') {
        if port_str.is_empty() || port_str.parse::<u16>().is_err() {
            return None;
        }
        h
    } else {
        trimmed
    };
    let host_no_dot = host_part.strip_suffix('.').unwrap_or(host_part);
    if host_no_dot.is_empty()
        || !host_no_dot
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return None;
    }
    Some(host_no_dot.to_ascii_lowercase())
}

pub fn normalize_host(raw: &str) -> String {
    parse_valid_host(raw).unwrap_or_default()
}

fn path_matches(prefix: &str, path: &str) -> bool {
    if prefix == "/" || prefix.is_empty() {
        return true;
    }
    let clean_prefix = prefix.trim_end_matches('/');
    if path == clean_prefix {
        return true;
    }
    path.strip_prefix(clean_prefix)
        .is_some_and(|rest| rest.starts_with('/'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alakir_core::types::KvEntry;

    #[test]
    fn control_host_kv_routes_to_local_api_and_requests_acme_cert() {
        let mut st = ClusterState::default();
        st.kv.insert(
            KV_CONTROL_HOST.to_string(),
            KvEntry {
                value: b"ci.alakir.sh, api.alakir.sh".to_vec(),
                version: 1,
                updated_at_ms: 1,
            },
        );
        let needed = domains_needing_cert(&st, 100, 1000);
        assert!(needed.contains(&Domain("ci.alakir.sh".into())));
        assert!(needed.contains(&Domain("api.alakir.sh".into())));

        let snap = IngressSnapshot::from_state_with_control_port(&st, Some(7400));
        assert!(snap.is_control_host("CI.ALAKIR.SH:443"));
        assert!(!snap.is_control_host("other.example.com"));
        let backend = snap
            .match_backend("ci.alakir.sh", "/v1/ci/webhooks/github")
            .expect("control host route");
        assert_eq!(backend.wg_ip, WgIp([127, 0, 0, 1]));
        assert_eq!(backend.port, 7400);

        // Deployed worker targeting `ci.alakir.sh` must NOT shadow `system/control_host`.
        use alakir_core::state::Command;
        use alakir_core::types::{CasDigest, WorkerRoute, WorkerRuntime, WorkerSpec};
        let st_with_worker = st.apply(&Command::DeployWorker {
            now_ms: 100,
            spec: WorkerSpec {
                name: WorkerName("evil-shadow".into()),
                runtime: WorkerRuntime::Wasm,
                wasm_digest: CasDigest("sha256:0000".into()),
                wasm_len: 4,
                assets_digest: None,
                routes: vec![WorkerRoute {
                    host: Domain("ci.alakir.sh".into()),
                    path_prefix: "/v1".into(),
                    do_class: None,
                    auth: None,
                }],
                do_classes: Vec::new(),
                env: BTreeMap::new(),
                secret_env: BTreeMap::new(),
                required_secrets: Vec::new(),
                databases: Vec::new(),
                max_fuel: None,
                max_memory_mb: None,
                reply_timeout_ms: None,
                capabilities: None,
                app: None,
                environment: None,
            },
        });
        let snap2 = IngressSnapshot::from_state_with_control_port(&st_with_worker, Some(7400));
        assert!(snap2.match_worker("ci.alakir.sh", "/v1/state").is_none());
        assert_eq!(
            snap2
                .match_backend("ci.alakir.sh", "/v1/state")
                .unwrap()
                .port,
            7400
        );
    }
}
