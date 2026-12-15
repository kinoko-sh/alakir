//! Deny-by-default Capability model, fail-closed deploy-time validation, and live Capability Graph.
//!
//! Pure, sans-IO logic shared identically between:
//! - Deploy-time validation (`alakir deploy` / `POST /v1/apps/deploy` / `ClusterState::apply_mut`)
//! - Wasm runtime enforcement (`DoRuntime` on every `Cmd`)
//! - Nix/systemd runtime enforcement (`ALAKIR_SOCK` Unix socket daemon)
//! - Introspection (`GET /v1/graph` / `alakir graph`)

use std::collections::{BTreeMap, BTreeSet};

use crate::sandbox::SandboxCapability;
use crate::state::ClusterState;
use crate::streams::TELEMETRY_STREAM;
use crate::types::{
    DbName, JobSpec, SecretName, ServiceName, ServiceSpec, StreamName, WorkerName, WorkerSpec,
};

/// Allowed Content-Addressable Store operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "lowercase"))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub enum CasOp {
    Read,
    Write,
}

/// Allowed Durable Object / Workflow inter-actor operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "lowercase"))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub enum DoOp {
    Call,
    Cast,
}

/// Allowed Alakir Stream operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "lowercase"))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub enum StreamOp {
    Produce,
    Consume,
}

/// Declaration granting access to an Alakir Stream.
///
/// Accepts both structured form `{ stream = "events", ops = ["produce"] }` and shorthand string
/// `"events"` (which defaults `ops` to `["produce", "consume"]`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct StreamCapability {
    pub stream: StreamName,
    pub ops: Vec<StreamOp>,
}

impl StreamCapability {
    pub fn all(stream: impl Into<String>) -> Self {
        Self {
            stream: StreamName(stream.into()),
            ops: vec![StreamOp::Produce, StreamOp::Consume],
        }
    }

    pub fn new(stream: impl Into<String>, ops: Vec<StreamOp>) -> Self {
        Self {
            stream: StreamName(stream.into()),
            ops: if ops.is_empty() {
                vec![StreamOp::Produce, StreamOp::Consume]
            } else {
                ops
            },
        }
    }

    pub fn effective_ops(&self) -> &[StreamOp] {
        if self.ops.is_empty() {
            &[StreamOp::Produce, StreamOp::Consume]
        } else {
            &self.ops
        }
    }

    pub fn matches(&self, target: &StreamName, op: StreamOp) -> bool {
        self.effective_ops().contains(&op) && (self.stream.0 == "*" || &self.stream == target)
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for StreamCapability {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        #[derive(serde::Serialize)]
        struct Helper<'a> {
            stream: &'a StreamName,
            ops: &'a [StreamOp],
        }
        Helper {
            stream: &self.stream,
            ops: self.effective_ops(),
        }
        .serialize(serializer)
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for StreamCapability {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use serde::de::{self, MapAccess, Visitor};
        use std::fmt;

        struct StreamCapVisitor;

        impl<'de> Visitor<'de> for StreamCapVisitor {
            type Value = StreamCapability;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a stream name string or object { stream, ops? }")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(StreamCapability::all(v))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut stream: Option<StreamName> = None;
                let mut ops: Option<Vec<StreamOp>> = None;
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "stream" | "name" => stream = Some(map.next_value()?),
                        "ops" => ops = Some(map.next_value()?),
                        _ => {
                            let _: serde::de::IgnoredAny = map.next_value()?;
                        }
                    }
                }
                let stream = stream.ok_or_else(|| de::Error::missing_field("stream"))?;
                Ok(StreamCapability::new(
                    stream.0,
                    ops.unwrap_or_else(|| vec![StreamOp::Produce, StreamOp::Consume]),
                ))
            }
        }

        deserializer.deserialize_any(StreamCapVisitor)
    }
}

/// Declaration granting access to a Durable Object or Workflow class.
///
/// Accepts both structured form `{ class = "user", worker = "app", ops = ["call"] }` and
/// shorthand strings `"user"` or `"app/user"` (which default `ops` to `["call", "cast"]`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct DoCapability {
    pub worker: Option<WorkerName>,
    pub class: String,
    pub ops: Vec<DoOp>,
}

/// Returns `true` for built-in system Durable Object namespaces (`_ci`, `_temporal`) that
/// must never be granted to user workloads via wildcards or public specs.
pub fn is_system_do_worker(worker: &str) -> bool {
    matches!(worker, "_ci" | "_temporal")
}

impl DoCapability {
    pub fn all(class: impl Into<String>) -> Self {
        Self {
            worker: None,
            class: class.into(),
            ops: vec![DoOp::Call, DoOp::Cast],
        }
    }

    pub fn with_worker(
        worker: impl Into<String>,
        class: impl Into<String>,
        ops: Vec<DoOp>,
    ) -> Self {
        Self {
            worker: Some(WorkerName(worker.into())),
            class: class.into(),
            ops: if ops.is_empty() {
                vec![DoOp::Call, DoOp::Cast]
            } else {
                ops
            },
        }
    }

    pub fn effective_ops(&self) -> &[DoOp] {
        if self.ops.is_empty() {
            &[DoOp::Call, DoOp::Cast]
        } else {
            &self.ops
        }
    }

    pub fn matches(
        &self,
        self_worker: Option<&WorkerName>,
        target_worker: &WorkerName,
        target_class: &str,
        op: DoOp,
    ) -> bool {
        if !self.effective_ops().contains(&op) {
            return false;
        }
        let class_ok = self.class == "*" || self.class == target_class;
        if !class_ok {
            return false;
        }
        let target_is_system = is_system_do_worker(&target_worker.0);
        let caller_is_same_system = self_worker == Some(target_worker);
        match &self.worker {
            Some(w) if w.0 == "*" => !target_is_system || caller_is_same_system,
            Some(w) => w == target_worker,
            None => match self_worker {
                Some(sw) => sw == target_worker,
                // Fail closed: non-worker workloads (Services/Jobs) must explicitly name `worker`.
                None => false,
            },
        }
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for DoCapability {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        #[derive(serde::Serialize)]
        struct Helper<'a> {
            #[serde(skip_serializing_if = "Option::is_none")]
            worker: &'a Option<WorkerName>,
            class: &'a str,
            ops: &'a [DoOp],
        }
        Helper {
            worker: &self.worker,
            class: &self.class,
            ops: self.effective_ops(),
        }
        .serialize(serializer)
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for DoCapability {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use serde::de::{self, MapAccess, Visitor};
        use std::fmt;

        struct DoCapVisitor;

        impl<'de> Visitor<'de> for DoCapVisitor {
            type Value = DoCapability;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a DO class string (\"class\" or \"worker/class\") or object { class, worker?, ops? }")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                if let Some((w, c)) = v.split_once('/') {
                    Ok(DoCapability {
                        worker: Some(WorkerName(w.to_string())),
                        class: c.to_string(),
                        ops: vec![DoOp::Call, DoOp::Cast],
                    })
                } else {
                    Ok(DoCapability {
                        worker: None,
                        class: v.to_string(),
                        ops: vec![DoOp::Call, DoOp::Cast],
                    })
                }
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut worker: Option<WorkerName> = None;
                let mut class: Option<String> = None;
                let mut ops: Option<Vec<DoOp>> = None;
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "worker" => worker = map.next_value()?,
                        "class" => class = Some(map.next_value()?),
                        "ops" => ops = Some(map.next_value()?),
                        _ => {
                            let _: serde::de::IgnoredAny = map.next_value()?;
                        }
                    }
                }
                let class = class.ok_or_else(|| de::Error::missing_field("class"))?;
                let mut ops = ops.unwrap_or_else(|| vec![DoOp::Call, DoOp::Cast]);
                if ops.is_empty() {
                    ops = vec![DoOp::Call, DoOp::Cast];
                }
                Ok(DoCapability { worker, class, ops })
            }
        }

        deserializer.deserialize_any(DoCapVisitor)
    }
}

/// Explicit deny-by-default capability set declared on a Service, Job, Worker, DO, or Workflow.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct Capabilities {
    #[cfg_attr(feature = "serde", serde(default))]
    pub secrets: Vec<SecretName>,
    #[cfg_attr(feature = "serde", serde(default))]
    pub databases: Vec<DbName>,
    #[cfg_attr(feature = "serde", serde(default))]
    pub dos: Vec<DoCapability>,
    #[cfg_attr(feature = "serde", serde(default))]
    pub services: Vec<ServiceName>,
    #[cfg_attr(feature = "serde", serde(default))]
    pub cas: Vec<CasOp>,
    /// Lease name patterns (`"billing/*"` prefix glob or exact `"my-lock"`).
    #[cfg_attr(feature = "serde", serde(default))]
    pub leases: Vec<String>,
    /// Outbound HTTP/HTTPS host patterns (`"api.example.com"`, `"*.example.com"`, or `"*"`).
    #[cfg_attr(feature = "serde", serde(default))]
    pub egress: Vec<String>,
    /// Allowed Alakir Streams (`"events"` or `{ stream = "events", ops = ["produce"] }`).
    #[cfg_attr(feature = "serde", serde(default))]
    pub streams: Vec<StreamCapability>,
    /// Registered one-shot Job definition names this workload may trigger (`"*"` or exact name).
    #[cfg_attr(feature = "serde", serde(default))]
    pub jobs: Vec<String>,
    /// Optional Ephemeral Sandbox capability (`/v1/sandbox/*` over `ALAKIR_SOCK`).
    #[cfg_attr(feature = "serde", serde(default))]
    pub sandbox: Option<SandboxCapability>,
}

impl Capabilities {
    pub fn allows_secret(&self, name: &SecretName) -> bool {
        if crate::alerts::is_alert_secret(&name.0) || crate::auth::is_system_secret(&name.0) {
            return false;
        }
        self.secrets.iter().any(|s| s == name)
    }

    pub fn allows_database(&self, db: &DbName) -> bool {
        if crate::auth::is_system_database(&db.0) {
            return false;
        }
        self.databases.iter().any(|d| d == db)
    }

    pub fn allows_do(
        &self,
        self_worker: Option<&WorkerName>,
        target_worker: &WorkerName,
        target_class: &str,
        op: DoOp,
    ) -> bool {
        self.dos
            .iter()
            .any(|cap| cap.matches(self_worker, target_worker, target_class, op))
    }

    pub fn allows_service(&self, svc: &ServiceName) -> bool {
        self.services.iter().any(|s| s == svc)
    }

    pub fn allows_cas(&self, op: CasOp) -> bool {
        self.cas.contains(&op)
    }

    pub fn allows_stream(&self, stream: &StreamName, op: StreamOp) -> bool {
        self.streams.iter().any(|cap| cap.matches(stream, op))
    }

    pub fn allows_job(&self, job_name: &str) -> bool {
        self.jobs.iter().any(|pat| pat == "*" || pat == job_name)
    }

    pub fn allows_lease(&self, lease_name: &str) -> bool {
        self.leases.iter().any(|pat| {
            if pat == "*" {
                true
            } else if let Some(prefix) = pat.strip_suffix('*') {
                lease_name.starts_with(prefix)
            } else {
                pat == lease_name
            }
        })
    }

    pub fn allows_egress_host(&self, host: &str) -> bool {
        let host_lc = host.to_ascii_lowercase();
        self.egress.iter().any(|pat| {
            let pat_lc = pat.to_ascii_lowercase();
            if pat_lc == "*" {
                true
            } else if let Some(suffix) = pat_lc.strip_prefix("*.") {
                host_lc == suffix
                    || (host_lc.len() > suffix.len()
                        && host_lc.ends_with(suffix)
                        && host_lc.as_bytes()[host_lc.len() - suffix.len() - 1] == b'.')
            } else {
                host_lc == pat_lc
            }
        })
    }

    /// Enforce either internal service capability (`<svc>.alakir`) or outbound egress host
    /// allowlist for an HTTP/HTTPS URL.
    pub fn allows_http_url(&self, url: &str) -> Result<(), String> {
        let host = extract_url_host(url)
            .ok_or_else(|| format!("capability denied: invalid URL host in '{url}'"))?;
        let host_lc = host.to_ascii_lowercase();
        if host_lc == "alakir.internal" {
            return Err(
                "capability denied: host 'alakir.internal' is reserved for built-in system workers"
                    .to_string(),
            );
        }
        if let Some(svc_name) = host_lc.strip_suffix(".alakir") {
            let svc = ServiceName(svc_name.to_string());
            if self.allows_service(&svc) {
                Ok(())
            } else {
                Err(format!(
                    "capability denied: service '{}' not declared in capabilities.services",
                    svc.0
                ))
            }
        } else if self.allows_egress_host(&host_lc) {
            Ok(())
        } else {
            Err(format!(
                "capability denied: egress host '{host_lc}' not declared in capabilities.egress"
            ))
        }
    }
}

/// Extract lowercase hostname (stripping scheme, userinfo, port, path, and IPv6 brackets)
/// without external URL crate dependencies so `alakir-core` stays zero-dep.
pub fn extract_url_host(url: &str) -> Option<String> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty() {
        return None;
    }
    let hostport = authority.rsplit('@').next()?;
    if hostport.starts_with('[') {
        let end = hostport.find(']')?;
        let inner = &hostport[1..end];
        return (!inner.is_empty()).then(|| inner.to_ascii_lowercase());
    }
    let host = hostport.split(':').next()?;
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

/// Snapshot of known cluster + pending bundle resources used for fail-closed deploy validation.
#[derive(Debug, Clone, Default)]
pub struct KnownResources {
    pub secrets: BTreeSet<SecretName>,
    pub databases: BTreeSet<DbName>,
    pub services: BTreeSet<ServiceName>,
    pub streams: BTreeSet<StreamName>,
    pub jobs: BTreeSet<String>,
    /// Map of `worker_name -> exported DO/Workflow class names`.
    pub worker_classes: BTreeMap<WorkerName, BTreeSet<String>>,
}

impl KnownResources {
    pub fn from_state(state: &ClusterState) -> Self {
        let mut kr = Self::default();
        kr.secrets.extend(
            state
                .secrets
                .keys()
                .filter(|s| {
                    !crate::alerts::is_alert_secret(&s.0) && !crate::auth::is_system_secret(&s.0)
                })
                .cloned(),
        );
        kr.databases.extend(
            state
                .databases
                .keys()
                .filter(|d| !crate::auth::is_system_database(&d.0))
                .cloned(),
        );
        kr.services.extend(state.services.keys().cloned());
        kr.streams.extend(state.streams.keys().cloned());
        kr.streams.insert(StreamName(TELEMETRY_STREAM.to_string()));
        kr.jobs.extend(state.job_defs.keys().cloned());
        for (wname, w) in &state.workers {
            let classes = w
                .spec
                .do_classes
                .iter()
                .map(|c| c.name.clone())
                .collect::<BTreeSet<_>>();
            kr.worker_classes.insert(wname.clone(), classes);
        }
        // Built-in native `_ci` Durable Objects (`Index`, `Repo`, `Run`).
        kr.worker_classes.insert(
            WorkerName(crate::ci::CI_WORKER.to_string()),
            [
                crate::ci::CI_CLASS_INDEX.to_string(),
                crate::ci::CI_CLASS_REPO.to_string(),
                crate::ci::CI_CLASS_RUN.to_string(),
            ]
            .into_iter()
            .collect(),
        );
        kr
    }

    pub fn add_database(&mut self, db: DbName) {
        self.secrets.insert(crate::types::db_url_secret_name(&db));
        self.secrets
            .insert(crate::types::db_password_secret_name(&db));
        self.secrets.insert(SecretName(format!("pg-{}-url", db.0)));
        self.databases.insert(db);
    }

    pub fn add_service(&mut self, svc: ServiceName) {
        self.services.insert(svc);
    }

    pub fn add_stream(&mut self, stream: StreamName) {
        self.streams.insert(stream);
    }

    pub fn add_job(&mut self, job: String) {
        self.jobs.insert(job);
    }

    pub fn add_worker(&mut self, spec: &WorkerSpec) {
        let classes = spec
            .do_classes
            .iter()
            .map(|c| c.name.clone())
            .collect::<BTreeSet<_>>();
        self.worker_classes.insert(spec.name.clone(), classes);
    }

    fn has_do_target(&self, self_worker: Option<&WorkerName>, cap: &DoCapability) -> bool {
        if cap.class == "*" {
            return match &cap.worker {
                Some(w) => w.0 == "*" || self.worker_classes.contains_key(w),
                None => true,
            };
        }
        match &cap.worker {
            Some(w) if w.0 == "*" => self
                .worker_classes
                .values()
                .any(|classes| classes.contains(&cap.class)),
            Some(w) => self
                .worker_classes
                .get(w)
                .is_some_and(|classes| classes.contains(&cap.class)),
            None => {
                if let Some(sw) = self_worker
                    && self
                        .worker_classes
                        .get(sw)
                        .is_some_and(|classes| classes.contains(&cap.class))
                {
                    return true;
                }
                self.worker_classes
                    .values()
                    .any(|classes| classes.contains(&cap.class))
            }
        }
    }
}

/// Validate a workload's declared `Capabilities` fail-closed against `known` cluster resources.
pub fn validate_capabilities(
    workload_label: &str,
    self_worker: Option<&WorkerName>,
    caps: &Capabilities,
    bound_secrets: impl IntoIterator<Item = SecretName>,
    bound_dbs: impl IntoIterator<Item = DbName>,
    known: &KnownResources,
) -> Vec<String> {
    validate_capabilities_inner(
        workload_label,
        self_worker,
        false,
        caps,
        bound_secrets,
        bound_dbs,
        known,
    )
}

fn validate_capabilities_inner(
    workload_label: &str,
    self_worker: Option<&WorkerName>,
    allow_system_dos: bool,
    caps: &Capabilities,
    bound_secrets: impl IntoIterator<Item = SecretName>,
    bound_dbs: impl IntoIterator<Item = DbName>,
    known: &KnownResources,
) -> Vec<String> {
    let mut errs = Vec::new();
    for s in &caps.secrets {
        if crate::alerts::is_alert_secret(&s.0) {
            errs.push(format!(
                "{workload_label}: capability cannot reference reserved alert secret '{}'",
                s.0
            ));
            continue;
        }
        if crate::auth::is_system_secret(&s.0) {
            errs.push(format!(
                "{workload_label}: capability cannot reference reserved system secret '{}'",
                s.0
            ));
            continue;
        }
        if !known.secrets.contains(s) {
            errs.push(format!(
                "{workload_label}: capability references missing secret '{}'",
                s.0
            ));
        }
    }
    for db in &caps.databases {
        if crate::auth::is_system_database(&db.0) {
            errs.push(format!(
                "{workload_label}: capability cannot reference reserved system database '{}'",
                db.0
            ));
            continue;
        }
        if !known.databases.contains(db) {
            errs.push(format!(
                "{workload_label}: capability references missing database '{}'",
                db.0
            ));
        }
    }
    for svc in &caps.services {
        if !known.services.contains(svc) {
            errs.push(format!(
                "{workload_label}: capability references missing service '{}'",
                svc.0
            ));
        }
    }
    for do_cap in &caps.dos {
        if let Some(w) = &do_cap.worker
            && is_system_do_worker(&w.0)
            && self_worker.map(|sw| sw.0.as_str()) != Some(w.0.as_str())
            && !allow_system_dos
        {
            errs.push(format!(
                "{workload_label}: capability cannot target reserved system DO worker '{}'",
                w.0
            ));
            continue;
        }
        if !known.has_do_target(self_worker, do_cap) {
            let target = match &do_cap.worker {
                Some(w) => format!("{}/{}", w.0, do_cap.class),
                None => do_cap.class.clone(),
            };
            errs.push(format!(
                "{workload_label}: capability references missing DO/Workflow class '{target}'"
            ));
        }
    }
    for st_cap in &caps.streams {
        if st_cap.stream.0 != "*" && !known.streams.contains(&st_cap.stream) {
            errs.push(format!(
                "{workload_label}: capability references missing stream '{}'",
                st_cap.stream.0
            ));
        }
    }
    for job_name in &caps.jobs {
        if job_name != "*" && !known.jobs.contains(job_name) {
            errs.push(format!(
                "{workload_label}: capability references missing job '{job_name}'"
            ));
        }
    }
    if let Some(sb) = &caps.sandbox {
        for db in &sb.databases {
            if crate::auth::is_system_database(&db.0) {
                errs.push(format!(
                    "{workload_label}: sandbox capability cannot reference reserved system database '{}'",
                    db.0
                ));
                continue;
            }
            if !known.databases.contains(db) {
                errs.push(format!(
                    "{workload_label}: sandbox capability references missing database '{}'",
                    db.0
                ));
            }
        }
        for host in &sb.egress {
            if crate::sandbox::is_forbidden_egress_host(host) {
                errs.push(format!(
                    "{workload_label}: sandbox egress host '{host}' is forbidden (loopback/private/internal)"
                ));
            }
        }
    }
    // Cross-check bound `secrets`/`secret_env` & `databases` against declared capabilities.
    for sec in bound_secrets {
        if !caps.allows_secret(&sec) {
            errs.push(format!(
                "{workload_label}: binds secret '{}' not declared in capabilities.secrets",
                sec.0
            ));
        }
    }
    for db in bound_dbs {
        if !caps.allows_database(&db) {
            errs.push(format!(
                "{workload_label}: binds database '{}' not declared in capabilities.databases",
                db.0
            ));
        }
    }
    errs
}

fn check_unscoped_system_bindings(
    workload_label: &str,
    bound_secrets: &[SecretName],
    bound_dbs: &[DbName],
) -> Vec<String> {
    let mut errs = Vec::new();
    for s in bound_secrets {
        if crate::alerts::is_alert_secret(&s.0) {
            errs.push(format!(
                "{workload_label}: cannot bind reserved alert secret '{}'",
                s.0
            ));
        } else if crate::auth::is_system_secret(&s.0) {
            errs.push(format!(
                "{workload_label}: cannot bind reserved system secret '{}'",
                s.0
            ));
        }
    }
    for db in bound_dbs {
        if crate::auth::is_system_database(&db.0) {
            errs.push(format!(
                "{workload_label}: cannot bind reserved system database '{}'",
                db.0
            ));
        }
    }
    errs
}

pub fn validate_service_capabilities(spec: &ServiceSpec, known: &KnownResources) -> Vec<String> {
    let label = format!("service:{}", spec.name.0);
    let bound_secrets: Vec<SecretName> = spec
        .secrets
        .iter()
        .chain(spec.secret_env.values())
        .cloned()
        .collect();
    let Some(caps) = &spec.capabilities else {
        return check_unscoped_system_bindings(&label, &bound_secrets, &spec.databases);
    };
    validate_capabilities_inner(
        &label,
        None,
        spec.internal_ci,
        caps,
        bound_secrets,
        spec.databases.clone(),
        known,
    )
}

pub fn validate_job_capabilities(spec: &JobSpec, known: &KnownResources) -> Vec<String> {
    let label = format!("job:{}", spec.name);
    let bound_secrets: Vec<SecretName> = spec
        .secrets
        .iter()
        .chain(spec.secret_env.values())
        .cloned()
        .collect();
    let Some(caps) = &spec.capabilities else {
        return check_unscoped_system_bindings(&label, &bound_secrets, &spec.databases);
    };
    validate_capabilities_inner(
        &label,
        None,
        spec.internal_ci,
        caps,
        bound_secrets,
        spec.databases.clone(),
        known,
    )
}

pub fn validate_worker_capabilities(spec: &WorkerSpec, known: &KnownResources) -> Vec<String> {
    let label = format!("worker:{}", spec.name.0);
    let allow_system = is_system_do_worker(&spec.name.0);
    let mut errs = Vec::new();
    // Validate logical->physical bindings never alias to reserved system DO namespaces,
    // never leave DO classes empty, and never inject URL delimiters into `.alakir` service hosts
    // (enforced unconditionally, even when `capabilities: None`).
    for (logical, target) in &spec.bindings.dos {
        if target.class.trim().is_empty() {
            errs.push(format!(
                "{label}: binding dos.{logical} must specify a non-empty class name"
            ));
        }
        if let Some(w) = &target.worker
            && is_system_do_worker(&w.0)
            && w != &spec.name
            && !allow_system
        {
            errs.push(format!(
                "{label}: binding dos.{logical} cannot target reserved system DO worker '{}'",
                w.0
            ));
        }
    }
    for (logical, svc) in &spec.bindings.services {
        let s = svc.0.as_str();
        let valid_label = !s.is_empty()
            && s.len() <= 63
            && !s.starts_with('-')
            && !s.ends_with('-')
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if !valid_label {
            errs.push(format!(
                "{label}: binding services.{logical} has invalid service label '{s}'"
            ));
        }
    }
    let bound_secrets: Vec<SecretName> = spec
        .required_secrets
        .iter()
        .chain(spec.secret_env.values())
        .cloned()
        .collect();
    let bound_dbs: Vec<DbName> = spec
        .databases
        .iter()
        .chain(spec.bindings.databases.values())
        .cloned()
        .collect();
    let Some(caps) = &spec.capabilities else {
        errs.extend(check_unscoped_system_bindings(
            &label,
            &bound_secrets,
            &bound_dbs,
        ));
        return errs;
    };
    errs.extend(validate_capabilities_inner(
        &label,
        Some(&spec.name),
        allow_system,
        caps,
        bound_secrets,
        bound_dbs,
        known,
    ));
    for (logical, phys_job) in &spec.bindings.jobs {
        if !caps.allows_job(phys_job) {
            errs.push(format!(
                "{label}: binds job '{logical}' -> '{phys_job}' not declared in capabilities.jobs"
            ));
        }
    }
    for (logical, phys_stream) in &spec.bindings.streams {
        if !caps.allows_stream(phys_stream, StreamOp::Produce)
            && !caps.allows_stream(phys_stream, StreamOp::Consume)
        {
            errs.push(format!(
                "{label}: binds stream '{logical}' -> '{}' not declared in capabilities.streams",
                phys_stream.0
            ));
        }
    }
    for (logical, phys_svc) in &spec.bindings.services {
        if !caps.allows_service(phys_svc) {
            errs.push(format!(
                "{label}: binds service '{logical}' -> '{}' not declared in capabilities.services",
                phys_svc.0
            ));
        }
    }
    for (logical, target) in &spec.bindings.dos {
        let phys_worker = target.worker.as_ref().unwrap_or(&spec.name);
        if !caps.allows_do(Some(&spec.name), phys_worker, &target.class, DoOp::Call)
            && !caps.allows_do(Some(&spec.name), phys_worker, &target.class, DoOp::Cast)
        {
            errs.push(format!(
                "{label}: binds DO '{logical}' -> '{}/{}' not declared in capabilities.dos",
                phys_worker.0, target.class
            ));
        }
    }
    errs
}

/// Pure representation of one DO/Workflow class exported by a Wasm `alakir_manifest()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestDoClassContract {
    pub name: String,
    pub workflow: bool,
    pub idle_hibernate_ms: Option<u64>,
    pub max_fuel: Option<u64>,
    pub max_memory_mb: Option<u32>,
}

/// Pure representation of a Wasm module's declared contract ("what the code needs") for
/// fail-closed deploy-time validation against a concrete [`WorkerSpec`] ("what it gets").
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ManifestContract {
    pub do_classes: Vec<ManifestDoClassContract>,
    pub secrets: Vec<String>,
    pub databases: Vec<String>,
    pub jobs: Vec<String>,
    pub streams: Vec<(String, Vec<StreamOp>)>,
    pub services: Vec<String>,
    pub dos: Vec<(String, Vec<DoOp>)>,
    pub cas: Vec<CasOp>,
    pub leases: Vec<String>,
    pub egress: Vec<String>,
}

/// Merge DO/Workflow classes discovered from `alakir_manifest()` with explicit flake `do_classes`.
///
/// Manifest classes are auto-populated with their defaults; any flake entry with the same `name`
/// overrides `idle_hibernate_ms`, `max_fuel`, `max_memory_mb`, and `workflow`. Extra flake entries
/// (for legacy modules without a complete manifest) are preserved.
pub fn merge_manifest_do_classes(
    manifest: &ManifestContract,
    flake_classes: Vec<crate::types::DoClassSpec>,
) -> Vec<crate::types::DoClassSpec> {
    let mut overrides: BTreeMap<String, crate::types::DoClassSpec> = BTreeMap::new();
    let mut order = Vec::new();
    for cls in flake_classes {
        order.push(cls.name.clone());
        overrides.insert(cls.name.clone(), cls);
    }

    let mut merged = Vec::new();
    let mut seen = BTreeSet::new();
    for m in &manifest.do_classes {
        seen.insert(m.name.clone());
        if let Some(ov) = overrides.remove(&m.name) {
            merged.push(ov);
        } else {
            let mut spec = if m.workflow {
                crate::types::DoClassSpec::workflow(&m.name)
            } else {
                crate::types::DoClassSpec::new(&m.name)
            };
            if let Some(ms) = m.idle_hibernate_ms {
                spec.idle_hibernate_ms = ms;
            }
            if let Some(fuel) = m.max_fuel {
                spec.max_fuel = fuel;
            }
            if let Some(mem) = m.max_memory_mb {
                spec.max_memory_mb = mem;
            }
            merged.push(spec);
        }
    }
    for name in order {
        if !seen.contains(&name)
            && let Some(extra) = overrides.remove(&name)
        {
            merged.push(extra);
        }
    }
    merged
}

/// Fail-closed contract verification: every resource declared in a Wasm module's `alakir_manifest()`
/// must be satisfied by what `spec` provides (`secret_env`, `bindings`, and `capabilities`).
pub fn validate_manifest_against_spec(
    manifest: &ManifestContract,
    spec: &WorkerSpec,
) -> Vec<String> {
    let label = format!("worker:{}", spec.name.0);
    let mut errs = Vec::new();

    for key in &manifest.secrets {
        match spec.secret_env.get(key) {
            None => errs.push(format!(
                "{label}: wasm requires secret env '{key}', but it is not bound in secret_env"
            )),
            Some(sec_name) => {
                if let Some(caps) = &spec.capabilities
                    && !caps.allows_secret(sec_name)
                {
                    errs.push(format!(
                        "{label}: wasm requires secret '{key}' (bound to '{}'), but capabilities.secrets does not grant it",
                        sec_name.0
                    ));
                }
            }
        }
    }

    let Some(caps) = &spec.capabilities else {
        // Legacy unconstrained workers have no capability filter; secret_env bindings were still verified above.
        return errs;
    };

    for logical_db in &manifest.databases {
        let phys = DbName(spec.bindings.resolve_db(logical_db).to_string());
        if !caps.allows_database(&phys) {
            errs.push(format!(
                "{label}: wasm requires database '{logical_db}' (resolved to '{}'), but capabilities.databases does not grant it",
                phys.0
            ));
        }
    }

    for logical_job in &manifest.jobs {
        let phys = spec.bindings.resolve_job(logical_job);
        if !caps.allows_job(phys) {
            errs.push(format!(
                "{label}: wasm requires job '{logical_job}' (resolved to '{phys}'), but capabilities.jobs does not grant it"
            ));
        }
    }

    for (logical_stream, ops) in &manifest.streams {
        let phys = StreamName(spec.bindings.resolve_stream(logical_stream).to_string());
        let effective = if ops.is_empty() {
            &[StreamOp::Produce, StreamOp::Consume][..]
        } else {
            ops.as_slice()
        };
        for &op in effective {
            if !caps.allows_stream(&phys, op) {
                errs.push(format!(
                    "{label}: wasm requires stream '{logical_stream}' (resolved to '{}', op {op:?}), but capabilities.streams does not grant it",
                    phys.0
                ));
            }
        }
    }

    for logical_svc in &manifest.services {
        let phys = ServiceName(spec.bindings.resolve_service(logical_svc).to_string());
        if !caps.allows_service(&phys) {
            errs.push(format!(
                "{label}: wasm requires service '{logical_svc}' (resolved to '{}'), but capabilities.services does not grant it",
                phys.0
            ));
        }
    }

    for (logical_target, ops) in &manifest.dos {
        let (raw_w, raw_c) = match logical_target.split_once('/') {
            Some((w, c)) => (w, c),
            None => ("", logical_target.as_str()),
        };
        let (phys_w, phys_c) = spec.bindings.resolve_do(&spec.name, raw_w, raw_c);
        let effective = if ops.is_empty() {
            &[DoOp::Call, DoOp::Cast][..]
        } else {
            ops.as_slice()
        };
        for &op in effective {
            if !caps.allows_do(Some(&spec.name), &phys_w, &phys_c, op) {
                errs.push(format!(
                    "{label}: wasm requires DO '{logical_target}' (resolved to '{}/{}', op {op:?}), but capabilities.dos does not grant it",
                    phys_w.0, phys_c
                ));
            }
        }
    }

    for &op in &manifest.cas {
        if !caps.allows_cas(op) {
            errs.push(format!(
                "{label}: wasm requires CAS {op:?}, but capabilities.cas does not grant it"
            ));
        }
    }

    for lease in &manifest.leases {
        if !caps.allows_lease(lease) {
            errs.push(format!(
                "{label}: wasm requires lease '{lease}', but capabilities.leases does not grant it"
            ));
        }
    }

    for host in &manifest.egress {
        if !caps.allows_egress_host(host) {
            errs.push(format!(
                "{label}: wasm requires egress host '{host}', but capabilities.egress does not grant it"
            ));
        }
    }

    errs
}

/// Kind of vertex in the live cluster Capability Graph.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub enum GraphNodeKind {
    Service,
    JobDef,
    Worker,
    DoClass,
    Workflow,
    Database,
    Stream,
    Secret,
    Cas,
    LeasePrefix,
    EgressHost,
    Sandbox,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct GraphNode {
    pub id: String,
    pub kind: GraphNodeKind,
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct GraphEdge {
    pub from: String,
    pub to: String,
    pub capability: String,
}

/// Directed live Capability Graph ("who can access what") derived purely from `ClusterState`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct CapabilityGraph {
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
}

impl CapabilityGraph {
    pub fn from_state(state: &ClusterState) -> Self {
        let mut nodes: BTreeMap<String, GraphNode> = BTreeMap::new();
        let mut edges: BTreeSet<GraphEdge> = BTreeSet::new();

        for db in state.databases.keys() {
            let id = format!("db:{}", db.0);
            nodes.entry(id.clone()).or_insert(GraphNode {
                id,
                kind: GraphNodeKind::Database,
                label: db.0.clone(),
            });
        }
        for stream in state.streams.keys() {
            let id = format!("stream:{}", stream.0);
            nodes.entry(id.clone()).or_insert(GraphNode {
                id,
                kind: GraphNodeKind::Stream,
                label: stream.0.clone(),
            });
        }
        for sec in state.secrets.keys() {
            let id = format!("secret:{}", sec.0);
            nodes.entry(id.clone()).or_insert(GraphNode {
                id,
                kind: GraphNodeKind::Secret,
                label: sec.0.clone(),
            });
        }
        for svc in state.services.values() {
            let from = format!("service:{}", svc.name.0);
            nodes.entry(from.clone()).or_insert(GraphNode {
                id: from.clone(),
                kind: GraphNodeKind::Service,
                label: svc.name.0.clone(),
            });
            record_workload_edges(
                &from,
                None,
                svc.spec.capabilities.as_ref(),
                svc.spec
                    .secrets
                    .iter()
                    .chain(svc.spec.secret_env.values())
                    .cloned(),
                svc.spec.databases.iter().cloned(),
                state,
                &mut nodes,
                &mut edges,
            );
        }
        for job in state.job_defs.values() {
            let from = format!("job:{}", job.name);
            nodes.entry(from.clone()).or_insert(GraphNode {
                id: from.clone(),
                kind: GraphNodeKind::JobDef,
                label: job.name.clone(),
            });
            record_workload_edges(
                &from,
                None,
                job.spec.capabilities.as_ref(),
                job.spec
                    .secrets
                    .iter()
                    .chain(job.spec.secret_env.values())
                    .cloned(),
                job.spec.databases.iter().cloned(),
                state,
                &mut nodes,
                &mut edges,
            );
        }
        for worker in state.workers.values() {
            let from = format!("worker:{}", worker.name.0);
            nodes.entry(from.clone()).or_insert(GraphNode {
                id: from.clone(),
                kind: GraphNodeKind::Worker,
                label: worker.name.0.clone(),
            });
            for cls in &worker.spec.do_classes {
                let kind = if cls.workflow {
                    GraphNodeKind::Workflow
                } else {
                    GraphNodeKind::DoClass
                };
                let cls_id = format!("do:{}/{}", worker.name.0, cls.name);
                nodes.entry(cls_id.clone()).or_insert(GraphNode {
                    id: cls_id.clone(),
                    kind,
                    label: format!("{}/{}", worker.name.0, cls.name),
                });
                edges.insert(GraphEdge {
                    from: from.clone(),
                    to: cls_id,
                    capability: "exports".to_string(),
                });
            }
            record_workload_edges(
                &from,
                Some(&worker.name),
                worker.spec.capabilities.as_ref(),
                worker
                    .spec
                    .required_secrets
                    .iter()
                    .chain(worker.spec.secret_env.values())
                    .cloned(),
                worker.spec.databases.iter().cloned(),
                state,
                &mut nodes,
                &mut edges,
            );
        }

        Self {
            nodes: nodes.into_values().collect(),
            edges: edges.into_iter().collect(),
        }
    }

    pub fn to_dot(&self) -> String {
        let mut out = String::from("digraph alakir_capabilities {\n  rankdir=LR;\n");
        for n in &self.nodes {
            out.push_str(&format!(
                "  \"{}\" [label=\"{} ({:?})\"];\n",
                n.id, n.label, n.kind
            ));
        }
        for e in &self.edges {
            out.push_str(&format!(
                "  \"{}\" -> \"{}\" [label=\"{}\"];\n",
                e.from, e.to, e.capability
            ));
        }
        out.push_str("}\n");
        out
    }
}

#[allow(clippy::too_many_arguments)]
fn record_workload_edges(
    from: &str,
    self_worker: Option<&WorkerName>,
    caps: Option<&Capabilities>,
    fallback_secrets: impl IntoIterator<Item = SecretName>,
    fallback_dbs: impl IntoIterator<Item = DbName>,
    state: &ClusterState,
    nodes: &mut BTreeMap<String, GraphNode>,
    edges: &mut BTreeSet<GraphEdge>,
) {
    let mut ensure_node = |id: String, kind: GraphNodeKind, label: String| {
        nodes
            .entry(id.clone())
            .or_insert(GraphNode { id, kind, label });
    };

    if let Some(c) = caps {
        for sec in &c.secrets {
            let to = format!("secret:{}", sec.0);
            ensure_node(to.clone(), GraphNodeKind::Secret, sec.0.clone());
            edges.insert(GraphEdge {
                from: from.to_string(),
                to,
                capability: "secret".to_string(),
            });
        }
        for db in &c.databases {
            let to = format!("db:{}", db.0);
            ensure_node(to.clone(), GraphNodeKind::Database, db.0.clone());
            edges.insert(GraphEdge {
                from: from.to_string(),
                to,
                capability: "database".to_string(),
            });
        }
        for svc in &c.services {
            let to = format!("service:{}", svc.0);
            ensure_node(to.clone(), GraphNodeKind::Service, svc.0.clone());
            edges.insert(GraphEdge {
                from: from.to_string(),
                to,
                capability: "service".to_string(),
            });
        }
        for do_cap in &c.dos {
            let resolved_worker = do_cap.worker.as_ref().cloned().or_else(|| {
                if let Some(sw) = self_worker
                    && state
                        .workers
                        .get(sw)
                        .is_some_and(|w| w.spec.do_classes.iter().any(|c| c.name == do_cap.class))
                {
                    return Some(sw.clone());
                }
                state.workers.values().find_map(|w| {
                    w.spec
                        .do_classes
                        .iter()
                        .any(|c| c.name == do_cap.class)
                        .then(|| w.name.clone())
                })
            });
            let (to, label) = match resolved_worker {
                Some(w) => (
                    format!("do:{}/{}", w.0, do_cap.class),
                    format!("{}/{}", w.0, do_cap.class),
                ),
                None => (format!("do:{}", do_cap.class), do_cap.class.clone()),
            };
            ensure_node(to.clone(), GraphNodeKind::DoClass, label);
            for op in do_cap.effective_ops() {
                let cap_label = match op {
                    DoOp::Call => "do:call",
                    DoOp::Cast => "do:cast",
                };
                edges.insert(GraphEdge {
                    from: from.to_string(),
                    to: to.clone(),
                    capability: cap_label.to_string(),
                });
            }
        }
        for op in &c.cas {
            let to = "cas:cluster".to_string();
            ensure_node(to.clone(), GraphNodeKind::Cas, "cas".to_string());
            edges.insert(GraphEdge {
                from: from.to_string(),
                to,
                capability: match op {
                    CasOp::Read => "cas:read".to_string(),
                    CasOp::Write => "cas:write".to_string(),
                },
            });
        }
        for pat in &c.leases {
            let to = format!("lease:{pat}");
            ensure_node(to.clone(), GraphNodeKind::LeasePrefix, pat.clone());
            edges.insert(GraphEdge {
                from: from.to_string(),
                to,
                capability: "lease".to_string(),
            });
        }
        for host in &c.egress {
            let to = format!("egress:{host}");
            ensure_node(to.clone(), GraphNodeKind::EgressHost, host.clone());
            edges.insert(GraphEdge {
                from: from.to_string(),
                to,
                capability: "egress".to_string(),
            });
        }
        for st in &c.streams {
            let to = format!("stream:{}", st.stream.0);
            ensure_node(to.clone(), GraphNodeKind::Stream, st.stream.0.clone());
            for op in st.effective_ops() {
                let cap_label = match op {
                    StreamOp::Produce => "stream:produce",
                    StreamOp::Consume => "stream:consume",
                };
                edges.insert(GraphEdge {
                    from: from.to_string(),
                    to: to.clone(),
                    capability: cap_label.to_string(),
                });
            }
        }
        for job_name in &c.jobs {
            let to = format!("job:{job_name}");
            ensure_node(to.clone(), GraphNodeKind::JobDef, job_name.clone());
            edges.insert(GraphEdge {
                from: from.to_string(),
                to,
                capability: "job:run".to_string(),
            });
        }
        if let Some(sb) = &c.sandbox {
            let sb_node = "sandbox:node".to_string();
            ensure_node(
                sb_node.clone(),
                GraphNodeKind::Sandbox,
                "sandbox".to_string(),
            );
            edges.insert(GraphEdge {
                from: from.to_string(),
                to: sb_node,
                capability: if sb.allow_capture_layer {
                    "sandbox:exec+layer".to_string()
                } else {
                    "sandbox:exec".to_string()
                },
            });
            for db in &sb.databases {
                let to = format!("db:{}", db.0);
                ensure_node(to.clone(), GraphNodeKind::Database, db.0.clone());
                edges.insert(GraphEdge {
                    from: from.to_string(),
                    to,
                    capability: "sandbox:database".to_string(),
                });
            }
            for host in &sb.egress {
                let to = format!("egress:{host}");
                ensure_node(to.clone(), GraphNodeKind::EgressHost, host.clone());
                edges.insert(GraphEdge {
                    from: from.to_string(),
                    to,
                    capability: "sandbox:egress".to_string(),
                });
            }
        }
    } else {
        for sec in fallback_secrets {
            let to = format!("secret:{}", sec.0);
            ensure_node(to.clone(), GraphNodeKind::Secret, sec.0.clone());
            edges.insert(GraphEdge {
                from: from.to_string(),
                to,
                capability: "secret".to_string(),
            });
        }
        for db in fallback_dbs {
            let to = format!("db:{}", db.0);
            ensure_node(to.clone(), GraphNodeKind::Database, db.0.clone());
            edges.insert(GraphEdge {
                from: from.to_string(),
                to,
                capability: "database".to_string(),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alakir_internal_is_always_denied_for_user_capabilities() {
        assert_eq!(
            extract_url_host("http://alakir.internal@evil.com/steal").as_deref(),
            Some("evil.com")
        );
        let wildcard = Capabilities {
            egress: vec!["*".into(), "alakir.internal".into()],
            ..Default::default()
        };
        assert!(
            wildcard
                .allows_http_url("http://alakir.internal/v1/secrets")
                .is_err()
        );
        assert!(
            wildcard
                .allows_http_url("https://alakir.internal/v1/jobs")
                .is_err()
        );
        assert!(
            wildcard
                .allows_http_url("https://api.github.com/repos")
                .is_ok()
        );
    }

    #[test]
    fn system_dos_and_unscoped_service_do_caps_fail_closed() {
        let star = DoCapability::with_worker("*", "*", vec![DoOp::Call]);
        assert!(!star.matches(
            Some(&WorkerName("user-app".into())),
            &WorkerName("_ci".into()),
            "Run",
            DoOp::Call
        ));
        assert!(!star.matches(
            None,
            &WorkerName("_temporal".into()),
            "Workflow",
            DoOp::Call
        ));
        assert!(star.matches(
            Some(&WorkerName("user-app".into())),
            &WorkerName("other-app".into()),
            "Room",
            DoOp::Call
        ));

        // Service/Job (self_worker == None) with omitted worker fails closed.
        let omitted = DoCapability::all("Counter");
        assert!(!omitted.matches(None, &WorkerName("other-app".into()), "Counter", DoOp::Call));
    }
}
