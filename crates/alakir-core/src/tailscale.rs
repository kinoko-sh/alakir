//! Pure, sans-IO planning and validation for Alakir's opt-in Tailscale Services edge ingress.
//!
//! Zero I/O, zero clocks, zero external dependencies. The runtime shell in
//! `alakir::ingress::tailscale` fetches observed state, invokes [`plan_tailscale_reconcile`],
//! and executes the resulting [`TailscaleEffect`] list.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

/// Default ownership tag applied to Tailscale Services created or adopted by Alakir.
pub const DEFAULT_SERVICE_TAG: &str = "tag:alakir-svc";
/// Default host tag expected by the reference tailnet `autoApprovers.services` policy.
pub const DEFAULT_HOST_TAG: &str = "tag:alakir-access";
/// Default dedicated loopback address for TLS-terminated Tailscale Serve traffic.
pub const DEFAULT_TAILSCALE_INGRESS_ADDR: &str = "127.0.0.1:7481";
/// Tailscale Service HTTPS port managed by Alakir.
pub const SERVICE_PORT: u16 = 443;

/// Reserved encrypted cluster secret names for Tailscale REST API access.
pub const SECRET_TAILSCALE_API_KEY: &str = "system/tailscale_api_key";
pub const SECRET_TAILSCALE_OAUTH_CLIENT_ID: &str = "system/tailscale_oauth_client_id";
pub const SECRET_TAILSCALE_OAUTH_CLIENT_SECRET: &str = "system/tailscale_oauth_client_secret";

/// Returns `true` for reserved Tailscale control-plane secrets.
pub fn is_tailscale_secret(name: &str) -> bool {
    name.starts_with("system/tailscale_")
}

/// Pure policy knobs controlling a single reconciliation step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TailscalePolicy {
    pub service_tag: String,
    pub target: String,
    /// Only the Raft leader creates/updates Tailscale Service definitions via REST API.
    pub manage_api_definitions: bool,
}

/// Subset of `tailscale status --json` relevant to edge reconciliation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TailscaleStatus {
    /// Lowercase MagicDNS suffix without trailing dot (e.g. `example.ts.net`).
    pub suffix: String,
    /// Node tags (`Self.Tags`); Tailscale requires at least one tag to host Services.
    pub tags: Vec<String>,
    /// Services this node is approved to host (`Self.CapMap["service-host"]`).
    pub advertised: BTreeSet<String>,
}

impl TailscaleStatus {
    pub fn is_tagged(&self) -> bool {
        !self.tags.is_empty()
    }
}

/// Parsed `tailscale serve get-config --all` endpoints (`svc:<name> -> tcp:<port> -> target`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServeConfig {
    pub services: BTreeMap<String, BTreeMap<String, String>>,
}

impl ServeConfig {
    pub fn endpoint(&self, service: &str, port: u16) -> Option<&str> {
        self.services
            .get(service)?
            .get(&format!("tcp:{port}"))
            .map(String::as_str)
    }
}

/// Tailscale Service definition (`VIPServiceInfo`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase"))]
pub struct ServiceInfo {
    #[cfg_attr(feature = "serde", serde(default))]
    pub id: String,
    #[cfg_attr(feature = "serde", serde(default))]
    pub name: String,
    #[cfg_attr(feature = "serde", serde(default))]
    pub display_name: Option<String>,
    #[cfg_attr(feature = "serde", serde(default))]
    pub addrs: Vec<String>,
    #[cfg_attr(feature = "serde", serde(default))]
    pub comment: Option<String>,
    #[cfg_attr(feature = "serde", serde(default))]
    pub ports: Vec<String>,
    #[cfg_attr(feature = "serde", serde(default))]
    pub tags: Vec<String>,
}

/// Request body for `PUT /tailnet/-/services/{service}` (`VIPServiceInfoPut`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase"))]
pub struct ServicePut {
    pub name: String,
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub display_name: Option<String>,
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Vec::is_empty")
    )]
    pub addrs: Vec<String>,
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub comment: Option<String>,
    #[cfg_attr(feature = "serde", serde(default))]
    pub ports: Vec<String>,
    #[cfg_attr(feature = "serde", serde(default))]
    pub tags: Vec<String>,
}

/// Side effect emitted by [`plan_tailscale_reconcile`].
///
/// Approval or device-attribute effects intentionally do not exist: Service-host approval is
/// enforced strictly by tailnet `autoApprovers.services` policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TailscaleEffect {
    PutService(ServicePut),
    SetEndpoint {
        service: String,
        port: u16,
        target: String,
    },
    Advertise(String),
    Drain(String),
}

impl TailscaleEffect {
    pub fn service(&self) -> &str {
        match self {
            Self::PutService(p) => &p.name,
            Self::SetEndpoint { service, .. } | Self::Advertise(service) | Self::Drain(service) => {
                service
            }
        }
    }
}

/// Normalize a tailnet MagicDNS suffix (lowercase, trimmed, no trailing dot).
pub fn normalize_suffix(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase()
}

pub fn is_valid_dns_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 63
        && bytes[0] != b'-'
        && bytes[bytes.len() - 1] != b'-'
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

pub fn is_valid_suffix(suffix: &str) -> bool {
    let mut count = 0usize;
    for label in suffix.split('.') {
        if !is_valid_dns_label(label) {
            return false;
        }
        count += 1;
    }
    count >= 2
}

pub fn validate_service_tag(tag: &str) -> Result<(), String> {
    let name = tag.strip_prefix("tag:").unwrap_or("");
    if name.is_empty() || !is_valid_dns_label(name) {
        return Err(format!(
            "invalid Tailscale tag {tag:?}: expected tag:<dns-label>"
        ));
    }
    Ok(())
}

/// Validate a Tailscale API access token (`tskey-api-...`), rejecting node auth keys and OAuth secrets.
pub fn validate_api_key(key: &str) -> Result<(), String> {
    let k = key.trim();
    if k.is_empty() {
        return Err("Tailscale API key is empty".into());
    }
    if k.chars().any(char::is_whitespace) {
        return Err("Tailscale API key must not contain whitespace".into());
    }
    let lower = k.to_ascii_lowercase();
    if lower.starts_with("tskey-api-") {
        return Ok(());
    }
    if lower.starts_with("tskey-auth-") || lower.starts_with("tsnet_auth") {
        return Err(
            "got a Tailscale node auth key (`tskey-auth-...`), not an API access token (`tskey-api-...`)"
                .into(),
        );
    }
    if lower.starts_with("tskey-client-") {
        return Err(
            "got a Tailscale OAuth client secret (`tskey-client-...`), not an API access token (`tskey-api-...`)"
                .into(),
        );
    }
    Err("expected a Tailscale API access token starting with `tskey-api-`".into())
}

/// Validate the Tailscale API base URL: `https://` for remote hosts; plaintext `http://` only for loopback tests.
pub fn validate_api_base(base: &str) -> Result<(), String> {
    let lower = base.trim().to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("https://") {
        let authority = rest.split('/').next().unwrap_or("");
        if !authority.is_empty() && !authority.contains(char::is_whitespace) {
            return Ok(());
        }
        return Err("ALAKIR_TAILSCALE_API_URL must include a host".into());
    }
    if let Some(rest) = lower.strip_prefix("http://") {
        let authority = rest.split('/').next().unwrap_or("");
        if is_loopback_authority(authority) {
            return Ok(());
        }
        return Err(
            "ALAKIR_TAILSCALE_API_URL must use https:// (plaintext http:// is only allowed on loopback)"
                .into(),
        );
    }
    Err("ALAKIR_TAILSCALE_API_URL must be an http(s) URL".into())
}

fn is_loopback_authority(authority: &str) -> bool {
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let Some((host, after)) = rest.split_once(']') else {
            return false;
        };
        let port = match after.strip_prefix(':') {
            Some(p) => p,
            None if after.is_empty() => "",
            None => return false,
        };
        (host, port)
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        if host.contains(':') {
            return false;
        }
        (host, port)
    } else {
        (authority, "")
    };
    if !port.is_empty() && port.parse::<u16>().is_err() {
        return false;
    }
    host == "localhost" || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Return `svc:<label>` iff `host` is exactly one valid DNS label below `suffix`.
pub fn service_name_for_host(host: &str, suffix: &str) -> Option<String> {
    let suffix = normalize_suffix(suffix);
    if !is_valid_suffix(&suffix) {
        return None;
    }
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty()
        || host.contains('*')
        || host.contains(':')
        || host.contains('/')
        || host.contains(char::is_whitespace)
    {
        return None;
    }
    let label = host.strip_suffix(&format!(".{suffix}"))?;
    is_valid_dns_label(label).then(|| format!("svc:{label}"))
}

/// Map every exact single-label tailnet route host to its `svc:<label>` name.
pub fn desired_services(route_hosts: &BTreeSet<String>, suffix: &str) -> BTreeMap<String, String> {
    let mut desired = BTreeMap::new();
    for host in route_hosts {
        if let Some(service) = service_name_for_host(host, suffix) {
            desired.insert(
                service,
                host.trim().trim_end_matches('.').to_ascii_lowercase(),
            );
        }
    }
    desired
}

/// Returns `true` iff `info` carries Alakir's ownership tag.
pub fn is_owned(info: &ServiceInfo, tag: &str) -> bool {
    info.tags.iter().any(|t| t == tag)
}

pub fn create_service_put(name: &str, tag: &str, port: u16) -> ServicePut {
    ServicePut {
        name: name.to_string(),
        display_name: None,
        addrs: Vec::new(),
        comment: Some("Managed by Alakir".to_string()),
        ports: vec![format!("tcp:{port}")],
        tags: vec![tag.to_string()],
    }
}

/// Merge `tcp:<port>` and `tag` into an existing owned Service without clobbering metadata.
/// Returns `None` when both are already present.
pub fn merge_service_put(info: &ServiceInfo, tag: &str, port: u16) -> Option<ServicePut> {
    let port_spec = format!("tcp:{port}");
    let mut ports = info.ports.clone();
    let mut tags = info.tags.clone();
    let mut changed = false;
    if !ports.iter().any(|p| p == &port_spec) {
        ports.push(port_spec);
        changed = true;
    }
    if !tags.iter().any(|t| t == tag) {
        tags.push(tag.to_string());
        changed = true;
    }
    if !changed {
        return None;
    }
    Some(ServicePut {
        name: info.name.clone(),
        display_name: info.display_name.clone(),
        addrs: info.addrs.clone(),
        comment: info.comment.clone(),
        ports,
        tags,
    })
}

/// Redact secret values and cap output length safely on UTF-8 character boundaries.
pub fn redact_secrets(text: &str, secrets: &[&str], max_chars: usize) -> String {
    let mut out = text.to_string();
    for secret in secrets {
        if !secret.is_empty() {
            out = out.replace(secret, "<redacted>");
        }
    }
    let mut truncated: String = out.chars().take(max_chars).collect();
    if out.chars().count() > max_chars {
        truncated.push('…');
    }
    truncated
}

/// Pure reconciliation planner: computes ordered [`TailscaleEffect`]s from declared route hosts
/// and observed Tailscale state.
///
/// - Never emits effects on untagged nodes.
/// - Never touches Services lacking `policy.service_tag`.
/// - Only emits `PutService` when `policy.manage_api_definitions` is `true` (Raft leader).
/// - Re-advertises each desired owned Service once per process (tracked in `advertised_here`)
///   so restarts/drains recover even when control-plane CapMap host approval persisted.
/// - Drains only locally hosted owned Services whose route disappeared (never deletes definitions).
pub fn plan_tailscale_reconcile(
    declared_hosts: &BTreeSet<String>,
    status: &TailscaleStatus,
    remote_services: Option<&BTreeMap<String, ServiceInfo>>,
    local_serve: &ServeConfig,
    advertised_here: &BTreeSet<String>,
    policy: &TailscalePolicy,
) -> Vec<TailscaleEffect> {
    if !status.is_tagged() || !is_valid_suffix(&status.suffix) {
        return Vec::new();
    }

    let desired = desired_services(declared_hosts, &status.suffix);
    let mut effects = Vec::new();

    for service in desired.keys() {
        let can_serve = match remote_services {
            Some(remote) => match remote.get(service) {
                None => {
                    if policy.manage_api_definitions {
                        effects.push(TailscaleEffect::PutService(create_service_put(
                            service,
                            &policy.service_tag,
                            SERVICE_PORT,
                        )));
                        true
                    } else {
                        // Follower waits for leader to create the Service definition first.
                        false
                    }
                }
                Some(info) if !is_owned(info, &policy.service_tag) => false,
                Some(info) => {
                    if policy.manage_api_definitions
                        && let Some(put) =
                            merge_service_put(info, &policy.service_tag, SERVICE_PORT)
                    {
                        effects.push(TailscaleEffect::PutService(put));
                    }
                    true
                }
            },
            // Serve-only mode (no API credentials): configure/advertise desired routes directly.
            None => true,
        };

        if !can_serve {
            continue;
        }
        if local_serve.endpoint(service, SERVICE_PORT) != Some(policy.target.as_str()) {
            effects.push(TailscaleEffect::SetEndpoint {
                service: service.clone(),
                port: SERVICE_PORT,
                target: policy.target.clone(),
            });
        }
        if !advertised_here.contains(service) {
            effects.push(TailscaleEffect::Advertise(service.clone()));
        }
    }

    // Drain locally hosted owned Services whose route is no longer declared.
    // Note: `status.advertised` is persistent control-plane CapMap host approval (survives drain),
    // so check local Serve config + this process's active advertisements instead to stay idempotent.
    let local_hosted: BTreeSet<&String> = local_serve
        .services
        .keys()
        .chain(advertised_here.iter())
        .collect();
    for service in local_hosted {
        if desired.contains_key(service) {
            continue;
        }
        let owned_by_us = match remote_services {
            Some(remote) => remote
                .get(service)
                .is_some_and(|info| is_owned(info, &policy.service_tag)),
            None => advertised_here.contains(service),
        };
        if owned_by_us {
            effects.push(TailscaleEffect::Drain(service.clone()));
        }
    }

    effects
}
