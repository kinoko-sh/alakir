//! Thin IO shell for Alakir's opt-in Tailscale Services edge ingress (`--tailscale-ingress`).
//!
//! Pure planning and validation live in `alakir_core::tailscale`. This module only:
//! 1. Resolves Tailscale API credentials (encrypted cluster secrets `system/tailscale_*`,
//!    with env/`*_FILE` fallback).
//! 2. Reads observed state (`tailscale status --json`, `tailscale serve get-config --all`,
//!    and `GET /tailnet/-/services`) and runs [`plan_tailscale_reconcile`].
//! 3. Executes the resulting [`TailscaleEffect`]s out-of-band without ever blocking Raft.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use alakir_core::tailscale::{
    DEFAULT_HOST_TAG, DEFAULT_TAILSCALE_INGRESS_ADDR, SECRET_TAILSCALE_API_KEY,
    SECRET_TAILSCALE_OAUTH_CLIENT_ID, SECRET_TAILSCALE_OAUTH_CLIENT_SECRET, ServeConfig,
    ServiceInfo, ServicePut, TailscaleEffect, TailscalePolicy, TailscaleStatus, desired_services,
    is_valid_suffix, normalize_suffix, plan_tailscale_reconcile, redact_secrets, validate_api_base,
    validate_api_key, validate_service_tag,
};
use alakir_core::types::{SecretEntry, SecretName};
use base64::Engine as _;
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::header::{AUTHORIZATION, CONTENT_TYPE, USER_AGENT};
use hyper::{Method, Request, StatusCode};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use serde::Deserialize;
use serde_json::Value;
use tokio::process::Command;
use tokio::sync::{Mutex, watch};
use tokio::time::{MissedTickBehavior, timeout};

use super::router::IngressSnapshot;
use crate::crypto::SecretKey;

pub const DEFAULT_API_BASE: &str = "https://api.tailscale.com/api/v2";
pub const DEFAULT_OAUTH_SCOPES: &str = "services";
pub const DEFAULT_RECONCILE_INTERVAL: Duration = Duration::from_secs(30);

const CYCLE_TIMEOUT: Duration = Duration::from_secs(90);
const MIN_CYCLE_GAP: Duration = Duration::from_secs(5);
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_API_BODY_BYTES: usize = 4 * 1024 * 1024;
const TOKEN_REFRESH_MARGIN: Duration = Duration::from_secs(120);

/// Strict loopback-only validation for the dedicated Tailscale Serve ingress listener.
///
/// Rejects `0.0.0.0`, `[::]`, and all non-loopback addresses so `:7481` cannot be exposed
/// to the network by CLI flag mistake.
pub fn validate_strict_loopback_addr(addr: &str) -> io::Result<SocketAddr> {
    let parsed: SocketAddr = addr.parse().map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid --tailscale-ingress-addr {addr:?}: {e}"),
        )
    })?;
    if !parsed.ip().is_loopback() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "--tailscale-ingress-addr must be a strict loopback address (e.g. {DEFAULT_TAILSCALE_INGRESS_ADDR}); got {addr}"
            ),
        ));
    }
    Ok(parsed)
}

/// Configuration for the opt-in Tailscale Services edge reconciler.
#[derive(Clone, Debug)]
pub struct TailscaleIngressConfig {
    /// Dedicated strict-loopback listener receiving TLS-terminated HTTP from `tailscaled`.
    pub listen_addr: String,
    /// Ownership tag applied to created Services and required to adopt/drain existing ones.
    pub service_tag: String,
    /// Tailscale API base URL (`https://...`, or loopback `http://...` in tests).
    pub api_base: String,
    /// `tailscale` CLI executable path.
    pub cli_path: String,
    /// Per-CLI-command timeout.
    pub cli_timeout: Duration,
    /// Periodic reconcile interval.
    pub reconcile_interval: Duration,
    /// Optional fixed suffix for tests without a real `tailscaled` binary.
    pub initial_suffix: Option<String>,
}

impl TailscaleIngressConfig {
    pub fn from_flags_and_env(
        listen_addr: Option<String>,
        service_tag: String,
    ) -> io::Result<Self> {
        let listen_addr = listen_addr.unwrap_or_else(|| DEFAULT_TAILSCALE_INGRESS_ADDR.to_string());
        validate_strict_loopback_addr(&listen_addr)?;
        validate_service_tag(&service_tag)
            .map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?;

        let api_base = std::env::var("ALAKIR_TAILSCALE_API_URL")
            .unwrap_or_else(|_| DEFAULT_API_BASE.to_string())
            .trim_end_matches('/')
            .to_string();
        validate_api_base(&api_base)
            .map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?;

        let cli_path =
            std::env::var("ALAKIR_TAILSCALE_BIN").unwrap_or_else(|_| "tailscale".to_string());
        let reconcile_interval = std::env::var("ALAKIR_TAILSCALE_RECONCILE_SECS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .map(|s| Duration::from_secs(s.clamp(5, 3600)))
            .unwrap_or(DEFAULT_RECONCILE_INTERVAL);

        Ok(Self {
            listen_addr,
            service_tag,
            api_base,
            cli_path,
            cli_timeout: Duration::from_secs(15),
            reconcile_interval,
            initial_suffix: None,
        })
    }
}

/// Tailscale REST API credentials (decrypted from cluster secrets or read from env/`*_FILE`).
#[derive(Clone, Default, PartialEq, Eq)]
pub enum TailscaleCredentials {
    /// Serve-only mode (no REST API credentials configured).
    #[default]
    None,
    ApiKey(String),
    OAuth {
        client_id: String,
        client_secret: String,
        scopes: Vec<String>,
    },
}

impl fmt::Debug for TailscaleCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("None"),
            Self::ApiKey(_) => f.write_str("ApiKey(<redacted>)"),
            Self::OAuth { scopes, .. } => f
                .debug_struct("OAuth")
                .field("client_id", &"<redacted>")
                .field("client_secret", &"<redacted>")
                .field("scopes", scopes)
                .finish(),
        }
    }
}

impl TailscaleCredentials {
    pub fn is_present(&self) -> bool {
        !matches!(self, Self::None)
    }

    fn secret_slices(&self) -> Vec<&str> {
        match self {
            Self::None => Vec::new(),
            Self::ApiKey(k) => vec![k.as_str()],
            Self::OAuth {
                client_id,
                client_secret,
                ..
            } => vec![client_id.as_str(), client_secret.as_str()],
        }
    }
}

/// Live cluster context pushed from `DaemonCtx` to the Tailscale reconciler on Raft state updates.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct TailscaleClusterCtx {
    pub is_leader: bool,
    pub creds: TailscaleCredentials,
}

/// Resolve Tailscale API credentials: encrypted cluster secrets (`system/tailscale_*`) take
/// precedence so operators configure once cluster-wide, falling back to env / `*_FILE`.
pub fn resolve_tailscale_creds(
    secrets: &BTreeMap<SecretName, SecretEntry>,
    secret_key: &SecretKey,
) -> TailscaleCredentials {
    let decrypt = |name: &str| -> Option<String> {
        let aad = format!("secret:{name}");
        secrets
            .get(&SecretName(name.into()))
            .and_then(|sec| secret_key.decrypt(aad.as_bytes(), &sec.ciphertext).ok())
            .and_then(|b| String::from_utf8(b).ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };

    let api_key =
        decrypt(SECRET_TAILSCALE_API_KEY).or_else(|| read_env_or_file("TAILSCALE_API_KEY"));
    if let Some(key) = api_key {
        match validate_api_key(&key) {
            Ok(()) => return TailscaleCredentials::ApiKey(key),
            Err(msg) => {
                eprintln!("alakir: tailscale-ingress: ignoring invalid API key: {msg}");
            }
        }
    }

    let client_id = decrypt(SECRET_TAILSCALE_OAUTH_CLIENT_ID)
        .or_else(|| read_env_or_file("TAILSCALE_OAUTH_CLIENT_ID"));
    let client_secret = decrypt(SECRET_TAILSCALE_OAUTH_CLIENT_SECRET)
        .or_else(|| read_env_or_file("TAILSCALE_OAUTH_CLIENT_SECRET"));
    if let (Some(client_id), Some(client_secret)) = (client_id, client_secret) {
        let scopes: Vec<String> = std::env::var("TAILSCALE_OAUTH_SCOPES")
            .unwrap_or_else(|_| DEFAULT_OAUTH_SCOPES.to_string())
            .split_whitespace()
            .map(str::to_string)
            .collect();
        if !scopes.is_empty() {
            return TailscaleCredentials::OAuth {
                client_id,
                client_secret,
                scopes,
            };
        }
    }

    TailscaleCredentials::None
}

fn read_env_or_file(name: &str) -> Option<String> {
    if let Ok(v) = std::env::var(name)
        && !v.trim().is_empty()
    {
        return Some(v.trim().to_string());
    }
    let path = std::env::var(format!("{name}_FILE")).ok()?;
    if path.trim().is_empty() {
        return None;
    }
    std::fs::read_to_string(path.trim())
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

// ---------------------------------------------------------------------------
// JSON parsers for `tailscale` CLI output
// ---------------------------------------------------------------------------

pub fn parse_status_json(bytes: &[u8]) -> Result<TailscaleStatus, String> {
    #[derive(Deserialize)]
    struct RawStatus {
        #[serde(rename = "MagicDNSSuffix", default)]
        magic_dns_suffix: Option<String>,
        #[serde(rename = "Self", default)]
        self_node: Option<RawSelf>,
        #[serde(rename = "CurrentTailnet", default)]
        current_tailnet: Option<RawTailnet>,
    }
    #[derive(Deserialize)]
    struct RawSelf {
        #[serde(rename = "DNSName", default)]
        dns_name: Option<String>,
        #[serde(rename = "Tags", default)]
        tags: Option<Vec<String>>,
        #[serde(rename = "CapMap", default)]
        cap_map: Option<Value>,
    }
    #[derive(Deserialize)]
    struct RawTailnet {
        #[serde(rename = "MagicDNSSuffix", default)]
        magic_dns_suffix: Option<String>,
    }

    let raw: RawStatus =
        serde_json::from_slice(bytes).map_err(|e| format!("invalid tailscale status JSON: {e}"))?;
    let suffix = raw
        .magic_dns_suffix
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            raw.current_tailnet
                .as_ref()
                .and_then(|t| t.magic_dns_suffix.clone())
                .filter(|s| !s.trim().is_empty())
        })
        .or_else(|| {
            let dns = raw.self_node.as_ref()?.dns_name.as_deref()?;
            let dns = normalize_suffix(dns);
            dns.split_once('.').map(|(_, rest)| rest.to_string())
        })
        .map(|s| normalize_suffix(&s))
        .ok_or_else(|| "tailscale status did not report a MagicDNS suffix".to_string())?;
    if !is_valid_suffix(&suffix) {
        return Err(format!("invalid tailnet DNS suffix {suffix:?}"));
    }

    let (tags, advertised) = match raw.self_node {
        Some(node) => {
            let mut advertised = BTreeSet::new();
            if let Some(host) = node.cap_map.as_ref().and_then(|m| m.get("service-host")) {
                match host {
                    Value::Array(items) => {
                        for item in items {
                            if let Value::Object(map) = item {
                                advertised.extend(map.keys().cloned());
                            }
                        }
                    }
                    Value::Object(map) => advertised.extend(map.keys().cloned()),
                    _ => {}
                }
            }
            (node.tags.unwrap_or_default(), advertised)
        }
        None => (Vec::new(), BTreeSet::new()),
    };

    Ok(TailscaleStatus {
        suffix,
        tags,
        advertised,
    })
}

pub fn parse_serve_config_json(bytes: &[u8]) -> Result<ServeConfig, String> {
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return Ok(ServeConfig::default());
    }
    #[derive(Deserialize)]
    struct RawConfig {
        #[serde(default)]
        services: Option<BTreeMap<String, RawService>>,
    }
    #[derive(Deserialize)]
    struct RawService {
        #[serde(default)]
        endpoints: BTreeMap<String, String>,
    }
    let raw: RawConfig =
        serde_json::from_slice(bytes).map_err(|e| format!("invalid serve config JSON: {e}"))?;
    let services = raw
        .services
        .unwrap_or_default()
        .into_iter()
        .map(|(k, v)| (k, v.endpoints))
        .collect();
    Ok(ServeConfig { services })
}

// ---------------------------------------------------------------------------
// Minimal Tailscale REST API client (2 endpoints + OAuth token exchange)
// ---------------------------------------------------------------------------

struct CachedToken {
    value: String,
    expires_at: Instant,
}

enum ApiClientInner {
    Https(Client<HttpsConnector<HttpConnector>, Full<Bytes>>),
    Http(Client<HttpConnector, Full<Bytes>>),
}

pub struct TailscaleApiClient {
    api_base: String,
    client: ApiClientInner,
    token: Mutex<Option<CachedToken>>,
}

impl TailscaleApiClient {
    pub fn new(api_base: &str) -> io::Result<Self> {
        validate_api_base(api_base)
            .map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?;
        let mut http = HttpConnector::new();
        http.enforce_http(false);
        let client = if api_base.trim().to_ascii_lowercase().starts_with("http://") {
            ApiClientInner::Http(Client::builder(TokioExecutor::new()).build(http))
        } else {
            let tls = crate::pg_archive::system_tls_client_config()?;
            let connector = HttpsConnectorBuilder::new()
                .with_tls_config((*tls).clone())
                .https_only()
                .enable_http1()
                .wrap_connector(http);
            ApiClientInner::Https(Client::builder(TokioExecutor::new()).build(connector))
        };
        Ok(Self {
            api_base: api_base.trim_end_matches('/').to_string(),
            client,
            token: Mutex::new(None),
        })
    }

    async fn bearer_token(&self, creds: &TailscaleCredentials) -> Result<String, String> {
        match creds {
            TailscaleCredentials::None => Err("no Tailscale API credentials configured".into()),
            TailscaleCredentials::ApiKey(k) => Ok(k.clone()),
            TailscaleCredentials::OAuth {
                client_id,
                client_secret,
                scopes,
            } => {
                let mut guard = self.token.lock().await;
                if let Some(cached) = guard.as_ref()
                    && Instant::now() + TOKEN_REFRESH_MARGIN < cached.expires_at
                {
                    return Ok(cached.value.clone());
                }
                let basic = base64::engine::general_purpose::STANDARD
                    .encode(format!("{client_id}:{client_secret}"));
                let body = format!(
                    "grant_type=client_credentials&scope={}",
                    percent_encode(&scopes.join(" "))
                );
                let req = Request::builder()
                    .method(Method::POST)
                    .uri(format!("{}/oauth/token", self.api_base))
                    .header(AUTHORIZATION, format!("Basic {basic}"))
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header(USER_AGENT, format!("alakir/{}", env!("CARGO_PKG_VERSION")))
                    .body(Full::new(Bytes::from(body)))
                    .map_err(|e| format!("build token request: {e}"))?;
                let (status, val) = self.send(req).await?;
                if !status.is_success() {
                    return Err(format!("OAuth HTTP {}", status.as_u16()));
                }
                let access = val
                    .get("access_token")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "OAuth response missing access_token".to_string())?
                    .to_string();
                let ttl = val
                    .get("expires_in")
                    .and_then(Value::as_u64)
                    .unwrap_or(3600)
                    .max(60);
                *guard = Some(CachedToken {
                    value: access.clone(),
                    expires_at: Instant::now() + Duration::from_secs(ttl),
                });
                Ok(access)
            }
        }
    }

    async fn send(&self, req: Request<Full<Bytes>>) -> Result<(StatusCode, Value), String> {
        let fut = async {
            let resp = match &self.client {
                ApiClientInner::Https(c) => c.request(req).await,
                ApiClientInner::Http(c) => c.request(req).await,
            }
            .map_err(|e| format!("Tailscale API transport error: {e}"))?;
            let status = resp.status();
            let bytes = Limited::new(resp.into_body(), MAX_API_BODY_BYTES)
                .collect()
                .await
                .map_err(|e| format!("Tailscale API read error: {e}"))?
                .to_bytes();
            let val = if bytes.is_empty() {
                Value::Null
            } else {
                serde_json::from_slice(&bytes).unwrap_or(Value::Null)
            };
            Ok::<_, String>((status, val))
        };
        timeout(HTTP_TIMEOUT, fut)
            .await
            .map_err(|_| "Tailscale API request timed out".to_string())?
    }

    async fn request_json(
        &self,
        creds: &TailscaleCredentials,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<(StatusCode, Value), String> {
        let token = self.bearer_token(creds).await?;
        let builder = Request::builder()
            .method(method)
            .uri(format!("{}{path}", self.api_base))
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .header(USER_AGENT, format!("alakir/{}", env!("CARGO_PKG_VERSION")));
        let req = match body {
            Some(v) => {
                let bytes = serde_json::to_vec(&v).map_err(|e| format!("encode JSON: {e}"))?;
                builder
                    .header(CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from(bytes)))
            }
            None => builder.body(Full::new(Bytes::new())),
        }
        .map_err(|e| format!("build request: {e}"))?;

        let (status, val) = self.send(req).await?;
        if status == StatusCode::UNAUTHORIZED {
            // Invalidate cached OAuth token on early revocation so next cycle refreshes cleanly.
            *self.token.lock().await = None;
        }
        Ok((status, val))
    }

    pub async fn list_services(
        &self,
        creds: &TailscaleCredentials,
    ) -> Result<BTreeMap<String, ServiceInfo>, String> {
        let (status, val) = self
            .request_json(creds, Method::GET, "/tailnet/-/services", None)
            .await?;
        if !status.is_success() {
            return Err(format!(
                "GET /tailnet/-/services -> HTTP {}",
                status.as_u16()
            ));
        }
        let mut out = BTreeMap::new();
        for item in val
            .get("vipServices")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
        {
            let info: ServiceInfo =
                serde_json::from_value(item).map_err(|e| format!("invalid service JSON: {e}"))?;
            if !info.name.is_empty() {
                out.insert(info.name.clone(), info);
            }
        }
        Ok(out)
    }

    pub async fn put_service(
        &self,
        creds: &TailscaleCredentials,
        put: &ServicePut,
    ) -> Result<(), String> {
        let body = serde_json::to_value(put).map_err(|e| format!("encode service: {e}"))?;
        let path = format!("/tailnet/-/services/{}", percent_encode(&put.name));
        let (status, _) = self
            .request_json(creds, Method::PUT, &path, Some(body))
            .await?;
        if !status.is_success() {
            return Err(format!("PUT {path} -> HTTP {}", status.as_u16()));
        }
        Ok(())
    }
}

fn percent_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Local `tailscale` CLI adapter (never receives API credentials)
// ---------------------------------------------------------------------------

async fn run_cli(bin: &str, cli_timeout: Duration, args: &[&str]) -> Result<Vec<u8>, String> {
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .kill_on_drop(true)
        .stdin(std::process::Stdio::null());
    let output = match timeout(cli_timeout, cmd.output()).await {
        Ok(Ok(o)) => o,
        Ok(Err(e)) => return Err(format!("run {bin}: {e}")),
        Err(_) => return Err(format!("{bin} timed out")),
    };
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let msg = redact_secrets(stderr.trim(), &[], 300);
        return Err(format!(
            "{bin} {:?} exited {}: {msg}",
            args.first().copied().unwrap_or(""),
            output.status.code().unwrap_or(-1)
        ));
    }
    Ok(output.stdout)
}

// ---------------------------------------------------------------------------
// Long-running background reconciler task
// ---------------------------------------------------------------------------

/// Background reconciler loop: watches declared route snapshots and cluster leadership/secrets,
/// plans pure [`TailscaleEffect`]s, and applies them out-of-band without ever blocking Raft.
pub async fn run_tailscale_reconciler(
    cfg: TailscaleIngressConfig,
    bound_addr: SocketAddr,
    shared_suffix: Arc<RwLock<Option<String>>>,
    mut snapshot_rx: watch::Receiver<Arc<IngressSnapshot>>,
    mut cluster_rx: watch::Receiver<TailscaleClusterCtx>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let api = match TailscaleApiClient::new(&cfg.api_base) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("alakir: tailscale-ingress disabled: {e}");
            return;
        }
    };
    let target = format!("http://{bound_addr}");
    eprintln!(
        "alakir: tailscale-ingress reconciler active target={target} tag={}",
        cfg.service_tag
    );

    let mut advertised_here: BTreeSet<String> = BTreeSet::new();
    let mut warned_untagged = false;
    let mut warned_host_tag = false;
    let mut last_cycle: Option<Instant> = None;
    let mut ticker = tokio::time::interval(cfg.reconcile_interval);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            biased;
            _ = shutdown_rx.changed() => break,
            _ = ticker.tick() => {}
            res = snapshot_rx.changed() => if res.is_err() { break; },
            res = cluster_rx.changed() => if res.is_err() { break; },
        }

        if let Some(last) = last_cycle {
            let earliest = last + MIN_CYCLE_GAP;
            let now = Instant::now();
            if now < earliest {
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => break,
                    _ = tokio::time::sleep(earliest - now) => {}
                }
            }
        }
        last_cycle = Some(Instant::now());

        let declared_hosts = snapshot_rx.borrow().declared_route_hosts();
        let cluster = cluster_rx.borrow().clone();

        let _ = timeout(
            CYCLE_TIMEOUT,
            reconcile_once(
                &cfg,
                &target,
                &api,
                &shared_suffix,
                &declared_hosts,
                &cluster,
                &mut advertised_here,
                &mut warned_untagged,
                &mut warned_host_tag,
            ),
        )
        .await
        .map_err(|_| {
            eprintln!(
                "alakir: tailscale-ingress cycle exceeded {}s; retrying next interval",
                CYCLE_TIMEOUT.as_secs()
            );
        });
    }
}

#[allow(clippy::too_many_arguments)]
async fn reconcile_once(
    cfg: &TailscaleIngressConfig,
    target: &str,
    api: &TailscaleApiClient,
    shared_suffix: &Arc<RwLock<Option<String>>>,
    declared_hosts: &BTreeSet<String>,
    cluster: &TailscaleClusterCtx,
    advertised_here: &mut BTreeSet<String>,
    warned_untagged: &mut bool,
    warned_host_tag: &mut bool,
) {
    let secrets = cluster.creds.secret_slices();
    let redact = |s: &str| redact_secrets(s, &secrets, 500);

    let status_out = match run_cli(&cfg.cli_path, cfg.cli_timeout, &["status", "--json"]).await {
        Ok(b) => b,
        Err(e) => {
            eprintln!("alakir: tailscale status failed: {}", redact(&e));
            return;
        }
    };
    let status = match parse_status_json(&status_out) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("alakir: parse tailscale status: {}", redact(&e));
            return;
        }
    };

    if let Ok(mut guard) = shared_suffix.write()
        && guard.as_deref() != Some(status.suffix.as_str())
    {
        *guard = Some(status.suffix.clone());
    }

    if !status.is_tagged() {
        if !*warned_untagged {
            *warned_untagged = true;
            eprintln!(
                "alakir: tailscale-ingress: node is untagged; Tailscale Services require a tagged host"
            );
        }
        return;
    }
    if !status.tags.iter().any(|t| t == DEFAULT_HOST_TAG) && !*warned_host_tag {
        *warned_host_tag = true;
        eprintln!(
            "alakir: tailscale-ingress: node lacks {DEFAULT_HOST_TAG}; reference autoApprovers policy will not auto-approve it"
        );
    }

    let serve_out = match run_cli(
        &cfg.cli_path,
        cfg.cli_timeout,
        &["serve", "get-config", "--all"],
    )
    .await
    {
        Ok(b) => b,
        Err(e) => {
            eprintln!("alakir: tailscale serve get-config failed: {}", redact(&e));
            return;
        }
    };
    let local_serve = match parse_serve_config_json(&serve_out) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("alakir: parse serve config: {}", redact(&e));
            return;
        }
    };

    let remote_services = if cluster.creds.is_present() {
        match api.list_services(&cluster.creds).await {
            Ok(map) => Some(map),
            Err(e) => {
                eprintln!("alakir: list Tailscale Services failed: {}", redact(&e));
                return;
            }
        }
    } else {
        None
    };

    // Prune `advertised_here` for services that are neither desired nor locally hosted
    // so re-adding a route after out-of-band removal re-advertises cleanly.
    let desired = desired_services(declared_hosts, &status.suffix);
    advertised_here.retain(|s| desired.contains_key(s) || local_serve.services.contains_key(s));

    let policy = TailscalePolicy {
        service_tag: cfg.service_tag.clone(),
        target: target.to_string(),
        manage_api_definitions: cluster.is_leader && cluster.creds.is_present(),
    };
    let effects = plan_tailscale_reconcile(
        declared_hosts,
        &status,
        remote_services.as_ref(),
        &local_serve,
        advertised_here,
        &policy,
    );

    // Execute effects per-service in order; a failed PutService or SetEndpoint skips subsequent
    // steps for that service without blocking unrelated services.
    let mut failed_services: BTreeSet<String> = BTreeSet::new();
    for eff in effects {
        let svc = eff.service().to_string();
        if failed_services.contains(&svc) {
            continue;
        }
        match eff {
            TailscaleEffect::PutService(put) => {
                if let Err(e) = api.put_service(&cluster.creds, &put).await {
                    eprintln!("alakir: tailscale-ingress {svc}: {}", redact(&e));
                    failed_services.insert(svc);
                } else {
                    eprintln!("alakir: tailscale-ingress synced service {svc}");
                }
            }
            TailscaleEffect::SetEndpoint {
                service,
                port,
                target,
            } => {
                let svc_arg = format!("--service={service}");
                let port_arg = format!("--https={port}");
                if let Err(e) = run_cli(
                    &cfg.cli_path,
                    cfg.cli_timeout,
                    &["serve", &svc_arg, &port_arg, "--bg=true", "--yes", &target],
                )
                .await
                {
                    eprintln!(
                        "alakir: tailscale-ingress {service}: set endpoint failed: {}",
                        redact(&e)
                    );
                    failed_services.insert(service);
                }
            }
            TailscaleEffect::Advertise(service) => {
                if let Err(e) = run_cli(
                    &cfg.cli_path,
                    cfg.cli_timeout,
                    &["serve", "advertise", &service],
                )
                .await
                {
                    eprintln!(
                        "alakir: tailscale-ingress {service}: advertise failed: {}",
                        redact(&e)
                    );
                    failed_services.insert(service);
                } else {
                    eprintln!("alakir: tailscale-ingress advertised {service}");
                    advertised_here.insert(service);
                }
            }
            TailscaleEffect::Drain(service) => {
                if let Err(e) = run_cli(
                    &cfg.cli_path,
                    cfg.cli_timeout,
                    &["serve", "drain", &service],
                )
                .await
                {
                    eprintln!(
                        "alakir: tailscale-ingress {service}: drain failed: {}",
                        redact(&e)
                    );
                    failed_services.insert(service);
                } else {
                    // Clear stale local Serve handler (best-effort) so get-config stays clean.
                    let _ = run_cli(
                        &cfg.cli_path,
                        cfg.cli_timeout,
                        &["serve", "clear", &service],
                    )
                    .await;
                    eprintln!("alakir: tailscale-ingress drained {service}");
                    advertised_here.remove(&service);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_real_tailscale_1_104_serve_and_status_json() {
        let empty = br#"{"version":"0.0.1"}"#;
        let parsed_empty = parse_serve_config_json(empty).expect("empty serve config");
        assert!(parsed_empty.services.is_empty());

        let active = br#"{
          "version": "0.0.1",
          "services": {
            "svc:alakir": {
              "endpoints": {
                "tcp:443": "http://127.0.0.1:7481"
              }
            }
          }
        }"#;
        let parsed = parse_serve_config_json(active).expect("active serve config");
        assert_eq!(
            parsed.endpoint("svc:alakir", 443),
            Some("http://127.0.0.1:7481")
        );

        let status = br#"{
          "MagicDNSSuffix": "tail6c3f4.ts.net",
          "Self": {
            "Tags": ["tag:alakir-access"],
            "CapMap": {
              "service-host": [
                {"svc:alakir": ["100.70.40.118", "fd7a:115c:a1e0::213b:2878"]}
              ]
            }
          }
        }"#;
        let st = parse_status_json(status).expect("real status json");
        assert_eq!(st.suffix, "tail6c3f4.ts.net");
        assert_eq!(st.tags, vec!["tag:alakir-access"]);
        assert!(st.advertised.contains("svc:alakir"));
    }
}
