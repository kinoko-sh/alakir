//! Pure `no_std + alloc` capability policy, zeroized secrets store, SSRF-filtered egress host
//! table, and zero-reallocation HTTP/1.1 egress head builder shared by Ring-3 `alakir-tlsd` and
//! host unit tests / PBTs.
//!
//! Security boundary:
//! - Secrets live EXCLUSIVELY inside Ring-3 `tlsd` RAM (zeroized on overwrite, delete, and drop).
//! - Direct-read `caps.secrets` and opaque `caps.egress.inject_secret` are strictly separated:
//!   even a fully compromised `wasm-worker` CANNOT read an `inject_secret`-only secret or send it
//!   to an unauthorized host/path, because `tlsd` re-checks the Ed25519-verified manifest policy
//!   keyed by `(app, app_version, obj)`.
//! - `build_user_egress_http_head` pre-computes the exact total length and uses `try_reserve_exact`
//!   before writing any secret bytes, returning `Zeroizing<Vec<u8>>` so neither reallocation nor
//!   early-return error paths can leak plaintext secret bytes onto the heap.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use alakir_os_abi::{
    EGRESS_METHOD_ALL_MASK, EGRESS_METHOD_GET, EGRESS_METHOD_HEAD, FmtBuf, MAX_SECRETS_PER_APP,
    MAX_USER_EGRESS_RESP_BYTES, MAX_USER_SECRET_BYTES, OS_DEFAULT_EGRESS_MAX_BYTES,
    egress_host_matches, egress_path_matches, is_valid_app_name, is_valid_egress_request_path,
    is_valid_hostname, is_valid_http_resp_header_value, is_valid_inject_header_name,
    is_valid_secret_name,
};
use zeroize::{Zeroize, Zeroizing};

use crate::{EgressCapRule, ManifestBody, ObjectCaps, egress_method_str};

pub const MAX_APP_SECRETS_TOTAL: usize = 64;
pub const MAX_EGRESS_HOSTS: usize = 16;

/// Authorized outbound user HTTPS egress parameters derived strictly from `tlsd`'s Ed25519-verified
/// manifest policy for `(app, app_version, obj)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorizedUserEgress {
    pub method_str: &'static str,
    pub inject_secret: Option<(String, String)>,
    pub max_resp_bytes: usize,
}

#[derive(Clone)]
struct ObjectCapPolicy {
    direct_secrets: Vec<String>,
    egress_rules: Vec<EgressCapRule>,
}

/// Per-app capability policy retained inside `tlsd` directly from the Ed25519-verified `ManifestBody`.
#[derive(Clone, Default)]
pub struct AppCapPolicy {
    objects: BTreeMap<String, ObjectCapPolicy>,
}

impl AppCapPolicy {
    pub fn from_manifest(manifest: &ManifestBody) -> Self {
        let mut objects = BTreeMap::new();
        for obj in &manifest.objects {
            let pol = match &obj.caps {
                ObjectCaps::V1(v1) => ObjectCapPolicy {
                    direct_secrets: v1.secrets.clone(),
                    egress_rules: v1
                        .egress
                        .iter()
                        .map(|h| EgressCapRule {
                            host: h.clone(),
                            methods: EGRESS_METHOD_ALL_MASK,
                            paths: alloc::vec![String::from("/*")],
                            inject_secret: None,
                            max_req_bytes: OS_DEFAULT_EGRESS_MAX_BYTES,
                            max_resp_bytes: OS_DEFAULT_EGRESS_MAX_BYTES,
                        })
                        .collect(),
                },
                ObjectCaps::V2(v2) => ObjectCapPolicy {
                    direct_secrets: v2.secrets.clone(),
                    egress_rules: v2.egress.clone(),
                },
            };
            objects.insert(obj.name.clone(), pol);
        }
        Self { objects }
    }

    /// Authorize direct secret read (`caps.secrets`) strictly against the verified manifest.
    pub fn authorize_read_secret(&self, obj: &str, secret: &str) -> bool {
        let Some(pol) = self.objects.get(obj) else {
            return false;
        };
        pol.direct_secrets.iter().any(|s| s == secret)
    }

    /// Authorize outbound HTTPS egress (`caps.egress`) strictly against the verified manifest.
    /// Exact-host rules take precedence over wildcard (`*.`) rules (matching `CapGate`), and
    /// `GET`/`HEAD` requests with non-empty bodies are rejected fail-closed.
    pub fn authorize_user_egress(
        &self,
        obj: &str,
        host: &str,
        method_bit: u8,
        path: &str,
        body_len: usize,
    ) -> Option<AuthorizedUserEgress> {
        let pol = self.objects.get(obj)?;
        let method_str = egress_method_str(method_bit)?;
        if !is_valid_hostname(host.as_bytes()) || !is_valid_egress_request_path(path.as_bytes()) {
            return None;
        }
        if matches!(method_bit, EGRESS_METHOD_GET | EGRESS_METHOD_HEAD) && body_len != 0 {
            return None;
        }
        for exact_pass in [true, false] {
            for rule in &pol.egress_rules {
                let is_exact = !rule.host.starts_with("*.");
                if is_exact != exact_pass {
                    continue;
                }
                if rule.methods == 0 || (rule.methods & method_bit) == 0 || rule.paths.is_empty() {
                    continue;
                }
                if rule.max_req_bytes == 0 || rule.max_resp_bytes == 0 {
                    continue;
                }
                let inject_secret = if let Some(ref inj) = rule.inject_secret {
                    if rule.host.starts_with("*.")
                        || !is_valid_hostname(rule.host.as_bytes())
                        || !is_valid_inject_header_name(inj.header.as_bytes())
                        || !is_valid_secret_name(inj.secret.as_bytes())
                    {
                        continue;
                    }
                    Some((inj.header.clone(), inj.secret.clone()))
                } else {
                    None
                };
                if !egress_host_matches(rule.host.as_bytes(), host.as_bytes()) {
                    continue;
                }
                if !rule
                    .paths
                    .iter()
                    .any(|p| egress_path_matches(p.as_bytes(), path.as_bytes()))
                {
                    continue;
                }
                if body_len > rule.max_req_bytes as usize {
                    continue;
                }
                return Some(AuthorizedUserEgress {
                    method_str,
                    inject_secret,
                    max_resp_bytes: (rule.max_resp_bytes as usize).min(MAX_USER_EGRESS_RESP_BYTES),
                });
            }
        }
        None
    }
}

/// Version-pinned per-app policy slot inside `tlsd`: prevents cross-version policy drift during
/// 2PC `DEPLOY_OP_COMMIT` by keeping `active` intact until workers commit, while staging `v_new`
/// in `committing` and matching every `WorkerCapReq` strictly by `app_version`.
#[derive(Clone, Default)]
pub struct AppPolicySlot {
    active: Option<(u64, AppCapPolicy)>,
    committing: Option<(u64, AppCapPolicy)>,
}

impl AppPolicySlot {
    /// Stage `(version, policy)` when publishing `DEPLOY_OP_COMMIT` (preserves `active` for
    /// in-flight `v_old` turns).
    pub fn stage_commit(&mut self, version: u64, policy: AppCapPolicy) {
        self.committing = Some((version, policy));
    }

    /// Promote staged `committing` policy to `active` once `>= 1` worker commits, evicting `v_old`.
    pub fn finish_commit(&mut self) {
        if let Some(staged) = self.committing.take() {
            self.active = Some(staged);
        }
    }

    /// Discard staged `committing` policy when `0` workers committed (preserves `active`).
    pub fn abort_commit(&mut self) {
        self.committing = None;
    }

    /// Directly install an already-committed policy (e.g. cold-reboot S3 CAS reload).
    pub fn install_active(&mut self, version: u64, policy: AppCapPolicy) {
        self.active = Some((version, policy));
        self.committing = None;
    }

    /// Look up the exact policy matching `app_version` (checking `committing` then `active`).
    pub fn policy_for_version(&self, app_version: u64) -> Option<&AppCapPolicy> {
        if let Some((v, ref p)) = self.committing
            && v == app_version
        {
            return Some(p);
        }
        if let Some((v, ref p)) = self.active
            && v == app_version
        {
            return Some(p);
        }
        None
    }
}

/// Zeroizing per-app secrets store resident exclusively in Ring-3 `tlsd`.
#[derive(Default)]
pub struct SecretStore {
    entries: BTreeMap<(String, String), Vec<u8>>,
}

impl Drop for SecretStore {
    fn drop(&mut self) {
        for v in self.entries.values_mut() {
            v.zeroize();
        }
    }
}

impl SecretStore {
    pub fn set(
        &mut self,
        app: &str,
        name: &str,
        value: &[u8],
    ) -> Result<(), (u16, &'static [u8])> {
        if !is_valid_app_name(app.as_bytes()) {
            return Err((400, b"bad app name\n"));
        }
        if !is_valid_secret_name(name.as_bytes()) {
            return Err((400, b"bad secret name\n"));
        }
        if value.is_empty() || value.len() > MAX_USER_SECRET_BYTES {
            return Err((400, b"bad secret length\n"));
        }
        let key = (String::from(app), String::from(name));
        if !self.entries.contains_key(&key) {
            if self.entries.len() >= MAX_APP_SECRETS_TOTAL {
                return Err((507, b"secret store full\n"));
            }
            let app_count = self.entries.keys().filter(|(a, _)| a == app).count();
            if app_count >= MAX_SECRETS_PER_APP {
                return Err((507, b"app secret limit reached\n"));
            }
        }
        let mut owned = Vec::new();
        if owned.try_reserve_exact(value.len()).is_err() {
            return Err((503, b"out of memory\n"));
        }
        owned.extend_from_slice(value);
        if let Some(mut old) = self.entries.insert(key, owned) {
            old.zeroize();
        }
        Ok(())
    }

    pub fn delete(&mut self, app: &str, name: &str) -> Result<bool, (u16, &'static [u8])> {
        if !is_valid_app_name(app.as_bytes()) {
            return Err((400, b"bad app name\n"));
        }
        if !is_valid_secret_name(name.as_bytes()) {
            return Err((400, b"bad secret name\n"));
        }
        if let Some(mut old) = self.entries.remove(&(String::from(app), String::from(name))) {
            old.zeroize();
            Ok(true)
        } else {
            Ok(false)
        }
    }

    pub fn get(&self, app: &str, name: &str) -> Option<&[u8]> {
        self.entries
            .get(&(String::from(app), String::from(name)))
            .map(Vec::as_slice)
    }

    /// Return sorted secret NAMES ONLY for `app` (never values!).
    pub fn list_names(&self, app: &str) -> Vec<String> {
        self.entries
            .keys()
            .filter(|(a, _)| a == app)
            .map(|(_, n)| n.clone())
            .collect()
    }
}

/// Strict SSRF IPv4 check shared by `EgressHostTable::set` and `POST /admin/egress/s3`.
/// Blocks unspecified (`0.0.0.0/8`), RFC 1918 private (`10.0.0.0/8`, `172.16.0.0/12`,
/// `192.168.0.0/16`), CGNAT / Alibaba IMDS (`100.64.0.0/10`), loopback (`127.0.0.0/8`),
/// link-local / AWS+GCP+Azure IMDS (`169.254.0.0/16`), IETF/benchmark (`192.0.0.0/24`,
/// `198.18.0.0/15`), and multicast/reserved (`>= 224.0.0.0`).
/// When `allow_qemu_slirp_gateway` is `true` (only under `test-hooks`), strictly permits the
/// single QEMU SLIRP host gateway address `10.0.2.2` while keeping all other `10.0.0.0/8` IPs
/// (including `10.0.2.15`, `10.0.2.3`, `10.0.2.255`) blocked!
#[inline]
pub const fn is_allowed_egress_ipv4(ip: [u8; 4], allow_qemu_slirp_gateway: bool) -> bool {
    if allow_qemu_slirp_gateway && ip[0] == 10 && ip[1] == 0 && ip[2] == 2 && ip[3] == 2 {
        return true;
    }
    if ip[0] == 0
        || ip[0] == 10
        || (ip[0] == 100 && (ip[1] & 0xC0) == 64)
        || ip[0] == 127
        || (ip[0] == 169 && ip[1] == 254)
        || (ip[0] == 172 && (ip[1] & 0xF0) == 16)
        || (ip[0] == 192 && ip[1] == 0 && ip[2] == 0)
        || (ip[0] == 192 && ip[1] == 168)
        || (ip[0] == 198 && (ip[1] == 18 || ip[1] == 19))
        || ip[0] >= 224
    {
        return false;
    }
    true
}

/// Admin-configured outbound HTTPS host -> `(ipv4, port)` routing table inside `tlsd`.
#[derive(Default)]
pub struct EgressHostTable {
    entries: BTreeMap<String, ([u8; 4], u16)>,
}

impl EgressHostTable {
    pub fn set(
        &mut self,
        host: &str,
        ip: [u8; 4],
        port: u16,
        allow_qemu_slirp_gateway: bool,
    ) -> Result<(), (u16, &'static [u8])> {
        if !is_valid_hostname(host.as_bytes()) || port == 0 {
            return Err((400, b"bad egress host\n"));
        }
        if !is_allowed_egress_ipv4(ip, allow_qemu_slirp_gateway) {
            return Err((400, b"forbidden egress ip\n"));
        }
        if !self.entries.contains_key(host) && self.entries.len() >= MAX_EGRESS_HOSTS {
            return Err((507, b"egress host table full\n"));
        }
        self.entries.insert(String::from(host), (ip, port));
        Ok(())
    }

    pub fn delete(&mut self, host: &str) -> Result<bool, (u16, &'static [u8])> {
        if !is_valid_hostname(host.as_bytes()) {
            return Err((400, b"bad egress host\n"));
        }
        Ok(self.entries.remove(host).is_some())
    }

    pub fn resolve(&self, host: &str) -> Option<([u8; 4], u16)> {
        self.entries.get(host).copied()
    }

    pub fn list_hosts(&self) -> Vec<String> {
        self.entries.keys().cloned().collect()
    }
}

/// Build an outbound HTTP/1.1 request head for user `caps.egress` with optional opaque secret
/// header injection (`inject_secret`).
/// - Rejects non-empty bodies on `GET`/`HEAD` (RFC 9110 §9.3.1–9.3.2).
/// - Fails closed if `inject_header` contains any CR/LF/NUL/CTL or leading/trailing OWS.
/// - Pre-computes exact byte length (`try_reserve_exact`) with zero `format!` allocations so the
///   buffer NEVER reallocates after writing `secret_val`, and returns `Zeroizing<Vec<u8>>`.
pub fn build_user_egress_http_head(
    method: &str,
    host: &str,
    path: &str,
    body: &[u8],
    inject_header: Option<(&str, &[u8])>,
) -> Option<Zeroizing<Vec<u8>>> {
    if !matches!(method, "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD") {
        return None;
    }
    if matches!(method, "GET" | "HEAD") && !body.is_empty() {
        return None;
    }
    if !is_valid_hostname(host.as_bytes()) || !is_valid_egress_request_path(path.as_bytes()) {
        return None;
    }
    if let Some((hdr_name, secret_val)) = inject_header
        && (!is_valid_inject_header_name(hdr_name.as_bytes())
            || secret_val.is_empty()
            || !is_valid_http_resp_header_value(secret_val))
    {
        return None;
    }

    let ct: &[u8] = if !body.is_empty() {
        if body.first().is_some_and(|&b| b == b'{' || b == b'[') {
            b"Content-Type: application/json\r\n"
        } else {
            b"Content-Type: application/octet-stream\r\n"
        }
    } else {
        b""
    };

    let mut cl_buf = FmtBuf::<48>::new();
    if matches!(method, "POST" | "PUT" | "PATCH" | "DELETE") || !body.is_empty() {
        let _ = write!(cl_buf, "Content-Length: {}\r\n", body.len());
    }
    let cl_bytes = cl_buf.as_bytes();

    const HTTP11_TAIL: &[u8] = b" HTTP/1.1\r\nHost: ";
    const UA_LINE: &[u8] = b"\r\nUser-Agent: alakir-os/1.0\r\n";
    const CLOSE_END: &[u8] = b"Connection: close\r\n\r\n";

    let inject_len = match inject_header {
        Some((h, v)) => h.len().checked_add(2)?.checked_add(v.len())?.checked_add(2)?,
        None => 0,
    };
    let total_len = method
        .len()
        .checked_add(1)?
        .checked_add(path.len())?
        .checked_add(HTTP11_TAIL.len())?
        .checked_add(host.len())?
        .checked_add(UA_LINE.len())?
        .checked_add(ct.len())?
        .checked_add(inject_len)?
        .checked_add(cl_bytes.len())?
        .checked_add(CLOSE_END.len())?;

    let mut out = Zeroizing::new(Vec::new());
    out.try_reserve_exact(total_len).ok()?;
    out.extend_from_slice(method.as_bytes());
    out.push(b' ');
    out.extend_from_slice(path.as_bytes());
    out.extend_from_slice(HTTP11_TAIL);
    out.extend_from_slice(host.as_bytes());
    out.extend_from_slice(UA_LINE);
    out.extend_from_slice(ct);
    if let Some((hdr_name, secret_val)) = inject_header {
        out.extend_from_slice(hdr_name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(secret_val);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(cl_bytes);
    out.extend_from_slice(CLOSE_END);
    debug_assert_eq!(out.len(), total_len);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        APP_MANIFEST_FORMAT_V2, CallerContext, CapGate, ObjectCapsV2, ObjectKind, ObjectLimits,
        ObjectSpec, RawUserCap, SecretHeaderInjection,
    };
    use alakir_os_abi::{
        EGRESS_METHOD_DELETE, EGRESS_METHOD_PATCH, EGRESS_METHOD_POST, EGRESS_METHOD_PUT,
        MAX_HTTP_REQ_BODY_LEN_V2, PULLEY_ABI_HASH, SECRET_OP_READ, TAG_CMD_READ_SECRET,
        TAG_CMD_USER_EGRESS, parse_http_request_head_with_max_body,
    };
    use alloc::vec;

    fn sample_manifest() -> ManifestBody {
        ManifestBody {
            format_version: APP_MANIFEST_FORMAT_V2,
            flags: 0,
            app_name: String::from("katari"),
            version: 3,
            pulley_abi_hash: PULLEY_ABI_HASH,
            modules: vec![crate::ModuleMeta {
                cwasm_sha256: [1; 32],
                cwasm_len: 100,
                wasm_sha256: [2; 32],
            }],
            databases: vec![],
            streams: vec![],
            secrets: vec![String::from("GEMINI_API_KEY"), String::from("JWT_SECRET")],
            objects: vec![ObjectSpec {
                name: String::from("edge"),
                kind: ObjectKind::Worker,
                module_idx: 0,
                export: String::new(),
                idle_hibernate_ms: 0,
                limits: ObjectLimits::default(),
                routes: vec![],
                crons: vec![],
                caps: ObjectCaps::V2(ObjectCapsV2 {
                    dbs: vec![],
                    dos: vec![],
                    // Deliberately include BOTH a wildcard `*.googleapis.com` (lexicographically
                    // FIRST because `'*' < 'g'`) AND exact `generativelanguage.googleapis.com`
                    // with `inject_secret`!
                    egress: vec![
                        EgressCapRule {
                            host: String::from("*.googleapis.com"),
                            methods: EGRESS_METHOD_GET | EGRESS_METHOD_POST,
                            paths: vec![String::from("/v1beta/*")],
                            inject_secret: None,
                            max_req_bytes: 1024,
                            max_resp_bytes: 4096,
                        },
                        EgressCapRule {
                            host: String::from("appleid.apple.com"),
                            methods: EGRESS_METHOD_GET | EGRESS_METHOD_HEAD,
                            paths: vec![String::from("/auth/keys")],
                            inject_secret: None,
                            max_req_bytes: 1024,
                            max_resp_bytes: 16384,
                        },
                        EgressCapRule {
                            host: String::from("generativelanguage.googleapis.com"),
                            methods: EGRESS_METHOD_POST,
                            paths: vec![String::from("/v1beta/models/*")],
                            inject_secret: Some(SecretHeaderInjection {
                                header: String::from("x-goog-api-key"),
                                secret: String::from("GEMINI_API_KEY"),
                            }),
                            max_req_bytes: 8192,
                            max_resp_bytes: 24576,
                        },
                    ],
                    secrets: vec![String::from("JWT_SECRET")],
                    cas: vec![],
                    streams: vec![],
                    leases: vec![],
                }),
            }],
        }
    }

    #[test]
    fn policy_secret_isolation_and_exact_over_wildcard_precedence() {
        let m = sample_manifest();
        crate::validate_manifest(&m).expect("valid v2 manifest");
        let pol = AppCapPolicy::from_manifest(&m);

        // Direct secret read: JWT_SECRET allowed, GEMINI_API_KEY (inject-only!) strictly denied!
        assert!(pol.authorize_read_secret("edge", "JWT_SECRET"));
        assert!(!pol.authorize_read_secret("edge", "GEMINI_API_KEY"));
        assert!(!pol.authorize_read_secret("other", "JWT_SECRET"));

        // Exact host MUST beat wildcard `*.googleapis.com`, preserving `inject_secret`!
        let auth = pol
            .authorize_user_egress(
                "edge",
                "generativelanguage.googleapis.com",
                EGRESS_METHOD_POST,
                "/v1beta/models/gemini:generate",
                128,
            )
            .expect("exact host allowed");
        assert_eq!(auth.method_str, "POST");
        assert_eq!(
            auth.inject_secret,
            Some((String::from("x-goog-api-key"), String::from("GEMINI_API_KEY")))
        );
        assert_eq!(auth.max_resp_bytes, 24576);

        // Sibling subdomain falls through to wildcard `*.googleapis.com` with NO secret!
        let sub = pol
            .authorize_user_egress(
                "edge",
                "storage.googleapis.com",
                EGRESS_METHOD_POST,
                "/v1beta/items",
                64,
            )
            .expect("wildcard allowed");
        assert_eq!(sub.inject_secret, None);
        assert_eq!(sub.max_resp_bytes, 4096);

        // GET/HEAD with non-empty body MUST be denied!
        assert!(pol
            .authorize_user_egress("edge", "appleid.apple.com", EGRESS_METHOD_GET, "/auth/keys", 1)
            .is_none());
        assert!(pol
            .authorize_user_egress("edge", "appleid.apple.com", EGRESS_METHOD_HEAD, "/auth/keys", 1)
            .is_none());
        assert!(pol
            .authorize_user_egress("edge", "appleid.apple.com", EGRESS_METHOD_HEAD, "/auth/keys", 0)
            .is_some());

        // AppPolicySlot version pinning during 2PC commit & rollback!
        let mut slot = AppPolicySlot::default();
        slot.install_active(1, pol.clone());
        assert!(slot.policy_for_version(1).is_some());
        assert!(slot.policy_for_version(2).is_none());
        slot.stage_commit(2, AppCapPolicy::default());
        assert!(slot.policy_for_version(1).is_some());
        assert!(slot.policy_for_version(2).is_some());
        slot.abort_commit();
        assert!(slot.policy_for_version(1).is_some());
        assert!(slot.policy_for_version(2).is_none());
        slot.stage_commit(2, AppCapPolicy::default());
        slot.finish_commit();
        assert!(slot.policy_for_version(1).is_none());
        assert!(slot.policy_for_version(2).is_some());
    }

    #[test]
    fn secret_store_and_ssrf_egress_table_invariants() {
        let mut store = SecretStore::default();
        assert!(store.set("katari", "JWT_SECRET", b"k1").is_ok());
        assert_eq!(store.get("katari", "JWT_SECRET"), Some(b"k1".as_slice()));
        assert!(store.set("katari", "JWT_SECRET", b"k2").is_ok());
        assert_eq!(store.get("katari", "JWT_SECRET"), Some(b"k2".as_slice()));
        assert_eq!(store.set("katari", "ALAKIR_SYS", b"x"), Err((400, b"bad secret name\n".as_slice())));
        assert_eq!(store.set("katari", "EMPTY", b""), Err((400, b"bad secret length\n".as_slice())));
        assert_eq!(store.delete("BAD_APP", "JWT_SECRET"), Err((400, b"bad app name\n".as_slice())));
        assert_eq!(store.delete("katari", "ALAKIR_SYS"), Err((400, b"bad secret name\n".as_slice())));
        assert_eq!(store.delete("katari", "JWT_SECRET"), Ok(true));
        assert_eq!(store.delete("katari", "JWT_SECRET"), Ok(false));

        // Per-app cap (16) and global cap (64)
        for i in 0..MAX_SECRETS_PER_APP {
            let n = alloc::format!("SEC_{i}");
            assert!(store.set("app0", &n, b"v").is_ok());
        }
        assert_eq!(
            store.set("app0", "SEC_OVER", b"v"),
            Err((507, b"app secret limit reached\n".as_slice()))
        );
        assert_eq!(store.list_names("app0").len(), MAX_SECRETS_PER_APP);

        // Full SSRF IPv4 CIDR matrix!
        let forbidden = [
            [0, 0, 0, 0],
            [0, 1, 2, 3],
            [10, 0, 0, 1],
            [10, 0, 2, 3],
            [10, 0, 2, 15],
            [10, 0, 2, 255],
            [100, 64, 0, 1],
            [100, 100, 100, 200],
            [100, 127, 255, 254],
            [127, 0, 0, 1],
            [169, 254, 169, 254],
            [172, 16, 0, 1],
            [172, 31, 255, 254],
            [192, 0, 0, 1],
            [192, 168, 1, 1],
            [198, 18, 0, 1],
            [198, 19, 255, 254],
            [224, 0, 0, 1],
            [255, 255, 255, 255],
        ];
        for ip in forbidden {
            assert!(!is_allowed_egress_ipv4(ip, false), "prod must block {ip:?}");
            assert!(!is_allowed_egress_ipv4(ip, true), "slirp must block {ip:?}");
        }
        // `10.0.2.2` blocked in prod, allowed strictly under test-hooks!
        assert!(!is_allowed_egress_ipv4([10, 0, 2, 2], false));
        assert!(is_allowed_egress_ipv4([10, 0, 2, 2], true));
        // Public IPs allowed in both modes!
        for pub_ip in [[1, 1, 1, 1], [8, 8, 8, 8], [17, 253, 144, 10], [100, 63, 255, 1], [172, 32, 0, 1]] {
            assert!(is_allowed_egress_ipv4(pub_ip, false), "must allow {pub_ip:?}");
        }

        let mut tbl = EgressHostTable::default();
        assert!(tbl.set("appleid.apple.com", [17, 253, 144, 10], 443, false).is_ok());
        assert_eq!(tbl.resolve("appleid.apple.com"), Some(([17, 253, 144, 10], 443)));
        assert_eq!(tbl.delete("appleid.apple.com"), Ok(true));
        assert_eq!(tbl.delete("appleid.apple.com"), Ok(false));
        assert_eq!(tbl.delete("127.0.0.1"), Err((400, b"bad egress host\n".as_slice())));
    }

    #[test]
    fn pbt_capgate_equals_app_cap_policy_and_http_head_roundtrip() {
        let m = sample_manifest();
        let pol = AppCapPolicy::from_manifest(&m);
        let obj = &m.objects[0];
        let caller = CallerContext {
            app_name: "katari",
            object_name: "edge",
            object_kind: ObjectKind::Worker,
            caps: &obj.caps,
            instance_key: None,
            auth_sub: None,
            do_calls_used: 0,
        };

        let hosts = [
            "appleid.apple.com",
            "generativelanguage.googleapis.com",
            "storage.googleapis.com",
            "evil.example.com",
            "127.0.0.1",
        ];
        let paths = [
            "/auth/keys",
            "/auth/keys?k=1",
            "/v1beta/models/gemini:generate",
            "/v1beta/items",
            "/../admin",
        ];
        let methods = [
            EGRESS_METHOD_GET,
            EGRESS_METHOD_POST,
            EGRESS_METHOD_PUT,
            EGRESS_METHOD_PATCH,
            EGRESS_METHOD_DELETE,
            EGRESS_METHOD_HEAD,
        ];
        let bodies: &[&[u8]] = &[b"", b"{}", b"hello", &[b'x'; 2000]];

        // Exhaustive equivalence over host x path x method x body + randomized secret checks!
        let mut checked = 0usize;
        for host in hosts {
            for path in paths {
                for method in methods {
                    for body in bodies {
                        let mut payload = Vec::with_capacity(path.len() + 1 + body.len());
                        payload.extend_from_slice(path.as_bytes());
                        if !body.is_empty() {
                            payload.push(0);
                            payload.extend_from_slice(body);
                        }
                        let g_res = CapGate::authorize(
                            &caller,
                            RawUserCap {
                                io_id: 1,
                                tag: TAG_CMD_USER_EGRESS,
                                op: method,
                                target: host.as_bytes(),
                                payload: &payload,
                            },
                        );
                        let p_res = pol.authorize_user_egress("edge", host, method, path, body.len());
                        assert_eq!(
                            g_res.is_ok(),
                            p_res.is_some(),
                            "mismatch host={host} path={path} method={method} blen={}",
                            body.len()
                        );
                        if let (
                            Ok(auth_cap),
                            Some(tls_auth),
                        ) = (g_res, p_res)
                        {
                            if let crate::AuthorizedCapKind::UserEgress {
                                inject_secret,
                                max_resp_bytes,
                                ..
                            } = auth_cap.kind()
                            {
                                let expected_inj = inject_secret
                                    .map(|i| (i.header.clone(), i.secret.clone()));
                                assert_eq!(expected_inj, tls_auth.inject_secret);
                                assert_eq!(
                                    (*max_resp_bytes as usize).min(MAX_USER_EGRESS_RESP_BYTES),
                                    tls_auth.max_resp_bytes
                                );
                                let head = build_user_egress_http_head(
                                    tls_auth.method_str,
                                    host,
                                    path,
                                    body,
                                    tls_auth
                                        .inject_secret
                                        .as_ref()
                                        .map(|(h, _)| (h.as_str(), b"secret-val-123".as_slice())),
                                )
                                .expect("valid http head");
                                let parsed = parse_http_request_head_with_max_body(
                                    &head,
                                    MAX_HTTP_REQ_BODY_LEN_V2,
                                )
                                .expect("generated head MUST parse cleanly under RFC 9112");
                                assert_eq!(parsed.0, tls_auth.method_str.as_bytes());
                                assert_eq!(parsed.1, path.as_bytes());
                                assert_eq!(parsed.2, body.len());
                            }
                        }
                        checked += 1;
                    }
                }
            }
        }
        assert!(checked >= 500);

        // Secret equivalence across CapGate & AppCapPolicy
        for sec in ["JWT_SECRET", "GEMINI_API_KEY", "UNKNOWN", "ALAKIR_BAD"] {
            let g_ok = CapGate::authorize(
                    &caller,
                    RawUserCap {
                        io_id: 2,
                        tag: TAG_CMD_READ_SECRET,
                        op: SECRET_OP_READ,
                        target: sec.as_bytes(),
                        payload: b"",
                    },
                )
                .is_ok();
            let p_ok = pol.authorize_read_secret("edge", sec);
            assert_eq!(g_ok, p_ok, "secret mismatch for {sec}");
        }

        // Negative header smuggling & OWS tests on `build_user_egress_http_head`!
        assert!(build_user_egress_http_head("GET", "appleid.apple.com", "/auth/keys", b"x", None).is_none());
        assert!(build_user_egress_http_head("HEAD", "appleid.apple.com", "/auth/keys", b"x", None).is_none());
        for bad_val in [
            b"".as_slice(),
            b"bad\r\nX-Evil: 1",
            b"bad\nX-Evil: 1",
            b"bad\x00nul",
            b" leading-space",
            b"trailing-space ",
            b"\tleading-tab",
        ] {
            assert!(
                build_user_egress_http_head(
                    "POST",
                    "generativelanguage.googleapis.com",
                    "/v1beta/models/g",
                    b"{}",
                    Some(("x-goog-api-key", bad_val)),
                )
                .is_none(),
                "must reject bad secret value {bad_val:?}"
            );
        }
    }
}
