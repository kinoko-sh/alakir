use std::fs::{self, OpenOptions};
use std::io::{self, BufReader, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::Arc;

use alakir_core::types::NodeId;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyIdMethod, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P384_SHA384,
};
use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use serde::{Deserialize, Serialize};
use time::{Duration as TimeDuration, OffsetDateTime};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const PEER_SERVER_NAME: &str = "alakir-peer";

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ClusterCa {
    #[zeroize(skip)]
    pub cert_pem: String,
    pub key_pem: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct NodeCert {
    #[zeroize(skip)]
    pub cert_pem: String,
    pub key_pem: String,
}

impl ClusterCa {
    /// Deterministic CA parameters so `issue_node_cert` reconstructs an issuer certificate with
    /// the exact same subject DN, serial number, and SHA-256 SubjectKeyIdentifier as `cert_pem`
    /// (rcgen 0.13 without `x509-parser` signs against a `Certificate` + `KeyPair`).
    fn ca_params() -> CertificateParams {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params.serial_number = Some(1u64.into());
        params.key_identifier_method = KeyIdMethod::Sha256;
        let now = OffsetDateTime::now_utc();
        params.not_before = now - TimeDuration::hours(1);
        params.not_after = now + TimeDuration::days(3650);
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "alakir-cluster-ca");
        params.distinguished_name = dn;
        params
    }

    pub fn generate() -> io::Result<Self> {
        let params = Self::ca_params();
        // Use ECDSA P-384 (CNSA 1.0 compliant, avoiding 256-bit ECC curves).
        let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).map_err(io::Error::other)?;
        let cert = params.self_signed(&key_pair).map_err(io::Error::other)?;
        Ok(Self {
            cert_pem: cert.pem(),
            key_pem: key_pair.serialize_pem(),
        })
    }

    pub fn issue_node_cert(&self, node_id: NodeId) -> io::Result<NodeCert> {
        let ca_key = KeyPair::from_pem(&self.key_pem).map_err(io::Error::other)?;
        // Reconstruct CA cert from deterministic `ca_params()` + `ca_key` so issuer DN and
        // AuthorityKeyIdentifier match the persisted `self.cert_pem`.
        let ca_cert = Self::ca_params()
            .self_signed(&ca_key)
            .map_err(io::Error::other)?;

        let mut leaf_params = CertificateParams::new(vec![
            PEER_SERVER_NAME.to_string(),
            format!("node-{}.alakir", node_id.0),
        ])
        .map_err(io::Error::other)?;
        let now = OffsetDateTime::now_utc();
        leaf_params.not_before = now - TimeDuration::hours(1);
        leaf_params.not_after = now + TimeDuration::days(365);
        leaf_params.is_ca = IsCa::NoCa;
        leaf_params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, format!("node-{}", node_id.0));
        leaf_params.distinguished_name = dn;

        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).map_err(io::Error::other)?;
        let leaf_cert = leaf_params
            .signed_by(&leaf_key, &ca_cert, &ca_key)
            .map_err(io::Error::other)?;

        Ok(NodeCert {
            cert_pem: leaf_cert.pem(),
            key_pem: leaf_key.serialize_pem(),
        })
    }

    pub fn save_to_dir(&self, dir: &Path) -> io::Result<()> {
        fs::create_dir_all(dir)?;
        fs::write(dir.join("ca.pem"), &self.cert_pem)?;
        write_secret_file(&dir.join("ca.key"), self.key_pem.as_bytes())
    }

    pub fn load_from_dir(dir: &Path) -> io::Result<Option<Self>> {
        let cert_path = dir.join("ca.pem");
        let key_path = dir.join("ca.key");
        if !cert_path.exists() || !key_path.exists() {
            return Ok(None);
        }
        Ok(Some(Self {
            cert_pem: fs::read_to_string(cert_path)?,
            key_pem: fs::read_to_string(key_path)?,
        }))
    }
}

impl NodeCert {
    pub fn save_to_dir(&self, dir: &Path) -> io::Result<()> {
        fs::create_dir_all(dir)?;
        fs::write(dir.join("node.pem"), &self.cert_pem)?;
        write_secret_file(&dir.join("node.key"), self.key_pem.as_bytes())
    }

    pub fn load_from_dir(dir: &Path) -> io::Result<Self> {
        Ok(Self {
            cert_pem: fs::read_to_string(dir.join("node.pem"))?,
            key_pem: fs::read_to_string(dir.join("node.key"))?,
        })
    }
}

pub fn save_ca_cert_only(dir: &Path, ca_pem: &str) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    fs::write(dir.join("ca.pem"), ca_pem)
}

pub fn load_ca_cert(dir: &Path) -> io::Result<String> {
    fs::read_to_string(dir.join("ca.pem"))
}

/// Internal peer mTLS crypto provider: TLS 1.3 with hybrid PQC (`X25519MLKEM768`) first,
/// followed by `SECP384R1`, keeping `X25519`/`SECP256R1` fallback for rolling upgrades with `N-1`.
fn mtls_crypto_provider() -> Arc<CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
    provider.cipher_suites = vec![
        aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384,
        aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
    ];
    provider.kx_groups = vec![
        aws_lc_rs::kx_group::X25519MLKEM768,
        aws_lc_rs::kx_group::SECP384R1,
        aws_lc_rs::kx_group::X25519,
        aws_lc_rs::kx_group::SECP256R1,
    ];
    Arc::new(provider)
}

pub fn build_mtls_server_config(
    ca_pem: &str,
    node_cert: &NodeCert,
) -> io::Result<Arc<ServerConfig>> {
    ensure_crypto_provider();
    let provider = mtls_crypto_provider();
    let roots = parse_root_store(ca_pem)?;
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .map_err(io::Error::other)?;
    let certs = parse_certs(node_cert.cert_pem.as_bytes())?;
    let key = parse_private_key(node_cert.key_pem.as_bytes())?;

    let cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(io::Error::other)?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)
        .map_err(io::Error::other)?;
    Ok(Arc::new(cfg))
}

pub fn build_mtls_client_config(
    ca_pem: &str,
    node_cert: &NodeCert,
) -> io::Result<Arc<ClientConfig>> {
    ensure_crypto_provider();
    let provider = mtls_crypto_provider();
    let roots = parse_root_store(ca_pem)?;
    let certs = parse_certs(node_cert.cert_pem.as_bytes())?;
    let key = parse_private_key(node_cert.key_pem.as_bytes())?;

    let cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(io::Error::other)?
        .with_root_certificates(roots)
        .with_client_auth_cert(certs, key)
        .map_err(io::Error::other)?;
    Ok(Arc::new(cfg))
}

/// Extract the verified `NodeId` from a CA-signed peer leaf certificate's `subjectAltName`
/// extension (`2.5.29.17`) by parsing `dNSName` (`0x82`) entries matching `node-<id>.alakir`.
pub fn extract_peer_node_id(leaf_der: &[u8]) -> Option<NodeId> {
    // OID 2.5.29.17 (id-ce-subjectAltName): 06 03 55 1d 11
    const SAN_OID: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x11];
    let oid_pos = leaf_der.windows(SAN_OID.len()).position(|w| w == SAN_OID)?;
    let mut rest = &leaf_der[oid_pos + SAN_OID.len()..];
    // Optional BOOLEAN critical flag (0x01 0x01 <val>)
    if rest.len() >= 3 && rest[0] == 0x01 && rest[1] == 0x01 {
        rest = &rest[3..];
    }
    // extnValue OCTET STRING (0x04) containing GeneralNames SEQUENCE (0x30)
    let (ext_tag, ext_val, _) = read_der_tlv(rest)?;
    if ext_tag != 0x04 {
        return None;
    }
    let (seq_tag, mut names, _) = read_der_tlv(ext_val)?;
    if seq_tag != 0x30 {
        return None;
    }
    while !names.is_empty() {
        let (tag, val, next) = read_der_tlv(names)?;
        names = next;
        if tag == 0x82
            && let Ok(dns) = std::str::from_utf8(val)
            && let Some(id_str) = dns
                .strip_prefix("node-")
                .and_then(|s| s.strip_suffix(".alakir"))
            && let Ok(id) = id_str.parse::<u64>()
        {
            return Some(NodeId(id));
        }
    }
    None
}

fn read_der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let &tag = input.first()?;
    let &len_byte = input.get(1)?;
    let (len, hdr_len) = if len_byte & 0x80 == 0 {
        (len_byte as usize, 2usize)
    } else {
        let n = (len_byte & 0x7f) as usize;
        if n == 0 || n > 4 || input.len() < 2 + n {
            return None;
        }
        let mut len = 0usize;
        for &b in &input[2..2 + n] {
            len = (len << 8) | (b as usize);
        }
        (len, 2 + n)
    };
    let end = hdr_len.checked_add(len)?;
    if input.len() < end {
        return None;
    }
    Some((tag, &input[hdr_len..end], &input[end..]))
}

pub fn generate_join_token() -> io::Result<String> {
    let mut buf = [0u8; 32];
    getrandom::getrandom(&mut buf).map_err(|e| io::Error::other(e.to_string()))?;
    let mut hex = String::with_capacity(64);
    for b in buf {
        hex.push_str(&format!("{b:02x}"));
    }
    Ok(hex)
}

pub(crate) fn ensure_crypto_provider() {
    let _ = aws_lc_rs::default_provider().install_default();
}

pub(crate) fn parse_certs(pem: &[u8]) -> io::Result<Vec<CertificateDer<'static>>> {
    let mut reader = BufReader::new(pem);
    let certs: Vec<_> = rustls_pemfile::certs(&mut reader).collect::<Result<_, _>>()?;
    if certs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "empty certificate chain",
        ));
    }
    Ok(certs)
}

pub(crate) fn parse_private_key(pem: &[u8]) -> io::Result<PrivateKeyDer<'static>> {
    let mut reader = BufReader::new(pem);
    rustls_pemfile::private_key(&mut reader)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no private key in PEM"))
}

fn parse_root_store(ca_pem: &str) -> io::Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    for cert in parse_certs(ca_pem.as_bytes())? {
        roots.add(cert).map_err(io::Error::other)?;
    }
    Ok(roots)
}

/// Create a directory (recursively) with strict `0o700` permissions on the leaf directory.
pub fn create_private_dir(dir: &Path) -> io::Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
}

/// Write sensitive bytes with strict Unix `mode` set atomically at file creation time
/// (no `0644 -> 0600` TOCTOU window).
pub fn write_secret_file_mode(path: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    // Create with 0o600 first so we can write even if target mode is 0o400, then tighten mode.
    let create_mode = mode | 0o200;
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(create_mode)
        .open(path)?;
    file.set_permissions(fs::Permissions::from_mode(create_mode))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    if mode != create_mode {
        file.set_permissions(fs::Permissions::from_mode(mode))?;
    }
    Ok(())
}

pub fn write_secret_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    write_secret_file_mode(path, bytes, 0o600)
}
