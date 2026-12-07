use std::fs;
use std::io;
use std::path::Path;

use alakir_core::auth::{AccessClaims, TokenCheck};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::digest::{SHA256, digest};
use ring::hkdf;
use ring::hmac;
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Constant-time string equality that also hides length differences via HMAC-SHA256 verification.
pub fn ct_eq(a: &str, b: &str) -> bool {
    let key = hmac::Key::new(hmac::HMAC_SHA256, b"alakir-ct-eq-v1");
    let tag = hmac::sign(&key, a.as_bytes());
    hmac::verify(&key, b.as_bytes(), tag.as_ref()).is_ok()
}

/// Validate a cluster secret name (allowing hierarchical `a/b/c` names like `db/app/url`
/// while rejecting path traversal, absolute paths, backslashes, NULs, and control characters).
pub fn validate_secret_name(name: &str) -> Result<(), &'static str> {
    if name.is_empty() || name.len() > 256 {
        return Err("secret name must be 1..=256 bytes");
    }
    if name.starts_with('/') || name.ends_with('/') {
        return Err("secret name must not start or end with '/'");
    }
    if name
        .bytes()
        .any(|b| b == b'\\' || b == 0 || b.is_ascii_control())
    {
        return Err("secret name contains forbidden characters");
    }
    for seg in name.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err("secret name must not contain empty, '.', or '..' path segments");
        }
    }
    Ok(())
}

use crate::tls::write_secret_file;

/// Default Nix binary cache signing key name (`alakir-1:<base64>`).
pub const DEFAULT_NIX_SIGNING_KEY_NAME: &str = "alakir-1";

/// Active Nix binary cache signing key name (`ALAKIR_NIX_SIGNING_KEY_NAME` or `alakir-1`),
/// enabling clean key rotation (e.g. `alakir-2`).
pub fn nix_signing_key_name() -> String {
    std::env::var("ALAKIR_NIX_SIGNING_KEY_NAME")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && !s.contains(':') && !s.contains(char::is_whitespace))
        .unwrap_or_else(|| DEFAULT_NIX_SIGNING_KEY_NAME.to_string())
}

/// Encode `bytes`'s SHA-256 digest in Nix's canonical 52-char base32 format (`sha256:<b32>`).
pub fn nix_base32_sha256(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"0123456789abcdfghijklmnpqrsvwxyz";
    let hash = digest(&SHA256, bytes);
    let h = hash.as_ref();
    let len = (h.len() * 8).div_ceil(5); // 52 chars for 32-byte SHA-256
    let mut out = String::with_capacity(7 + len);
    out.push_str("sha256:");
    for n in (0..len).rev() {
        let b = n * 5;
        let i = b / 8;
        let j = b % 8;
        let mut c = h[i] >> j;
        if i + 1 < h.len() && j > 3 {
            c |= h[i + 1] << (8 - j);
        }
        out.push(ALPHABET[(c & 0x1f) as usize] as char);
    }
    out
}

/// Deterministic cluster-wide Ed25519 keypair derived from [`SecretKey`] for signing
/// Nix `.narinfo` fingerprints without distributing a second secret across cluster nodes.
pub struct NixSigningKey {
    key_name: String,
    keypair: Ed25519KeyPair,
}

impl NixSigningKey {
    pub fn key_name(&self) -> &str {
        &self.key_name
    }

    /// Public key in Nix `trusted-public-keys` format: `<key_name>:<base64(32-byte-pubkey)>`.
    pub fn public_key_string(&self) -> String {
        format!(
            "{}:{}",
            self.key_name,
            STANDARD.encode(self.keypair.public_key().as_ref())
        )
    }

    /// Sign a canonical Nix `.narinfo` fingerprint (`1;<StorePath>;...`) -> `<key_name>:<base64(64-byte-sig)>`.
    pub fn sign_fingerprint(&self, fingerprint: &str) -> String {
        let sig = self.keypair.sign(fingerprint.as_bytes());
        format!("{}:{}", self.key_name, STANDARD.encode(sig.as_ref()))
    }

    /// Verify a `<key_name>:<base64>` signature against `fingerprint` using this key's public key.
    pub fn verify_fingerprint(&self, fingerprint: &str, sig_str: &str) -> bool {
        let Some((name, b64)) = sig_str.split_once(':') else {
            return false;
        };
        if name != self.key_name {
            return false;
        }
        let Ok(sig_bytes) = STANDARD.decode(b64.trim()) else {
            return false;
        };
        let pub_key = UnparsedPublicKey::new(&ED25519, self.keypair.public_key().as_ref());
        pub_key.verify(fingerprint.as_bytes(), &sig_bytes).is_ok()
    }
}

/// 256-bit cluster-wide master key for deriving domain-separated subkeys and encrypting
/// secrets and TLS private keys at rest in Raft. Zeroized on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey([u8; 32]);

impl SecretKey {
    pub fn generate() -> io::Result<Self> {
        let mut raw = [0u8; 32];
        getrandom::getrandom(&mut raw).map_err(|e| io::Error::other(e.to_string()))?;
        Ok(Self(raw))
    }

    pub fn to_b64(&self) -> String {
        STANDARD.encode(self.0)
    }

    pub fn from_b64(b64: &str) -> io::Result<Self> {
        let bytes = STANDARD
            .decode(b64.trim())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "expected 32-byte key"))?;
        Ok(Self(arr))
    }

    pub fn save_to_dir(&self, dir: &Path) -> io::Result<()> {
        fs::create_dir_all(dir)?;
        write_secret_file(&dir.join("secrets.key"), self.to_b64().as_bytes())
    }

    pub fn load_from_dir(dir: &Path) -> io::Result<Self> {
        let b64 = fs::read_to_string(dir.join("secrets.key"))?;
        Self::from_b64(&b64)
    }

    /// Encrypt `plaintext` with AES-256-GCM; output is `12-byte nonce || ciphertext || 16-byte tag`.
    pub fn encrypt(&self, aad: &[u8], plaintext: &[u8]) -> io::Result<Vec<u8>> {
        let mut nonce_bytes = [0u8; NONCE_LEN];
        getrandom::getrandom(&mut nonce_bytes).map_err(|e| io::Error::other(e.to_string()))?;

        let unbound = UnboundKey::new(&AES_256_GCM, &self.0)
            .map_err(|_| io::Error::other("aead key init"))?;
        let key = LessSafeKey::new(unbound);

        let mut in_out = plaintext.to_vec();
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(aad),
            &mut in_out,
        )
        .map_err(|_| io::Error::other("aead seal failed"))?;

        let mut out = Vec::with_capacity(NONCE_LEN + in_out.len());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&in_out);
        Ok(out)
    }

    /// Decrypt `nonce || ciphertext || tag` authenticated with `aad`.
    pub fn decrypt(&self, aad: &[u8], blob: &[u8]) -> io::Result<Vec<u8>> {
        if blob.len() < NONCE_LEN + AES_256_GCM.tag_len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ciphertext too short",
            ));
        }
        let nonce_bytes: [u8; NONCE_LEN] = blob[..NONCE_LEN].try_into().unwrap();
        let mut buf = blob[NONCE_LEN..].to_vec();

        let unbound = UnboundKey::new(&AES_256_GCM, &self.0)
            .map_err(|_| io::Error::other("aead key init"))?;
        let key = LessSafeKey::new(unbound);

        let plain = key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(aad),
                &mut buf,
            )
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "aead decrypt failed"))?;
        Ok(plain.to_vec())
    }

    /// Derive a 256-bit domain-separated subkey via HKDF-SHA256.
    pub fn derive_subkey(&self, domain: &str) -> [u8; 32] {
        struct Len32;
        impl hkdf::KeyType for Len32 {
            fn len(&self) -> usize {
                32
            }
        }
        let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, b"alakir-hkdf-v1");
        let prk = salt.extract(&self.0);
        let info = [domain.as_bytes()];
        let okm = prk
            .expand(&info, Len32)
            .expect("32-byte HKDF-SHA256 expand never fails");
        let mut out = [0u8; 32];
        okm.fill(&mut out)
            .expect("32-byte HKDF-SHA256 fill never fails");
        out
    }

    /// Derive the cluster's 256-bit symmetric WireGuard preshared key (PSK) for post-quantum /
    /// Curve25519-break resistance across the `alakir0` mesh.
    pub fn derive_wg_psk(&self) -> [u8; 32] {
        self.derive_subkey("alakir-wg-psk-v1")
    }

    /// Derive the dedicated 256-bit HMAC key for per-allocation OTLP telemetry authentication.
    pub fn derive_telemetry_hmac_key(&self) -> [u8; 32] {
        self.derive_subkey("alakir-telemetry-otlp-v1")
    }

    /// Derive a per-realm, versioned 256-bit HMAC-SHA256 key for short-lived Edge Auth
    /// access tokens (`__Host-alakir_at`), isolated per `(realm, key_version)`.
    pub fn derive_auth_token_key(&self, realm: &str, key_version: u32) -> AuthTokenKey {
        let domain = format!("alakir-auth-hs256-v1:{realm}:{key_version}");
        AuthTokenKey {
            kid: format!("{realm}-v{key_version}"),
            key: self.derive_subkey(&domain),
        }
    }

    /// Derive a per-realm 256-bit AES-256-GCM key for stateless encrypted transaction cookies
    /// (`__Host-alakir_tx`) binding WebAuthn/OIDC challenges without unauthenticated DB writes.
    pub fn derive_auth_tx_key(&self, realm: &str) -> AuthTxKey {
        let domain = format!("alakir-auth-tx-v1:{realm}");
        AuthTxKey {
            key: self.derive_subkey(&domain),
        }
    }

    /// Derive the cluster's deterministic Ed25519 Nix binary cache signing keypair using
    /// domain-separated HMAC-SHA256 (`"alakir-nix-cache-ed25519-v1:" || key_name`).
    pub fn derive_nix_signing_key(&self, key_name: &str) -> io::Result<NixSigningKey> {
        let mac_key = hmac::Key::new(hmac::HMAC_SHA256, &self.0);
        let ctx = format!("alakir-nix-cache-ed25519-v1:{key_name}");
        let seed_tag = hmac::sign(&mac_key, ctx.as_bytes());
        let seed: [u8; 32] = seed_tag
            .as_ref()
            .try_into()
            .map_err(|_| io::Error::other("unexpected HMAC-SHA256 length"))?;
        let keypair = Ed25519KeyPair::from_seed_unchecked(&seed)
            .map_err(|_| io::Error::other("ed25519 key derivation failed"))?;
        Ok(NixSigningKey {
            key_name: key_name.to_string(),
            keypair,
        })
    }
}

#[derive(Serialize, Deserialize)]
struct AccessJwtHeader {
    alg: String,
    typ: String,
    kid: String,
}

/// Per-realm HKDF-derived HMAC-SHA256 signer/verifier for Edge Auth access tokens.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct AuthTokenKey {
    #[zeroize(skip)]
    kid: String,
    key: [u8; 32],
}

impl AuthTokenKey {
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// Sign [`AccessClaims`] into a compact JWS (`header.payload.signature`).
    pub fn sign_access_token(&self, claims: &AccessClaims) -> io::Result<String> {
        let header = AccessJwtHeader {
            alg: "HS256".to_string(),
            typ: AccessClaims::TYP.to_string(),
            kid: self.kid.clone(),
        };
        let header_json = serde_json::to_vec(&header)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let payload_json = serde_json::to_vec(claims)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let h_b64 = URL_SAFE_NO_PAD.encode(header_json);
        let p_b64 = URL_SAFE_NO_PAD.encode(payload_json);
        let signing_input = format!("{h_b64}.{p_b64}");
        let mac_key = hmac::Key::new(hmac::HMAC_SHA256, &self.key);
        let tag = hmac::sign(&mac_key, signing_input.as_bytes());
        let s_b64 = URL_SAFE_NO_PAD.encode(tag.as_ref());
        Ok(format!("{signing_input}.{s_b64}"))
    }

    /// Verify a compact JWS access token in constant time, enforcing strict `alg`, `typ`, `kid`,
    /// `realm`, `iat` clock-skew (`<= now + 30s`), and `exp`.
    pub fn verify_access_token(
        &self,
        token: &str,
        expected_realm: &str,
        now_secs: u64,
    ) -> TokenCheck {
        if token.len() > 8192 {
            return TokenCheck::Invalid;
        }
        let mut parts = token.split('.');
        let (Some(h_b64), Some(p_b64), Some(s_b64), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return TokenCheck::Invalid;
        };
        let Ok(sig_bytes) = URL_SAFE_NO_PAD.decode(s_b64) else {
            return TokenCheck::Invalid;
        };
        let signing_input = format!("{h_b64}.{p_b64}");
        let mac_key = hmac::Key::new(hmac::HMAC_SHA256, &self.key);
        if hmac::verify(&mac_key, signing_input.as_bytes(), &sig_bytes).is_err() {
            return TokenCheck::Invalid;
        }
        let Ok(h_bytes) = URL_SAFE_NO_PAD.decode(h_b64) else {
            return TokenCheck::Invalid;
        };
        let Ok(header) = serde_json::from_slice::<AccessJwtHeader>(&h_bytes) else {
            return TokenCheck::Invalid;
        };
        if header.alg != "HS256" || header.typ != AccessClaims::TYP || header.kid != self.kid {
            return TokenCheck::Invalid;
        }
        let Ok(p_bytes) = URL_SAFE_NO_PAD.decode(p_b64) else {
            return TokenCheck::Invalid;
        };
        let Ok(claims) = serde_json::from_slice::<AccessClaims>(&p_bytes) else {
            return TokenCheck::Invalid;
        };
        if claims.typ != AccessClaims::TYP
            || claims.kid != self.kid
            || claims.realm != expected_realm
            || claims.sub.is_empty()
            || claims.iat > now_secs.saturating_add(30)
        {
            return TokenCheck::Invalid;
        }
        if claims.exp <= now_secs {
            return TokenCheck::Expired;
        }
        TokenCheck::Valid(claims)
    }
}

/// Per-realm HKDF-derived AES-256-GCM key for encrypted `__Host-alakir_tx` challenge cookies.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct AuthTxKey {
    key: [u8; 32],
}

impl AuthTxKey {
    pub fn seal(&self, aad: &[u8], plaintext: &[u8]) -> io::Result<String> {
        let mut nonce_bytes = [0u8; NONCE_LEN];
        getrandom::getrandom(&mut nonce_bytes).map_err(|e| io::Error::other(e.to_string()))?;
        let unbound = UnboundKey::new(&AES_256_GCM, &self.key)
            .map_err(|_| io::Error::other("aead key init"))?;
        let key = LessSafeKey::new(unbound);
        let mut in_out = plaintext.to_vec();
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(aad),
            &mut in_out,
        )
        .map_err(|_| io::Error::other("aead seal failed"))?;
        let mut out = Vec::with_capacity(NONCE_LEN + in_out.len());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&in_out);
        Ok(URL_SAFE_NO_PAD.encode(out))
    }

    pub fn open(&self, aad: &[u8], token: &str) -> io::Result<Vec<u8>> {
        if token.len() > 8192 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "tx cookie too large",
            ));
        }
        let blob = URL_SAFE_NO_PAD
            .decode(token)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        if blob.len() < NONCE_LEN + AES_256_GCM.tag_len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "tx cookie too short",
            ));
        }
        let nonce_bytes: [u8; NONCE_LEN] = blob[..NONCE_LEN].try_into().unwrap();
        let mut buf = blob[NONCE_LEN..].to_vec();
        let unbound = UnboundKey::new(&AES_256_GCM, &self.key)
            .map_err(|_| io::Error::other("aead key init"))?;
        let key = LessSafeKey::new(unbound);
        let plain = key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(aad),
                &mut buf,
            )
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "tx cookie decrypt failed"))?;
        Ok(plain.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nix_signing_key_is_deterministic_and_verifies_ed25519() {
        let sk1 = SecretKey::generate().unwrap();
        let sk2 = SecretKey::from_b64(&sk1.to_b64()).unwrap();
        let other = SecretKey::generate().unwrap();

        let nk1 = sk1
            .derive_nix_signing_key(DEFAULT_NIX_SIGNING_KEY_NAME)
            .unwrap();
        let nk2 = sk2
            .derive_nix_signing_key(DEFAULT_NIX_SIGNING_KEY_NAME)
            .unwrap();
        let nk_other = other
            .derive_nix_signing_key(DEFAULT_NIX_SIGNING_KEY_NAME)
            .unwrap();

        assert_eq!(nk1.public_key_string(), nk2.public_key_string());
        assert_ne!(nk1.public_key_string(), nk_other.public_key_string());

        let fp = "1;/nix/store/8zqqjxfrvzcx9fsjw7wppmgzkh4073rd-alakir-0.1.0;sha256:0mdqa9w1p6cmli6976v4wi0sw9r4p5prkj7lzfd1877wk11c9c73;4096;";
        let sig = nk1.sign_fingerprint(fp);
        assert!(sig.starts_with("alakir-1:"));
        assert!(nk2.verify_fingerprint(fp, &sig));
        assert!(!nk2.verify_fingerprint(&format!("{fp}x"), &sig));
        assert!(!nk_other.verify_fingerprint(fp, &sig));
    }

    #[test]
    fn ct_eq_and_secret_name_validation() {
        assert!(ct_eq("secret-token-123", "secret-token-123"));
        assert!(!ct_eq("secret-token-123", "secret-token-124"));
        assert!(!ct_eq("short", "much-longer-token"));

        assert!(validate_secret_name("db/myapp/url").is_ok());
        assert!(validate_secret_name("ci/github_webhook_secret").is_ok());
        assert!(validate_secret_name("").is_err());
        assert!(validate_secret_name("/etc/passwd").is_err());
        assert!(validate_secret_name("../escape").is_err());
        assert!(validate_secret_name("a/../b").is_err());
        assert!(validate_secret_name("a\\b").is_err());
        assert!(validate_secret_name("a\nb").is_err());
    }

    #[test]
    fn auth_token_key_signs_verifies_isolates_realms_and_rejects_tamper() {
        let sk = SecretKey::generate().unwrap();
        let k_app = sk.derive_auth_token_key("katarineko", 1);
        let k_other_realm = sk.derive_auth_token_key("_cluster", 1);
        let k_v2 = sk.derive_auth_token_key("katarineko", 2);

        let claims = AccessClaims {
            typ: AccessClaims::TYP.into(),
            kid: k_app.kid().into(),
            realm: "katarineko".into(),
            sub: "u-1".into(),
            email: "marce@example.com".into(),
            roles: vec!["admin".into()],
            method: "passkey".into(),
            epoch: 1,
            iat: 1_000,
            exp: 1_900,
        };
        let tok = k_app.sign_access_token(&claims).unwrap();
        assert_eq!(
            k_app.verify_access_token(&tok, "katarineko", 1_500),
            TokenCheck::Valid(claims.clone())
        );
        // Expired
        assert_eq!(
            k_app.verify_access_token(&tok, "katarineko", 1_900),
            TokenCheck::Expired
        );
        // Cross-realm key & expected_realm isolation
        assert_eq!(
            k_other_realm.verify_access_token(&tok, "_cluster", 1_500),
            TokenCheck::Invalid
        );
        assert_eq!(
            k_app.verify_access_token(&tok, "_cluster", 1_500),
            TokenCheck::Invalid
        );
        // Key version isolation
        assert_eq!(
            k_v2.verify_access_token(&tok, "katarineko", 1_500),
            TokenCheck::Invalid
        );
        // Future iat > now + 30s rejected
        assert_eq!(
            k_app.verify_access_token(&tok, "katarineko", 900),
            TokenCheck::Invalid
        );
        // Tampered token rejected
        let mut tampered = tok.clone();
        tampered.push('A');
        assert_eq!(
            k_app.verify_access_token(&tampered, "katarineko", 1_500),
            TokenCheck::Invalid
        );
    }

    #[test]
    fn auth_tx_key_roundtrips_and_enforces_aad() {
        let sk = SecretKey::generate().unwrap();
        let tx = sk.derive_auth_tx_key("katarineko");
        let sealed = tx
            .seal(b"katarineko|app.com|passkey", b"payload-123")
            .unwrap();
        assert_eq!(
            tx.open(b"katarineko|app.com|passkey", &sealed).unwrap(),
            b"payload-123"
        );
        assert!(tx.open(b"katarineko|evil.com|passkey", &sealed).is_err());
        assert!(
            sk.derive_auth_tx_key("_cluster")
                .open(b"katarineko|app.com|passkey", &sealed)
                .is_err()
        );
    }
}
