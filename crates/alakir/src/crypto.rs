use std::fs;
use std::io;
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::digest::{SHA256, digest};
use ring::hkdf;
use ring::hmac;
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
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
}
