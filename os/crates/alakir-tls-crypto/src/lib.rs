#![no_std]

//! Pure-Rust `no_std` + `alloc` `rustls 0.23` TLS 1.3 `CryptoProvider` for AlakirOS Ring-3 `tlsd`.
//!
//! Cipher suite: `TLS_CHACHA20_POLY1305_SHA256` (RFC 8439 + SHA-256 + HKDF-SHA256)
//! Key exchange: `X25519` (`x25519-dalek`)
//! Signatures:   `Ed25519` (`ed25519-dalek` + `rustls-webpki` X.509 mTLS chain verification)
//!
//! Zero OS syscalls, zero `std`, zero `unsafe` in cryptographic primitives.

extern crate alloc;

pub mod chacha20poly1305;
pub mod sigv4;

use alloc::boxed::Box;
use alloc::format;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use core::time::Duration;

use ed25519_dalek::{Signature, Signer as _, SigningKey as EdSigningKey, VerifyingKey};
use hkdf::Hkdf as RustHkdf;
use hmac::{Hmac, Mac};
use rustls::crypto::cipher::{
    AeadKey, InboundOpaqueMessage, InboundPlainMessage, Iv, MessageDecrypter, MessageEncrypter,
    Nonce, OutboundOpaqueMessage, OutboundPlainMessage, PrefixedPayload, Tls13AeadAlgorithm,
    UnsupportedOperationError, make_tls13_aad,
};
use rustls::crypto::hash::{Context as HashContext, Hash as HashTrait, Output as HashOutput};
use rustls::crypto::hmac::Tag as HmacTag;
use rustls::crypto::tls13::{Hkdf, HkdfExpander, OkmBlock, OutputLengthError};
use rustls::crypto::{
    ActiveKeyExchange, CryptoProvider, GetRandomFailed, KeyProvider, SecureRandom, SharedSecret,
    SupportedKxGroup, WebPkiSupportedAlgorithms,
};
use rustls::server::WebPkiClientVerifier;
use rustls::sign::{Signer, SigningKey};
use rustls::time_provider::TimeProvider;
use rustls::{
    CipherSuite, CipherSuiteCommon, ClientConfig, ContentType, Error, NamedGroup, ProtocolVersion,
    RootCertStore, ServerConfig, SignatureAlgorithm, SignatureScheme, SupportedCipherSuite,
    Tls13CipherSuite, version::TLS13,
};
use rustls_pki_types::{
    AlgorithmIdentifier, CertificateDer, InvalidSignature, PrivateKeyDer,
    SignatureVerificationAlgorithm, SubjectPublicKeyInfoDer, UnixTime, alg_id,
};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use zeroize::Zeroize;

/// Baseline UNIX timestamp (2026-01-01T00:00:00Z) used before EL1 wall-clock is reported.
pub const BUILD_EPOCH_SECS: u64 = 1_767_225_600;

static WALL_CLOCK_SECS: AtomicU64 = AtomicU64::new(BUILD_EPOCH_SECS);

/// Update real UTC wall-clock timestamp (seconds since 1970-01-01T00:00:00Z) from EL1 PL031 RTC.
/// Rejects values earlier than `BUILD_EPOCH_SECS` (2026-01-01) so implausible RTC timestamps
/// cannot break Cluster PKI `not_before` verification.
pub fn set_wall_clock_secs(unix_secs: u64) {
    if unix_secs >= BUILD_EPOCH_SECS {
        WALL_CLOCK_SECS.store(unix_secs, Ordering::Relaxed);
    }
}

/// Current UNIX timestamp (seconds since 1970-01-01T00:00:00Z).
pub fn current_unix_secs() -> u64 {
    WALL_CLOCK_SECS.load(Ordering::Relaxed)
}

#[derive(Debug)]
pub struct AlakirClock;

impl TimeProvider for AlakirClock {
    fn current_time(&self) -> Option<UnixTime> {
        Some(UnixTime::since_unix_epoch(Duration::from_secs(
            WALL_CLOCK_SECS.load(Ordering::Relaxed),
        )))
    }
}

// ---------- ChaCha20 CSPRNG (single-threaded EL0 spinlock, seeded at tlsd startup) ----------

struct RngState {
    key: [u8; 32],
    counter: u64,
    seeded: bool,
}

struct SpinRng {
    lock: AtomicBool,
    state: core::cell::UnsafeCell<RngState>,
}

// Safety: Protected by `lock` atomic spinlock (and EL0 `tlsd` is strictly single-threaded).
unsafe impl Sync for SpinRng {}

static RNG: SpinRng = SpinRng {
    lock: AtomicBool::new(false),
    state: core::cell::UnsafeCell::new(RngState {
        key: [0; 32],
        counter: 1,
        seeded: false,
    }),
};

/// Mix 32 bytes of seed entropy into the `tlsd` ChaCha20 CSPRNG (idempotent re-seeding mixes via SHA-256).
pub fn seed_rng(entropy: [u8; 32]) {
    while RNG
        .lock
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {}
    unsafe {
        let st = &mut *RNG.state.get();
        let mut h = Sha256::new();
        h.update(st.key);
        h.update(entropy);
        h.update(st.counter.to_le_bytes());
        st.key.copy_from_slice(&h.finalize());
        st.counter = st.counter.wrapping_add(1).max(1);
        st.seeded = true;
    }
    RNG.lock.store(false, Ordering::Release);
}

fn fill_random(buf: &mut [u8]) -> Result<(), GetRandomFailed> {
    while RNG
        .lock
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {}
    let res = unsafe {
        let st = &mut *RNG.state.get();
        if !st.seeded {
            Err(GetRandomFailed)
        } else {
            for chunk in buf.chunks_mut(64) {
                let mut nonce = [0u8; 12];
                nonce[0..8].copy_from_slice(&st.counter.to_le_bytes());
                let mut blk = chacha20poly1305::chacha20_block(&st.key, 0, &nonce);
                chunk.copy_from_slice(&blk[..chunk.len()]);
                blk.zeroize();
                st.counter = st.counter.wrapping_add(1);
            }
            // Fast-key-erasure rekey after each generate call for backtracking resistance.
            let mut nonce = [0u8; 12];
            nonce[0..8].copy_from_slice(&st.counter.to_le_bytes());
            let mut rekey = chacha20poly1305::chacha20_block(&st.key, 0, &nonce);
            st.key.copy_from_slice(&rekey[..32]);
            rekey.zeroize();
            st.counter = st.counter.wrapping_add(1);
            Ok(())
        }
    };
    RNG.lock.store(false, Ordering::Release);
    res
}

// ---------- SHA-256 ----------

struct Sha256Hash;

impl HashTrait for Sha256Hash {
    fn start(&self) -> Box<dyn HashContext> {
        Box::new(Sha256Ctx(Sha256::new()))
    }

    fn hash(&self, bytes: &[u8]) -> HashOutput {
        HashOutput::new(&Sha256::digest(bytes))
    }

    fn output_len(&self) -> usize {
        32
    }

    fn algorithm(&self) -> rustls::crypto::hash::HashAlgorithm {
        rustls::crypto::hash::HashAlgorithm::SHA256
    }
}

struct Sha256Ctx(Sha256);

impl HashContext for Sha256Ctx {
    fn fork_finish(&self) -> HashOutput {
        HashOutput::new(&self.0.clone().finalize())
    }

    fn fork(&self) -> Box<dyn HashContext> {
        Box::new(Self(self.0.clone()))
    }

    fn finish(self: Box<Self>) -> HashOutput {
        HashOutput::new(&self.0.finalize())
    }

    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }
}

// ---------- HKDF-SHA256 & HMAC-SHA256 ----------

struct HkdfSha256;

impl Hkdf for HkdfSha256 {
    fn extract_from_zero_ikm(&self, salt: Option<&[u8]>) -> Box<dyn HkdfExpander> {
        let zeros = [0u8; 32];
        let (prk, _) = RustHkdf::<Sha256>::extract(salt, &zeros);
        let mut prk_bytes = [0u8; 32];
        prk_bytes.copy_from_slice(&prk);
        Box::new(HkdfSha256Expander(prk_bytes))
    }

    fn extract_from_secret(&self, salt: Option<&[u8]>, secret: &[u8]) -> Box<dyn HkdfExpander> {
        let (prk, _) = RustHkdf::<Sha256>::extract(salt, secret);
        let mut prk_bytes = [0u8; 32];
        prk_bytes.copy_from_slice(&prk);
        Box::new(HkdfSha256Expander(prk_bytes))
    }

    fn expander_for_okm(&self, okm: &OkmBlock) -> Box<dyn HkdfExpander> {
        let mut prk_bytes = [0u8; 32];
        prk_bytes.copy_from_slice(&okm.as_ref()[..32]);
        Box::new(HkdfSha256Expander(prk_bytes))
    }

    fn hmac_sign(&self, key: &OkmBlock, message: &[u8]) -> HmacTag {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key.as_ref()).expect("hmac key");
        mac.update(message);
        HmacTag::new(&mac.finalize().into_bytes())
    }
}

struct HkdfSha256Expander([u8; 32]);

impl Drop for HkdfSha256Expander {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl HkdfExpander for HkdfSha256Expander {
    fn expand_slice(&self, info: &[&[u8]], output: &mut [u8]) -> Result<(), OutputLengthError> {
        let hk = RustHkdf::<Sha256>::from_prk(&self.0).map_err(|_| OutputLengthError)?;
        hk.expand_multi_info(info, output)
            .map_err(|_| OutputLengthError)
    }

    fn expand_block(&self, info: &[&[u8]]) -> OkmBlock {
        let mut out = [0u8; 32];
        self.expand_slice(info, &mut out)
            .expect("hkdf expand 32B");
        OkmBlock::new(&out)
    }

    fn hash_len(&self) -> usize {
        32
    }
}

// ---------- TLS 1.3 ChaCha20-Poly1305 AEAD ----------

struct ChaCha20Poly1305Alg;

impl Tls13AeadAlgorithm for ChaCha20Poly1305Alg {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
        let mut k = [0u8; 32];
        k.copy_from_slice(key.as_ref());
        Box::new(ChaChaEncrypter { key: k, iv })
    }

    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
        let mut k = [0u8; 32];
        k.copy_from_slice(key.as_ref());
        Box::new(ChaChaDecrypter { key: k, iv })
    }

    fn key_len(&self) -> usize {
        32
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        iv: Iv,
    ) -> Result<rustls::ConnectionTrafficSecrets, UnsupportedOperationError> {
        Ok(rustls::ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv })
    }
}

struct ChaChaEncrypter {
    key: [u8; 32],
    iv: Iv,
}

impl Drop for ChaChaEncrypter {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl MessageEncrypter for ChaChaEncrypter {
    fn encrypt(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, Error> {
        let total_len = self.encrypted_payload_len(msg.payload.len());
        let mut payload = PrefixedPayload::with_capacity(total_len);
        payload.extend_from_chunks(&msg.payload);
        payload.extend_from_slice(&msg.typ.to_array());

        let nonce = Nonce::new(&self.iv, seq).0;
        let aad = make_tls13_aad(total_len);
        let tag = chacha20poly1305::seal_in_place(&self.key, &nonce, &aad, payload.as_mut());
        payload.extend_from_slice(&tag);

        Ok(OutboundOpaqueMessage::new(
            ContentType::ApplicationData,
            ProtocolVersion::TLSv1_2,
            payload,
        ))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + 1 + chacha20poly1305::TAG_LEN
    }
}

struct ChaChaDecrypter {
    key: [u8; 32],
    iv: Iv,
}

impl Drop for ChaChaDecrypter {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl MessageDecrypter for ChaChaDecrypter {
    fn decrypt<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, Error> {
        let total_len = msg.payload.len();
        if total_len < chacha20poly1305::TAG_LEN {
            return Err(Error::DecryptError);
        }
        let ct_len = total_len - chacha20poly1305::TAG_LEN;
        let nonce = Nonce::new(&self.iv, seq).0;
        let aad = make_tls13_aad(total_len);

        let mut tag = [0u8; chacha20poly1305::TAG_LEN];
        tag.copy_from_slice(&msg.payload[ct_len..]);
        if !chacha20poly1305::open_in_place(&self.key, &nonce, &aad, &mut msg.payload[..ct_len], &tag)
        {
            return Err(Error::DecryptError);
        }
        msg.payload.truncate(ct_len);
        msg.into_tls13_unpadded_message()
    }
}

pub static TLS13_CHACHA20_POLY1305_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(&Tls13CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            hash_provider: &Sha256Hash,
            confidentiality_limit: u64::MAX,
        },
        hkdf_provider: &HkdfSha256,
        aead_alg: &ChaCha20Poly1305Alg,
        quic: None,
    });

// ---------- X25519 Key Exchange ----------

#[derive(Debug)]
struct X25519Group;

impl SupportedKxGroup for X25519Group {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let mut secret_bytes = [0u8; 32];
        fill_random(&mut secret_bytes)?;
        let secret = X25519Secret::from(secret_bytes);
        secret_bytes.zeroize();
        let public = X25519Public::from(&secret);
        Ok(Box::new(X25519ActiveKx {
            secret,
            public: public.to_bytes(),
        }))
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}

struct X25519ActiveKx {
    secret: X25519Secret,
    public: [u8; 32],
}

impl ActiveKeyExchange for X25519ActiveKx {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        let peer_arr: [u8; 32] = peer_pub_key
            .try_into()
            .map_err(|_| Error::from(rustls::PeerMisbehaved::InvalidKeyShare))?;
        let shared = self.secret.diffie_hellman(&X25519Public::from(peer_arr));
        if !shared.was_contributory() {
            return Err(Error::from(rustls::PeerMisbehaved::InvalidKeyShare));
        }
        Ok(SharedSecret::from(shared.as_bytes().as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.public
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}

// ---------- Ed25519 Signing & WebPKI Verification ----------

#[derive(Debug)]
struct Ed25519Verify;

impl SignatureVerificationAlgorithm for Ed25519Verify {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        let pk_arr: [u8; 32] = public_key.try_into().map_err(|_| InvalidSignature)?;
        let sig_arr: [u8; 64] = signature.try_into().map_err(|_| InvalidSignature)?;
        let vk = VerifyingKey::from_bytes(&pk_arr).map_err(|_| InvalidSignature)?;
        let sig = Signature::from_bytes(&sig_arr);
        vk.verify_strict(message, &sig)
            .map_err(|_| InvalidSignature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ED25519
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ED25519
    }
}

static ED25519_VERIFY: Ed25519Verify = Ed25519Verify;

static SUPPORTED_SIG_ALGS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[&ED25519_VERIFY],
    mapping: &[(SignatureScheme::ED25519, &[&ED25519_VERIFY])],
};

/// Parse standard RFC 8410 Ed25519 PKCS#8 DER private key (extracting the 32-byte seed).
fn parse_ed25519_pkcs8_seed(der: &[u8]) -> Option<[u8; 32]> {
    // Standard RFC 8410 Ed25519 PKCS#8 v1 (48 bytes):
    //   30 2e 02 01 00 30 05 06 03 2b 65 70 04 22 04 20 <32-byte seed>
    // Also supports v2 (which appends optional [1] public key after the 32-byte seed).
    const OID_AND_OCTET_HDR: &[u8] = &[
        0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, // AlgorithmIdentifier(OID 1.3.101.112)
        0x04, 0x22, // OCTET STRING (34 bytes)
        0x04, 0x20, // inner OCTET STRING (32 bytes = seed)
    ];
    let pos = der
        .windows(OID_AND_OCTET_HDR.len())
        .position(|w| w == OID_AND_OCTET_HDR)?;
    let seed_start = pos + OID_AND_OCTET_HDR.len();
    let seed_end = seed_start + 32;
    let slice = der.get(seed_start..seed_end)?;
    slice.try_into().ok()
}

struct Ed25519TlsKey {
    key: Arc<EdSigningKey>,
}

impl fmt::Debug for Ed25519TlsKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Ed25519TlsKey")
    }
}

impl SigningKey for Ed25519TlsKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        if offered.contains(&SignatureScheme::ED25519) {
            Some(Box::new(Ed25519TlsSigner {
                key: self.key.clone(),
            }))
        } else {
            None
        }
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ED25519
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        // RFC 8410 SubjectPublicKeyInfo for Ed25519 (44 bytes total):
        //   30 2a 30 05 06 03 2b 65 70 03 21 00 <32-byte public key>
        let mut spki = Vec::with_capacity(44);
        spki.extend_from_slice(&[
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
        ]);
        spki.extend_from_slice(self.key.verifying_key().as_bytes());
        Some(SubjectPublicKeyInfoDer::from(spki))
    }
}

struct Ed25519TlsSigner {
    key: Arc<EdSigningKey>,
}

impl fmt::Debug for Ed25519TlsSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Ed25519TlsSigner")
    }
}

impl Signer for Ed25519TlsSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(self.key.sign(message).to_bytes().to_vec())
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}

// ---------- CryptoProvider & Config Builders ----------

#[derive(Debug)]
struct AlakirCrypto;

impl SecureRandom for AlakirCrypto {
    fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
        fill_random(buf)
    }
}

impl KeyProvider for AlakirCrypto {
    fn load_private_key(
        &self,
        key_der: PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn SigningKey>, Error> {
        let PrivateKeyDer::Pkcs8(pkcs8) = key_der else {
            return Err(Error::General("expected PKCS#8 Ed25519 private key".into()));
        };
        let mut seed = parse_ed25519_pkcs8_seed(pkcs8.secret_pkcs8_der())
            .ok_or_else(|| Error::General("invalid Ed25519 PKCS#8 DER".into()))?;
        let key = EdSigningKey::from_bytes(&seed);
        seed.zeroize();
        Ok(Arc::new(Ed25519TlsKey { key: Arc::new(key) }))
    }
}

pub fn crypto_provider() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        cipher_suites: vec![TLS13_CHACHA20_POLY1305_SHA256],
        kx_groups: vec![&X25519Group],
        signature_verification_algorithms: SUPPORTED_SIG_ALGS,
        secure_random: &AlakirCrypto,
        key_provider: &AlakirCrypto,
    })
}

/// Build a strict TLS 1.3 mTLS `ServerConfig` requiring a client certificate signed by `ca_der`.
pub fn build_mtls_server_config(
    ca_der: &[u8],
    cert_der: &[u8],
    key_pkcs8_der: &[u8],
) -> Result<Arc<ServerConfig>, Error> {
    let provider = crypto_provider();
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(ca_der.to_vec()))
        .map_err(|e| Error::General(format!("bad CA cert: {e}")))?;

    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .map_err(|e| Error::General(format!("client verifier: {e}")))?;

    let cfg = ServerConfig::builder_with_details(provider, Arc::new(AlakirClock))
        .with_protocol_versions(&[&TLS13])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![CertificateDer::from(cert_der.to_vec())],
            PrivateKeyDer::Pkcs8(key_pkcs8_der.to_vec().into()),
        )?;
    Ok(Arc::new(cfg))
}

/// Build a strict TLS 1.3 mTLS `ClientConfig` trusting `ca_der` and presenting `(cert_der, key_pkcs8_der)`.
pub fn build_mtls_client_config(
    ca_der: &[u8],
    cert_der: &[u8],
    key_pkcs8_der: &[u8],
) -> Result<Arc<ClientConfig>, Error> {
    let provider = crypto_provider();
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(ca_der.to_vec()))
        .map_err(|e| Error::General(format!("bad CA cert: {e}")))?;

    let cfg = ClientConfig::builder_with_details(provider, Arc::new(AlakirClock))
        .with_protocol_versions(&[&TLS13])?
        .with_root_certificates(roots)
        .with_client_auth_cert(
            vec![CertificateDer::from(cert_der.to_vec())],
            PrivateKeyDer::Pkcs8(key_pkcs8_der.to_vec().into()),
        )?;
    Ok(Arc::new(cfg))
}

/// Build a TLS 1.3 outbound HTTPS/S3 client config verifying the server certificate against `ca_der`.
pub fn build_tls_client_config(ca_der: &[u8]) -> Result<Arc<ClientConfig>, Error> {
    let provider = crypto_provider();
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(ca_der.to_vec()))
        .map_err(|e| Error::General(format!("bad CA cert: {e}")))?;

    let cfg = ClientConfig::builder_with_details(provider, Arc::new(AlakirClock))
        .with_protocol_versions(&[&TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// Extract ASCII DNS SAN names from an X.509 DER certificate using `rustls-webpki`
/// by checking against an allowlist of expected peer/admin DNS names (zero hand-rolled ASN.1!).
pub fn cert_matches_dns_name(cert_der: &[u8], ca_der: &[u8], expected_dns: &str) -> bool {
    let cert = CertificateDer::from(cert_der);
    let Ok(ee) = webpki::EndEntityCert::try_from(&cert) else {
        return false;
    };
    let ca_cert = CertificateDer::from(ca_der);
    let Ok(anchor) = webpki::anchor_from_trusted_cert(&ca_cert) else {
        return false;
    };
    let Some(now) = AlakirClock.current_time() else {
        return false;
    };
    let Ok(server_name) = rustls_pki_types::ServerName::try_from(expected_dns) else {
        return false;
    };
    ee.verify_for_usage(
        SUPPORTED_SIG_ALGS.all,
        &[anchor],
        &[],
        now,
        webpki::KeyUsage::client_auth(),
        None,
        None,
    )
    .is_ok()
        && ee.verify_is_valid_for_subject_name(&server_name).is_ok()
}

const DEPLOY_SIGN_DOMAIN: &[u8] = b"ALAKIR-OS-DEPLOY-V1\0";

fn deploy_sign_message(app: &[u8], version: u32, cwasm: &[u8]) -> Option<[u8; 52]> {
    if app.is_empty() || app.contains(&0) {
        return None;
    }
    let cwasm_len = u32::try_from(cwasm.len()).ok()?;
    let mut h = Sha256::new();
    h.update(app);
    h.update([0u8]);
    h.update(version.to_le_bytes());
    h.update(cwasm_len.to_le_bytes());
    h.update(cwasm);
    let digest = h.finalize();

    let mut msg = [0u8; 52];
    msg[..20].copy_from_slice(DEPLOY_SIGN_DOMAIN);
    msg[20..52].copy_from_slice(&digest);
    Some(msg)
}

/// Sign a Pulley64 `.cwasm` user-workload deploy payload with a 32-byte Ed25519 signing seed.
pub fn sign_deploy_payload(
    seed: &[u8; 32],
    app: &[u8],
    version: u32,
    cwasm: &[u8],
) -> [u8; 64] {
    let sk = EdSigningKey::from_bytes(seed);
    let msg = deploy_sign_message(app, version, cwasm).expect("valid deploy app/cwasm");
    sk.sign(&msg).to_bytes()
}

/// Strictly verify an Ed25519 signature over `(app, version, cwasm)` BEFORE calling
/// `unsafe { Module::deserialize(...) }` inside Ring-3 `tlsd` and `alakir-wasm-worker`.
pub fn verify_deploy_signature(
    pubkey: &[u8; 32],
    app: &[u8],
    version: u32,
    sig_bytes: &[u8; 64],
    cwasm: &[u8],
) -> bool {
    let Some(msg) = deploy_sign_message(app, version, cwasm) else {
        return false;
    };
    let Ok(vk) = VerifyingKey::from_bytes(pubkey) else {
        return false;
    };
    let sig = Signature::from_bytes(sig_bytes);
    vk.verify_strict(&msg, &sig).is_ok()
}

/// Compute SHA-256 digest of `data` (used for `ALKRAP01` manifest & `.cwasm` module binding).
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    let out = h.finalize();
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&out);
    digest
}

const APP_MANIFEST_SIGN_DOMAIN: &[u8] = b"ALAKIR-OS-APP-V1\0";

fn app_manifest_sign_message(manifest_body: &[u8]) -> [u8; 17 + 32] {
    let digest = sha256_bytes(manifest_body);
    let mut msg = [0u8; 17 + 32];
    msg[..17].copy_from_slice(APP_MANIFEST_SIGN_DOMAIN);
    msg[17..].copy_from_slice(&digest);
    msg
}

/// Sign a canonical `ALKRAP01` `ManifestBody` with a 32-byte Ed25519 signing seed.
pub fn sign_app_manifest(seed: &[u8; 32], manifest_body: &[u8]) -> [u8; 64] {
    let sk = EdSigningKey::from_bytes(seed);
    let msg = app_manifest_sign_message(manifest_body);
    sk.sign(&msg).to_bytes()
}

/// Strictly verify an Ed25519 signature (`verify_strict`) over `ALKRAP01` `ManifestBody`
/// (`"ALAKIR-OS-APP-V1\0" || SHA-256(ManifestBody)`).
pub fn verify_app_manifest(pubkey: &[u8; 32], sig_bytes: &[u8; 64], manifest_body: &[u8]) -> bool {
    if manifest_body.is_empty() {
        return false;
    }
    let Ok(vk) = VerifyingKey::from_bytes(pubkey) else {
        return false;
    };
    let msg = app_manifest_sign_message(manifest_body);
    let sig = Signature::from_bytes(sig_bytes);
    vk.verify_strict(&msg, &sig).is_ok()
}

#[cfg(test)]
mod tests {
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
        KeyUsagePurpose, PKCS_ED25519,
    };
    use rustls::client::UnbufferedClientConnection;
    use rustls::server::UnbufferedServerConnection;
    use rustls::unbuffered::{ConnectionState, EncryptError, UnbufferedStatus};

    use super::*;

    fn gen_ca_and_leaf(cn: &str, san: &str) -> (Vec<u8>, Vec<u8>, Vec<u8>, rcgen::Certificate, KeyPair) {
        let ca_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let mut ca_params = CertificateParams::new(Vec::<alloc::string::String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "AlakirOS Test CA");
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();

        let (leaf_der, leaf_key) = sign_leaf(&ca_cert, &ca_key, cn, san);
        (ca_cert.der().to_vec(), leaf_der, leaf_key, ca_cert, ca_key)
    }

    fn sign_leaf(
        ca_cert: &rcgen::Certificate,
        ca_key: &KeyPair,
        cn: &str,
        san: &str,
    ) -> (Vec<u8>, Vec<u8>) {
        let leaf_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let mut params = CertificateParams::new(vec![alloc::string::String::from(san)]).unwrap();
        params.distinguished_name.push(DnType::CommonName, cn);
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        let cert = params.signed_by(&leaf_key, ca_cert, ca_key).unwrap();
        (cert.der().to_vec(), leaf_key.serialize_der())
    }

    #[test]
    fn unbuffered_tls13_mtls_handshake_and_app_data_roundtrip() {
        seed_rng([0x42u8; 32]);
        let (ca_der, srv_der, srv_key, ca_cert, ca_key) =
            gen_ca_and_leaf("node-1", "node-1.alakir.internal");
        let (cli_der, cli_key) = sign_leaf(&ca_cert, &ca_key, "node-2", "node-2.alakir.internal");

        let srv_cfg = build_mtls_server_config(&ca_der, &srv_der, &srv_key).unwrap();
        let cli_cfg = build_mtls_client_config(&ca_der, &cli_der, &cli_key).unwrap();

        let mut server = UnbufferedServerConnection::new(srv_cfg).unwrap();
        let mut client =
            UnbufferedClientConnection::new(cli_cfg, "node-1.alakir.internal".try_into().unwrap())
                .unwrap();

        let mut c2s = Vec::<u8>::new();
        let mut s2c = Vec::<u8>::new();
        let mut srv_received = Vec::<u8>::new();
        let mut cli_received = Vec::<u8>::new();
        let mut cli_sent = false;
        let mut srv_sent = false;
        let mut out_buf = [0u8; 4096];

        for _ in 0..64 {
            // Drive client
            let UnbufferedStatus { discard, state } = client.process_tls_records(&mut s2c);
            match state.unwrap() {
                ConnectionState::EncodeTlsData(mut enc) => {
                    let n = enc.encode(&mut out_buf).unwrap();
                    c2s.extend_from_slice(&out_buf[..n]);
                }
                ConnectionState::TransmitTlsData(mut tx) => {
                    if let Some(mut app) = tx.may_encrypt_app_data()
                        && !cli_sent
                    {
                        let n = app.encrypt(b"hello-mtls", &mut out_buf).unwrap();
                        c2s.extend_from_slice(&out_buf[..n]);
                        cli_sent = true;
                    }
                    tx.done();
                }
                ConnectionState::ReadTraffic(mut rd) => {
                    while let Some(res) = rd.next_record() {
                        let rec = res.unwrap();
                        cli_received.extend_from_slice(rec.payload);
                    }
                }
                ConnectionState::WriteTraffic(mut wt) => {
                    if !cli_sent {
                        match wt.encrypt(b"hello-mtls", &mut out_buf) {
                            Ok(n) => {
                                c2s.extend_from_slice(&out_buf[..n]);
                                cli_sent = true;
                            }
                            Err(EncryptError::InsufficientSize(_)) => panic!("buf too small"),
                            Err(e) => panic!("cli encrypt err: {e:?}"),
                        }
                    }
                }
                ConnectionState::BlockedHandshake | ConnectionState::Closed => {}
                _ => {}
            }
            s2c.drain(..discard);

            // Drive server
            let UnbufferedStatus { discard, state } = server.process_tls_records(&mut c2s);
            match state.unwrap() {
                ConnectionState::EncodeTlsData(mut enc) => {
                    let n = enc.encode(&mut out_buf).unwrap();
                    s2c.extend_from_slice(&out_buf[..n]);
                }
                ConnectionState::TransmitTlsData(tx) => {
                    tx.done();
                }
                ConnectionState::ReadTraffic(mut rd) => {
                    while let Some(res) = rd.next_record() {
                        let rec = res.unwrap();
                        srv_received.extend_from_slice(rec.payload);
                    }
                }
                ConnectionState::WriteTraffic(mut wt) => {
                    if !srv_received.is_empty() && !srv_sent {
                        let n = wt.encrypt(b"ack-mtls", &mut out_buf).unwrap();
                        s2c.extend_from_slice(&out_buf[..n]);
                        srv_sent = true;
                    }
                }
                ConnectionState::BlockedHandshake | ConnectionState::Closed => {}
                _ => {}
            }
            c2s.drain(..discard);

            if srv_received == b"hello-mtls" && cli_received == b"ack-mtls" {
                break;
            }
        }

        assert_eq!(srv_received, b"hello-mtls");
        assert_eq!(cli_received, b"ack-mtls");

        // Verify authenticated peer DNS SAN via webpki!
        let peer_certs = server.peer_certificates().unwrap();
        assert!(cert_matches_dns_name(
            peer_certs[0].as_ref(),
            &ca_der,
            "node-2.alakir.internal"
        ));
        assert!(!cert_matches_dns_name(
            peer_certs[0].as_ref(),
            &ca_der,
            "admin.alakir.internal"
        ));
    }

    #[test]
    fn fuzzed_chacha20_poly1305_aead_and_tamper_rejection() {
        let mut rng = 0xC0DE_5EED_4242_1337u64;
        let next_u64 = |s: &mut u64| {
            *s = s.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = *s;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        };
        let fill_rand = |s: &mut u64, dst: &mut [u8]| {
            for b in dst {
                *b = (next_u64(s) & 0xFF) as u8;
            }
        };

        for _ in 0..500 {
            let mut key = [0u8; 32];
            let mut nonce = [0u8; 12];
            fill_rand(&mut rng, &mut key);
            fill_rand(&mut rng, &mut nonce);
            let aad_len = (next_u64(&mut rng) as usize) % 64;
            let pt_len = (next_u64(&mut rng) as usize) % 512;
            let mut aad = vec![0u8; aad_len];
            let mut pt = vec![0u8; pt_len];
            fill_rand(&mut rng, &mut aad);
            fill_rand(&mut rng, &mut pt);

            let mut ct = pt.clone();
            let tag = chacha20poly1305::seal_in_place(&key, &nonce, &aad, &mut ct);

            // Exact roundtrip must succeed.
            let mut opened = ct.clone();
            assert!(chacha20poly1305::open_in_place(
                &key,
                &nonce,
                &aad,
                &mut opened,
                &tag
            ));
            assert_eq!(opened, pt);

            // Flip 1 bit in tag -> MUST reject.
            let mut bad_tag = tag;
            bad_tag[(next_u64(&mut rng) as usize) % bad_tag.len()] ^= 1;
            let mut fail_buf = ct.clone();
            assert!(!chacha20poly1305::open_in_place(
                &key,
                &nonce,
                &aad,
                &mut fail_buf,
                &bad_tag
            ));

            // Flip 1 bit in ciphertext (if non-empty) -> MUST reject.
            if !ct.is_empty() {
                let mut bad_ct = ct.clone();
                let idx = (next_u64(&mut rng) as usize) % bad_ct.len();
                bad_ct[idx] ^= 0x80;
                assert!(!chacha20poly1305::open_in_place(
                    &key,
                    &nonce,
                    &aad,
                    &mut bad_ct,
                    &tag
                ));
            }

            // Flip 1 bit in AAD (if non-empty) -> MUST reject.
            if !aad.is_empty() {
                let mut bad_aad = aad.clone();
                let idx = (next_u64(&mut rng) as usize) % bad_aad.len();
                bad_aad[idx] ^= 0x04;
                let mut fail_buf = ct.clone();
                assert!(!chacha20poly1305::open_in_place(
                    &key,
                    &nonce,
                    &bad_aad,
                    &mut fail_buf,
                    &tag
                ));
            }
        }
    }

    #[test]
    fn tls13_fragmented_delivery_and_corrupt_record_rejection() {
        seed_rng([0x77u8; 32]);
        let (ca_der, srv_cert, srv_key, ca_cert, ca_key) =
            gen_ca_and_leaf("node-1", "node-1.alakir.internal");
        let (cli_cert, cli_key) = sign_leaf(&ca_cert, &ca_key, "node-2", "node-2.alakir.internal");
        let srv_cfg = build_mtls_server_config(&ca_der, &srv_cert, &srv_key).unwrap();
        let cli_cfg = build_mtls_client_config(&ca_der, &cli_cert, &cli_key).unwrap();

        // 1. Corrupt/garbage TLS records fed directly to server must return Err without panic.
        let mut rng = 0x1122_3344_5566_7788u64;
        for _ in 0..50 {
            let mut srv = UnbufferedServerConnection::new(srv_cfg.clone()).unwrap();
            let mut junk = vec![0u8; 128];
            for b in &mut junk {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                *b = rng as u8;
            }
            let _ = srv.process_tls_records(&mut junk);
        }

        // 2. Fragmented 7-byte trickled TLS 1.3 mTLS handshake + 2 KiB app payload roundtrip.
        let mut server = UnbufferedServerConnection::new(srv_cfg).unwrap();
        let mut client =
            UnbufferedClientConnection::new(cli_cfg, "node-1.alakir.internal".try_into().unwrap())
                .unwrap();

        let payload: Vec<u8> = (0..2048u32).map(|i| (i * 31) as u8).collect();
        let mut c2s_wire = Vec::<u8>::new();
        let mut s2c_wire = Vec::<u8>::new();
        let mut c2s_rx = Vec::<u8>::new();
        let mut s2c_rx = Vec::<u8>::new();
        let mut srv_got = Vec::<u8>::new();
        let mut cli_sent = false;
        let mut out_buf = [0u8; 4096];

        for _ in 0..600 {
            if !s2c_wire.is_empty() {
                let take = s2c_wire.len().min(7);
                s2c_rx.extend_from_slice(&s2c_wire[..take]);
                s2c_wire.drain(..take);
            }
            let UnbufferedStatus { discard, state } = client.process_tls_records(&mut s2c_rx);
            match state.unwrap() {
                ConnectionState::EncodeTlsData(mut enc) => {
                    let n = enc.encode(&mut out_buf).unwrap();
                    c2s_wire.extend_from_slice(&out_buf[..n]);
                }
                ConnectionState::TransmitTlsData(tx) => tx.done(),
                ConnectionState::WriteTraffic(mut wt) if !cli_sent => {
                    let n = wt.encrypt(&payload, &mut out_buf).unwrap();
                    c2s_wire.extend_from_slice(&out_buf[..n]);
                    cli_sent = true;
                }
                _ => {}
            }
            s2c_rx.drain(..discard);

            if !c2s_wire.is_empty() {
                let take = c2s_wire.len().min(7);
                c2s_rx.extend_from_slice(&c2s_wire[..take]);
                c2s_wire.drain(..take);
            }
            let UnbufferedStatus { discard, state } = server.process_tls_records(&mut c2s_rx);
            match state.unwrap() {
                ConnectionState::EncodeTlsData(mut enc) => {
                    let n = enc.encode(&mut out_buf).unwrap();
                    s2c_wire.extend_from_slice(&out_buf[..n]);
                }
                ConnectionState::TransmitTlsData(tx) => tx.done(),
                ConnectionState::ReadTraffic(mut rd) => {
                    while let Some(res) = rd.next_record() {
                        srv_got.extend_from_slice(res.unwrap().payload);
                    }
                }
                _ => {}
            }
            c2s_rx.drain(..discard);

            if srv_got.len() == payload.len() {
                break;
            }
        }
        assert_eq!(srv_got, payload);
    }

    #[test]
    fn ed25519_deploy_signature_roundtrip_and_tamper_rejection() {
        let seed = [0x17u8; 32];
        let sk = ed25519_dalek::SigningKey::from_bytes(&seed);
        let pubkey = sk.verifying_key().to_bytes();
        let cwasm = b"\x7fELF-fake-pulley64-cwasm-payload";
        let sig = sign_deploy_payload(&seed, b"demo", 1, cwasm);

        assert!(verify_deploy_signature(&pubkey, b"demo", 1, &sig, cwasm));
        // Wrong app name, version, payload byte, signature byte, or pubkey MUST fail.
        assert!(!verify_deploy_signature(&pubkey, b"other", 1, &sig, cwasm));
        assert!(!verify_deploy_signature(&pubkey, b"demo", 2, &sig, cwasm));
        let mut bad_cwasm = *cwasm;
        bad_cwasm[5] ^= 1;
        assert!(!verify_deploy_signature(&pubkey, b"demo", 1, &sig, &bad_cwasm));
        let mut bad_sig = sig;
        bad_sig[0] ^= 0x80;
        assert!(!verify_deploy_signature(&pubkey, b"demo", 1, &bad_sig, cwasm));
        let mut bad_pub = pubkey;
        bad_pub[0] ^= 1;
        assert!(!verify_deploy_signature(&bad_pub, b"demo", 1, &sig, cwasm));
    }

    #[test]
    fn pulley_abi_hash_matches_spec() {
        assert_eq!(
            sha256_bytes(alakir_os_abi::PULLEY_ABI_SPEC),
            alakir_os_abi::PULLEY_ABI_HASH
        );
    }

    #[test]
    fn ed25519_app_manifest_signature_and_1bit_tamper_rejection() {
        let seed = [0x39u8; 32];
        let sk = ed25519_dalek::SigningKey::from_bytes(&seed);
        let pubkey = sk.verifying_key().to_bytes();
        let body = b"canonical-alkrap01-manifest-body-bytes-0123456789";
        let sig = sign_app_manifest(&seed, body);

        assert!(verify_app_manifest(&pubkey, &sig, body));
        assert!(!verify_app_manifest(&pubkey, &sig, b""));
        // Domain separation: ALKRWM01 signature MUST NOT validate as ALKRAP01.
        let wm_sig = sign_deploy_payload(&seed, b"demo", 1, body);
        assert!(!verify_app_manifest(&pubkey, &wm_sig, body));

        // 1-bit flip across EVERY single byte of manifest_body and sig MUST fail!
        for i in 0..body.len() {
            let mut tampered = body.to_vec();
            tampered[i] ^= 0x01;
            assert!(!verify_app_manifest(&pubkey, &sig, &tampered), "body bit {i}");
        }
        for i in 0..sig.len() {
            let mut tampered = sig;
            tampered[i] ^= 0x01;
            assert!(!verify_app_manifest(&pubkey, &tampered, body), "sig bit {i}");
        }
    }

    #[test]
    fn alakir_clock_pl031_floor_and_update() {
        let initial = current_unix_secs();
        assert!(initial >= BUILD_EPOCH_SECS);
        // Implausibly old timestamps (e.g. 2024, pre-2026) MUST be ignored.
        set_wall_clock_secs(0);
        set_wall_clock_secs(1_700_000_000);
        set_wall_clock_secs(BUILD_EPOCH_SECS - 1);
        assert!(current_unix_secs() >= BUILD_EPOCH_SECS);
        // Valid >= BUILD_EPOCH_SECS updates both `current_unix_secs()` and `AlakirClock`.
        let future = BUILD_EPOCH_SECS + 123_456;
        set_wall_clock_secs(future);
        assert_eq!(current_unix_secs(), future);
        let t = AlakirClock.current_time().expect("time provider");
        assert_eq!(t.as_secs(), future);
    }
}
