#![no_std]

//! Pure-Rust `no_std` + `alloc` `rustls 0.23` TLS 1.3 `CryptoProvider` for AlakirOS Ring-3 `tlsd`.
//!
//! Cipher suite: `TLS_CHACHA20_POLY1305_SHA256` (RFC 8439 + SHA-256 + HKDF-SHA256)
//! Key exchange: `X25519` (`x25519-dalek`)
//! Signatures:   `Ed25519` (`ed25519-dalek` + `rustls-webpki` X.509 mTLS chain verification)
//!
//! Zero OS syscalls, zero `std`, zero `unsafe` in cryptographic primitives.

extern crate alloc;

pub mod acme_crypto;
pub mod chacha20poly1305;
pub mod s3_cfg;
pub mod sigv4;
mod verify;

pub use acme_crypto::{AcmeP256Key, base64_encode, base64url_encode};
pub use s3_cfg::{LEGACY_S3_HOST_SNI, S3CfgError, S3EndpointConfig, parse_s3_config_body};

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use core::time::Duration;

use ed25519_dalek::{Signature, Signer as _, SigningKey as EdSigningKey, VerifyingKey};
use hkdf::Hkdf as RustHkdf;
use hmac::{Hmac, Mac};
use p256::ecdsa::{DerSignature as P256DerSig, SigningKey as P256SigningKey};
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
    SupportedKxGroup,
};
use rustls::server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier};
use rustls::sign::{CertifiedKey, Signer, SigningKey};
use rustls::time_provider::TimeProvider;
use rustls::{
    CipherSuite, CipherSuiteCommon, ClientConfig, ContentType, Error, NamedGroup, ProtocolVersion,
    RootCertStore, ServerConfig, SignatureAlgorithm, SignatureScheme, SupportedCipherSuite,
    Tls13CipherSuite, version::TLS13,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, SubjectPublicKeyInfoDer, UnixTime};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use zeroize::{Zeroize, Zeroizing};

use crate::verify::{
    ECDSA_P256_SHA256_VERIFY, ED25519_VERIFY, P256TlsKey, SUPPORTED_SIG_ALGS,
    parse_p256_pkcs8_scalar,
};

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

/// Draw a cryptographically unpredictable `u16` (e.g., for RFC 1035 DNS transaction IDs).
pub fn random_u16() -> Result<u16, GetRandomFailed> {
    let mut b = [0u8; 2];
    fill_random(&mut b)?;
    Ok(u16::from_le_bytes(b))
}

/// Draw a cryptographically unpredictable `u32` (e.g., 16-bit DNS txid + 14-bit ephemeral UDP port).
pub fn random_u32() -> Result<u32, GetRandomFailed> {
    let mut b = [0u8; 4];
    fill_random(&mut b)?;
    Ok(u32::from_le_bytes(b))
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

// ---------- secp256r1 (P-256) ECDHE Key Exchange (RFC 8446 §9.1) ----------

#[derive(Debug)]
struct Secp256r1Group;

struct Secp256r1Active {
    secret: p256::SecretKey,
    public: [u8; 65],
}

impl SupportedKxGroup for Secp256r1Group {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let mut raw = Zeroizing::new([0u8; 32]);
        for _ in 0..16 {
            fill_random(&mut *raw).map_err(|_| Error::FailedToGetRandomBytes)?;
            if let Ok(secret) = p256::SecretKey::from_slice(&*raw) {
                use p256::elliptic_curve::sec1::ToEncodedPoint as _;
                let ep = secret.public_key().to_encoded_point(false);
                let pt = ep.as_bytes();
                if pt.len() == 65 {
                    let mut public = [0u8; 65];
                    public.copy_from_slice(pt);
                    return Ok(Box::new(Secp256r1Active { secret, public }));
                }
            }
        }
        Err(Error::FailedToGetRandomBytes)
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::secp256r1
    }
}

impl ActiveKeyExchange for Secp256r1Active {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        if peer_pub_key.len() != 65 || peer_pub_key[0] != 0x04 {
            return Err(Error::from(rustls::PeerMisbehaved::InvalidKeyShare));
        }
        let peer_pk = p256::PublicKey::from_sec1_bytes(peer_pub_key)
            .map_err(|_| Error::from(rustls::PeerMisbehaved::InvalidKeyShare))?;
        let shared = p256::ecdh::diffie_hellman(self.secret.to_nonzero_scalar(), peer_pk.as_affine());
        let raw_bytes = Zeroizing::new(*shared.raw_secret_bytes());
        Ok(SharedSecret::from(raw_bytes.as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.public
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::secp256r1
    }
}

// ---------- Ed25519 PKCS#8 Parsing & TLS Signing ----------

/// Parse standard RFC 8410 Ed25519 PKCS#8 DER private key (anchored strictly at offset 0).
fn parse_ed25519_pkcs8_seed(der: &[u8]) -> Option<Zeroizing<[u8; 32]>> {
    // RFC 8410 Ed25519 PKCS#8 v1 (48 bytes exact):
    //   30 2e 02 01 00 30 05 06 03 2b 65 70 04 22 04 20 <32-byte seed>
    const V1_PREFIX: &[u8] = &[
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    if der.len() == 48 && der.starts_with(V1_PREFIX) {
        let mut s = Zeroizing::new([0u8; 32]);
        s.copy_from_slice(&der[16..48]);
        return Some(s);
    }
    // RFC 8410 Ed25519 PKCS#8 v2 (83 bytes exact, with [1] publicKey BIT STRING):
    //   30 51 02 01 01 30 05 06 03 2b 65 70 04 22 04 20 <32-byte seed> 81 21 00 <32-byte pub>
    // or explicit-tag 85 bytes:
    //   30 53 02 01 01 30 05 06 03 2b 65 70 04 22 04 20 <32-byte seed> a1 23 03 21 00 <32-byte pub>
    const V2_PREFIX_83: &[u8] = &[
        0x30, 0x51, 0x02, 0x01, 0x01, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    const V2_PREFIX_85: &[u8] = &[
        0x30, 0x53, 0x02, 0x01, 0x01, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    if der.len() == 83 && der.starts_with(V2_PREFIX_83) && der[48..51] == [0x81, 0x21, 0x00] {
        let mut s = Zeroizing::new([0u8; 32]);
        s.copy_from_slice(&der[16..48]);
        return Some(s);
    }
    if der.len() == 85
        && der.starts_with(V2_PREFIX_85)
        && der[48..53] == [0xa1, 0x23, 0x03, 0x21, 0x00]
    {
        let mut s = Zeroizing::new([0u8; 32]);
        s.copy_from_slice(&der[16..48]);
        return Some(s);
    }
    None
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
            return Err(Error::General(
                "expected PKCS#8 Ed25519 or ECDSA P-256 private key".into(),
            ));
        };
        let raw = pkcs8.secret_pkcs8_der();
        if let Some(seed) = parse_ed25519_pkcs8_seed(raw) {
            let key = EdSigningKey::from_bytes(&seed);
            return Ok(Arc::new(Ed25519TlsKey { key: Arc::new(key) }));
        }
        if let Some(scalar) = parse_p256_pkcs8_scalar(raw) {
            let key = P256SigningKey::from_slice(&*scalar)
                .map_err(|_| Error::General("invalid ECDSA P-256 scalar".into()))?;
            return Ok(Arc::new(P256TlsKey { key: Arc::new(key) }));
        }
        Err(Error::General(
            "unsupported PKCS#8 DER key (expected Ed25519 or P-256)".into(),
        ))
    }
}

pub fn crypto_provider() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        cipher_suites: vec![TLS13_CHACHA20_POLY1305_SHA256],
        kx_groups: vec![&X25519Group, &Secp256r1Group],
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

/// Build a TLS 1.3 outbound public internet HTTPS client config anchored in Mozilla's WebPKI
/// Root CA bundle (`webpki-roots`, supporting RSA-2048/4096 PKCS#1/PSS, ECDSA P-256/P-384, and
/// Ed25519), plus an optional extra CA cert (e.g. local test CA in QEMU).
/// Never use this for internal `:9000`/`:8443` mTLS or internal S3 CAS!
pub fn build_public_egress_client_config(
    extra_ca_der: Option<&[u8]>,
) -> Result<Arc<ClientConfig>, Error> {
    let provider = crypto_provider();
    let mut roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    if let Some(ca_der) = extra_ca_der {
        roots
            .add(CertificateDer::from(ca_der.to_vec()))
            .map_err(|e| Error::General(format!("bad extra CA cert: {e}")))?;
    }
    let cfg = ClientConfig::builder_with_details(provider, Arc::new(AlakirClock))
        .with_protocol_versions(&[&TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// Maximum public SNI certificates cached in Ring-3 `tlsd` (bounds heap usage).
pub const MAX_PUBLIC_TLS_CERTS: usize = 16;
/// Maximum PEM bundle size accepted by `PUT /admin/certs/<host>` (32 KiB).
pub const MAX_PUBLIC_CERT_PEM_BYTES: usize = 32 * 1024;
/// Maximum certificates allowed in a single public TLS chain (leaf + up to 3 intermediates).
pub const MAX_PUBLIC_CERT_CHAIN_LEN: usize = 4;

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn decode_pem_base64(input: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let mut cleaned = Zeroizing::new(Vec::new());
    cleaned.try_reserve(input.len()).ok()?;
    for &b in input {
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            continue;
        }
        cleaned.push(b);
    }
    if cleaned.is_empty() || !cleaned.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Zeroizing::new(Vec::new());
    out.try_reserve((cleaned.len() / 4) * 3).ok()?;
    let (chunks, rem) = cleaned.as_chunks::<4>();
    if !rem.is_empty() {
        return None;
    }
    let total = chunks.len();
    for (idx, ch) in chunks.iter().enumerate() {
        let is_last = idx + 1 == total;
        let a = b64_val(ch[0])?;
        let b = b64_val(ch[1])?;
        if ch[2] == b'=' {
            if !is_last || ch[3] != b'=' || (b & 0x0F) != 0 {
                return None;
            }
            out.push((a << 2) | (b >> 4));
        } else if ch[3] == b'=' {
            if !is_last {
                return None;
            }
            let c = b64_val(ch[2])?;
            if (c & 0x03) != 0 {
                return None;
            }
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
        } else {
            let c = b64_val(ch[2])?;
            let d = b64_val(ch[3])?;
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
            out.push((c << 6) | d);
        }
    }
    Some(out)
}

/// Read one DER TLV `(tag, value, remaining)` with strict canonical length checks.
pub(crate) fn read_der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let &tag = input.first()?;
    let &len_b = input.get(1)?;
    let (val_len, hdr_len) = if len_b < 0x80 {
        (usize::from(len_b), 2usize)
    } else {
        let nbytes = usize::from(len_b & 0x7F);
        if nbytes == 0 || nbytes > 3 || input.len() < 2 + nbytes || input[2] == 0 {
            return None;
        }
        let mut acc = 0usize;
        for &b in &input[2..2 + nbytes] {
            acc = (acc << 8) | usize::from(b);
        }
        if acc < 0x80 {
            return None;
        }
        (acc, 2 + nbytes)
    };
    let end = hdr_len.checked_add(val_len)?;
    if end > input.len() {
        return None;
    }
    Some((tag, &input[hdr_len..end], &input[end..]))
}

fn parse_ascii_digits(b: &[u8]) -> Option<u32> {
    if b.is_empty() || !b.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut acc = 0u32;
    for &c in b {
        acc = acc.checked_mul(10)?.checked_add(u32::from(c - b'0'))?;
    }
    Some(acc)
}

fn ymd_hms_to_unix_secs(year: i64, month: u32, day: u32, hour: u32, min: u32, sec: u32) -> Option<u64> {
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || min > 59
        || sec > 59
        || year < 1970
    {
        return None;
    }
    // Howard Hinnant's civil_from_days inverse (exact Gregorian days since 1970-01-01).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + (doe as i64) - 719_468;
    if days < 0 {
        return None;
    }
    (days as u64)
        .checked_mul(86_400)?
        .checked_add(u64::from(hour) * 3_600 + u64::from(min) * 60 + u64::from(sec))
}

fn parse_x509_time(tag: u8, val: &[u8]) -> Option<u64> {
    match tag {
        // UTCTime: YYMMDDHHMMSSZ (RFC 5280 §4.1.2.5.1: 00..=49 -> 2000..=2049, 50..=99 -> 1950..=1999)
        0x17 if val.len() == 13 && val[12] == b'Z' => {
            let yy = parse_ascii_digits(&val[0..2])? as i64;
            let year = if yy < 50 { 2000 + yy } else { 1900 + yy };
            ymd_hms_to_unix_secs(
                year,
                parse_ascii_digits(&val[2..4])?,
                parse_ascii_digits(&val[4..6])?,
                parse_ascii_digits(&val[6..8])?,
                parse_ascii_digits(&val[8..10])?,
                parse_ascii_digits(&val[10..12])?,
            )
        }
        // GeneralizedTime: YYYYMMDDHHMMSSZ
        0x18 if val.len() == 15 && val[14] == b'Z' => ymd_hms_to_unix_secs(
            parse_ascii_digits(&val[0..4])? as i64,
            parse_ascii_digits(&val[4..6])?,
            parse_ascii_digits(&val[6..8])?,
            parse_ascii_digits(&val[8..10])?,
            parse_ascii_digits(&val[10..12])?,
            parse_ascii_digits(&val[12..14])?,
        ),
        _ => None,
    }
}

/// Extract `(not_before_unix_secs, not_after_unix_secs)` from a DER-encoded X.509 certificate.
fn extract_cert_validity_secs(cert_der: &[u8]) -> Option<(u64, u64)> {
    let (tag, cert_seq, tail) = read_der_tlv(cert_der)?;
    if tag != 0x30 || !tail.is_empty() {
        return None;
    }
    let (tbs_tag, mut tbs, _) = read_der_tlv(cert_seq)?;
    if tbs_tag != 0x30 {
        return None;
    }
    // Optional `[0] EXPLICIT Version`
    if tbs.first() == Some(&0xA0) {
        let (_, _, rest) = read_der_tlv(tbs)?;
        tbs = rest;
    }
    // serialNumber (INTEGER), signature (SEQUENCE), issuer (SEQUENCE)
    let (s_tag, _, rest) = read_der_tlv(tbs)?;
    if s_tag != 0x02 {
        return None;
    }
    let (alg_tag, _, rest) = read_der_tlv(rest)?;
    if alg_tag != 0x30 {
        return None;
    }
    let (iss_tag, _, rest) = read_der_tlv(rest)?;
    if iss_tag != 0x30 {
        return None;
    }
    // validity (SEQUENCE { notBefore, notAfter })
    let (val_tag, val_seq, _) = read_der_tlv(rest)?;
    if val_tag != 0x30 {
        return None;
    }
    let (nb_tag, nb_bytes, rest) = read_der_tlv(val_seq)?;
    let (na_tag, na_bytes, rem) = read_der_tlv(rest)?;
    if !rem.is_empty() {
        return None;
    }
    let nb = parse_x509_time(nb_tag, nb_bytes)?;
    let na = parse_x509_time(na_tag, na_bytes)?;
    (nb <= na).then_some((nb, na))
}

/// Strictly parse a PEM bundle containing 1..=4 `CERTIFICATE` blocks and exactly 1
/// `PRIVATE KEY` (PKCS#8) block. Rejects unknown PEM labels, trailing non-whitespace bytes,
/// oversized inputs, and duplicate private keys. Always zeroizes key material on any error.
pub fn parse_cert_key_pem_bundle(
    pem: &[u8],
) -> Result<(Vec<CertificateDer<'static>>, Zeroizing<Vec<u8>>), &'static str> {
    if pem.is_empty() || pem.len() > MAX_PUBLIC_CERT_PEM_BYTES {
        return Err("invalid pem length");
    }
    const CERT_BEGIN: &[u8] = b"-----BEGIN CERTIFICATE-----";
    const CERT_END: &[u8] = b"-----END CERTIFICATE-----";
    const KEY_BEGIN: &[u8] = b"-----BEGIN PRIVATE KEY-----";
    const KEY_END: &[u8] = b"-----END PRIVATE KEY-----";

    let mut certs: Vec<CertificateDer<'static>> = Vec::new();
    let mut key_der: Option<Zeroizing<Vec<u8>>> = None;
    let mut rest = pem;

    loop {
        while let Some(&b) = rest.first() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                rest = &rest[1..];
            } else {
                break;
            }
        }
        if rest.is_empty() {
            break;
        }
        if let Some(after) = rest.strip_prefix(CERT_BEGIN) {
            if certs.len() >= MAX_PUBLIC_CERT_CHAIN_LEN {
                return Err("certificate chain too long");
            }
            let end_pos = after
                .windows(CERT_END.len())
                .position(|w| w == CERT_END)
                .ok_or("unterminated certificate pem")?;
            let der = decode_pem_base64(&after[..end_pos]).ok_or("bad certificate base64")?;
            certs.push(CertificateDer::from(der.to_vec()));
            rest = &after[end_pos + CERT_END.len()..];
        } else if let Some(after) = rest.strip_prefix(KEY_BEGIN) {
            if key_der.is_some() {
                return Err("duplicate private key");
            }
            let end_pos = after
                .windows(KEY_END.len())
                .position(|w| w == KEY_END)
                .ok_or("unterminated private key pem")?;
            let der = decode_pem_base64(&after[..end_pos]).ok_or("bad private key base64")?;
            key_der = Some(der);
            rest = &after[end_pos + KEY_END.len()..];
        } else {
            return Err("unexpected pem block");
        }
    }

    if certs.is_empty() {
        return Err("missing certificate");
    }
    let Some(key) = key_der else {
        return Err("missing private key");
    };
    Ok((certs, key))
}

/// Strictly parse a PEM certificate chain containing 1..=4 `CERTIFICATE` blocks ONLY (e.g. from ACME).
pub fn parse_cert_chain_pem(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, &'static str> {
    if pem.is_empty() || pem.len() > MAX_PUBLIC_CERT_PEM_BYTES {
        return Err("invalid pem length");
    }
    const CERT_BEGIN: &[u8] = b"-----BEGIN CERTIFICATE-----";
    const CERT_END: &[u8] = b"-----END CERTIFICATE-----";
    let mut certs: Vec<CertificateDer<'static>> = Vec::new();
    let mut rest = pem;
    loop {
        while let Some(&b) = rest.first() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                rest = &rest[1..];
            } else {
                break;
            }
        }
        if rest.is_empty() {
            break;
        }
        let after = rest
            .strip_prefix(CERT_BEGIN)
            .ok_or("unexpected pem block")?;
        if certs.len() >= MAX_PUBLIC_CERT_CHAIN_LEN {
            return Err("certificate chain too long");
        }
        let end_pos = after
            .windows(CERT_END.len())
            .position(|w| w == CERT_END)
            .ok_or("unterminated certificate pem")?;
        let der = decode_pem_base64(&after[..end_pos]).ok_or("bad certificate base64")?;
        certs.push(CertificateDer::from(der.to_vec()));
        rest = &after[end_pos + CERT_END.len()..];
    }
    if certs.is_empty() {
        return Err("missing certificate");
    }
    Ok(certs)
}

fn validate_cert_chain_for_host<'a>(
    host: &str,
    certs: &'a [CertificateDer<'static>],
) -> Result<webpki::EndEntityCert<'a>, &'static str> {
    if certs.is_empty() || certs.len() > MAX_PUBLIC_CERT_CHAIN_LEN {
        return Err("invalid cert chain");
    }
    let server_name =
        rustls_pki_types::ServerName::try_from(host).map_err(|_| "invalid dns host")?;
    if !matches!(server_name, rustls_pki_types::ServerName::DnsName(_)) {
        return Err("host must be dns name");
    }
    let ee = webpki::EndEntityCert::try_from(&certs[0]).map_err(|_| "invalid x509 leaf cert")?;
    let (not_before, not_after) =
        extract_cert_validity_secs(certs[0].as_ref()).ok_or("invalid cert validity")?;
    let now = current_unix_secs();
    // Allow up to 5 s of `notBefore` skew (PL031 RTC is 1 s-granular at boot) while keeping `notAfter` strict.
    if now.saturating_add(5) < not_before || now > not_after {
        return Err("certificate expired or not yet valid");
    }
    if ee.verify_is_valid_for_subject_name(&server_name).is_err() {
        return Err("certificate san mismatch");
    }
    for inter in &certs[1..] {
        if webpki::anchor_from_trusted_cert(inter).is_err() {
            return Err("invalid intermediate certificate");
        }
    }
    Ok(ee)
}

/// Validate an Ed25519 or ECDSA P-256 leaf certificate chain + PKCS#8 private key for exact DNS
/// hostname `host`:
/// - `host` must be a valid lowercase DNS name (`rustls_pki_types::ServerName::DnsName`)
/// - Leaf cert must parse as a valid X.509 end-entity cert, be currently valid (`notBefore <= now <= notAfter`),
///   and have a DNS SAN matching `host`
/// - Every intermediate cert in `certs[1..]` must parse as a valid X.509 certificate
/// - PKCS#8 key must be a strictly parsed Ed25519 or ECDSA P-256 private key whose public key
///   cryptographically verifies a probe signature against the leaf cert (`verify_signature` + `keys_match`)
pub fn build_validated_certified_key(
    host: &str,
    certs: Vec<CertificateDer<'static>>,
    key_pkcs8_der: Zeroizing<Vec<u8>>,
) -> Result<Arc<CertifiedKey>, &'static str> {
    const KEY_MATCH_PROBE: &[u8] = b"ALAKIR-OS-SNI-CERT-KEY-MATCH-V1";
    let signing_key: Arc<dyn SigningKey> = {
        let ee = validate_cert_chain_for_host(host, &certs)?;
        if let Some(seed) = parse_ed25519_pkcs8_seed(&key_pkcs8_der) {
            drop(key_pkcs8_der);
            let sk = EdSigningKey::from_bytes(&seed);
            let probe_sig = sk.sign(KEY_MATCH_PROBE).to_bytes();
            if ee
                .verify_signature(&ED25519_VERIFY, KEY_MATCH_PROBE, &probe_sig)
                .is_err()
            {
                return Err("private key does not match certificate");
            }
            Arc::new(Ed25519TlsKey { key: Arc::new(sk) })
        } else if let Some(scalar) = parse_p256_pkcs8_scalar(&key_pkcs8_der) {
            drop(key_pkcs8_der);
            let sk = P256SigningKey::from_slice(&*scalar).map_err(|_| "invalid p256 scalar")?;
            let probe_sig: P256DerSig = sk.sign(KEY_MATCH_PROBE);
            if ee
                .verify_signature(
                    &ECDSA_P256_SHA256_VERIFY,
                    KEY_MATCH_PROBE,
                    probe_sig.as_bytes(),
                )
                .is_err()
            {
                return Err("private key does not match certificate");
            }
            Arc::new(P256TlsKey { key: Arc::new(sk) })
        } else {
            return Err("invalid ed25519 or p256 pkcs8 key");
        }
    };

    let ck = CertifiedKey::new(certs, signing_key);
    if ck.keys_match().is_err() {
        return Err("certified key mismatch");
    }
    Ok(Arc::new(ck))
}

/// Backwards-compatible alias for [`build_validated_certified_key`].
pub fn build_validated_ed25519_certified_key(
    host: &str,
    certs: Vec<CertificateDer<'static>>,
    key_pkcs8_der: Zeroizing<Vec<u8>>,
) -> Result<Arc<CertifiedKey>, &'static str> {
    build_validated_certified_key(host, certs, key_pkcs8_der)
}

/// Dynamic thread-safe SNI certificate store for public TLS 1.3 `:443` termination in `tlsd`.
/// Stores only validated `Arc<CertifiedKey>` entries keyed by lowercase DNS hostname.
pub struct SniCertResolver {
    lock: AtomicBool,
    certs: core::cell::UnsafeCell<BTreeMap<String, Arc<CertifiedKey>>>,
}

// Safety: all access to `certs` is serialized by `lock` atomic spinlock.
unsafe impl Sync for SniCertResolver {}
unsafe impl Send for SniCertResolver {}

impl fmt::Debug for SniCertResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SniCertResolver")
    }
}

impl Default for SniCertResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl SniCertResolver {
    pub const fn new() -> Self {
        Self {
            lock: AtomicBool::new(false),
            certs: core::cell::UnsafeCell::new(BTreeMap::new()),
        }
    }

    fn with_map<R>(&self, f: impl FnOnce(&mut BTreeMap<String, Arc<CertifiedKey>>) -> R) -> R {
        while self
            .lock
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        let out = unsafe { f(&mut *self.certs.get()) };
        self.lock.store(false, Ordering::Release);
        out
    }

    /// Insert or replace a validated certificate (Ed25519 or ECDSA P-256) for lowercase DNS `host`.
    /// Enforces `MAX_PUBLIC_TLS_CERTS` (replacing an existing host always succeeds).
    pub fn insert_pem(&self, host: &str, pem_bundle: &[u8]) -> Result<(), &'static str> {
        let host_lower = host.to_ascii_lowercase();
        let (certs, key_der) = parse_cert_key_pem_bundle(pem_bundle)?;
        let ck = build_validated_certified_key(&host_lower, certs, key_der)?;
        self.with_map(|map| {
            if !map.contains_key(&host_lower) && map.len() >= MAX_PUBLIC_TLS_CERTS {
                return Err("cert store full");
            }
            map.insert(host_lower, ck);
            Ok(())
        })
    }

    /// Insert or replace a validated ACME-issued PEM certificate chain with an in-memory ECDSA P-256 key.
    pub fn insert_cert_chain_and_p256_key(
        &self,
        host: &str,
        cert_chain_pem: &[u8],
        key: &AcmeP256Key,
    ) -> Result<(), &'static str> {
        let host_lower = host.to_ascii_lowercase();
        let certs = parse_cert_chain_pem(cert_chain_pem)?;
        const KEY_MATCH_PROBE: &[u8] = b"ALAKIR-OS-SNI-CERT-KEY-MATCH-V1";
        let sk = key.signing_key();
        {
            let ee = validate_cert_chain_for_host(&host_lower, &certs)?;
            let probe_sig: P256DerSig = sk.sign(KEY_MATCH_PROBE);
            if ee
                .verify_signature(
                    &ECDSA_P256_SHA256_VERIFY,
                    KEY_MATCH_PROBE,
                    probe_sig.as_bytes(),
                )
                .is_err()
            {
                return Err("private key does not match certificate");
            }
        }
        let signing_key: Arc<dyn SigningKey> = Arc::new(P256TlsKey { key: sk });
        let ck = CertifiedKey::new(certs, signing_key);
        if ck.keys_match().is_err() {
            return Err("certified key mismatch");
        }
        let ck = Arc::new(ck);
        self.with_map(|map| {
            if !map.contains_key(&host_lower) && map.len() >= MAX_PUBLIC_TLS_CERTS {
                return Err("cert store full");
            }
            map.insert(host_lower, ck);
            Ok(())
        })
    }

    pub fn remove(&self, host: &str) -> bool {
        let host_lower = host.to_ascii_lowercase();
        self.with_map(|map| map.remove(&host_lower).is_some())
    }

    pub fn contains_host(&self, host: &str) -> bool {
        let host_lower = host.to_ascii_lowercase();
        self.with_map(|map| map.contains_key(&host_lower))
    }

    pub fn len(&self) -> usize {
        self.with_map(|map| map.len())
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Return sorted installed hostnames ONLY (never private keys).
    pub fn list_hosts(&self) -> Vec<String> {
        self.with_map(|map| map.keys().cloned().collect())
    }
}

/// Per-session captured SNI slot bound 1-to-1 to a single `UnbufferedServerConnection`.
/// Guarantees negotiated SNI can never interleave or mix across concurrent TLS handshakes.
pub struct CapturedSni {
    lock: AtomicBool,
    host: core::cell::UnsafeCell<Option<String>>,
}

// Safety: all access to `host` is serialized by `lock` atomic spinlock.
unsafe impl Sync for CapturedSni {}
unsafe impl Send for CapturedSni {}

impl Default for CapturedSni {
    fn default() -> Self {
        Self::new()
    }
}

impl CapturedSni {
    pub const fn new() -> Self {
        Self {
            lock: AtomicBool::new(false),
            host: core::cell::UnsafeCell::new(None),
        }
    }

    fn set(&self, host: String) {
        while self
            .lock
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        unsafe {
            *self.host.get() = Some(host);
        }
        self.lock.store(false, Ordering::Release);
    }

    pub fn get(&self) -> Option<String> {
        while self
            .lock
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        let out = unsafe { (*self.host.get()).clone() };
        self.lock.store(false, Ordering::Release);
        out
    }
}

struct SessionSniResolver {
    store: Arc<SniCertResolver>,
    captured: Arc<CapturedSni>,
}

impl fmt::Debug for SessionSniResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionSniResolver")
    }
}

impl ResolvesServerCert for SessionSniResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let sni = client_hello.server_name()?;
        let lower = sni.to_ascii_lowercase();
        let ck = self.store.with_map(|map| map.get(&lower).cloned())?;
        self.captured.set(lower);
        Some(ck)
    }
}

/// Build a public HTTPS TLS 1.3 `ServerConfig` (`with_no_client_auth`) backed by `store`
/// and bound 1-to-1 to a per-session `CapturedSni` slot (exact negotiated SNI extraction).
/// Rejects connections with missing or unknown SNI hostnames (fail-closed).
pub fn build_public_https_server_config(
    provider: Arc<CryptoProvider>,
    store: Arc<SniCertResolver>,
) -> Result<(Arc<ServerConfig>, Arc<CapturedSni>), Error> {
    let captured = Arc::new(CapturedSni::new());
    let resolver = Arc::new(SessionSniResolver {
        store,
        captured: captured.clone(),
    });
    let cfg = ServerConfig::builder_with_details(provider, Arc::new(AlakirClock))
        .with_protocol_versions(&[&TLS13])?
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    Ok((Arc::new(cfg), captured))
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

    fn encode_b64(raw: &[u8]) -> String {
        const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for ch in raw.chunks(3) {
            let b0 = ch[0] as u32;
            let b1 = if ch.len() > 1 { ch[1] as u32 } else { 0 };
            let b2 = if ch.len() > 2 { ch[2] as u32 } else { 0 };
            let n = (b0 << 16) | (b1 << 8) | b2;
            out.push(TABLE[((n >> 18) & 63) as usize] as char);
            out.push(TABLE[((n >> 12) & 63) as usize] as char);
            out.push(if ch.len() > 1 { TABLE[((n >> 6) & 63) as usize] as char } else { '=' });
            out.push(if ch.len() > 2 { TABLE[(n & 63) as usize] as char } else { '=' });
        }
        out
    }

    fn make_pem_bundle(cert_der: &[u8], key_der: &[u8]) -> Vec<u8> {
        format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            encode_b64(cert_der),
            encode_b64(key_der)
        )
        .into_bytes()
    }

    #[test]
    fn public_https_sni_resolver_validation_and_handshake() {
        seed_rng([0x77u8; 32]);
        let (ca_der, api_der, api_key, ca_cert, ca_key) =
            gen_ca_and_leaf("api.katari.app", "api.katari.app");
        let (other_der, other_key) = sign_leaf(&ca_cert, &ca_key, "other.app", "other.app");

        let resolver = Arc::new(SniCertResolver::new());
        // Reject SAN mismatch.
        assert!(
            resolver
                .insert_pem("wrong.katari.app", &make_pem_bundle(&api_der, &api_key))
                .is_err()
        );
        // Reject mismatched private key.
        assert!(
            resolver
                .insert_pem("api.katari.app", &make_pem_bundle(&api_der, &other_key))
                .is_err()
        );
        // Reject trailing garbage or duplicate key.
        let mut bad_pem = make_pem_bundle(&api_der, &api_key);
        bad_pem.extend_from_slice(b"GARBAGE");
        assert!(resolver.insert_pem("api.katari.app", &bad_pem).is_err());

        // Valid upload succeeds (case-insensitive normalization).
        resolver
            .insert_pem("API.KATARI.APP", &make_pem_bundle(&api_der, &api_key))
            .expect("valid cert+key");
        assert_eq!(resolver.list_hosts(), vec![String::from("api.katari.app")]);
        assert!(resolver.contains_host("api.katari.app"));

        let provider = crypto_provider();
        let (srv_cfg, captured_sni) =
            build_public_https_server_config(provider.clone(), resolver.clone()).unwrap();
        let cli_cfg = build_tls_client_config(&ca_der).unwrap();

        // 1. Handshake for registered SNI succeeds and reports negotiated SNI!
        let mut server = UnbufferedServerConnection::new(srv_cfg).unwrap();
        let mut client =
            UnbufferedClientConnection::new(cli_cfg.clone(), "api.katari.app".try_into().unwrap())
                .unwrap();
        let mut c2s = Vec::new();
        let mut s2c = Vec::new();
        let mut srv_rx = Vec::new();
        let mut cli_sent = false;
        let mut out_buf = [0u8; 4096];
        for _ in 0..64 {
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
                        let n = app.encrypt(b"GET /health HTTP/1.1\r\n\r\n", &mut out_buf).unwrap();
                        c2s.extend_from_slice(&out_buf[..n]);
                        cli_sent = true;
                    }
                    tx.done();
                }
                ConnectionState::WriteTraffic(mut wt) if !cli_sent => {
                    let n = wt.encrypt(b"GET /health HTTP/1.1\r\n\r\n", &mut out_buf).unwrap();
                    c2s.extend_from_slice(&out_buf[..n]);
                    cli_sent = true;
                }
                _ => {}
            }
            s2c.drain(..discard);

            let UnbufferedStatus { discard, state } = server.process_tls_records(&mut c2s);
            match state.unwrap() {
                ConnectionState::EncodeTlsData(mut enc) => {
                    let n = enc.encode(&mut out_buf).unwrap();
                    s2c.extend_from_slice(&out_buf[..n]);
                }
                ConnectionState::TransmitTlsData(tx) => tx.done(),
                ConnectionState::ReadTraffic(mut rd) => {
                    while let Some(res) = rd.next_record() {
                        srv_rx.extend_from_slice(res.unwrap().payload);
                    }
                }
                _ => {}
            }
            c2s.drain(..discard);
            if !srv_rx.is_empty() {
                break;
            }
        }
        assert_eq!(srv_rx, b"GET /health HTTP/1.1\r\n\r\n");
        assert_eq!(captured_sni.get().as_deref(), Some("api.katari.app"));

        // 2. Unknown SNI MUST fail handshake cleanly (fail-closed).
        let (srv_cfg2, captured_sni2) =
            build_public_https_server_config(provider, resolver.clone()).unwrap();
        let mut server2 = UnbufferedServerConnection::new(srv_cfg2).unwrap();
        let mut client2 =
            UnbufferedClientConnection::new(cli_cfg, "unknown.katari.app".try_into().unwrap())
                .unwrap();
        let mut c2s2 = Vec::new();
        let mut s2c2 = Vec::new();
        let UnbufferedStatus { state, .. } = client2.process_tls_records(&mut s2c2);
        if let Ok(ConnectionState::EncodeTlsData(mut enc)) = state {
            let n = enc.encode(&mut out_buf).unwrap();
            c2s2.extend_from_slice(&out_buf[..n]);
        }
        let UnbufferedStatus { state, .. } = server2.process_tls_records(&mut c2s2);
        assert!(state.is_err(), "unknown SNI must be rejected by SniCertResolver");
        assert_eq!(captured_sni2.get(), None);

        // 3. Remove works and leaves empty list; inserting other.app works.
        assert!(resolver.remove("api.katari.app"));
        assert!(!resolver.remove("api.katari.app"));
        resolver
            .insert_pem("other.app", &make_pem_bundle(&other_der, &other_key))
            .unwrap();
        assert_eq!(resolver.list_hosts(), vec![String::from("other.app")]);

        // 4. Reject expired certificate (`not_after` before current clock).
        let exp_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let mut exp_params =
            CertificateParams::new(vec![alloc::string::String::from("expired.app")]).unwrap();
        exp_params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        exp_params.not_after = rcgen::date_time_ymd(2021, 1, 1);
        let exp_cert = exp_params.signed_by(&exp_key, &ca_cert, &ca_key).unwrap();
        assert!(
            resolver
                .insert_pem(
                    "expired.app",
                    &make_pem_bundle(exp_cert.der().as_ref(), &exp_key.serialize_der())
                )
                .is_err()
        );

        // 5. Reject corrupt intermediate certificate in PEM chain.
        let bad_chain = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            encode_b64(&other_der),
            encode_b64(b"not-a-valid-x509-intermediate"),
            encode_b64(&other_key),
        );
        assert!(resolver.insert_pem("other.app", bad_chain.as_bytes()).is_err());

        // 6. Reject PKCS#8 with extra trailing bytes (anchored offset-0 check).
        let mut padded_key = other_key.clone();
        padded_key.push(0x00);
        assert!(parse_ed25519_pkcs8_seed(&padded_key).is_none());
    }

    #[test]
    fn webpki_roots_ecdsa_p256_p384_rsa_and_acme_crypto() {
        use p256::ecdsa::{
            Signature as P256RawSig, VerifyingKey as P256Vk, signature::Verifier as _,
        };
        use rcgen::{
            BasicConstraints, CertificateParams, IsCa, KeyPair, PKCS_ECDSA_P256_SHA256,
            PKCS_ECDSA_P384_SHA384,
        };
        use rustls::client::UnbufferedClientConnection;
        use rustls::server::UnbufferedServerConnection;
        use rustls::unbuffered::{ConnectionState, UnbufferedStatus};

        seed_rng([0x77; 32]);
        assert!(
            webpki_roots::TLS_SERVER_ROOTS.len() > 100,
            "expected Mozilla WebPKI root store"
        );

        // 1. Test ECDSA P-256 and ECDSA P-384 cert chains through `build_public_egress_client_config`!
        let provider = crypto_provider();
        for (alg, host) in [
            (&PKCS_ECDSA_P256_SHA256, "p256.katari.app"),
            (&PKCS_ECDSA_P384_SHA384, "p384.katari.app"),
        ] {
            let ca_key = KeyPair::generate_for(alg).unwrap();
            let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
            ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            ca_params.not_before = rcgen::date_time_ymd(2025, 1, 1);
            ca_params.not_after = rcgen::date_time_ymd(2035, 1, 1);
            let ca_cert = ca_params.self_signed(&ca_key).unwrap();

            // Leaf uses ECDSA P-256 (supported as TLS 1.3 server key by AlakirCrypto) signed by the CA (P-256, P-384, or RSA-2048!).
            let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
            let mut leaf_params =
                CertificateParams::new(vec![alloc::string::String::from(host)]).unwrap();
            leaf_params.not_before = rcgen::date_time_ymd(2025, 1, 1);
            leaf_params.not_after = rcgen::date_time_ymd(2035, 1, 1);
            let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();

            let resolver = Arc::new(SniCertResolver::new());
            let mut pem_bundle = Vec::new();
            pem_bundle.extend_from_slice(leaf_cert.pem().as_bytes());
            pem_bundle.extend_from_slice(leaf_key.serialize_pem().as_bytes());
            resolver.insert_pem(host, &pem_bundle).unwrap();

            let (srv_cfg, captured_sni) =
                build_public_https_server_config(provider.clone(), resolver.clone()).unwrap();
            let cli_cfg =
                build_public_egress_client_config(Some(ca_cert.der().as_ref())).unwrap();

            let mut server = UnbufferedServerConnection::new(srv_cfg).unwrap();
            let mut client =
                UnbufferedClientConnection::new(cli_cfg, host.try_into().unwrap()).unwrap();

            let mut c2s = Vec::new();
            let mut s2c = Vec::new();
            let mut out_buf = [0u8; 16384];
            let mut cli_sent = false;
            let mut srv_rx = Vec::new();

            for _ in 0..32 {
                let UnbufferedStatus { discard, state } = client.process_tls_records(&mut s2c);
                match state.unwrap() {
                    ConnectionState::EncodeTlsData(mut enc) => {
                        let n = enc.encode(&mut out_buf).unwrap();
                        c2s.extend_from_slice(&out_buf[..n]);
                    }
                    ConnectionState::TransmitTlsData(tx) => tx.done(),
                    ConnectionState::WriteTraffic(mut wt) if !cli_sent => {
                        let n = wt.encrypt(b"PING", &mut out_buf).unwrap();
                        c2s.extend_from_slice(&out_buf[..n]);
                        cli_sent = true;
                    }
                    _ => {}
                }
                s2c.drain(..discard);

                let UnbufferedStatus { discard, state } = server.process_tls_records(&mut c2s);
                match state.unwrap() {
                    ConnectionState::EncodeTlsData(mut enc) => {
                        let n = enc.encode(&mut out_buf).unwrap();
                        s2c.extend_from_slice(&out_buf[..n]);
                    }
                    ConnectionState::TransmitTlsData(tx) => tx.done(),
                    ConnectionState::ReadTraffic(mut rd) => {
                        while let Some(res) = rd.next_record() {
                            srv_rx.extend_from_slice(res.unwrap().payload);
                        }
                    }
                    _ => {}
                }
                c2s.drain(..discard);
                if !srv_rx.is_empty() {
                    break;
                }
            }
            assert_eq!(srv_rx, b"PING");
            assert_eq!(captured_sni.get().as_deref(), Some(host));
        }

        // 1b. Verify RSA-2048 PKCS#1 v1.5 and RSA-PSS SHA-256 verification (and 1024-bit RSA rejection)!
        {
            use rsa::pkcs1::EncodeRsaPublicKey as _;
            use rsa::pkcs1v15::SigningKey as RsaPkcs1Sk;
            use rsa::pss::BlindedSigningKey as RsaPssSk;
            use rsa::signature::{RandomizedSigner as _, SignatureEncoding as _, Signer as _};
            use rsa::{RsaPrivateKey, RsaPublicKey};
            use rsa::rand_core;
            struct TestRng(u64);
            impl rand_core::RngCore for TestRng {
                fn next_u32(&mut self) -> u32 {
                    self.next_u64() as u32
                }
                fn next_u64(&mut self) -> u64 {
                    self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                    self.0
                }
                fn fill_bytes(&mut self, dest: &mut [u8]) {
                    for b in dest {
                        *b = (self.next_u64() >> 56) as u8;
                    }
                }
                fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
                    self.fill_bytes(dest);
                    Ok(())
                }
            }
            impl rand_core::CryptoRng for TestRng {}

            let mut rng = TestRng(0xCAFE_BABE_1234_5678);
            let rsa_sk = RsaPrivateKey::new(&mut rng, 2048).unwrap();
            let rsa_pk = RsaPublicKey::from(&rsa_sk);
            let pk_der = rsa_pk.to_pkcs1_der().unwrap();
            let msg = b"TLS 1.3 CertificateVerify transcript";

            let pkcs1_sig = RsaPkcs1Sk::<Sha256>::new(rsa_sk.clone()).sign(msg);
            let pss_sig = RsaPssSk::<Sha256>::new(rsa_sk).sign_with_rng(&mut rng, msg);

            let pkcs1_alg = SUPPORTED_SIG_ALGS
                .all
                .iter()
                .find(|a| a.signature_alg_id() == rustls_pki_types::alg_id::RSA_PKCS1_SHA256)
                .unwrap();
            let pss_alg = SUPPORTED_SIG_ALGS
                .all
                .iter()
                .find(|a| a.signature_alg_id() == rustls_pki_types::alg_id::RSA_PSS_SHA256)
                .unwrap();
            pkcs1_alg
                .verify_signature(pk_der.as_bytes(), msg, &pkcs1_sig.to_bytes())
                .unwrap();
            pss_alg
                .verify_signature(pk_der.as_bytes(), msg, &pss_sig.to_bytes())
                .unwrap();
            // Tampered byte must fail!
            let mut bad_sig = pss_sig.to_bytes().to_vec();
            bad_sig[0] ^= 0xFF;
            assert!(pss_alg.verify_signature(pk_der.as_bytes(), msg, &bad_sig).is_err());

            // Weak 1024-bit RSA key MUST be rejected!
            let weak_sk = RsaPrivateKey::new(&mut rng, 1024).unwrap();
            let weak_pk_der = RsaPublicKey::from(&weak_sk).to_pkcs1_der().unwrap();
            let weak_sig = RsaPkcs1Sk::<Sha256>::new(weak_sk).sign(msg);
            assert!(
                pkcs1_alg
                    .verify_signature(weak_pk_der.as_bytes(), msg, &weak_sig.to_bytes())
                    .is_err()
            );
        }

        // 2. Verify ACME keygen, PKCS#8 roundtrip, JWK thumbprint, ES256 JWS, and PKCS#10 CSR!
        let acct = AcmeP256Key::generate().unwrap();
        let pkcs8 = acct.to_pkcs8_der();
        let acct2 = AcmeP256Key::from_pkcs8_der(&pkcs8).unwrap();
        assert_eq!(acct.jwk_thumbprint_b64url(), acct2.jwk_thumbprint_b64url());
        assert_eq!(acct.jwk_thumbprint_b64url().len(), 43); // 32-byte SHA-256 base64url

        let jws = acct
            .sign_jws_es256("https://acme.test/new-acct", "nonce-123", None, b"{}")
            .unwrap();
        // JWS injection via `"` or `\` in url/kid/nonce MUST fail closed!
        assert!(
            acct.sign_jws_es256("https://acme.test/x\",\"crit\":[]", "nonce-123", None, b"{}")
                .is_err()
        );
        assert!(
            acct.sign_jws_es256("https://acme.test/x", "bad\"nonce", None, b"{}")
                .is_err()
        );
        // Long hostname (> 64 bytes) CSR MUST succeed with empty Subject + critical SAN!
        let long_host = "a123456789012345678901234567890.b123456789012345678901234567890.katari.app";
        assert!(long_host.len() > 64);
        assert!(acct.build_csr_der(long_host).is_ok());
        assert!(acct.build_csr_der("..bad..host").is_err());
        // Extract protected, payload, signature from JSON and verify ES256 signature with p256!
        let extract = |key: &str| -> alloc::string::String {
            let pat = format!("\"{key}\":\"");
            let s = jws.find(&pat).unwrap() + pat.len();
            let e = s + jws[s..].find('"').unwrap();
            alloc::string::String::from(&jws[s..e])
        };
        let prot_b64 = extract("protected");
        let pay_b64 = extract("payload");
        let sig_b64 = extract("signature");
        let mut sig_std = sig_b64.replace('-', "+").replace('_', "/");
        while !sig_std.len().is_multiple_of(4) {
            sig_std.push('=');
        }
        let sig_bytes = decode_pem_base64(sig_std.as_bytes()).unwrap();
        assert_eq!(sig_bytes.len(), 64);
        let vk = P256Vk::from_sec1_bytes(&acct.public_sec1_uncompressed()).unwrap();
        let raw_sig = P256RawSig::from_slice(&sig_bytes).unwrap();
        let signing_input = format!("{prot_b64}.{pay_b64}");
        vk.verify(signing_input.as_bytes(), &raw_sig).unwrap();

        // Build DER PKCS#10 CSR and verify its outer DER structure + signature over CertificationRequestInfo!
        let leaf = AcmeP256Key::generate().unwrap();
        let csr_der = leaf.build_csr_der("auto.alakir.test").unwrap();
        let (outer_tag, outer_val, rem) = read_der_tlv(&csr_der).unwrap();
        assert_eq!(outer_tag, 0x30);
        assert!(rem.is_empty());
        let (cri_tag, cri_val, rest) = read_der_tlv(outer_val).unwrap();
        assert_eq!(cri_tag, 0x30);
        let cri_full_len = outer_val.len() - rest.len();
        let cri_full = &outer_val[..cri_full_len];
        let _ = cri_val;
        let (_alg_tag, _alg_val, rest) = read_der_tlv(rest).unwrap();
        let (sig_tag, sig_bits, tail) = read_der_tlv(rest).unwrap();
        assert_eq!(sig_tag, 0x03);
        assert!(tail.is_empty());
        assert_eq!(sig_bits[0], 0x00);
        let leaf_vk = P256Vk::from_sec1_bytes(&leaf.public_sec1_uncompressed()).unwrap();
        let csr_sig = p256::ecdsa::DerSignature::try_from(&sig_bits[1..]).unwrap();
        leaf_vk.verify(cri_full, &csr_sig).unwrap();

        // Also test `insert_cert_chain_and_p256_key` directly with a cert signed for `leaf`!
        let pem_leaf = leaf.to_pkcs8_pem();
        let rc_leaf_key = KeyPair::from_pem(core::str::from_utf8(&pem_leaf).unwrap()).unwrap();
        let mut lp = CertificateParams::new(vec![alloc::string::String::from("auto.alakir.test")]).unwrap();
        lp.not_before = rcgen::date_time_ymd(2025, 1, 1);
        lp.not_after = rcgen::date_time_ymd(2035, 1, 1);
        let self_cert = lp.self_signed(&rc_leaf_key).unwrap();
        let resolver = SniCertResolver::new();
        resolver
            .insert_cert_chain_and_p256_key("auto.alakir.test", self_cert.pem().as_bytes(), &leaf)
            .unwrap();
        assert!(resolver.contains_host("auto.alakir.test"));
    }
}
