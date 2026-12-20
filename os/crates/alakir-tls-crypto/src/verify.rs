//! Pure-Rust `#![no_std]` WebPKI signature verification algorithms (Ed25519, ECDSA P-256/P-384,
//! RSA PKCS#1 v1.5 SHA-256/384/512, RSA-PSS SHA-256/384/512) and ECDSA P-256 TLS server signing.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;

use ed25519_dalek::{Signature as EdSignature, VerifyingKey as EdVerifyingKey};
use p256::ecdsa::{
    DerSignature as P256DerSig, SigningKey as P256SigningKey, VerifyingKey as P256VerifyingKey,
    signature::{Signer as _, Verifier as _, hazmat::PrehashVerifier as _},
};
use p384::ecdsa::{
    DerSignature as P384DerSig, VerifyingKey as P384VerifyingKey,
};
use rsa::pkcs1v15::VerifyingKey as RsaPkcs1VerifyingKey;
use rsa::pss::VerifyingKey as RsaPssVerifyingKey;
use rsa::traits::PublicKeyParts as _;
use rsa::{BigUint, RsaPublicKey};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::sign::{Signer, SigningKey};
use rustls::{Error, SignatureAlgorithm, SignatureScheme};
use rustls_pki_types::{
    AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm, SubjectPublicKeyInfoDer,
    alg_id,
};
use sha2::{Digest, Sha256, Sha384, Sha512};
use zeroize::Zeroizing;

use crate::read_der_tlv;

/// Minimum/maximum RSA modulus sizes enforced for WebPKI verification (blocks weak <2048-bit
/// keys and prevents CPU DoS from oversized >4096-bit moduli).
const MIN_RSA_MODULUS_BITS: usize = 2048;
const MAX_RSA_MODULUS_BITS: usize = 4096;

// ---------- Ed25519 ----------

#[derive(Debug)]
pub(crate) struct Ed25519Verify;

impl SignatureVerificationAlgorithm for Ed25519Verify {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        let pk_arr: [u8; 32] = public_key.try_into().map_err(|_| InvalidSignature)?;
        let sig_arr: [u8; 64] = signature.try_into().map_err(|_| InvalidSignature)?;
        let vk = EdVerifyingKey::from_bytes(&pk_arr).map_err(|_| InvalidSignature)?;
        let sig = EdSignature::from_bytes(&sig_arr);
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

pub(crate) static ED25519_VERIFY: Ed25519Verify = Ed25519Verify;

// ---------- ECDSA P-256 ----------

#[derive(Debug)]
pub(crate) struct EcdsaP256Sha256Verify;

impl SignatureVerificationAlgorithm for EcdsaP256Sha256Verify {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        if public_key.len() != 65 || public_key[0] != 0x04 {
            return Err(InvalidSignature);
        }
        let vk = P256VerifyingKey::from_sec1_bytes(public_key).map_err(|_| InvalidSignature)?;
        let sig = P256DerSig::try_from(signature).map_err(|_| InvalidSignature)?;
        vk.verify(message, &sig).map_err(|_| InvalidSignature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ECDSA_P256
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ECDSA_SHA256
    }
}

#[derive(Debug)]
struct EcdsaP256Sha384Verify;

impl SignatureVerificationAlgorithm for EcdsaP256Sha384Verify {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        if public_key.len() != 65 || public_key[0] != 0x04 {
            return Err(InvalidSignature);
        }
        let vk = P256VerifyingKey::from_sec1_bytes(public_key).map_err(|_| InvalidSignature)?;
        let sig = P256DerSig::try_from(signature).map_err(|_| InvalidSignature)?;
        let digest = Sha384::digest(message);
        vk.verify_prehash(&digest, &sig)
            .map_err(|_| InvalidSignature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ECDSA_P256
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ECDSA_SHA384
    }
}

pub(crate) static ECDSA_P256_SHA256_VERIFY: EcdsaP256Sha256Verify = EcdsaP256Sha256Verify;
static ECDSA_P256_SHA384_VERIFY: EcdsaP256Sha384Verify = EcdsaP256Sha384Verify;

// ---------- ECDSA P-384 ----------

#[derive(Debug)]
struct EcdsaP384Sha384Verify;

impl SignatureVerificationAlgorithm for EcdsaP384Sha384Verify {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        if public_key.len() != 97 || public_key[0] != 0x04 {
            return Err(InvalidSignature);
        }
        let vk = P384VerifyingKey::from_sec1_bytes(public_key).map_err(|_| InvalidSignature)?;
        let sig = P384DerSig::try_from(signature).map_err(|_| InvalidSignature)?;
        vk.verify(message, &sig).map_err(|_| InvalidSignature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ECDSA_P384
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ECDSA_SHA384
    }
}

#[derive(Debug)]
struct EcdsaP384Sha256Verify;

impl SignatureVerificationAlgorithm for EcdsaP384Sha256Verify {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        if public_key.len() != 97 || public_key[0] != 0x04 {
            return Err(InvalidSignature);
        }
        let vk = P384VerifyingKey::from_sec1_bytes(public_key).map_err(|_| InvalidSignature)?;
        let sig = P384DerSig::try_from(signature).map_err(|_| InvalidSignature)?;
        let digest = Sha256::digest(message);
        vk.verify_prehash(&digest, &sig)
            .map_err(|_| InvalidSignature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ECDSA_P384
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ECDSA_SHA256
    }
}

static ECDSA_P384_SHA384_VERIFY: EcdsaP384Sha384Verify = EcdsaP384Sha384Verify;
static ECDSA_P384_SHA256_VERIFY: EcdsaP384Sha256Verify = EcdsaP384Sha256Verify;

// ---------- RSA PKCS#1 v1.5 & RSA-PSS (SHA-256 / SHA-384 / SHA-512) ----------

fn parse_der_positive_uint(val: &[u8]) -> Option<&[u8]> {
    if val.is_empty() || (val[0] & 0x80) != 0 {
        return None;
    }
    if val[0] == 0 {
        if val.len() == 1 || (val[1] & 0x80) == 0 {
            return None; // Non-minimal DER integer or zero.
        }
        Some(&val[1..])
    } else {
        Some(val)
    }
}

/// Strictly parse PKCS#1 `RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }`.
fn parse_rsa_public_key_der(der: &[u8]) -> Result<RsaPublicKey, InvalidSignature> {
    let (seq_tag, seq_val, rem) = read_der_tlv(der).ok_or(InvalidSignature)?;
    if seq_tag != 0x30 || !rem.is_empty() {
        return Err(InvalidSignature);
    }
    let (n_tag, n_val, rest) = read_der_tlv(seq_val).ok_or(InvalidSignature)?;
    let (e_tag, e_val, tail) = read_der_tlv(rest).ok_or(InvalidSignature)?;
    if n_tag != 0x02 || e_tag != 0x02 || !tail.is_empty() {
        return Err(InvalidSignature);
    }
    let n_bytes = parse_der_positive_uint(n_val).ok_or(InvalidSignature)?;
    let e_bytes = parse_der_positive_uint(e_val).ok_or(InvalidSignature)?;
    // Reject tiny (<2048b) or huge (>4096b) moduli and huge exponents before BigUint allocation.
    if n_bytes.len() < 256 || n_bytes.len() > 512 || e_bytes.len() > 8 {
        return Err(InvalidSignature);
    }
    let n = BigUint::from_bytes_be(n_bytes);
    let e = BigUint::from_bytes_be(e_bytes);
    let bits = n.bits();
    if !(MIN_RSA_MODULUS_BITS..=MAX_RSA_MODULUS_BITS).contains(&bits) {
        return Err(InvalidSignature);
    }
    let pk = RsaPublicKey::new(n, e).map_err(|_| InvalidSignature)?;
    if pk.n().bits() < MIN_RSA_MODULUS_BITS {
        return Err(InvalidSignature);
    }
    Ok(pk)
}

macro_rules! impl_rsa_pkcs1_verify {
    ($name:ident, $digest:ty, $sig_alg:expr) => {
        #[derive(Debug)]
        struct $name;

        impl SignatureVerificationAlgorithm for $name {
            fn verify_signature(
                &self,
                public_key: &[u8],
                message: &[u8],
                signature: &[u8],
            ) -> Result<(), InvalidSignature> {
                let pk = parse_rsa_public_key_der(public_key)?;
                if signature.len() != pk.size() {
                    return Err(InvalidSignature);
                }
                let sig = rsa::pkcs1v15::Signature::try_from(signature)
                    .map_err(|_| InvalidSignature)?;
                let vk = RsaPkcs1VerifyingKey::<$digest>::new(pk);
                vk.verify(message, &sig).map_err(|_| InvalidSignature)
            }

            fn public_key_alg_id(&self) -> AlgorithmIdentifier {
                alg_id::RSA_ENCRYPTION
            }

            fn signature_alg_id(&self) -> AlgorithmIdentifier {
                $sig_alg
            }
        }
    };
}

macro_rules! impl_rsa_pss_verify {
    ($name:ident, $digest:ty, $sig_alg:expr) => {
        #[derive(Debug)]
        struct $name;

        impl SignatureVerificationAlgorithm for $name {
            fn verify_signature(
                &self,
                public_key: &[u8],
                message: &[u8],
                signature: &[u8],
            ) -> Result<(), InvalidSignature> {
                let pk = parse_rsa_public_key_der(public_key)?;
                if signature.len() != pk.size() {
                    return Err(InvalidSignature);
                }
                let sig =
                    rsa::pss::Signature::try_from(signature).map_err(|_| InvalidSignature)?;
                let vk = RsaPssVerifyingKey::<$digest>::new(pk);
                vk.verify(message, &sig).map_err(|_| InvalidSignature)
            }

            fn public_key_alg_id(&self) -> AlgorithmIdentifier {
                alg_id::RSA_ENCRYPTION
            }

            fn signature_alg_id(&self) -> AlgorithmIdentifier {
                $sig_alg
            }
        }
    };
}

impl_rsa_pkcs1_verify!(RsaPkcs1Sha256Verify, Sha256, alg_id::RSA_PKCS1_SHA256);
impl_rsa_pkcs1_verify!(RsaPkcs1Sha384Verify, Sha384, alg_id::RSA_PKCS1_SHA384);
impl_rsa_pkcs1_verify!(RsaPkcs1Sha512Verify, Sha512, alg_id::RSA_PKCS1_SHA512);
impl_rsa_pss_verify!(RsaPssSha256Verify, Sha256, alg_id::RSA_PSS_SHA256);
impl_rsa_pss_verify!(RsaPssSha384Verify, Sha384, alg_id::RSA_PSS_SHA384);
impl_rsa_pss_verify!(RsaPssSha512Verify, Sha512, alg_id::RSA_PSS_SHA512);

static RSA_PKCS1_SHA256_VERIFY: RsaPkcs1Sha256Verify = RsaPkcs1Sha256Verify;
static RSA_PKCS1_SHA384_VERIFY: RsaPkcs1Sha384Verify = RsaPkcs1Sha384Verify;
static RSA_PKCS1_SHA512_VERIFY: RsaPkcs1Sha512Verify = RsaPkcs1Sha512Verify;
static RSA_PSS_SHA256_VERIFY: RsaPssSha256Verify = RsaPssSha256Verify;
static RSA_PSS_SHA384_VERIFY: RsaPssSha384Verify = RsaPssSha384Verify;
static RSA_PSS_SHA512_VERIFY: RsaPssSha512Verify = RsaPssSha512Verify;

pub(crate) static SUPPORTED_SIG_ALGS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[
        &ED25519_VERIFY,
        &ECDSA_P256_SHA256_VERIFY,
        &ECDSA_P256_SHA384_VERIFY,
        &ECDSA_P384_SHA384_VERIFY,
        &ECDSA_P384_SHA256_VERIFY,
        &RSA_PSS_SHA256_VERIFY,
        &RSA_PSS_SHA384_VERIFY,
        &RSA_PSS_SHA512_VERIFY,
        &RSA_PKCS1_SHA256_VERIFY,
        &RSA_PKCS1_SHA384_VERIFY,
        &RSA_PKCS1_SHA512_VERIFY,
    ],
    mapping: &[
        (SignatureScheme::ED25519, &[&ED25519_VERIFY]),
        (
            SignatureScheme::ECDSA_NISTP256_SHA256,
            &[&ECDSA_P256_SHA256_VERIFY, &ECDSA_P384_SHA256_VERIFY],
        ),
        (
            SignatureScheme::ECDSA_NISTP384_SHA384,
            &[&ECDSA_P384_SHA384_VERIFY, &ECDSA_P256_SHA384_VERIFY],
        ),
        (SignatureScheme::RSA_PSS_SHA256, &[&RSA_PSS_SHA256_VERIFY]),
        (SignatureScheme::RSA_PSS_SHA384, &[&RSA_PSS_SHA384_VERIFY]),
        (SignatureScheme::RSA_PSS_SHA512, &[&RSA_PSS_SHA512_VERIFY]),
        (
            SignatureScheme::RSA_PKCS1_SHA256,
            &[&RSA_PKCS1_SHA256_VERIFY],
        ),
        (
            SignatureScheme::RSA_PKCS1_SHA384,
            &[&RSA_PKCS1_SHA384_VERIFY],
        ),
        (
            SignatureScheme::RSA_PKCS1_SHA512,
            &[&RSA_PKCS1_SHA512_VERIFY],
        ),
    ],
};

// ---------- ECDSA P-256 PKCS#8 Parsing & TLS 1.3 Server Signing ----------

/// Strictly parse an RFC 5958 PKCS#8 DER ECDSA P-256 (`prime256v1`) private key into a zeroizing 32-byte scalar.
pub(crate) fn parse_p256_pkcs8_scalar(der: &[u8]) -> Option<Zeroizing<[u8; 32]>> {
    // AlgorithmIdentifier for id-ecPublicKey (1.2.840.10045.2.1) + prime256v1 (1.2.840.10045.3.1.7):
    const P256_ALG_ID: &[u8] = &[
        0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, // id-ecPublicKey
        0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, // prime256v1
    ];
    const P256_CURVE_OID: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    let (seq_tag, seq_val, rem) = read_der_tlv(der)?;
    if seq_tag != 0x30 || !rem.is_empty() {
        return None;
    }
    let (ver_tag, ver_val, rest) = read_der_tlv(seq_val)?;
    if ver_tag != 0x02 || !(ver_val == [0x00] || ver_val == [0x01]) {
        return None;
    }
    let (alg_tag, alg_val, rest) = read_der_tlv(rest)?;
    if alg_tag != 0x30 || alg_val != P256_ALG_ID {
        return None;
    }
    let (oct_tag, ec_der, mut outer_tail) = read_der_tlv(rest)?;
    if oct_tag != 0x04 {
        return None;
    }
    // Optional `[0] attributes` / `[1] publicKey` in PKCS#8 v2 ONLY; reject trailing garbage.
    if outer_tail.first() == Some(&0xA0) {
        let (_, _, r) = read_der_tlv(outer_tail)?;
        outer_tail = r;
    }
    if outer_tail.first() == Some(&0x81) || outer_tail.first() == Some(&0xA1) {
        if ver_val != [0x01] {
            return None;
        }
        let (_, _, r) = read_der_tlv(outer_tail)?;
        outer_tail = r;
    }
    if !outer_tail.is_empty() {
        return None;
    }

    // RFC 5915 ECPrivateKey ::= SEQUENCE { version(1), privateKey OCTET STRING (32B), [0] params?, [1] pub? }
    let (ec_seq_tag, ec_seq_val, ec_rem) = read_der_tlv(ec_der)?;
    if ec_seq_tag != 0x30 || !ec_rem.is_empty() {
        return None;
    }
    let (ec_ver_tag, ec_ver_val, ec_rest) = read_der_tlv(ec_seq_val)?;
    if ec_ver_tag != 0x02 || ec_ver_val != [0x01] {
        return None;
    }
    let (key_tag, key_bytes, mut ec_tail) = read_der_tlv(ec_rest)?;
    if key_tag != 0x04 || key_bytes.len() != 32 {
        return None;
    }
    if ec_tail.first() == Some(&0xA0) {
        let (_, params_val, r) = read_der_tlv(ec_tail)?;
        if params_val != P256_CURVE_OID {
            return None;
        }
        ec_tail = r;
    }
    if ec_tail.first() == Some(&0xA1) {
        let (_, pub_tlv, r) = read_der_tlv(ec_tail)?;
        let (bs_tag, bs_val, bs_rem) = read_der_tlv(pub_tlv)?;
        if bs_tag != 0x03 || !bs_rem.is_empty() || bs_val.len() != 66 || bs_val[0] != 0x00 || bs_val[1] != 0x04 {
            return None;
        }
        ec_tail = r;
    }
    if !ec_tail.is_empty() {
        return None;
    }
    let mut scalar = Zeroizing::new([0u8; 32]);
    scalar.copy_from_slice(key_bytes);
    Some(scalar)
}

pub(crate) struct P256TlsKey {
    pub(crate) key: Arc<P256SigningKey>,
}

impl fmt::Debug for P256TlsKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("P256TlsKey")
    }
}

impl SigningKey for P256TlsKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        if offered.contains(&SignatureScheme::ECDSA_NISTP256_SHA256) {
            Some(Box::new(P256TlsSigner {
                key: self.key.clone(),
            }))
        } else {
            None
        }
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ECDSA
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        // RFC 5480 SPKI for P-256 uncompressed point (91 bytes exact):
        //   30 59 30 13 06 07 2a 86 48 ce 3d 02 01 06 08 2a 86 48 ce 3d 03 01 07 03 42 00 <65B SEC1>
        let point = self.key.verifying_key().to_encoded_point(false);
        let pub_bytes = point.as_bytes();
        if pub_bytes.len() != 65 {
            return None;
        }
        let mut spki = Vec::with_capacity(91);
        spki.extend_from_slice(&[
            0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
            0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
        ]);
        spki.extend_from_slice(pub_bytes);
        Some(SubjectPublicKeyInfoDer::from(spki))
    }
}

struct P256TlsSigner {
    key: Arc<P256SigningKey>,
}

impl fmt::Debug for P256TlsSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("P256TlsSigner")
    }
}

impl Signer for P256TlsSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let sig: P256DerSig = self.key.sign(message);
        Ok(sig.as_bytes().to_vec())
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_NISTP256_SHA256
    }
}
