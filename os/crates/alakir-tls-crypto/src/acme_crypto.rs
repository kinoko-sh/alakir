//! Pure-Rust `#![no_std]` RFC 8555 ACME cryptography:
//! - Hardware-CSPRNG ECDSA P-256 key generation (Account key & Leaf key)
//! - RFC 7638 canonical JWK & SHA-256 JWK thumbprint (for HTTP-01 key authorization)
//! - RFC 7515 / RFC 8555 flattened ES256 JWS signing (with `jwk` or `kid` + `nonce` + `url`)
//! - RFC 2986 DER PKCS#10 CSR builder with `subjectAltName` DNS extension signed by `ecdsa-with-SHA256`
//! - RFC 5958 PKCS#8 DER/PEM serialization (always `Zeroizing`)

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use p256::ecdsa::{
    DerSignature as P256DerSig, Signature as P256RawSig, SigningKey as P256SigningKey,
    signature::Signer as _,
};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::fill_random;
use crate::verify::parse_p256_pkcs8_scalar;

/// Base64url encoding without padding (RFC 4648 §5, used by JWS/JWK/ACME CSR).
pub fn base64url_encode(input: &[u8]) -> String {
    const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    let mut i = 0;
    while i + 3 <= input.len() {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
        out.push(TBL[((n >> 18) & 0x3F) as usize] as char);
        out.push(TBL[((n >> 12) & 0x3F) as usize] as char);
        out.push(TBL[((n >> 6) & 0x3F) as usize] as char);
        out.push(TBL[(n & 0x3F) as usize] as char);
        i += 3;
    }
    match input.len() - i {
        1 => {
            let n = (input[i] as u32) << 16;
            out.push(TBL[((n >> 18) & 0x3F) as usize] as char);
            out.push(TBL[((n >> 12) & 0x3F) as usize] as char);
        }
        2 => {
            let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
            out.push(TBL[((n >> 18) & 0x3F) as usize] as char);
            out.push(TBL[((n >> 12) & 0x3F) as usize] as char);
            out.push(TBL[((n >> 6) & 0x3F) as usize] as char);
        }
        _ => {}
    }
    out
}

/// Standard Base64 encoding with `=` padding (for PEM encoding).
pub fn base64_encode(input: &[u8]) -> String {
    const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i + 3 <= input.len() {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
        out.push(TBL[((n >> 18) & 0x3F) as usize] as char);
        out.push(TBL[((n >> 12) & 0x3F) as usize] as char);
        out.push(TBL[((n >> 6) & 0x3F) as usize] as char);
        out.push(TBL[(n & 0x3F) as usize] as char);
        i += 3;
    }
    match input.len() - i {
        1 => {
            let n = (input[i] as u32) << 16;
            out.push(TBL[((n >> 18) & 0x3F) as usize] as char);
            out.push(TBL[((n >> 12) & 0x3F) as usize] as char);
            out.push('=');
            out.push('=');
        }
        2 => {
            let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
            out.push(TBL[((n >> 18) & 0x3F) as usize] as char);
            out.push(TBL[((n >> 12) & 0x3F) as usize] as char);
            out.push(TBL[((n >> 6) & 0x3F) as usize] as char);
            out.push('=');
        }
        _ => {}
    }
    out
}

fn push_der_tlv(out: &mut Vec<u8>, tag: u8, val: &[u8]) {
    out.push(tag);
    let len = val.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xFF) as u8);
    }
    out.extend_from_slice(val);
}

fn der_wrap(tag: u8, val: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(val.len() + 4);
    push_der_tlv(&mut out, tag, val);
    out
}

/// Hardware-CSPRNG-backed ECDSA P-256 keypair for ACME account signing and TLS leaf certificates.
#[derive(Clone)]
pub struct AcmeP256Key {
    sk: Arc<P256SigningKey>,
}

impl AcmeP256Key {
    /// Generate a fresh ECDSA P-256 private key from AlakirOS hardware CSPRNG (`ALAKIR_RNG`).
    pub fn generate() -> Result<Self, &'static str> {
        let mut scalar = [0u8; 32];
        for _ in 0..16 {
            fill_random(&mut scalar).map_err(|_| "csprng unseeded")?;
            if let Ok(sk) = P256SigningKey::from_slice(&scalar) {
                scalar.zeroize();
                return Ok(Self { sk: Arc::new(sk) });
            }
        }
        scalar.zeroize();
        Err("p256 keygen failed")
    }

    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, &'static str> {
        let scalar = parse_p256_pkcs8_scalar(der).ok_or("invalid p256 pkcs8")?;
        let sk = P256SigningKey::from_slice(&*scalar).map_err(|_| "invalid p256 scalar")?;
        Ok(Self { sk: Arc::new(sk) })
    }

    pub(crate) fn signing_key(&self) -> Arc<P256SigningKey> {
        self.sk.clone()
    }

    /// Return the 65-byte uncompressed SEC1 public key (`0x04 || x[32] || y[32]`).
    pub fn public_sec1_uncompressed(&self) -> [u8; 65] {
        let pt = self.sk.verifying_key().to_encoded_point(false);
        let mut out = [0u8; 65];
        out.copy_from_slice(pt.as_bytes());
        out
    }

    /// Encode as standard RFC 5958 PKCS#8 v1 DER (`Zeroizing`).
    pub fn to_pkcs8_der(&self) -> Zeroizing<Vec<u8>> {
        let raw_scalar = Zeroizing::new(self.sk.to_bytes());
        let pub_sec1 = self.public_sec1_uncompressed();

        let mut pub_bits = Vec::with_capacity(66);
        pub_bits.push(0x00);
        pub_bits.extend_from_slice(&pub_sec1);
        let pub_bit_str = der_wrap(0x03, &pub_bits);
        let pub_ctx1 = der_wrap(0xA1, &pub_bit_str);

        let mut ec_inner = Zeroizing::new(Vec::with_capacity(110));
        push_der_tlv(&mut ec_inner, 0x02, &[0x01]);
        push_der_tlv(&mut ec_inner, 0x04, &raw_scalar);
        ec_inner.extend_from_slice(&pub_ctx1);
        let ec_seq = Zeroizing::new(der_wrap(0x30, &ec_inner));

        // AlgId: SEQUENCE { OID id-ecPublicKey, OID prime256v1 }
        const ALG_ID_DER: &[u8] = &[
            0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
            0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
        ];
        let mut pkcs8_inner = Zeroizing::new(Vec::with_capacity(ec_seq.len() + 32));
        push_der_tlv(&mut pkcs8_inner, 0x02, &[0x00]);
        pkcs8_inner.extend_from_slice(ALG_ID_DER);
        push_der_tlv(&mut pkcs8_inner, 0x04, &ec_seq);
        Zeroizing::new(der_wrap(0x30, &pkcs8_inner))
    }

    /// Encode as `-----BEGIN PRIVATE KEY-----` PEM (`Zeroizing`).
    pub fn to_pkcs8_pem(&self) -> Zeroizing<Vec<u8>> {
        let der = self.to_pkcs8_der();
        let b64 = Zeroizing::new(base64_encode(&der));
        let mut pem = Zeroizing::new(Vec::with_capacity(b64.len() + 64));
        pem.extend_from_slice(b"-----BEGIN PRIVATE KEY-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            pem.extend_from_slice(chunk);
            pem.push(b'\n');
        }
        pem.extend_from_slice(b"-----END PRIVATE KEY-----\n");
        pem
    }

    /// RFC 7638 canonical JWK JSON string (exact lexicographical key order, zero whitespace).
    pub fn jwk_json_canonical(&self) -> String {
        let sec1 = self.public_sec1_uncompressed();
        let x = base64url_encode(&sec1[1..33]);
        let y = base64url_encode(&sec1[33..65]);
        format!("{{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"{x}\",\"y\":\"{y}\"}}")
    }

    /// RFC 7638 SHA-256 JWK thumbprint (base64url, no padding).
    pub fn jwk_thumbprint_b64url(&self) -> String {
        let jwk = self.jwk_json_canonical();
        let digest = Sha256::digest(jwk.as_bytes());
        base64url_encode(&digest)
    }

    /// Build an RFC 8555 flattened JSON JWS signed with `ES256` (`R || S` 64-byte IEEE P1363 format).
    /// Pass `kid: None` for `newAccount` (embeds `jwk`), or `kid: Some(account_url)` for all
    /// subsequent ACME requests. Pass `payload: b""` for RFC 8555 POST-as-GET.
    /// Strictly rejects non-URI/JSON-injectable characters (`"`, `\`, CTL, whitespace) in `url`, `kid`, and `nonce`.
    pub fn sign_jws_es256(
        &self,
        url: &str,
        nonce: &str,
        kid: Option<&str>,
        payload: &[u8],
    ) -> Result<String, &'static str> {
        fn is_safe_jws_url(s: &str) -> bool {
            !s.is_empty()
                && s.len() <= 512
                && s.starts_with("https://")
                && s.bytes().all(|b| {
                    (0x21..=0x7E).contains(&b)
                        && !matches!(b, b'"' | b'\\' | b'<' | b'>' | b'{' | b'}' | b'|' | b'^' | b'`' | b'#')
                })
        }
        if !is_safe_jws_url(url) {
            return Err("unsafe jws url");
        }
        if nonce.is_empty()
            || nonce.len() > 128
            || !nonce
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err("unsafe jws nonce");
        }
        let protected_json = match kid {
            Some(k) => {
                if !is_safe_jws_url(k) {
                    return Err("unsafe jws kid");
                }
                format!(
                    "{{\"alg\":\"ES256\",\"kid\":\"{k}\",\"nonce\":\"{nonce}\",\"url\":\"{url}\"}}"
                )
            }
            None => {
                let jwk = self.jwk_json_canonical();
                format!(
                    "{{\"alg\":\"ES256\",\"jwk\":{jwk},\"nonce\":\"{nonce}\",\"url\":\"{url}\"}}"
                )
            }
        };
        let protected_b64 = base64url_encode(protected_json.as_bytes());
        let payload_b64 = base64url_encode(payload);
        let signing_input = format!("{protected_b64}.{payload_b64}");
        let sig: P256RawSig = self.sk.sign(signing_input.as_bytes());
        let sig_b64 = base64url_encode(&sig.to_bytes());
        Ok(format!(
            "{{\"protected\":\"{protected_b64}\",\"payload\":\"{payload_b64}\",\"signature\":\"{sig_b64}\"}}"
        ))
    }

    /// Build an RFC 2986 DER PKCS#10 CSR for a single DNS hostname `dns_name` with a `subjectAltName`
    /// extension (`dNSName`), signed using `ecdsa-with-SHA256` (ASN.1 DER signature).
    /// When `dns_name.len() > 64` (RFC 5280 `ub-common-name`), omits `CN` (empty Subject `SEQUENCE {}`)
    /// and marks `subjectAltName` `critical = TRUE` per RFC 5280 §4.2.1.6 so Let's Encrypt accepts it.
    pub fn build_csr_der(&self, dns_name: &str) -> Result<Vec<u8>, &'static str> {
        let bytes = dns_name.as_bytes();
        if bytes.len() < 3 || bytes.len() > 253 {
            return Err("invalid csr dns name");
        }
        let mut labels = 0usize;
        for lab in bytes.split(|&b| b == b'.') {
            if lab.is_empty()
                || lab.len() > 63
                || lab[0] == b'-'
                || lab[lab.len() - 1] == b'-'
                || !lab
                    .iter()
                    .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            {
                return Err("invalid csr dns name");
            }
            labels += 1;
        }
        if labels < 2 {
            return Err("invalid csr dns name");
        }

        // Subject: CN=<dns_name> when <= 64 bytes, or empty SEQUENCE {} when > 64 bytes.
        let (subject, san_critical) = if bytes.len() <= 64 {
            let mut atv = Vec::with_capacity(bytes.len() + 8);
            atv.extend_from_slice(&[0x06, 0x03, 0x55, 0x04, 0x03]); // OID 2.5.4.3 (CN)
            push_der_tlv(&mut atv, 0x0C, bytes);
            let rdn = der_wrap(0x31, &der_wrap(0x30, &atv));
            (der_wrap(0x30, &rdn), false)
        } else {
            (alloc::vec![0x30, 0x00], true)
        };

        // SubjectPublicKeyInfo (91 bytes exact for P-256)
        let sec1 = self.public_sec1_uncompressed();
        let mut spki = Vec::with_capacity(91);
        spki.extend_from_slice(&[
            0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
            0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
        ]);
        spki.extend_from_slice(&sec1);

        // Extension: subjectAltName (OID 2.5.29.17) -> [BOOLEAN TRUE if empty subject] OCTET STRING(SEQUENCE { [2] IMPLICIT dNSName })
        let dns_gn = der_wrap(0x82, bytes);
        let san_seq = der_wrap(0x30, &dns_gn);
        let mut san_ext = Vec::with_capacity(san_seq.len() + 16);
        san_ext.extend_from_slice(&[0x06, 0x03, 0x55, 0x1d, 0x11]); // OID 2.5.29.17
        if san_critical {
            san_ext.extend_from_slice(&[0x01, 0x01, 0xFF]); // critical = TRUE
        }
        push_der_tlv(&mut san_ext, 0x04, &san_seq);
        let exts = der_wrap(0x30, &der_wrap(0x30, &san_ext));

        // Attribute: extensionRequest (OID 1.2.840.113549.1.9.14) -> SET { exts }
        let mut attr = Vec::with_capacity(exts.len() + 16);
        attr.extend_from_slice(&[
            0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x0e,
        ]);
        push_der_tlv(&mut attr, 0x31, &exts);
        let attrs_ctx0 = der_wrap(0xA0, &der_wrap(0x30, &attr));

        // CertificationRequestInfo ::= SEQUENCE { version(0), subject, spki, [0] attributes }
        let mut cri_inner = Vec::with_capacity(subject.len() + spki.len() + attrs_ctx0.len() + 8);
        push_der_tlv(&mut cri_inner, 0x02, &[0x00]);
        cri_inner.extend_from_slice(&subject);
        cri_inner.extend_from_slice(&spki);
        cri_inner.extend_from_slice(&attrs_ctx0);
        let cri = der_wrap(0x30, &cri_inner);

        // Sign CertificationRequestInfo with ecdsa-with-SHA256 (OID 1.2.840.10045.4.3.2)
        let sig: P256DerSig = self.sk.sign(&cri);
        let mut sig_bits = Vec::with_capacity(sig.as_bytes().len() + 1);
        sig_bits.push(0x00);
        sig_bits.extend_from_slice(sig.as_bytes());

        const ECDSA_SHA256_ALG: &[u8] = &[
            0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02,
        ];
        let mut csr_inner = Vec::with_capacity(cri.len() + ECDSA_SHA256_ALG.len() + sig_bits.len() + 8);
        csr_inner.extend_from_slice(&cri);
        csr_inner.extend_from_slice(ECDSA_SHA256_ALG);
        push_der_tlv(&mut csr_inner, 0x03, &sig_bits);
        Ok(der_wrap(0x30, &csr_inner))
    }
}
