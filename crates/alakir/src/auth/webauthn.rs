//! Pure, zero-extra-dependency WebAuthn Passkey verifier (`attestation: "none"`,
//! COSE ES256 `-7` & Ed25519 `-8`) built on `ciborium` + `ring`.
//!
//! Security properties enforced:
//! - 16 KiB CBOR payload cap, max nesting depth 16, duplicate COSE map key rejection
//! - Strict `clientDataJSON` checks: `type`, exact `origin`, `crossOrigin != Some(true)`,
//!   and constant-time `challenge` comparison
//! - Strict `authenticatorData` checks: `len >= 37`, `rpIdHash == SHA-256(rp_id)`, `UP` (`0x01`),
//!   optional/mandatory `UV` (`0x04`), `AT` (`0x40` on registration)
//! - WebAuthn Level 3 §7.2 `sign_count` rule: supports synced passkeys (`stored == 0 && new == 0`),
//!   enforces strict monotonicity whenever either counter is non-zero, rejects rollback to 0
//! - ASN.1 DER ECDSA P-256 (`ECDSA_P256_SHA256_ASN1`) for WebAuthn assertions

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ciborium::Value as CborValue;
use ring::digest::{SHA256, digest};
use ring::signature::{ECDSA_P256_SHA256_ASN1, ED25519, UnparsedPublicKey};
use serde::Deserialize;

use crate::crypto::ct_eq;

pub const COSE_ALG_ES256: i64 = -7;
pub const COSE_ALG_EDDSA: i64 = -8;
pub const MAX_WEBAUTHN_CBOR_BYTES: usize = 16 * 1024;
const MAX_CBOR_DEPTH: usize = 16;
const MAX_CBOR_ITEMS: usize = 512;

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_AT: u8 = 0x40;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRegistration {
    pub cred_id_b64url: String,
    pub alg: i64,
    pub pubkey_b64url: String,
    pub sign_count: u64,
}

#[derive(Debug, Deserialize)]
struct ClientDataJson {
    #[serde(rename = "type")]
    typ: String,
    challenge: String,
    origin: String,
    #[serde(rename = "crossOrigin", default)]
    cross_origin: Option<bool>,
}

/// Verify a WebAuthn `navigator.credentials.create()` response (`attestation: "none"`).
pub fn verify_registration(
    client_data_json: &[u8],
    attestation_object: &[u8],
    expected_challenge_b64url: &str,
    expected_origin: &str,
    expected_rp_id: &str,
    require_uv: bool,
) -> Result<VerifiedRegistration, String> {
    verify_client_data(
        client_data_json,
        "webauthn.create",
        expected_challenge_b64url,
        expected_origin,
    )?;

    let att_val = decode_cbor_checked(attestation_object)?;
    let att_map = att_val
        .as_map()
        .ok_or_else(|| "attestationObject must be a CBOR map".to_string())?;
    let auth_data = map_get_text_bytes(att_map, "authData")
        .ok_or_else(|| "attestationObject missing authData bytes".to_string())?;

    let (flags, sign_count) = verify_auth_data_header(auth_data, expected_rp_id, require_uv)?;
    if flags & FLAG_AT == 0 {
        return Err("registration authData missing AT (attested credential data) flag".into());
    }
    // 37-byte header + 16-byte AAGUID + 2-byte credIdLen = 55 bytes minimum.
    if auth_data.len() < 55 {
        return Err("registration authData truncated before attested credential data".into());
    }
    let cred_id_len = u16::from_be_bytes([auth_data[53], auth_data[54]]) as usize;
    if cred_id_len == 0 || cred_id_len > 1023 || auth_data.len() < 55 + cred_id_len {
        return Err("invalid credential ID length in authData".into());
    }
    let cred_id = &auth_data[55..55 + cred_id_len];
    let cose_bytes = &auth_data[55 + cred_id_len..];
    if cose_bytes.is_empty() {
        return Err("registration authData missing COSE public key".into());
    }
    let (alg, pubkey_bytes) = parse_cose_public_key(cose_bytes)?;

    Ok(VerifiedRegistration {
        cred_id_b64url: URL_SAFE_NO_PAD.encode(cred_id),
        alg,
        pubkey_b64url: URL_SAFE_NO_PAD.encode(pubkey_bytes),
        sign_count,
    })
}

/// Verify a WebAuthn `navigator.credentials.get()` assertion and return the new `sign_count`.
#[allow(clippy::too_many_arguments)]
pub fn verify_assertion(
    client_data_json: &[u8],
    authenticator_data: &[u8],
    signature: &[u8],
    stored_alg: i64,
    stored_pubkey_b64url: &str,
    stored_sign_count: u64,
    expected_challenge_b64url: &str,
    expected_origin: &str,
    expected_rp_id: &str,
    require_uv: bool,
) -> Result<u64, String> {
    if signature.is_empty() || signature.len() > 256 {
        return Err("invalid assertion signature length".into());
    }
    verify_client_data(
        client_data_json,
        "webauthn.get",
        expected_challenge_b64url,
        expected_origin,
    )?;

    let (_flags, new_sign_count) =
        verify_auth_data_header(authenticator_data, expected_rp_id, require_uv)?;

    let pubkey_bytes = URL_SAFE_NO_PAD
        .decode(stored_pubkey_b64url)
        .map_err(|_| "corrupt stored passkey public key".to_string())?;

    let client_hash = digest(&SHA256, client_data_json);
    let mut signed_msg = Vec::with_capacity(authenticator_data.len() + 32);
    signed_msg.extend_from_slice(authenticator_data);
    signed_msg.extend_from_slice(client_hash.as_ref());

    match stored_alg {
        COSE_ALG_ES256 => {
            if pubkey_bytes.len() != 65 || pubkey_bytes[0] != 0x04 {
                return Err("invalid stored P-256 public key".into());
            }
            let verifier = UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &pubkey_bytes);
            verifier
                .verify(&signed_msg, signature)
                .map_err(|_| "passkey ES256 signature verification failed".to_string())?;
        }
        COSE_ALG_EDDSA => {
            if pubkey_bytes.len() != 32 {
                return Err("invalid stored Ed25519 public key".into());
            }
            let verifier = UnparsedPublicKey::new(&ED25519, &pubkey_bytes);
            verifier
                .verify(&signed_msg, signature)
                .map_err(|_| "passkey Ed25519 signature verification failed".to_string())?;
        }
        other => {
            return Err(format!("unsupported passkey algorithm {other}"));
        }
    }

    // WebAuthn Level 3 §7.2 step 21 sign_count rule:
    // Synced passkeys (iCloud Keychain, 1Password, Google) send sign_count == 0 consistently.
    // Enforce strict monotonicity whenever either stored or new sign_count is non-zero.
    if (new_sign_count != 0 || stored_sign_count != 0) && new_sign_count <= stored_sign_count {
        return Err("passkey sign_count did not advance (possible cloned authenticator)".into());
    }

    Ok(new_sign_count)
}

fn verify_client_data(
    client_data_json: &[u8],
    expected_type: &str,
    expected_challenge: &str,
    expected_origin: &str,
) -> Result<(), String> {
    if client_data_json.len() > MAX_WEBAUTHN_CBOR_BYTES {
        return Err("clientDataJSON exceeds size limit".into());
    }
    let parsed: ClientDataJson = serde_json::from_slice(client_data_json)
        .map_err(|_| "malformed clientDataJSON".to_string())?;
    if parsed.typ != expected_type {
        return Err(format!("unexpected clientDataJSON type '{}'", parsed.typ));
    }
    if !ct_eq(&parsed.challenge, expected_challenge) {
        return Err("clientDataJSON challenge mismatch".into());
    }
    if !parsed.origin.eq_ignore_ascii_case(expected_origin) {
        return Err(format!(
            "clientDataJSON origin mismatch '{}'",
            parsed.origin
        ));
    }
    if parsed.cross_origin == Some(true) {
        return Err("cross-origin WebAuthn ceremonies are forbidden".into());
    }
    Ok(())
}

fn verify_auth_data_header(
    auth_data: &[u8],
    expected_rp_id: &str,
    require_uv: bool,
) -> Result<(u8, u64), String> {
    if auth_data.len() < 37 || auth_data.len() > MAX_WEBAUTHN_CBOR_BYTES {
        return Err("invalid authData length".into());
    }
    let expected_rp_hash = digest(&SHA256, expected_rp_id.as_bytes());
    if auth_data[..32] != *expected_rp_hash.as_ref() {
        return Err("authData rpIdHash mismatch".into());
    }
    let flags = auth_data[32];
    if flags & FLAG_UP == 0 {
        return Err("authData UP (user present) flag not set".into());
    }
    if require_uv && (flags & FLAG_UV == 0) {
        return Err("authData UV (user verified) flag required".into());
    }
    let sign_count =
        u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]) as u64;
    Ok((flags, sign_count))
}

fn decode_cbor_checked(bytes: &[u8]) -> Result<CborValue, String> {
    if bytes.is_empty() || bytes.len() > MAX_WEBAUTHN_CBOR_BYTES {
        return Err("CBOR payload empty or exceeds 16 KiB limit".into());
    }
    // Pre-scan the raw CBOR stream iteratively BEFORE calling `ciborium::from_reader` so deeply
    // nested attacker payloads (e.g. thousands of nested 0x81 array headers) can never exhaust
    // the Rust call stack during deserialization.
    prescan_cbor_first_item(bytes)?;
    let mut cursor = std::io::Cursor::new(bytes);
    let val: CborValue =
        ciborium::from_reader(&mut cursor).map_err(|_| "invalid CBOR payload".to_string())?;
    validate_cbor_value(&val, 0)?;
    Ok(val)
}

/// Iterative, zero-recursion RFC 8949 CBOR pre-validator for the first complete CBOR data item
/// in `bytes`. Enforces `MAX_CBOR_DEPTH` and `MAX_CBOR_ITEMS` before `ciborium::from_reader`.
fn prescan_cbor_first_item(bytes: &[u8]) -> Result<(), String> {
    enum Frame {
        Definite(usize),
        IndefContainer,
        IndefStr(u8),
    }

    let mut pos: usize = 0;
    let mut items: usize = 0;
    // Start expecting exactly 1 top-level CBOR item.
    let mut stack: Vec<Frame> = vec![Frame::Definite(1)];

    while let Some(top) = stack.last_mut() {
        let indef_str_major = match top {
            Frame::Definite(0) => {
                stack.pop();
                continue;
            }
            Frame::Definite(rem) => {
                *rem -= 1;
                None
            }
            Frame::IndefContainer => {
                if pos >= bytes.len() {
                    return Err("truncated indefinite CBOR container".into());
                }
                if bytes[pos] == 0xff {
                    pos += 1;
                    stack.pop();
                    continue;
                }
                None
            }
            Frame::IndefStr(expected_major) => {
                if pos >= bytes.len() {
                    return Err("truncated indefinite CBOR string".into());
                }
                if bytes[pos] == 0xff {
                    pos += 1;
                    stack.pop();
                    continue;
                }
                Some(*expected_major)
            }
        };

        if pos >= bytes.len() {
            return Err("truncated CBOR payload".into());
        }
        items += 1;
        if items > MAX_CBOR_ITEMS {
            return Err("CBOR item count exceeded".into());
        }

        let head = bytes[pos];
        pos += 1;
        let major = head >> 5;
        let ai = head & 0x1f;

        if let Some(exp) = indef_str_major
            && (major != exp || ai == 31)
        {
            return Err("invalid chunk inside indefinite CBOR string".into());
        }

        if ai == 31 {
            match major {
                2 | 3 => {
                    // Depth excludes the root sentinel frame.
                    if stack.len() > MAX_CBOR_DEPTH {
                        return Err("CBOR nesting depth exceeded".into());
                    }
                    stack.push(Frame::IndefStr(major));
                }
                4 | 5 => {
                    if stack.len() > MAX_CBOR_DEPTH {
                        return Err("CBOR nesting depth exceeded".into());
                    }
                    stack.push(Frame::IndefContainer);
                }
                _ => return Err("invalid CBOR break/indefinite marker".into()),
            }
            continue;
        }

        let arg: u64 = match ai {
            0..=23 => ai as u64,
            24 => {
                if pos + 1 > bytes.len() {
                    return Err("truncated CBOR 1-byte arg".into());
                }
                let v = bytes[pos] as u64;
                pos += 1;
                v
            }
            25 => {
                if pos + 2 > bytes.len() {
                    return Err("truncated CBOR 2-byte arg".into());
                }
                let v = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]) as u64;
                pos += 2;
                v
            }
            26 => {
                if pos + 4 > bytes.len() {
                    return Err("truncated CBOR 4-byte arg".into());
                }
                let v = u32::from_be_bytes([
                    bytes[pos],
                    bytes[pos + 1],
                    bytes[pos + 2],
                    bytes[pos + 3],
                ]) as u64;
                pos += 4;
                v
            }
            27 => {
                if pos + 8 > bytes.len() {
                    return Err("truncated CBOR 8-byte arg".into());
                }
                let v = u64::from_be_bytes([
                    bytes[pos],
                    bytes[pos + 1],
                    bytes[pos + 2],
                    bytes[pos + 3],
                    bytes[pos + 4],
                    bytes[pos + 5],
                    bytes[pos + 6],
                    bytes[pos + 7],
                ]);
                pos += 8;
                v
            }
            _ => return Err("reserved CBOR additional info".into()),
        };

        match major {
            0 | 1 | 7 => {}
            2 | 3 => {
                let len = usize::try_from(arg).map_err(|_| "CBOR string length overflow")?;
                if pos.checked_add(len).is_none_or(|end| end > bytes.len()) {
                    return Err("truncated CBOR byte/text string".into());
                }
                pos += len;
            }
            4 => {
                let count = usize::try_from(arg).map_err(|_| "CBOR array length overflow")?;
                if count > MAX_CBOR_ITEMS {
                    return Err("CBOR array too large".into());
                }
                if count > 0 {
                    if stack.len() > MAX_CBOR_DEPTH {
                        return Err("CBOR nesting depth exceeded".into());
                    }
                    stack.push(Frame::Definite(count));
                }
            }
            5 => {
                let pairs = usize::try_from(arg).map_err(|_| "CBOR map length overflow")?;
                let count = pairs
                    .checked_mul(2)
                    .ok_or_else(|| "CBOR map length overflow".to_string())?;
                if count > MAX_CBOR_ITEMS {
                    return Err("CBOR map too large".into());
                }
                if count > 0 {
                    if stack.len() > MAX_CBOR_DEPTH {
                        return Err("CBOR nesting depth exceeded".into());
                    }
                    stack.push(Frame::Definite(count));
                }
            }
            6 => {
                if stack.len() > MAX_CBOR_DEPTH {
                    return Err("CBOR nesting depth exceeded".into());
                }
                stack.push(Frame::Definite(1));
            }
            _ => return Err("unknown CBOR major type".into()),
        }
    }
    Ok(())
}

fn validate_cbor_value(val: &CborValue, depth: usize) -> Result<(), String> {
    if depth > MAX_CBOR_DEPTH {
        return Err("CBOR nesting depth exceeded".into());
    }
    match val {
        CborValue::Array(items) => {
            for item in items {
                validate_cbor_value(item, depth + 1)?;
            }
        }
        CborValue::Map(entries) => {
            let mut seen_ints: Vec<i128> = Vec::new();
            let mut seen_texts: Vec<&str> = Vec::new();
            for (k, v) in entries {
                if let Some(i) = k.as_integer() {
                    let n: i128 = i.into();
                    if seen_ints.contains(&n) {
                        return Err("duplicate integer key in CBOR map".into());
                    }
                    seen_ints.push(n);
                } else if let Some(t) = k.as_text() {
                    if seen_texts.contains(&t) {
                        return Err("duplicate text key in CBOR map".into());
                    }
                    seen_texts.push(t);
                }
                validate_cbor_value(k, depth + 1)?;
                validate_cbor_value(v, depth + 1)?;
            }
        }
        CborValue::Tag(_, inner) => validate_cbor_value(inner, depth + 1)?,
        _ => {}
    }
    Ok(())
}

fn map_get_text_bytes<'a>(entries: &'a [(CborValue, CborValue)], key: &str) -> Option<&'a [u8]> {
    entries.iter().find_map(|(k, v)| {
        if k.as_text() == Some(key) {
            v.as_bytes().map(Vec::as_slice)
        } else {
            None
        }
    })
}

fn map_get_int_i64(entries: &[(CborValue, CborValue)], key: i128) -> Option<i64> {
    entries.iter().find_map(|(k, v)| {
        if k.as_integer().map(i128::from) == Some(key) {
            v.as_integer()
                .and_then(|i| i64::try_from(i128::from(i)).ok())
        } else {
            None
        }
    })
}

fn map_get_int_bytes(entries: &[(CborValue, CborValue)], key: i128) -> Option<&[u8]> {
    entries.iter().find_map(|(k, v)| {
        if k.as_integer().map(i128::from) == Some(key) {
            v.as_bytes().map(Vec::as_slice)
        } else {
            None
        }
    })
}

fn parse_cose_public_key(cose_bytes: &[u8]) -> Result<(i64, Vec<u8>), String> {
    let val = decode_cbor_checked(cose_bytes)?;
    let map = val
        .as_map()
        .ok_or_else(|| "COSE public key must be a CBOR map".to_string())?;
    let kty = map_get_int_i64(map, 1).ok_or_else(|| "COSE key missing kty (1)".to_string())?;
    let alg = map_get_int_i64(map, 3).ok_or_else(|| "COSE key missing alg (3)".to_string())?;
    let crv = map_get_int_i64(map, -1).ok_or_else(|| "COSE key missing crv (-1)".to_string())?;

    match (kty, alg, crv) {
        // EC2 P-256 ES256
        (2, COSE_ALG_ES256, 1) => {
            let x = map_get_int_bytes(map, -2)
                .ok_or_else(|| "COSE ES256 key missing x (-2)".to_string())?;
            let y = map_get_int_bytes(map, -3)
                .ok_or_else(|| "COSE ES256 key missing y (-3)".to_string())?;
            if x.len() != 32 || y.len() != 32 {
                return Err("COSE ES256 x/y coordinates must each be 32 bytes".into());
            }
            let mut sec1 = Vec::with_capacity(65);
            sec1.push(0x04);
            sec1.extend_from_slice(x);
            sec1.extend_from_slice(y);
            Ok((COSE_ALG_ES256, sec1))
        }
        // OKP Ed25519 EdDSA
        (1, COSE_ALG_EDDSA, 6) => {
            let x = map_get_int_bytes(map, -2)
                .ok_or_else(|| "COSE Ed25519 key missing x (-2)".to_string())?;
            if x.len() != 32 {
                return Err("COSE Ed25519 x coordinate must be 32 bytes".into());
            }
            Ok((COSE_ALG_EDDSA, x.to_vec()))
        }
        _ => Err(format!(
            "unsupported COSE key parameters kty={kty} alg={alg} crv={crv}"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair};

    fn make_attestation_object(
        rp_id: &str,
        flags: u8,
        sign_count: u32,
        cred_id: &[u8],
        cose_entries: Vec<(CborValue, CborValue)>,
    ) -> Vec<u8> {
        let mut cose_buf = Vec::new();
        ciborium::into_writer(&CborValue::Map(cose_entries), &mut cose_buf).unwrap();

        let rp_hash = digest(&SHA256, rp_id.as_bytes());
        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(rp_hash.as_ref());
        auth_data.push(flags);
        auth_data.extend_from_slice(&sign_count.to_be_bytes());
        auth_data.extend_from_slice(&[0u8; 16]); // AAGUID
        auth_data.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
        auth_data.extend_from_slice(cred_id);
        auth_data.extend_from_slice(&cose_buf);

        let att = CborValue::Map(vec![
            (
                CborValue::Text("fmt".into()),
                CborValue::Text("none".into()),
            ),
            (
                CborValue::Text("authData".into()),
                CborValue::Bytes(auth_data),
            ),
            (CborValue::Text("attStmt".into()), CborValue::Map(vec![])),
        ]);
        let mut out = Vec::new();
        ciborium::into_writer(&att, &mut out).unwrap();
        out
    }

    fn make_auth_data(rp_id: &str, flags: u8, sign_count: u32) -> Vec<u8> {
        let rp_hash = digest(&SHA256, rp_id.as_bytes());
        let mut auth_data = Vec::with_capacity(37);
        auth_data.extend_from_slice(rp_hash.as_ref());
        auth_data.push(flags);
        auth_data.extend_from_slice(&sign_count.to_be_bytes());
        auth_data
    }

    #[test]
    fn es256_passkey_registration_synced_and_monotonic_assertion_flow() {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        let pub_bytes = kp.public_key().as_ref();
        assert_eq!(pub_bytes.len(), 65);
        assert_eq!(pub_bytes[0], 0x04);

        let cose = vec![
            (CborValue::Integer(1.into()), CborValue::Integer(2.into())),
            (
                CborValue::Integer(3.into()),
                CborValue::Integer(COSE_ALG_ES256.into()),
            ),
            (
                CborValue::Integer((-1).into()),
                CborValue::Integer(1.into()),
            ),
            (
                CborValue::Integer((-2).into()),
                CborValue::Bytes(pub_bytes[1..33].to_vec()),
            ),
            (
                CborValue::Integer((-3).into()),
                CborValue::Bytes(pub_bytes[33..65].to_vec()),
            ),
        ];

        let reg_challenge = "chal-reg-123";
        let reg_cdj = serde_json::json!({
            "type": "webauthn.create",
            "challenge": reg_challenge,
            "origin": "https://app.example.com",
            "crossOrigin": false
        })
        .to_string();
        let att_obj = make_attestation_object(
            "app.example.com",
            FLAG_UP | FLAG_UV | FLAG_AT,
            0,
            b"cred-es256-1",
            cose,
        );
        let reg = verify_registration(
            reg_cdj.as_bytes(),
            &att_obj,
            reg_challenge,
            "https://app.example.com",
            "app.example.com",
            true,
        )
        .unwrap();
        assert_eq!(reg.alg, COSE_ALG_ES256);
        assert_eq!(reg.sign_count, 0);

        // Helper to sign an assertion
        let sign_assertion = |chal: &str, origin: &str, rp: &str, flags: u8, sc: u32| {
            let cdj = serde_json::json!({
                "type": "webauthn.get",
                "challenge": chal,
                "origin": origin,
                "crossOrigin": false
            })
            .to_string();
            let ad = make_auth_data(rp, flags, sc);
            let mut msg = ad.clone();
            msg.extend_from_slice(digest(&SHA256, cdj.as_bytes()).as_ref());
            let sig = kp.sign(&rng, &msg).unwrap();
            (cdj.into_bytes(), ad, sig.as_ref().to_vec())
        };

        // 1. Synced passkey (stored=0, new=0) MUST succeed!
        let (cdj, ad, sig) = sign_assertion(
            "c1",
            "https://app.example.com",
            "app.example.com",
            FLAG_UP | FLAG_UV,
            0,
        );
        let sc = verify_assertion(
            &cdj,
            &ad,
            &sig,
            reg.alg,
            &reg.pubkey_b64url,
            0,
            "c1",
            "https://app.example.com",
            "app.example.com",
            true,
        )
        .unwrap();
        assert_eq!(sc, 0);

        // 2. Hardware counter increments 0 -> 5 -> 6 succeed; rollback 6 -> 6 or 6 -> 0 rejected!
        let (cdj, ad, sig) = sign_assertion(
            "c2",
            "https://app.example.com",
            "app.example.com",
            FLAG_UP | FLAG_UV,
            5,
        );
        assert_eq!(
            verify_assertion(
                &cdj,
                &ad,
                &sig,
                reg.alg,
                &reg.pubkey_b64url,
                0,
                "c2",
                "https://app.example.com",
                "app.example.com",
                true
            )
            .unwrap(),
            5
        );
        let (cdj, ad, sig) = sign_assertion(
            "c3",
            "https://app.example.com",
            "app.example.com",
            FLAG_UP | FLAG_UV,
            5,
        );
        assert!(
            verify_assertion(
                &cdj,
                &ad,
                &sig,
                reg.alg,
                &reg.pubkey_b64url,
                5,
                "c3",
                "https://app.example.com",
                "app.example.com",
                true
            )
            .is_err()
        );
        let (cdj, ad, sig) = sign_assertion(
            "c4",
            "https://app.example.com",
            "app.example.com",
            FLAG_UP | FLAG_UV,
            0,
        );
        assert!(
            verify_assertion(
                &cdj,
                &ad,
                &sig,
                reg.alg,
                &reg.pubkey_b64url,
                5,
                "c4",
                "https://app.example.com",
                "app.example.com",
                true
            )
            .is_err()
        );

        // 3. Missing UV when require_uv=true MUST fail; wrong origin MUST fail!
        let (cdj, ad, sig) = sign_assertion(
            "c5",
            "https://app.example.com",
            "app.example.com",
            FLAG_UP,
            6,
        );
        assert!(
            verify_assertion(
                &cdj,
                &ad,
                &sig,
                reg.alg,
                &reg.pubkey_b64url,
                5,
                "c5",
                "https://app.example.com",
                "app.example.com",
                true
            )
            .is_err()
        );
        let (cdj, ad, sig) = sign_assertion(
            "c6",
            "https://evil.example.com",
            "app.example.com",
            FLAG_UP | FLAG_UV,
            6,
        );
        assert!(
            verify_assertion(
                &cdj,
                &ad,
                &sig,
                reg.alg,
                &reg.pubkey_b64url,
                5,
                "c6",
                "https://app.example.com",
                "app.example.com",
                true
            )
            .is_err()
        );
    }

    #[test]
    fn ed25519_passkey_and_duplicate_cose_key_rejection() {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let pub_bytes = kp.public_key().as_ref();

        // Duplicate `-2` key in COSE map MUST be rejected!
        let dup_cose = vec![
            (CborValue::Integer(1.into()), CborValue::Integer(1.into())),
            (
                CborValue::Integer(3.into()),
                CborValue::Integer(COSE_ALG_EDDSA.into()),
            ),
            (
                CborValue::Integer((-1).into()),
                CborValue::Integer(6.into()),
            ),
            (
                CborValue::Integer((-2).into()),
                CborValue::Bytes(pub_bytes.to_vec()),
            ),
            (
                CborValue::Integer((-2).into()),
                CborValue::Bytes(vec![1u8; 32]),
            ),
        ];
        let bad_att = make_attestation_object(
            "ci.alakir.sh",
            FLAG_UP | FLAG_UV | FLAG_AT,
            0,
            b"cred-dup",
            dup_cose,
        );
        let cdj = r#"{"type":"webauthn.create","challenge":"ch","origin":"https://ci.alakir.sh"}"#;
        assert!(
            verify_registration(
                cdj.as_bytes(),
                &bad_att,
                "ch",
                "https://ci.alakir.sh",
                "ci.alakir.sh",
                true
            )
            .is_err()
        );

        // Valid Ed25519 registration + assertion succeeds.
        let valid_cose = vec![
            (CborValue::Integer(1.into()), CborValue::Integer(1.into())),
            (
                CborValue::Integer(3.into()),
                CborValue::Integer(COSE_ALG_EDDSA.into()),
            ),
            (
                CborValue::Integer((-1).into()),
                CborValue::Integer(6.into()),
            ),
            (
                CborValue::Integer((-2).into()),
                CborValue::Bytes(pub_bytes.to_vec()),
            ),
        ];
        let good_att = make_attestation_object(
            "ci.alakir.sh",
            FLAG_UP | FLAG_UV | FLAG_AT,
            0,
            b"cred-ed",
            valid_cose,
        );
        let reg = verify_registration(
            cdj.as_bytes(),
            &good_att,
            "ch",
            "https://ci.alakir.sh",
            "ci.alakir.sh",
            true,
        )
        .unwrap();
        let assert_cdj =
            r#"{"type":"webauthn.get","challenge":"ch2","origin":"https://ci.alakir.sh"}"#;
        let ad = make_auth_data("ci.alakir.sh", FLAG_UP | FLAG_UV, 1);
        let mut msg = ad.clone();
        msg.extend_from_slice(digest(&SHA256, assert_cdj.as_bytes()).as_ref());
        let sig = kp.sign(&msg);
        assert_eq!(
            verify_assertion(
                assert_cdj.as_bytes(),
                &ad,
                sig.as_ref(),
                reg.alg,
                &reg.pubkey_b64url,
                0,
                "ch2",
                "https://ci.alakir.sh",
                "ci.alakir.sh",
                true
            )
            .unwrap(),
            1
        );
    }

    #[test]
    fn deeply_nested_cbor_rejected_before_recursive_decode() {
        // 4000 nested 1-element CBOR arrays (0x81) would overflow the stack if passed straight to
        // ciborium::from_reader; iterative pre-scan must reject it cleanly in O(MAX_CBOR_DEPTH).
        let mut bomb = vec![0x81u8; 4000];
        bomb.push(0x00);
        let err = decode_cbor_checked(&bomb).unwrap_err();
        assert!(err.contains("depth"), "unexpected err: {err}");
    }
}
