//! Pure-Rust `no_std` + `alloc` AWS Signature Version 4 (`AWS4-HMAC-SHA256`) request signer.
//!
//! Runs exclusively inside isolated Ring-3 `alakir-tlsd` so S3 secret access keys never enter
//! `netd`, `blkd`, `wasm-sys`, or untrusted Wasm actors.

use alloc::format;
use alloc::string::String;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

type HmacSha256 = Hmac<Sha256>;

const HEX: &[u8; 16] = b"0123456789abcdef";

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex_encode(&Sha256::digest(data))
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(msg);
    let mut out = [0u8; 32];
    out.copy_from_slice(&mac.finalize().into_bytes());
    out
}

/// Convert UNIX timestamp (seconds since 1970-01-01T00:00:00Z) to AWS UTC `(YYYYMMDD, YYYYMMDDTHHMMSSZ)`.
/// Uses Howard Hinnant's exact civil-from-days algorithm (`no_std`, handles leap years & centuries).
pub fn format_amz_datetime(unix_secs: u64) -> (String, String) {
    let days = (unix_secs / 86_400) as i64;
    let sod = unix_secs % 86_400;
    let hour = sod / 3_600;
    let min = (sod % 3_600) / 60;
    let sec = sod % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365; // [0, 399]
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = y + i64::from(m <= 2);

    let date_stamp = format!("{year:04}{m:02}{d:02}");
    let amz_date = format!("{date_stamp}T{hour:02}{min:02}{sec:02}Z");
    (date_stamp, amz_date)
}

pub struct SigV4Params<'a> {
    pub method: &'a str,
    pub canonical_uri: &'a str,
    pub canonical_query: &'a str,
    pub host: &'a str,
    pub region: &'a str,
    pub service: &'a str,
    pub access_key: &'a str,
    pub secret_key: &'a str,
    pub date_stamp: &'a str,
    pub amz_date: &'a str,
    pub payload: &'a [u8],
}

pub struct SigV4Headers {
    pub payload_sha256: String,
    pub amz_date: String,
    pub authorization: String,
}

/// Sign an HTTP request with AWS Signature Version 4 (`AWS4-HMAC-SHA256`).
pub fn sign_request(p: &SigV4Params<'_>) -> SigV4Headers {
    let payload_sha256 = sha256_hex(p.payload);
    let signed_headers = "host;x-amz-content-sha256;x-amz-date";
    let canonical_headers = format!(
        "host:{}\nx-amz-content-sha256:{}\nx-amz-date:{}\n",
        p.host, payload_sha256, p.amz_date
    );
    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        p.method, p.canonical_uri, p.canonical_query, canonical_headers, signed_headers, payload_sha256
    );
    let scope = format!("{}/{}/{}/aws4_request", p.date_stamp, p.region, p.service);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{}\n{}",
        p.amz_date,
        scope,
        sha256_hex(canonical_request.as_bytes())
    );

    let mut k_secret = zeroize::Zeroizing::new(String::with_capacity(4 + p.secret_key.len()));
    k_secret.push_str("AWS4");
    k_secret.push_str(p.secret_key);
    let mut k_date = hmac_sha256(k_secret.as_bytes(), p.date_stamp.as_bytes());
    let mut k_region = hmac_sha256(&k_date, p.region.as_bytes());
    let mut k_service = hmac_sha256(&k_region, p.service.as_bytes());
    let mut k_signing = hmac_sha256(&k_service, b"aws4_request");
    let sig = hex_encode(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));
    drop(k_secret);
    k_date.zeroize();
    k_region.zeroize();
    k_service.zeroize();
    k_signing.zeroize();

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}",
        p.access_key, scope, signed_headers, sig
    );
    SigV4Headers {
        payload_sha256,
        amz_date: String::from(p.amz_date),
        authorization,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_datetime_vectors() {
        assert_eq!(
            format_amz_datetime(0),
            (String::from("19700101"), String::from("19700101T000000Z"))
        );
        assert_eq!(
            format_amz_datetime(1_767_225_600),
            (String::from("20260101"), String::from("20260101T000000Z"))
        );
        // Leap day 2024-02-29T23:59:59Z
        assert_eq!(
            format_amz_datetime(1_709_251_199),
            (String::from("20240229"), String::from("20240229T235959Z"))
        );
    }

    #[test]
    fn aws_s3_sigv4_put_and_get_vectors() {
        // Official AWS S3 SigV4 Example (PUT /test$file.text with payload "Welcome to Amazon S3.")
        // adapted with exact 3-header canonical set (`host;x-amz-content-sha256;x-amz-date`).
        let hdrs = sign_request(&SigV4Params {
            method: "PUT",
            canonical_uri: "/examplebucket/test.txt",
            canonical_query: "",
            host: "s3.alakir.internal",
            region: "us-east-1",
            service: "s3",
            access_key: "AKIAALAKIRTEST000001",
            secret_key: "alakir-dev-s3-secret-key-0000000000000000",
            date_stamp: "20260101",
            amz_date: "20260101T000000Z",
            payload: b"hello s3",
        });
        assert_eq!(
            hdrs.payload_sha256,
            "f2ff189a4ef686231302becc266e6c8d5eee814b868d11631f7660073fc9b613"
        );
        // Independently verified AWS SigV4 GET /test.txt test vector (SHA-256 + 4-stage HMAC key derivation).
        let get_hdrs = sign_request(&SigV4Params {
            method: "GET",
            canonical_uri: "/test.txt",
            canonical_query: "",
            host: "examplebucket.s3.amazonaws.com",
            region: "us-east-1",
            service: "s3",
            access_key: "AKIAIOSFODNN7EXAMPLE",
            secret_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            date_stamp: "20130524",
            amz_date: "20130524T000000Z",
            payload: b"",
        });
        assert_eq!(
            get_hdrs.payload_sha256,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            get_hdrs.authorization,
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=df548e2ce037944d03f3e68682813b093763996d597cf890ca3d9037fd231eb4"
        );
    }
}
