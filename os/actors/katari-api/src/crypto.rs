//! Pure-Rust, zero-dependency cryptography, HS256 JWT, RS256 JWS (RSA PKCS#1 v1.5 SHA-256),
//! Base64URL, UUID v4, and UTC date helpers for `katari-api` (`wasm32-unknown-unknown`, zero host imports).

use std::fmt::Write as _;

use crate::json::{JsonValue, parse_json, write_json_str};

pub const MAX_USER_ID_LEN: usize = 48;
pub const APPLE_ISSUER: &str = "https://appleid.apple.com";
pub const APPLE_AUDIENCE: &str = "com.katari.app";

/// FIPS 180-4 SHA-256 initial hash values.
const SHA256_H0: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// FIPS 180-4 SHA-256 round constants.
const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn sha256_compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
        w[i] = u32::from_be_bytes(*chunk);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let t1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut state = SHA256_H0;
    let (chunks, rem) = data.as_chunks::<64>();
    for block in chunks {
        sha256_compress(&mut state, block);
    }
    let mut tail = [0u8; 64];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;
    if rem.len() >= 56 {
        sha256_compress(&mut state, &tail);
        tail = [0u8; 64];
    }
    let bit_len = (data.len() as u64).wrapping_mul(8);
    tail[56..64].copy_from_slice(&bit_len.to_be_bytes());
    sha256_compress(&mut state, &tail);

    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let h = sha256(key);
        k_block[..32].copy_from_slice(&h);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut inner = Vec::with_capacity(64 + msg.len());
    for &b in &k_block {
        inner.push(b ^ 0x36);
    }
    inner.extend_from_slice(msg);
    let inner_hash = sha256(&inner);

    let mut outer = [0u8; 96];
    for i in 0..64 {
        outer[i] = k_block[i] ^ 0x5c;
    }
    outer[64..96].copy_from_slice(&inner_hash);
    sha256(&outer)
}

/// Constant-time equality over byte slices without early-return length shortcut.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let max_len = a.len().max(b.len());
    let mut diff = if a.len() == b.len() { 0u8 } else { 1u8 };
    for i in 0..max_len {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        diff |= core::hint::black_box(x ^ y);
    }
    core::hint::black_box(diff) == 0
}

const B64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub fn b64url_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let (chunks, rem) = input.as_chunks::<3>();
    for c in chunks {
        let n = ((c[0] as u32) << 16) | ((c[1] as u32) << 8) | (c[2] as u32);
        out.push(B64URL_ALPHABET[((n >> 18) & 0x3f) as usize] as char);
        out.push(B64URL_ALPHABET[((n >> 12) & 0x3f) as usize] as char);
        out.push(B64URL_ALPHABET[((n >> 6) & 0x3f) as usize] as char);
        out.push(B64URL_ALPHABET[(n & 0x3f) as usize] as char);
    }
    match rem {
        [a] => {
            let n = (*a as u32) << 16;
            out.push(B64URL_ALPHABET[((n >> 18) & 0x3f) as usize] as char);
            out.push(B64URL_ALPHABET[((n >> 12) & 0x3f) as usize] as char);
        }
        [a, b] => {
            let n = ((*a as u32) << 16) | ((*b as u32) << 8);
            out.push(B64URL_ALPHABET[((n >> 18) & 0x3f) as usize] as char);
            out.push(B64URL_ALPHABET[((n >> 12) & 0x3f) as usize] as char);
            out.push(B64URL_ALPHABET[((n >> 6) & 0x3f) as usize] as char);
        }
        _ => {}
    }
    out
}

fn b64url_val(b: u8) -> Option<u32> {
    match b {
        b'A'..=b'Z' => Some((b - b'A') as u32),
        b'a'..=b'z' => Some((b - b'a' + 26) as u32),
        b'0'..=b'9' => Some((b - b'0' + 52) as u32),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

pub fn b64url_decode(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    let (chunks, rem) = bytes.as_chunks::<4>();
    for c in chunks {
        let a = b64url_val(c[0])?;
        let b = b64url_val(c[1])?;
        let cc = b64url_val(c[2])?;
        let d = b64url_val(c[3])?;
        let n = (a << 18) | (b << 12) | (cc << 6) | d;
        out.push(((n >> 16) & 0xff) as u8);
        out.push(((n >> 8) & 0xff) as u8);
        out.push((n & 0xff) as u8);
    }
    match rem {
        [] => {}
        [c0, c1] => {
            let a = b64url_val(*c0)?;
            let b = b64url_val(*c1)?;
            if (b & 0x0f) != 0 {
                return None;
            }
            out.push((((a << 2) | (b >> 4)) & 0xff) as u8);
        }
        [c0, c1, c2] => {
            let a = b64url_val(*c0)?;
            let b = b64url_val(*c1)?;
            let cc = b64url_val(*c2)?;
            if (cc & 0x03) != 0 {
                return None;
            }
            out.push((((a << 2) | (b >> 4)) & 0xff) as u8);
            out.push(((((b & 0x0f) << 4) | (cc >> 2)) & 0xff) as u8);
        }
        _ => return None,
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// Minimal Pure-Rust BigUint + RSA PKCS#1 v1.5 SHA-256 (RS256) Verifier
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
struct BigUint {
    /// Little-endian base-2^32 limbs, no trailing zeros.
    /// Uses `u32` limbs so `u32 * u32 -> u64` compiles to a single native Wasm `i64.mul` (1 fuel)
    /// instead of a ~100-instruction software `u128` `__multi3` call on `wasm32`!
    limbs: Vec<u32>,
}

impl BigUint {
    fn from_be_bytes(bytes: &[u8]) -> Self {
        let first = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
        let trimmed = &bytes[first..];
        let mut limbs = Vec::with_capacity(trimmed.len().div_ceil(4));
        let mut i = trimmed.len();
        while i > 0 {
            let start = i.saturating_sub(4);
            let mut val = 0u32;
            for &b in &trimmed[start..i] {
                val = (val << 8) | (b as u32);
            }
            limbs.push(val);
            i = start;
        }
        let mut out = Self { limbs };
        out.trim();
        out
    }

    fn to_be_bytes_padded(&self, len: usize) -> Option<Vec<u8>> {
        let mut out = vec![0u8; len];
        let mut idx = len;
        for &limb in &self.limbs {
            for shift in [0, 8, 16, 24] {
                let b = ((limb >> shift) & 0xff) as u8;
                if idx == 0 {
                    if b != 0 {
                        return None;
                    }
                } else {
                    idx -= 1;
                    out[idx] = b;
                }
            }
        }
        Some(out)
    }

    fn trim(&mut self) {
        while self.limbs.last() == Some(&0) {
            self.limbs.pop();
        }
    }

    fn is_zero(&self) -> bool {
        self.limbs.is_empty()
    }

    fn bit_len(&self) -> usize {
        let Some(&top) = self.limbs.last() else {
            return 0;
        };
        (self.limbs.len() - 1) * 32 + (32 - top.leading_zeros() as usize)
    }

    fn get_bit(&self, bit: usize) -> bool {
        let limb = bit / 32;
        if limb >= self.limbs.len() {
            return false;
        }
        ((self.limbs[limb] >> (bit % 32)) & 1) != 0
    }

    fn cmp_mag(&self, other: &Self) -> core::cmp::Ordering {
        use core::cmp::Ordering;
        match self.limbs.len().cmp(&other.limbs.len()) {
            Ordering::Equal => {
                for i in (0..self.limbs.len()).rev() {
                    match self.limbs[i].cmp(&other.limbs[i]) {
                        Ordering::Equal => {}
                        ord => return ord,
                    }
                }
                Ordering::Equal
            }
            ord => ord,
        }
    }

    /// Compute `-m0^-1 mod 2^32` for odd `m0` via 5 Newton-Raphson iterations.
    fn mont_inv32(m0: u32) -> u32 {
        let mut inv = 1u32;
        for _ in 0..5 {
            inv = inv.wrapping_mul(2u32.wrapping_sub(m0.wrapping_mul(inv)));
        }
        inv.wrapping_neg()
    }

    /// CIOS Montgomery multiplication (`u32` limbs with native Wasm `i64.mul`, bounds-check-free
    /// inner loops via exact `..k` slices): computes `a * b * R^-1 mod n` where `R = 2^(32*k)`.
    fn mont_mul(a: &[u32], b: &[u32], n: &[u32], n0_inv: u32, t: &mut [u32], out: &mut [u32]) {
        let k = n.len();
        let a_k = &a[..k];
        let b_k = &b[..k];
        let n_k = &n[..k];
        let t_k2 = &mut t[..k + 2];
        t_k2.fill(0);
        for &ai_u32 in a_k {
            let ai = ai_u32 as u64;
            let mut carry = 0u64;
            for (tj, &bj_u32) in t_k2[..k].iter_mut().zip(b_k.iter()) {
                let sum = (*tj as u64) + ai * (bj_u32 as u64) + carry;
                *tj = sum as u32;
                carry = sum >> 32;
            }
            let sum = (t_k2[k] as u64) + carry;
            t_k2[k] = sum as u32;
            t_k2[k + 1] = (sum >> 32) as u32;

            let m = t_k2[0].wrapping_mul(n0_inv) as u64;
            let mut carry2 = ((t_k2[0] as u64) + m * (n_k[0] as u64)) >> 32;
            for (prev, &nj_u32) in n_k[1..].iter().enumerate() {
                let sum2 = (t_k2[prev + 1] as u64) + m * (nj_u32 as u64) + carry2;
                t_k2[prev] = sum2 as u32;
                carry2 = sum2 >> 32;
            }
            let sum2 = (t_k2[k] as u64) + carry2;
            t_k2[k - 1] = sum2 as u32;
            t_k2[k] = ((t_k2[k + 1] as u64) + (sum2 >> 32)) as u32;
            t_k2[k + 1] = 0;
        }
        let ge = t_k2[k] != 0 || {
            let mut cmp = true;
            for (&tv, &nv) in t_k2[..k].iter().rev().zip(n_k.iter().rev()) {
                if tv != nv {
                    cmp = tv > nv;
                    break;
                }
            }
            cmp
        };
        if ge {
            let mut borrow = 0u64;
            for ((dst, &tv_u32), &nv_u32) in out[..k]
                .iter_mut()
                .zip(t_k2[..k].iter())
                .zip(n_k.iter())
            {
                let tv = tv_u32 as u64;
                let nv = (nv_u32 as u64) + borrow;
                if tv >= nv {
                    *dst = (tv - nv) as u32;
                    borrow = 0;
                } else {
                    *dst = ((1u64 << 32) + tv - nv) as u32;
                    borrow = 1;
                }
            }
        } else {
            out[..k].copy_from_slice(&t_k2[..k]);
        }
    }

    fn dbl_mod(v: &mut [u32], n: &[u32]) {
        let k = n.len();
        let v_k = &mut v[..k];
        let n_k = &n[..k];
        let mut carry = 0u32;
        for l in v_k.iter_mut() {
            let nc = *l >> 31;
            *l = (*l << 1) | carry;
            carry = nc;
        }
        let ge = carry != 0 || {
            let mut cmp = true;
            for (&tv, &nv) in v_k.iter().rev().zip(n_k.iter().rev()) {
                if tv != nv {
                    cmp = tv > nv;
                    break;
                }
            }
            cmp
        };
        if ge {
            let mut borrow = 0u64;
            for (tv_ref, &nv_u32) in v_k.iter_mut().zip(n_k.iter()) {
                let tv = *tv_ref as u64;
                let nv = (nv_u32 as u64) + borrow;
                if tv >= nv {
                    *tv_ref = (tv - nv) as u32;
                    borrow = 0;
                } else {
                    *tv_ref = ((1u64 << 32) + tv - nv) as u32;
                    borrow = 1;
                }
            }
        }
    }

    /// Compute `self^exp mod modulus` using 32-bit native-`i64.mul` Montgomery multiplication
    /// and 5-squaring `R^2 mod n` (fits comfortably inside `worker.api`'s 4M Pulley64 fuel cap).
    fn modpow_odd(&self, exp: &Self, modulus: &Self) -> Self {
        let k = modulus.limbs.len();
        if k == 0 || (modulus.limbs[0] & 1) == 0 {
            return Self { limbs: Vec::new() };
        }
        let n = &modulus.limbs;
        let n0_inv = Self::mont_inv32(n[0]);
        let mut scratch = vec![0u32; k + 2];
        let mut tmp = vec![0u32; k];

        // Compute `r_mod_n = R mod n` (`<= 32` doublings from `2^(bl - 1)`), then `r_2p64 = 2^64 * R mod n`
        // (only 64 cheap doublings!), then raise `2^64` to `k / 2` in Montgomery form (only 5 squarings
        // for 2048-bit RSA where `k = 64`, saving 7 full Montgomery multiplications!).
        let bl = modulus.bit_len();
        let init_bit = bl - 1;
        let mut r_mod_n = vec![0u32; k];
        r_mod_n[init_bit / 32] = 1u32 << (init_bit % 32);
        for _ in 0..(32 * k - init_bit) {
            Self::dbl_mod(&mut r_mod_n, n);
        }
        let mut r2 = r_mod_n.clone();
        if k.is_multiple_of(2) {
            let mut sq = r_mod_n.clone();
            for _ in 0..64 {
                Self::dbl_mod(&mut sq, n);
            }
            let mut pow_steps = k / 2;
            while pow_steps > 0 {
                if (pow_steps & 1) != 0 {
                    Self::mont_mul(&r2, &sq, n, n0_inv, &mut scratch, &mut tmp);
                    core::mem::swap(&mut r2, &mut tmp);
                }
                pow_steps >>= 1;
                if pow_steps > 0 {
                    Self::mont_mul(&sq, &sq, n, n0_inv, &mut scratch, &mut tmp);
                    core::mem::swap(&mut sq, &mut tmp);
                }
            }
        } else {
            let mut sq = r_mod_n.clone();
            for _ in 0..32 {
                Self::dbl_mod(&mut sq, n);
            }
            let mut pow_steps = k;
            while pow_steps > 0 {
                if (pow_steps & 1) != 0 {
                    Self::mont_mul(&r2, &sq, n, n0_inv, &mut scratch, &mut tmp);
                    core::mem::swap(&mut r2, &mut tmp);
                }
                pow_steps >>= 1;
                if pow_steps > 0 {
                    Self::mont_mul(&sq, &sq, n, n0_inv, &mut scratch, &mut tmp);
                    core::mem::swap(&mut sq, &mut tmp);
                }
            }
        }

        let mut base_pad = vec![0u32; k];
        for (dst, &src) in base_pad.iter_mut().zip(self.limbs.iter()).take(k) {
            *dst = src;
        }
        let mut one_pad = vec![0u32; k];
        one_pad[0] = 1;

        let mut base_m = vec![0u32; k];
        Self::mont_mul(&base_pad, &r2, n, n0_inv, &mut scratch, &mut base_m);
        let mut acc_m = r_mod_n; // `1 * R mod n`!
        for bit in 0..exp.bit_len() {
            if exp.get_bit(bit) {
                Self::mont_mul(&acc_m, &base_m, n, n0_inv, &mut scratch, &mut tmp);
                core::mem::swap(&mut acc_m, &mut tmp);
            }
            if bit + 1 < exp.bit_len() {
                Self::mont_mul(&base_m, &base_m, n, n0_inv, &mut scratch, &mut tmp);
                core::mem::swap(&mut base_m, &mut tmp);
            }
        }
        Self::mont_mul(&acc_m, &one_pad, n, n0_inv, &mut scratch, &mut tmp);
        while tmp.last() == Some(&0) {
            tmp.pop();
        }
        Self { limbs: tmp }
    }
}

/// DER DigestInfo prefix for SHA-256 (RFC 8017 §9.2).
const SHA256_DIGEST_INFO: &[u8; 19] = &[
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];

/// Verify an RS256 (RSA PKCS#1 v1.5 + SHA-256) signature against RSA public key `(n_bytes, e_bytes)`.
pub fn verify_rsa_pkcs1v15_sha256(
    n_bytes: &[u8],
    e_bytes: &[u8],
    msg: &[u8],
    sig_bytes: &[u8],
) -> bool {
    // Strip optional leading zero byte from big-endian JWK modulus.
    let n_trim = match n_bytes.iter().position(|&b| b != 0) {
        Some(pos) => &n_bytes[pos..],
        None => return false,
    };
    let k = n_trim.len();
    // Require 1024..=4096-bit RSA key (`k >= 128 && k <= 512`).
    if !(128..=512).contains(&k) || sig_bytes.len() != k {
        return false;
    }
    let n = BigUint::from_be_bytes(n_trim);
    let e = BigUint::from_be_bytes(e_bytes);
    // Reject trivial exponents (`e < 3` or even) and oversized exponents (`> 32` bits, DoS guard).
    if e.is_zero() || !e.get_bit(0) || e.bit_len() < 2 || e.bit_len() > 32 {
        return false;
    }
    let s = BigUint::from_be_bytes(sig_bytes);
    if s.cmp_mag(&n) != core::cmp::Ordering::Less {
        return false;
    }
    if n.is_zero() || !n.get_bit(0) {
        return false;
    }
    let m = s.modpow_odd(&e, &n);
    let Some(em) = m.to_be_bytes_padded(k) else {
        return false;
    };

    // Build exact expected PKCS#1 v1.5 block: `0x00 || 0x01 || 0xff..0xff || 0x00 || DigestInfo || SHA256(msg)`
    let t_len = SHA256_DIGEST_INFO.len() + 32;
    if k < t_len + 11 {
        return false;
    }
    let digest = sha256(msg);
    let mut expected = vec![0xffu8; k];
    expected[0] = 0x00;
    expected[1] = 0x01;
    let ps_end = k - t_len - 1;
    expected[ps_end] = 0x00;
    expected[ps_end + 1..ps_end + 1 + SHA256_DIGEST_INFO.len()]
        .copy_from_slice(SHA256_DIGEST_INFO);
    expected[k - 32..k].copy_from_slice(&digest);
    ct_eq(&em, &expected)
}

/// Cryptographically verify an RS256 JWS against a JWKS JSON document (`{"keys":[...]}`),
/// enforcing `alg == "RS256"`, matching `kid`, `iss`, `aud`, and `exp > now_sec`.
pub fn verify_rs256_jws(
    token: &str,
    jwks: &JsonValue,
    expected_iss: &str,
    expected_aud: &str,
    now_unix_ms: u64,
) -> Option<JsonValue> {
    if now_unix_ms == 0 || token.len() > 4096 {
        return None;
    }
    let mut parts = token.split('.');
    let h_b64 = parts.next()?;
    let p_b64 = parts.next()?;
    let s_b64 = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let hdr_bytes = b64url_decode(h_b64)?;
    let hdr = parse_json(core::str::from_utf8(&hdr_bytes).ok()?)?;
    if hdr.get_str("alg")? != "RS256" {
        return None;
    }
    let kid = hdr.get_str("kid")?;
    let keys = jwks.get_array("keys")?;
    let jwk = keys
        .iter()
        .find(|k| k.get_str("kid") == Some(kid) && k.get_str("kty") == Some("RSA"))?;
    let n_bytes = b64url_decode(jwk.get_str("n")?)?;
    let e_bytes = b64url_decode(jwk.get_str("e")?)?;
    let sig_bytes = b64url_decode(s_b64)?;

    let mut signing_input = String::with_capacity(h_b64.len() + 1 + p_b64.len());
    signing_input.push_str(h_b64);
    signing_input.push('.');
    signing_input.push_str(p_b64);

    if !verify_rsa_pkcs1v15_sha256(&n_bytes, &e_bytes, signing_input.as_bytes(), &sig_bytes) {
        return None;
    }

    let pay_bytes = b64url_decode(p_b64)?;
    let claims = parse_json(core::str::from_utf8(&pay_bytes).ok()?)?;
    if claims.get_str("iss")? != expected_iss || claims.get_str("aud")? != expected_aud {
        return None;
    }
    let exp = claims.get_i64("exp")?;
    let now_sec = (now_unix_ms / 1000) as i64;
    if exp <= now_sec {
        return None;
    }
    Some(claims)
}

/// Verify an HS256-signed JWS payload against `secret` (fail closed if `secret` is empty).
pub fn verify_hs256_jws(jws: &str, secret: &[u8]) -> Option<JsonValue> {
    if secret.is_empty() || jws.len() > 4096 {
        return None;
    }
    let mut parts = jws.split('.');
    let h_b64 = parts.next()?;
    let p_b64 = parts.next()?;
    let s_b64 = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let sig = b64url_decode(s_b64)?;
    if sig.len() != 32 {
        return None;
    }
    let mut signing_input = String::with_capacity(h_b64.len() + 1 + p_b64.len());
    signing_input.push_str(h_b64);
    signing_input.push('.');
    signing_input.push_str(p_b64);
    let expected = hmac_sha256(secret, signing_input.as_bytes());
    if !ct_eq(&sig, &expected) {
        return None;
    }
    let hdr_bytes = b64url_decode(h_b64)?;
    let hdr = parse_json(core::str::from_utf8(&hdr_bytes).ok()?)?;
    if hdr.get_str("alg")? != "HS256" {
        return None;
    }
    let pay_bytes = b64url_decode(p_b64)?;
    parse_json(core::str::from_utf8(&pay_bytes).ok()?)
}

pub const JWT_ISSUER: &str = "katari-api";
pub const JWT_AUDIENCE: &str = "katari-app";
pub const SESSION_TTL_SECS: i64 = 60 * 60 * 24 * 30;

/// Sign a standard HS256 JWT (`{"alg":"HS256","typ":"JWT"}`).
pub fn sign_session_jwt(user_id: &str, secret: &[u8], now_unix_ms: u64) -> (String, i64) {
    let iat = (now_unix_ms / 1000) as i64;
    let exp = iat.saturating_add(SESSION_TTL_SECS);
    // Base64URL(`{"alg":"HS256","typ":"JWT"}`)
    const HDR_B64: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9";
    let mut payload = String::with_capacity(128);
    payload.push_str("{\"iss\":\"katari-api\",\"aud\":\"katari-app\",\"sub\":");
    write_json_str(&mut payload, user_id);
    let _ = write!(payload, ",\"iat\":{iat},\"exp\":{exp}}}");
    let pay_b64 = b64url_encode(payload.as_bytes());
    let mut signing_input = String::with_capacity(HDR_B64.len() + 1 + pay_b64.len());
    signing_input.push_str(HDR_B64);
    signing_input.push('.');
    signing_input.push_str(&pay_b64);
    let mac = hmac_sha256(secret, signing_input.as_bytes());
    let sig_b64 = b64url_encode(&mac);
    signing_input.push('.');
    signing_input.push_str(&sig_b64);
    (signing_input, exp.saturating_mul(1000))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionClaims {
    pub user_id: String,
    pub iat: i64,
    pub exp: i64,
}

/// Verify an HS256 session JWT: non-empty secret, non-zero clock, exact alg check,
/// constant-time HMAC-SHA256, `iss`/`aud`/`sub`/`exp`.
pub fn verify_session_jwt(token: &str, secret: &[u8], now_unix_ms: u64) -> Option<SessionClaims> {
    if secret.is_empty() || now_unix_ms == 0 || token.len() > 2048 {
        return None;
    }
    let pay = verify_hs256_jws(token, secret)?;
    if pay.get_str("iss")? != JWT_ISSUER || pay.get_str("aud")? != JWT_AUDIENCE {
        return None;
    }
    let sub = pay.get_str("sub")?;
    if !is_safe_id(sub) {
        return None;
    }
    let exp = pay.get_i64("exp")?;
    let iat = pay.get_i64("iat").unwrap_or(0);
    let now_sec = (now_unix_ms / 1000) as i64;
    if exp <= now_sec {
        return None;
    }
    Some(SessionClaims {
        user_id: sub.to_string(),
        iat,
        exp,
    })
}

/// Strict allowlist for IDs embedded into DO keys / SQL values / JWT `sub` (`1..=48`, `[A-Za-z0-9_-]`).
pub fn is_safe_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_USER_ID_LEN
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Allowlist for Apple `sub` identifiers (`001234.<hex>.1234`, permits `.`).
pub fn is_safe_apple_sub(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
}

/// Derive a deterministic-per-request RFC 4122 UUID v4 from hardware VirtIO-RNG `rand_seed` + domain salt.
pub fn uuid_v4_from_seed(rand_seed: &[u8; 32], salt: u8) -> String {
    let mut buf = [0u8; 33];
    buf[..32].copy_from_slice(rand_seed);
    buf[32] = salt;
    let h = sha256(&buf);
    let mut b = [0u8; 16];
    b.copy_from_slice(&h[..16]);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let mut out = String::with_capacity(36);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for (i, &byte) in b.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Convert Unix epoch milliseconds to UTC `YYYY-MM-DD` (Howard Hinnant's civil-from-days algorithm).
pub fn utc_day_from_ms(now_unix_ms: u64) -> String {
    let days = (now_unix_ms / 86_400_000) as i64;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    let mut out = String::with_capacity(10);
    let _ = write!(out, "{year:04}-{m:02}-{d:02}");
    out
}
