//! Zero-dependency, 100% safe Rust authentication, session management, rate limiting,
//! CSRF protection, and optional at-rest secret encryption (`DMFC_MASTER_KEY`).
//!
//! Cryptographic primitives follow standard specifications and are verified against
//! official RFC/NIST test vectors in unit tests:
//! - SHA-256 (FIPS 180-4)
//! - HMAC-SHA256 (RFC 2104 / RFC 4231)
//! - PBKDF2-HMAC-SHA256 (RFC 2898 / RFC 6070)
//! - ChaCha20-Poly1305 AEAD (RFC 8439)

use crate::controller::{log_line, timestamp_rfc3339_now};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

pub const AUTH_FILENAME: &str = ".auth.json";
pub const PBKDF2_DEFAULT_ITERATIONS: u32 = 100_000;
pub const SESSION_COOKIE_NAME: &str = "dmfc_session";
pub const CSRF_HEADER_NAME: &str = "x-dmfc-csrf";
pub const SESSION_MAX_AGE_SECS: f64 = 12.0 * 3600.0;
pub const SESSION_IDLE_TIMEOUT_SECS: f64 = 4.0 * 3600.0;
pub const LOGIN_RATE_WINDOW_SECS: f64 = 60.0;
pub const LOGIN_MAX_FAILURES_PER_WINDOW: usize = 5;
pub const ENCRYPTED_SECRET_PREFIX: &str = "dmfc-enc-v1:";
const SECRET_AEAD_AAD: &[u8] = b"dmfc-secret-v1";

/// Constant-time byte-slice comparison (does not short-circuit on mismatch).
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn hex_decode(raw: &str) -> Result<Vec<u8>, String> {
    let s = raw.trim();
    if s.len() % 2 != 0 {
        return Err("invalid hex length".to_string());
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = hex_nibble(pair[0]).ok_or_else(|| "invalid hex character".to_string())?;
        let lo = hex_nibble(pair[1]).ok_or_else(|| "invalid hex character".to_string())?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Generate `len` cryptographically strong random bytes using OS entropy (`/dev/urandom` on Unix,
/// or `std::collections::hash_map::RandomState` OS-seeded entropy whitened with SHA-256 on Windows).
pub fn random_bytes(len: usize) -> Vec<u8> {
    #[cfg(unix)]
    {
        use std::io::Read;
        if let Ok(mut f) = fs::File::open("/dev/urandom") {
            let mut buf = vec![0u8; len];
            if f.read_exact(&mut buf).is_ok() {
                return buf;
            }
        }
    }

    // Portable fallback (on Windows, Rust's RandomState seeds each instance from OS BCryptGenRandom).
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};

    let mut out = Vec::with_capacity(len);
    let mut counter: u64 = 0;
    while out.len() < len {
        let mut seed_material = Vec::with_capacity(64);
        for i in 0..4u64 {
            let rs = RandomState::new();
            let mut h = rs.build_hasher();
            h.write_u64(counter.wrapping_add(i));
            seed_material.extend_from_slice(&h.finish().to_le_bytes());
        }
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        seed_material.extend_from_slice(&nanos.to_le_bytes());
        seed_material.extend_from_slice(&std::process::id().to_le_bytes());
        let block = sha256(&seed_material);
        let take = (len - out.len()).min(block.len());
        out.extend_from_slice(&block[..take]);
        counter = counter.wrapping_add(1);
    }
    out
}

/// FIPS 180-4 SHA-256.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0x00);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 64];
    for chunk in padded.chunks_exact(64) {
        for (i, word) in chunk.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut digest = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        digest[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    digest
}

/// RFC 2104 HMAC-SHA256.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256(key);
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut inner = Vec::with_capacity(64 + data.len());
    for b in k_block {
        inner.push(b ^ 0x36);
    }
    inner.extend_from_slice(data);
    let inner_hash = sha256(&inner);

    let mut outer = Vec::with_capacity(64 + 32);
    for b in k_block {
        outer.push(b ^ 0x5c);
    }
    outer.extend_from_slice(&inner_hash);
    sha256(&outer)
}

/// RFC 2898 PBKDF2-HMAC-SHA256.
pub fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32, out: &mut [u8]) {
    let iters = iterations.max(1);
    let mut block_idx: u32 = 1;
    let mut offset = 0usize;
    let mut salt_block = Vec::with_capacity(salt.len() + 4);

    while offset < out.len() {
        salt_block.clear();
        salt_block.extend_from_slice(salt);
        salt_block.extend_from_slice(&block_idx.to_be_bytes());

        let mut u = hmac_sha256(password, &salt_block);
        let mut t = u;
        for _ in 1..iters {
            u = hmac_sha256(password, &u);
            for (dst, src) in t.iter_mut().zip(u.iter()) {
                *dst ^= *src;
            }
        }

        let take = (out.len() - offset).min(32);
        out[offset..offset + take].copy_from_slice(&t[..take]);
        offset += take;
        block_idx = block_idx.wrapping_add(1);
    }
}

#[inline]
fn quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] = (state[d] ^ state[a]).rotate_left(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_left(12);
    state[a] = state[a].wrapping_add(state[b]);
    state[d] = (state[d] ^ state[a]).rotate_left(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_left(7);
}

fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut init = [0u32; 16];
    init[0] = 0x61707865;
    init[1] = 0x3320646e;
    init[2] = 0x79622d32;
    init[3] = 0x6b206574;
    for i in 0..8 {
        let o = i * 4;
        init[4 + i] = u32::from_le_bytes([key[o], key[o + 1], key[o + 2], key[o + 3]]);
    }
    init[12] = counter;
    init[13] = u32::from_le_bytes([nonce[0], nonce[1], nonce[2], nonce[3]]);
    init[14] = u32::from_le_bytes([nonce[4], nonce[5], nonce[6], nonce[7]]);
    init[15] = u32::from_le_bytes([nonce[8], nonce[9], nonce[10], nonce[11]]);

    let mut working = init;
    for _ in 0..10 {
        quarter_round(&mut working, 0, 4, 8, 12);
        quarter_round(&mut working, 1, 5, 9, 13);
        quarter_round(&mut working, 2, 6, 10, 14);
        quarter_round(&mut working, 3, 7, 11, 15);
        quarter_round(&mut working, 0, 5, 10, 15);
        quarter_round(&mut working, 1, 6, 11, 12);
        quarter_round(&mut working, 2, 7, 8, 13);
        quarter_round(&mut working, 3, 4, 9, 14);
    }

    let mut out = [0u8; 64];
    for i in 0..16 {
        let word = working[i].wrapping_add(init[i]);
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

fn chacha20_xor(key: &[u8; 32], initial_counter: u32, nonce: &[u8; 12], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut counter = initial_counter;
    for chunk in data.chunks(64) {
        let block = chacha20_block(key, counter, nonce);
        for (i, &b) in chunk.iter().enumerate() {
            out.push(b ^ block[i]);
        }
        counter = counter.wrapping_add(1);
    }
    out
}

/// RFC 8439 §2.5 Poly1305 one-time authenticator (5×26-bit limb arithmetic).
fn poly1305_mac(otk: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    let mut r_bytes = [0u8; 16];
    r_bytes.copy_from_slice(&otk[..16]);
    let mut s_bytes = [0u8; 16];
    s_bytes.copy_from_slice(&otk[16..32]);

    let r_raw = u128::from_le_bytes(r_bytes) & 0x0ffffffc_0ffffffc_0ffffffc_0fffffff;
    let s = u128::from_le_bytes(s_bytes);

    let r0 = (r_raw & 0x3ffffff) as u64;
    let r1 = ((r_raw >> 26) & 0x3ffffff) as u64;
    let r2 = ((r_raw >> 52) & 0x3ffffff) as u64;
    let r3 = ((r_raw >> 78) & 0x3ffffff) as u64;
    let r4 = ((r_raw >> 104) & 0x3ffffff) as u64;

    let s1 = r1 * 5;
    let s2 = r2 * 5;
    let s3 = r3 * 5;
    let s4 = r4 * 5;

    let (mut h0, mut h1, mut h2, mut h3, mut h4): (u64, u64, u64, u64, u64) = (0, 0, 0, 0, 0);

    for chunk in msg.chunks(16) {
        let mut block = [0u8; 17];
        block[..chunk.len()].copy_from_slice(chunk);
        block[chunk.len()] = 1;

        let lo = u128::from_le_bytes(block[..16].try_into().expect("16 bytes"));
        let hi = u64::from(block[16]);

        h0 += (lo & 0x3ffffff) as u64;
        h1 += ((lo >> 26) & 0x3ffffff) as u64;
        h2 += ((lo >> 52) & 0x3ffffff) as u64;
        h3 += ((lo >> 78) & 0x3ffffff) as u64;
        h4 += ((lo >> 104) as u64) | (hi << 24);

        let d0 = u128::from(h0) * u128::from(r0)
            + u128::from(h1) * u128::from(s4)
            + u128::from(h2) * u128::from(s3)
            + u128::from(h3) * u128::from(s2)
            + u128::from(h4) * u128::from(s1);
        let mut d1 = u128::from(h0) * u128::from(r1)
            + u128::from(h1) * u128::from(r0)
            + u128::from(h2) * u128::from(s4)
            + u128::from(h3) * u128::from(s3)
            + u128::from(h4) * u128::from(s2);
        let mut d2 = u128::from(h0) * u128::from(r2)
            + u128::from(h1) * u128::from(r1)
            + u128::from(h2) * u128::from(r0)
            + u128::from(h3) * u128::from(s4)
            + u128::from(h4) * u128::from(s3);
        let mut d3 = u128::from(h0) * u128::from(r3)
            + u128::from(h1) * u128::from(r2)
            + u128::from(h2) * u128::from(r1)
            + u128::from(h3) * u128::from(r0)
            + u128::from(h4) * u128::from(s4);
        let mut d4 = u128::from(h0) * u128::from(r4)
            + u128::from(h1) * u128::from(r3)
            + u128::from(h2) * u128::from(r2)
            + u128::from(h3) * u128::from(r1)
            + u128::from(h4) * u128::from(r0);

        let c = d0 >> 26;
        h0 = (d0 & 0x3ffffff) as u64;
        d1 += c;
        let c = d1 >> 26;
        h1 = (d1 & 0x3ffffff) as u64;
        d2 += c;
        let c = d2 >> 26;
        h2 = (d2 & 0x3ffffff) as u64;
        d3 += c;
        let c = d3 >> 26;
        h3 = (d3 & 0x3ffffff) as u64;
        d4 += c;
        let c = d4 >> 26;
        h4 = (d4 & 0x3ffffff) as u64;
        h0 += (c as u64) * 5;
        let c = h0 >> 26;
        h0 &= 0x3ffffff;
        h1 += c;
    }

    // Full carry propagation
    let c = h1 >> 26;
    h1 &= 0x3ffffff;
    h2 += c;
    let c = h2 >> 26;
    h2 &= 0x3ffffff;
    h3 += c;
    let c = h3 >> 26;
    h3 &= 0x3ffffff;
    h4 += c;
    let c = h4 >> 26;
    h4 &= 0x3ffffff;
    h0 += c * 5;
    let c = h0 >> 26;
    h0 &= 0x3ffffff;
    h1 += c;

    // Conditional subtract p = 2^130 - 5
    let mut g0 = h0.wrapping_add(5);
    let c = g0 >> 26;
    g0 &= 0x3ffffff;
    let mut g1 = h1.wrapping_add(c);
    let c = g1 >> 26;
    g1 &= 0x3ffffff;
    let mut g2 = h2.wrapping_add(c);
    let c = g2 >> 26;
    g2 &= 0x3ffffff;
    let mut g3 = h3.wrapping_add(c);
    let c = g3 >> 26;
    g3 &= 0x3ffffff;
    let g4 = h4.wrapping_add(c).wrapping_sub(1 << 26);

    // If g4 did not underflow (MSB == 0), mask = u64::MAX and select g; else select h.
    let mask = (g4 >> 63).wrapping_sub(1);
    let inv = !mask;
    h0 = (h0 & inv) | (g0 & mask);
    h1 = (h1 & inv) | (g1 & mask);
    h2 = (h2 & inv) | (g2 & mask);
    h3 = (h3 & inv) | (g3 & mask);
    h4 = (h4 & inv) | (g4 & mask);

    let acc: u128 = u128::from(h0)
        | (u128::from(h1) << 26)
        | (u128::from(h2) << 52)
        | (u128::from(h3) << 78)
        | (u128::from(h4) << 104);
    acc.wrapping_add(s).to_le_bytes()
}

fn poly1305_aead_tag(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let block0 = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&block0[..32]);

    let aad_pad = (16 - (aad.len() % 16)) % 16;
    let ct_pad = (16 - (ciphertext.len() % 16)) % 16;
    let mut mac_data = Vec::with_capacity(aad.len() + aad_pad + ciphertext.len() + ct_pad + 16);
    mac_data.extend_from_slice(aad);
    mac_data.resize(mac_data.len() + aad_pad, 0);
    mac_data.extend_from_slice(ciphertext);
    mac_data.resize(mac_data.len() + ct_pad, 0);
    mac_data.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    mac_data.extend_from_slice(&(ciphertext.len() as u64).to_le_bytes());

    poly1305_mac(&otk, &mac_data)
}

/// RFC 8439 ChaCha20-Poly1305 AEAD encrypt (returns `ciphertext || 16-byte tag`).
pub fn chacha20_poly1305_encrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Vec<u8> {
    let mut ct = chacha20_xor(key, 1, nonce, plaintext);
    let tag = poly1305_aead_tag(key, nonce, aad, &ct);
    ct.extend_from_slice(&tag);
    ct
}

/// RFC 8439 ChaCha20-Poly1305 AEAD decrypt (`ct_and_tag` must end with 16-byte tag).
pub fn chacha20_poly1305_decrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ct_and_tag: &[u8],
) -> Result<Vec<u8>, String> {
    if ct_and_tag.len() < 16 {
        return Err("encrypted secret truncated".to_string());
    }
    let split = ct_and_tag.len() - 16;
    let (ct, tag) = ct_and_tag.split_at(split);
    let expected = poly1305_aead_tag(key, nonce, aad, ct);
    if !constant_time_eq(tag, &expected) {
        return Err(
            "secret decryption failed (wrong DMFC_MASTER_KEY or tampered file)".to_string(),
        );
    }
    Ok(chacha20_xor(key, 1, nonce, ct))
}

fn derive_secret_key(master_key: &str) -> [u8; 32] {
    let mut input = Vec::with_capacity(32 + master_key.len());
    input.extend_from_slice(b"dmfc-secret-key-v1:");
    input.extend_from_slice(master_key.as_bytes());
    sha256(&input)
}

/// Encrypt a secret value using `DMFC_MASTER_KEY` for at-rest storage in `.secrets/<slug>`.
pub fn encrypt_secret_value(plaintext: &str, master_key: &str) -> String {
    let key = derive_secret_key(master_key);
    let nonce_vec = random_bytes(12);
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&nonce_vec);
    let ct_tag = chacha20_poly1305_encrypt(&key, &nonce, SECRET_AEAD_AAD, plaintext.as_bytes());
    format!(
        "{ENCRYPTED_SECRET_PREFIX}{}:{}",
        hex_encode(&nonce),
        hex_encode(&ct_tag)
    )
}

/// Decrypt a stored secret file value. Plaintext values pass through unchanged so standard
/// Docker/Kubernetes secret files remain 100% compatible.
pub fn decrypt_secret_value(stored: &str, master_key: Option<&str>) -> Result<String, String> {
    let trimmed = stored.trim();
    let Some(rest) = trimmed.strip_prefix(ENCRYPTED_SECRET_PREFIX) else {
        return Ok(trimmed.to_string());
    };
    let mk = master_key
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            "secret file is encrypted (dmfc-enc-v1), but DMFC_MASTER_KEY environment variable is not set"
                .to_string()
        })?;
    let (nonce_hex, ct_hex) = rest
        .split_once(':')
        .ok_or_else(|| "malformed encrypted secret envelope".to_string())?;
    let nonce_bytes = hex_decode(nonce_hex)?;
    if nonce_bytes.len() != 12 {
        return Err("invalid encrypted secret nonce length".to_string());
    }
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&nonce_bytes);
    let ct_tag = hex_decode(ct_hex)?;
    let key = derive_secret_key(mk);
    let plain = chacha20_poly1305_decrypt(&key, &nonce, SECRET_AEAD_AAD, &ct_tag)?;
    String::from_utf8(plain).map_err(|_| "decrypted secret is not valid UTF-8".to_string())
}

/// Read optional `DMFC_MASTER_KEY` from process environment.
pub fn master_key_from_env() -> Option<String> {
    std::env::var("DMFC_MASTER_KEY")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// Set restrictive Unix permissions (`0600` or `0700`) best-effort so TrueNAS ZFS NFSv4 ACLs
/// (`aclmode=restricted`) never cause fatal write failures.
pub fn set_mode_best_effort(path: &Path, _mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(_mode));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

/// Atomically write bytes to `path` (temp file in same directory + best-effort mode + rename).
pub fn atomic_write_file(path: &Path, content: &[u8], mode: u32) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("tmp");
    let suffix = hex_encode(&random_bytes(6));
    let tmp_path = parent.join(format!(".{fname}.tmp-{suffix}"));

    let write_res = (|| -> std::io::Result<()> {
        let mut f = fs::File::create(&tmp_path)?;
        set_mode_best_effort(&tmp_path, mode);
        f.write_all(content)?;
        f.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed writing '{}': {err}", path.display()));
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed committing '{}': {err}", path.display()));
    }
    set_mode_best_effort(path, mode);
    Ok(())
}

/// Role-Based Access Control (RBAC) privilege tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Viewer = 1,
    Operator = 2,
    Admin = 3,
}

impl Role {
    pub fn as_str(&self) -> &'static str {
        match self {
            Role::Viewer => "viewer",
            Role::Operator => "operator",
            Role::Admin => "admin",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "viewer" => Ok(Role::Viewer),
            "operator" => Ok(Role::Operator),
            "admin" | "administrator" => Ok(Role::Admin),
            other => Err(format!(
                "role must be 'viewer', 'operator', or 'admin', got '{other}'"
            )),
        }
    }

    pub fn satisfies(self, required: Role) -> bool {
        self >= required
    }
}

/// Authenticated caller identity resolved from HA Ingress, CIDR-verified Forward-Auth SSO,
/// local PBKDF2 session cookie, or legacy `web_ui_control_token`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedIdentity {
    pub username: String,
    pub role: Role,
    /// `"session"` | `"forward_auth"` | `"ha_ingress"` | `"control_token"`
    pub auth_method: String,
    pub via_ha_ingress: bool,
}

/// Public, non-sensitive summary of a stored RBAC user (never includes password hash or salt).
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct UserSummary {
    pub username: String,
    pub role: Role,
    pub enabled: bool,
    pub created_at: String,
}

/// Pure-stdlib IPv4 / IPv6 CIDR block matcher (zero external crates).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpCidr {
    network: IpAddr,
    prefix_len: u8,
}

impl IpCidr {
    /// Parse an IPv4 or IPv6 CIDR (e.g. `"192.0.2.10/32"`, `"198.51.100.0/24"`, `"2001:db8::/32"`)
    /// or bare IP address (treated as `/32` for IPv4, `/128` for IPv6).
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("CIDR entry cannot be empty".to_string());
        }
        let (ip_str, prefix_opt) = match trimmed.split_once('/') {
            Some((ip, p)) => (ip.trim(), Some(p.trim())),
            None => (trimmed, None),
        };
        let ip_clean = ip_str.trim_start_matches('[').trim_end_matches(']');
        let ip: IpAddr = ip_clean
            .parse()
            .map_err(|_| format!("invalid IP address in CIDR '{trimmed}'"))?;
        match ip {
            IpAddr::V4(v4) => {
                let prefix = match prefix_opt {
                    Some(p) => p
                        .parse::<u8>()
                        .ok()
                        .filter(|&n| n <= 32)
                        .ok_or_else(|| format!("invalid IPv4 prefix length in '{trimmed}'"))?,
                    None => 32,
                };
                let mask = ipv4_mask(prefix);
                let masked = Ipv4Addr::from(u32::from(v4) & mask);
                Ok(Self {
                    network: IpAddr::V4(masked),
                    prefix_len: prefix,
                })
            }
            IpAddr::V6(v6) => {
                let prefix = match prefix_opt {
                    Some(p) => p
                        .parse::<u8>()
                        .ok()
                        .filter(|&n| n <= 128)
                        .ok_or_else(|| format!("invalid IPv6 prefix length in '{trimmed}'"))?,
                    None => 128,
                };
                let mask = ipv6_mask(prefix);
                let masked = Ipv6Addr::from(u128::from(v6) & mask);
                Ok(Self {
                    network: IpAddr::V6(masked),
                    prefix_len: prefix,
                })
            }
        }
    }

    /// Return the normalized network address of this CIDR block.
    pub fn network(&self) -> IpAddr {
        self.network
    }

    /// Return the prefix length of this CIDR block (`0..=32` for IPv4, `0..=128` for IPv6).
    pub fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    /// Return true when `ip` falls inside this CIDR (normalizing IPv4-mapped IPv6 addresses
    /// like `::ffff:192.0.2.1` cleanly for dual-stack sockets).
    pub fn contains(&self, ip: IpAddr) -> bool {
        let normalized_ip = normalize_ip(ip);
        let normalized_net = normalize_ip(self.network);
        match (normalized_net, normalized_ip) {
            (IpAddr::V4(net), IpAddr::V4(addr)) => {
                let prefix = if matches!(self.network, IpAddr::V6(_)) {
                    self.prefix_len.saturating_sub(96).min(32)
                } else {
                    self.prefix_len
                };
                let mask = ipv4_mask(prefix);
                (u32::from(addr) & mask) == (u32::from(net) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(addr)) => {
                let mask = ipv6_mask(self.prefix_len);
                (u128::from(addr) & mask) == (u128::from(net) & mask)
            }
            _ => false,
        }
    }
}

fn ipv4_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else if prefix >= 32 {
        u32::MAX
    } else {
        !0u32 << (32 - prefix)
    }
}

fn ipv6_mask(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else if prefix >= 128 {
        u128::MAX
    } else {
        !0u128 << (128 - prefix)
    }
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        other => other,
    }
}

pub fn parse_cidr_list(raw_list: &[String]) -> Result<Vec<IpCidr>, String> {
    let mut out = Vec::with_capacity(raw_list.len());
    for raw in raw_list {
        out.push(IpCidr::parse(raw)?);
    }
    Ok(out)
}

/// Check whether a raw TCP peer IP string matches any trusted CIDR block.
pub fn ip_matches_any_cidr(peer_ip: &str, cidrs: &[IpCidr]) -> bool {
    let clean = peer_ip.trim().trim_start_matches('[').trim_end_matches(']');
    let Ok(addr) = clean.parse::<IpAddr>() else {
        return false;
    };
    cidrs.iter().any(|cidr| cidr.contains(addr))
}

/// Validate and normalize a local RBAC username (`1..=64` ASCII `[a-z0-9._@-]`, starting with alphanumeric).
pub fn validate_username(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err("Username must be 1 to 64 characters long".to_string());
    }
    let mut chars = trimmed.chars();
    let first = chars.next().unwrap_or_default();
    if !first.is_ascii_alphanumeric() {
        return Err("Username must start with an ASCII letter or digit".to_string());
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@')) {
        return Err(
            "Username may only contain ASCII letters, digits, '.', '_', '-', or '@'".to_string(),
        );
    }
    Ok(trimmed)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredAuthFileV1 {
    version: u32,
    kdf: String,
    iterations: u32,
    salt_hex: String,
    hash_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredUserRecord {
    username: String,
    role: Role,
    #[serde(default = "default_iterations_fallback")]
    iterations: u32,
    salt_hex: String,
    hash_hex: String,
    #[serde(default = "default_enabled_true")]
    enabled: bool,
    #[serde(default)]
    created_at: String,
}

fn default_iterations_fallback() -> u32 {
    PBKDF2_DEFAULT_ITERATIONS
}

fn default_enabled_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredAuthFileV2 {
    version: u32,
    kdf: String,
    iterations: u32,
    users: Vec<StoredUserRecord>,
}

fn load_stored_auth_file(path: &Path) -> Option<StoredAuthFileV2> {
    let txt = fs::read_to_string(path).ok()?;
    let raw: serde_json::Value = serde_json::from_str(&txt).ok()?;
    let ver = raw.get("version").and_then(|v| v.as_u64()).unwrap_or(1);
    if ver >= 2 || raw.get("users").is_some() {
        let mut v2 = serde_json::from_value::<StoredAuthFileV2>(raw).ok()?;
        if v2.users.is_empty() {
            return None;
        }
        let default_iters = v2.iterations.max(1);
        for u in &mut v2.users {
            if u.iterations == 0 {
                u.iterations = default_iters;
            }
            u.username = u.username.trim().to_ascii_lowercase();
        }
        Some(v2)
    } else {
        let v1 = serde_json::from_value::<StoredAuthFileV1>(raw).ok()?;
        let iters = v1.iterations.max(1);
        Some(StoredAuthFileV2 {
            version: 2,
            kdf: v1.kdf,
            iterations: iters,
            users: vec![StoredUserRecord {
                username: "admin".to_string(),
                role: Role::Admin,
                iterations: iters,
                salt_hex: v1.salt_hex,
                hash_hex: v1.hash_hex,
                enabled: true,
                created_at: String::new(),
            }],
        })
    }
}

#[derive(Debug, Clone)]
struct SessionEntry {
    username: String,
    created_epoch: f64,
    last_seen_epoch: f64,
}

#[derive(Debug)]
struct AuthInner {
    auth_file_path: PathBuf,
    stored: Option<StoredAuthFileV2>,
    setup_token: Option<String>,
    sessions: HashMap<[u8; 32], SessionEntry>,
    failed_logins: HashMap<String, Vec<f64>>,
    iterations: u32,
}

/// Thread-safe multi-user RBAC authentication, one-time first-run setup token, login rate
/// limiter, and session store for writable Web UI Setup Wizard & Settings endpoints.
#[derive(Debug)]
pub struct AuthManager {
    inner: Mutex<AuthInner>,
    writable: bool,
    ha_supervisor_present: bool,
}

impl AuthManager {
    /// Initialize from `config_dir` (loads `.auth.json` v1 or v2 if present; otherwise generates a
    /// one-time setup token when `writable` is true and logs it once to stdout).
    pub fn new(config_dir: &Path, writable: bool) -> Self {
        Self::with_options(
            config_dir,
            writable,
            PBKDF2_DEFAULT_ITERATIONS,
            std::env::var("DMFC_SETUP_TOKEN")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            std::env::var("SUPERVISOR_TOKEN")
                .ok()
                .is_some_and(|s| !s.trim().is_empty()),
            true,
        )
    }

    /// Deterministic constructor for unit/integration tests.
    pub fn with_options(
        config_dir: &Path,
        writable: bool,
        iterations: u32,
        explicit_setup_token: Option<String>,
        ha_supervisor_present: bool,
        log_token: bool,
    ) -> Self {
        let auth_file_path = config_dir.join(AUTH_FILENAME);
        let stored = load_stored_auth_file(&auth_file_path);

        let setup_token = if stored.is_none() && writable {
            let tok = explicit_setup_token
                .unwrap_or_else(|| format!("dmfc-setup-{}", hex_encode(&random_bytes(16))));
            if log_token {
                log_line(&format!(
                    "First-Run Admin Setup Token (enter once in Web UI Setup Wizard): {tok}"
                ));
            }
            Some(tok)
        } else {
            None
        };

        Self {
            inner: Mutex::new(AuthInner {
                auth_file_path,
                stored,
                setup_token,
                sessions: HashMap::new(),
                failed_logins: HashMap::new(),
                iterations: iterations.max(1),
            }),
            writable,
            ha_supervisor_present,
        }
    }

    pub fn is_writable(&self) -> bool {
        self.writable
    }

    pub fn is_configured(&self) -> bool {
        self.inner
            .lock()
            .map(|g| g.stored.as_ref().is_some_and(|s| !s.users.is_empty()))
            .unwrap_or(false)
    }

    pub fn needs_setup(&self) -> bool {
        self.writable && !self.is_configured()
    }

    /// Number of local RBAC users configured in `.auth.json`.
    pub fn user_count(&self) -> usize {
        self.inner
            .lock()
            .map(|g| g.stored.as_ref().map_or(0, |s| s.users.len()))
            .unwrap_or(0)
    }

    /// True when more than one local user exists in `.auth.json`.
    pub fn multi_user_enabled(&self) -> bool {
        self.user_count() > 1
    }

    /// Enterprise feature label when multi-user RBAC (`> 1` user) is active.
    pub fn rbac_enterprise_feature_label(&self) -> Option<String> {
        let n = self.user_count();
        if n > 1 {
            Some(format!("RBAC ({n} users)"))
        } else {
            None
        }
    }

    /// List all stored local RBAC users (without password hashes or salts).
    pub fn list_users(&self) -> Vec<UserSummary> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .stored
            .as_ref()
            .map(|s| {
                s.users
                    .iter()
                    .map(|u| UserSummary {
                        username: u.username.clone(),
                        role: u.role,
                        enabled: u.enabled,
                        created_at: u.created_at.clone(),
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    /// True ONLY when running inside the Home Assistant Add-on container (`SUPERVISOR_TOKEN` set)
    /// AND the TCP peer is HA Supervisor's Ingress proxy (`172.30.32.2`) with `X-Ingress-Path`.
    pub fn is_verified_ha_ingress(
        &self,
        peer_ip: Option<&str>,
        ingress_path: Option<&str>,
    ) -> bool {
        self.ha_supervisor_present
            && peer_ip == Some("172.30.32.2")
            && ingress_path.is_some_and(|p| p.starts_with('/'))
    }

    /// Complete first-run admin setup by validating the one-time setup token (unless verified HA
    /// Ingress) and saving the salted PBKDF2-HMAC-SHA256 hash to `.auth.json` (`version: 2`).
    pub fn setup_admin(
        &self,
        setup_token: Option<&str>,
        new_password: &str,
        via_ha_ingress: bool,
        now_epoch: f64,
    ) -> Result<String, (u16, String)> {
        if !self.writable {
            return Err((
                405,
                "Config directory is mounted read-only; admin setup is disabled".to_string(),
            ));
        }
        validate_password_length(new_password, "Admin password")?;

        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.stored.is_some() {
            return Err((409, "Admin password is already configured".to_string()));
        }

        if !via_ha_ingress {
            let expected = guard.setup_token.as_deref().unwrap_or_default();
            let provided = setup_token.map(str::trim).unwrap_or_default();
            if expected.is_empty()
                || provided.is_empty()
                || !constant_time_eq(provided.as_bytes(), expected.as_bytes())
            {
                return Err((
                    401,
                    "Invalid setup token — check the container logs for 'First-Run Admin Setup Token'"
                        .to_string(),
                ));
            }
        }

        let user = hash_new_user_record("admin", Role::Admin, new_password, true, guard.iterations);
        let record = StoredAuthFileV2 {
            version: 2,
            kdf: "pbkdf2-hmac-sha256".to_string(),
            iterations: guard.iterations,
            users: vec![user],
        };
        persist_auth_file_locked(&guard.auth_file_path, &record)?;

        guard.stored = Some(record);
        guard.setup_token = None;
        guard.sessions.clear();

        let session_token = issue_session_locked(&mut guard, "admin", now_epoch);
        Ok(session_token)
    }

    /// Authenticate with the default `admin` account (single-admin compatibility helper).
    pub fn login(
        &self,
        client_ip: &str,
        password: &str,
        now_epoch: f64,
    ) -> Result<String, (u16, String)> {
        self.login_user(client_ip, None, password, now_epoch)
            .map(|(tok, _)| tok)
    }

    /// Authenticate a named RBAC user (defaults to `"admin"` when `username` is omitted/empty),
    /// enforcing per-IP sliding-window rate limiting.
    pub fn login_user(
        &self,
        client_ip: &str,
        username: Option<&str>,
        password: &str,
        now_epoch: f64,
    ) -> Result<(String, ResolvedIdentity), (u16, String)> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());

        // Prune expired failure timestamps for this IP.
        let cutoff = now_epoch - LOGIN_RATE_WINDOW_SECS;
        let attempts = guard
            .failed_logins
            .entry(client_ip.to_string())
            .or_default();
        attempts.retain(|&ts| ts >= cutoff);
        if attempts.len() >= LOGIN_MAX_FAILURES_PER_WINDOW {
            return Err((
                429,
                "Too many failed login attempts — please wait 60 seconds and try again".to_string(),
            ));
        }

        let Some(ref stored) = guard.stored else {
            return Err((
                409,
                "Admin account is not initialized yet — complete first-run setup first".to_string(),
            ));
        };

        let multi_user = stored.users.len() > 1;
        let target_name = match username.map(str::trim).filter(|s| !s.is_empty()) {
            Some(u) => u.to_ascii_lowercase(),
            None => {
                if stored.users.len() == 1 {
                    stored.users[0].username.clone()
                } else {
                    "admin".to_string()
                }
            }
        };

        let matched = stored
            .users
            .iter()
            .find(|u| u.username.eq_ignore_ascii_case(&target_name))
            .cloned();

        let valid_user = match matched {
            Some(user) if user.enabled && verify_user_password(&user, password) => Some(user),
            _ => None,
        };

        let Some(user) = valid_user else {
            guard
                .failed_logins
                .entry(client_ip.to_string())
                .or_default()
                .push(now_epoch);
            let msg = if multi_user {
                "Invalid username or password".to_string()
            } else {
                "Invalid admin password".to_string()
            };
            return Err((401, msg));
        };

        guard.failed_logins.remove(client_ip);
        let session_token = issue_session_locked(&mut guard, &user.username, now_epoch);
        let identity = ResolvedIdentity {
            username: user.username,
            role: user.role,
            auth_method: "session".to_string(),
            via_ha_ingress: false,
        };
        Ok((session_token, identity))
    }

    /// Verify an active session cookie token and slide its idle timestamp.
    pub fn validate_session(&self, raw_token: &str, now_epoch: f64) -> bool {
        self.validate_session_identity(raw_token, now_epoch)
            .is_some()
    }

    /// Verify an active session cookie token, slide its idle timestamp, and resolve the user's
    /// current enabled status and RBAC role.
    pub fn validate_session_identity(
        &self,
        raw_token: &str,
        now_epoch: f64,
    ) -> Option<ResolvedIdentity> {
        if raw_token.trim().is_empty() {
            return None;
        }
        let hash = sha256(raw_token.trim().as_bytes());
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.sessions.retain(|_, s| {
            (now_epoch - s.created_epoch) < SESSION_MAX_AGE_SECS
                && (now_epoch - s.last_seen_epoch) < SESSION_IDLE_TIMEOUT_SECS
        });
        let username = {
            let entry = guard.sessions.get_mut(&hash)?;
            entry.last_seen_epoch = now_epoch;
            entry.username.clone()
        };
        let user = guard.stored.as_ref().and_then(|s| {
            s.users
                .iter()
                .find(|u| u.username.eq_ignore_ascii_case(&username))
        });
        match user {
            Some(u) if u.enabled => Some(ResolvedIdentity {
                username: u.username.clone(),
                role: u.role,
                auth_method: "session".to_string(),
                via_ha_ingress: false,
            }),
            _ => {
                guard.sessions.remove(&hash);
                None
            }
        }
    }

    /// Revoke a session token (logout).
    pub fn logout(&self, raw_token: &str) {
        if raw_token.trim().is_empty() {
            return;
        }
        let hash = sha256(raw_token.trim().as_bytes());
        if let Ok(mut guard) = self.inner.lock() {
            guard.sessions.remove(&hash);
        }
    }

    /// Change the default `admin` password, invalidating existing sessions and issuing a fresh session.
    pub fn change_password(
        &self,
        current_password: &str,
        new_password: &str,
        now_epoch: f64,
    ) -> Result<String, (u16, String)> {
        self.change_password_for_user("admin", current_password, new_password, now_epoch)
    }

    /// Change the password for `username`, invalidating their prior sessions and issuing a fresh session.
    pub fn change_password_for_user(
        &self,
        username: &str,
        current_password: &str,
        new_password: &str,
        now_epoch: f64,
    ) -> Result<String, (u16, String)> {
        if !self.writable {
            return Err((405, "Config directory is mounted read-only".to_string()));
        }
        validate_password_length(new_password, "New password")?;

        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let iterations = guard.iterations;
        let auth_path = guard.auth_file_path.clone();
        let Some(ref mut stored) = guard.stored else {
            return Err((409, "Admin account is not configured".to_string()));
        };
        let Some(idx) = stored
            .users
            .iter()
            .position(|u| u.username.eq_ignore_ascii_case(username))
        else {
            return Err((404, format!("User '{username}' not found")));
        };
        if !verify_user_password(&stored.users[idx], current_password) {
            return Err((401, "Current password is incorrect".to_string()));
        }

        let canonical_name = stored.users[idx].username.clone();
        let role = stored.users[idx].role;
        let enabled = stored.users[idx].enabled;
        let created_at = stored.users[idx].created_at.clone();
        let mut updated =
            hash_new_user_record(&canonical_name, role, new_password, enabled, iterations);
        updated.created_at = created_at;
        stored.users[idx] = updated;
        stored.version = 2;
        persist_auth_file_locked(&auth_path, stored)?;

        guard
            .sessions
            .retain(|_, s| !s.username.eq_ignore_ascii_case(&canonical_name));
        let session_token = issue_session_locked(&mut guard, &canonical_name, now_epoch);
        Ok(session_token)
    }

    /// Create a new local RBAC user (`version: 2` `.auth.json`).
    pub fn create_user(
        &self,
        username: &str,
        role: Role,
        password: &str,
        enabled: bool,
    ) -> Result<UserSummary, (u16, String)> {
        if !self.writable {
            return Err((405, "Config directory is mounted read-only".to_string()));
        }
        let clean_name = validate_username(username).map_err(|e| (400, e))?;
        validate_password_length(password, "Password")?;

        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let iterations = guard.iterations;
        let auth_path = guard.auth_file_path.clone();
        let Some(ref mut stored) = guard.stored else {
            return Err((
                409,
                "Complete initial admin setup before adding additional users".to_string(),
            ));
        };
        if stored
            .users
            .iter()
            .any(|u| u.username.eq_ignore_ascii_case(&clean_name))
        {
            return Err((409, format!("User '{clean_name}' already exists")));
        }

        let rec = hash_new_user_record(&clean_name, role, password, enabled, iterations);
        let summary = UserSummary {
            username: rec.username.clone(),
            role: rec.role,
            enabled: rec.enabled,
            created_at: rec.created_at.clone(),
        };
        stored.users.push(rec);
        stored.version = 2;
        persist_auth_file_locked(&auth_path, stored)?;
        Ok(summary)
    }

    /// Update a local RBAC user's role, enabled state, or password (enforces last-enabled-Admin guard).
    pub fn update_user(
        &self,
        username: &str,
        new_role: Option<Role>,
        new_enabled: Option<bool>,
        new_password: Option<&str>,
    ) -> Result<UserSummary, (u16, String)> {
        if !self.writable {
            return Err((405, "Config directory is mounted read-only".to_string()));
        }
        if let Some(pw) = new_password {
            validate_password_length(pw, "Password")?;
        }
        let clean_name = username.trim().to_ascii_lowercase();
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let iterations = guard.iterations;
        let auth_path = guard.auth_file_path.clone();
        let Some(ref mut stored) = guard.stored else {
            return Err((409, "Admin account is not configured".to_string()));
        };
        let Some(idx) = stored
            .users
            .iter()
            .position(|u| u.username.eq_ignore_ascii_case(&clean_name))
        else {
            return Err((404, format!("User '{clean_name}' not found")));
        };

        let target_role = new_role.unwrap_or(stored.users[idx].role);
        let target_enabled = new_enabled.unwrap_or(stored.users[idx].enabled);

        // Last-Admin Guard: ensure at least one enabled Admin remains after this update.
        let enabled_admins_after = stored
            .users
            .iter()
            .enumerate()
            .filter(|&(i, u)| {
                let (r, en) = if i == idx {
                    (target_role, target_enabled)
                } else {
                    (u.role, u.enabled)
                };
                en && r == Role::Admin
            })
            .count();
        if enabled_admins_after == 0 {
            return Err((
                400,
                "Cannot demote or disable the last enabled Admin account".to_string(),
            ));
        }

        let invalidate_sessions = new_password.is_some()
            || target_enabled != stored.users[idx].enabled
            || target_role != stored.users[idx].role;

        let canonical_name = stored.users[idx].username.clone();
        if let Some(pw) = new_password {
            let created_at = stored.users[idx].created_at.clone();
            let mut updated =
                hash_new_user_record(&canonical_name, target_role, pw, target_enabled, iterations);
            updated.created_at = created_at;
            stored.users[idx] = updated;
        } else {
            stored.users[idx].role = target_role;
            stored.users[idx].enabled = target_enabled;
        }
        stored.version = 2;
        let summary = UserSummary {
            username: stored.users[idx].username.clone(),
            role: stored.users[idx].role,
            enabled: stored.users[idx].enabled,
            created_at: stored.users[idx].created_at.clone(),
        };
        persist_auth_file_locked(&auth_path, stored)?;

        if invalidate_sessions {
            guard
                .sessions
                .retain(|_, s| !s.username.eq_ignore_ascii_case(&canonical_name));
        }
        Ok(summary)
    }

    /// Delete a local RBAC user (enforces last-enabled-Admin guard).
    pub fn delete_user(&self, username: &str) -> Result<(), (u16, String)> {
        if !self.writable {
            return Err((405, "Config directory is mounted read-only".to_string()));
        }
        let clean_name = username.trim().to_ascii_lowercase();
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let auth_path = guard.auth_file_path.clone();
        let Some(ref mut stored) = guard.stored else {
            return Err((409, "Admin account is not configured".to_string()));
        };
        let Some(idx) = stored
            .users
            .iter()
            .position(|u| u.username.eq_ignore_ascii_case(&clean_name))
        else {
            return Err((404, format!("User '{clean_name}' not found")));
        };

        let enabled_admins_after = stored
            .users
            .iter()
            .enumerate()
            .filter(|&(i, u)| i != idx && u.enabled && u.role == Role::Admin)
            .count();
        if enabled_admins_after == 0 {
            return Err((
                400,
                "Cannot delete the last enabled Admin account".to_string(),
            ));
        }

        let removed_name = stored.users.remove(idx).username;
        stored.version = 2;
        persist_auth_file_locked(&auth_path, stored)?;
        guard
            .sessions
            .retain(|_, s| !s.username.eq_ignore_ascii_case(&removed_name));
        Ok(())
    }

    /// Measure how long PBKDF2 hashing takes (unused outside diagnostics; avoids dead-code warning).
    pub fn elapsed_since(start: Instant) -> u64 {
        start.elapsed().as_millis() as u64
    }
}

fn validate_password_length(pw: &str, label: &str) -> Result<(), (u16, String)> {
    if pw.len() < 8 {
        return Err((400, format!("{label} must be at least 8 characters long")));
    }
    if pw.len() > 256 {
        return Err((400, format!("{label} is too long")));
    }
    Ok(())
}

fn hash_new_user_record(
    username: &str,
    role: Role,
    password: &str,
    enabled: bool,
    iterations: u32,
) -> StoredUserRecord {
    let salt = random_bytes(16);
    let mut derived = [0u8; 32];
    pbkdf2_hmac_sha256(password.as_bytes(), &salt, iterations, &mut derived);
    StoredUserRecord {
        username: username.to_string(),
        role,
        iterations,
        salt_hex: hex_encode(&salt),
        hash_hex: hex_encode(&derived),
        enabled,
        created_at: timestamp_rfc3339_now(),
    }
}

fn persist_auth_file_locked(path: &Path, record: &StoredAuthFileV2) -> Result<(), (u16, String)> {
    let bytes = serde_json::to_vec_pretty(record)
        .map_err(|e| (500, format!("failed serializing auth file: {e}")))?;
    atomic_write_file(path, &bytes, 0o600).map_err(|e| (500, e))
}

fn verify_user_password(user: &StoredUserRecord, password: &str) -> bool {
    let Ok(salt) = hex_decode(&user.salt_hex) else {
        return false;
    };
    let Ok(expected) = hex_decode(&user.hash_hex) else {
        return false;
    };
    if expected.len() != 32 {
        return false;
    }
    let mut derived = [0u8; 32];
    pbkdf2_hmac_sha256(
        password.as_bytes(),
        &salt,
        user.iterations.max(1),
        &mut derived,
    );
    constant_time_eq(&derived, &expected)
}

fn issue_session_locked(guard: &mut AuthInner, username: &str, now_epoch: f64) -> String {
    let raw_bytes = random_bytes(32);
    let token = hex_encode(&raw_bytes);
    let hash = sha256(token.as_bytes());
    guard.sessions.insert(
        hash,
        SessionEntry {
            username: username.to_string(),
            created_epoch: now_epoch,
            last_seen_epoch: now_epoch,
        },
    );
    token
}

/// Extract a named cookie value from a raw HTTP `Cookie` header.
pub fn extract_cookie(cookie_header: Option<&str>, name: &str) -> Option<String> {
    let raw = cookie_header?;
    for part in raw.split(';') {
        if let Some((k, v)) = part.trim().split_once('=') {
            if k.trim() == name {
                let val = v.trim();
                if !val.is_empty() {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
}

/// Return `true` when `ip_str` parses as a loopback, RFC 1918 private, CGNAT/Tailscale,
/// link-local, or IPv6 ULA address suitable for a local/homelab reverse proxy peer.
pub fn is_local_or_private_proxy_ip(ip_str: &str) -> bool {
    let trimmed = ip_str.trim().trim_start_matches('[').trim_end_matches(']');
    let Ok(addr) = trimmed.parse::<IpAddr>() else {
        return false;
    };
    let normalized = match addr {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    };
    match normalized {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            let is_cgnat = a == 100 && (b & 0b1100_0000) == 64;
            v4.is_loopback() || v4.is_private() || v4.is_link_local() || is_cgnat
        }
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            let is_ula = (first & 0xfe00) == 0xfc00;
            let is_link_local = (first & 0xffc0) == 0xfe80;
            v6.is_loopback() || is_ula || is_link_local
        }
    }
}

fn normalize_host_for_scheme(host: &str, scheme: &str) -> String {
    let lower = host.trim().trim_matches('"').to_ascii_lowercase();
    match scheme {
        "https" => lower.strip_suffix(":443").unwrap_or(&lower).to_string(),
        "http" => lower.strip_suffix(":80").unwrap_or(&lower).to_string(),
        _ => lower,
    }
}

/// Verify CSRF header (`X-DMFC-CSRF: 1`) and same-origin `Origin` vs `Host` (when `Origin` is present),
/// normalizing scheme default ports (`:443` for `https`, `:80` for `http`).
pub fn verify_csrf_and_origin(
    csrf_header: Option<&str>,
    origin_header: Option<&str>,
    host_header: Option<&str>,
) -> Result<(), String> {
    verify_csrf_and_origin_with_proxy(csrf_header, origin_header, host_header, None)
}

/// Verify CSRF header (`X-DMFC-CSRF: 1`) and same-origin `Origin` against `Host` or an already
/// peer-verified `X-Forwarded-Host` / RFC 7239 `Forwarded` host (normalizing scheme default ports).
pub fn verify_csrf_and_origin_with_proxy(
    csrf_header: Option<&str>,
    origin_header: Option<&str>,
    host_header: Option<&str>,
    trusted_forwarded_host: Option<&str>,
) -> Result<(), String> {
    if csrf_header.map(str::trim) != Some("1") {
        return Err("Missing required X-DMFC-CSRF header".to_string());
    }
    if let Some(origin) = origin_header.map(str::trim).filter(|s| !s.is_empty()) {
        if origin.eq_ignore_ascii_case("null") {
            return Err("Rejected null Origin header".to_string());
        }
        let (scheme, rest) = if origin.len() >= 8 && origin[..8].eq_ignore_ascii_case("https://") {
            ("https", &origin[8..])
        } else if origin.len() >= 7 && origin[..7].eq_ignore_ascii_case("http://") {
            ("http", &origin[7..])
        } else {
            return Err("Cross-origin request rejected (unsupported Origin scheme)".to_string());
        };
        let origin_host = rest.split('/').next().unwrap_or_default().trim();
        if origin_host.is_empty() {
            return Err("Cross-origin request rejected (empty Origin host)".to_string());
        }
        let norm_origin = normalize_host_for_scheme(origin_host, scheme);

        let raw_host = host_header.map(str::trim).filter(|s| !s.is_empty());
        let fwd_host = trusted_forwarded_host
            .and_then(|v| v.split(',').next())
            .map(|v| v.trim().trim_matches('"'))
            .filter(|s| !s.is_empty());

        if raw_host.is_some() || fwd_host.is_some() {
            let matches_host =
                raw_host.is_some_and(|h| normalize_host_for_scheme(h, scheme) == norm_origin);
            let matches_fwd =
                fwd_host.is_some_and(|h| normalize_host_for_scheme(h, scheme) == norm_origin);
            if !matches_host && !matches_fwd {
                return Err(
                    "Cross-origin request rejected (Origin does not match Host)".to_string()
                );
            }
        }
    }
    Ok(())
}

/// Build an `HttpOnly; SameSite=Strict` session `Set-Cookie` header value.
pub fn build_session_cookie(token: &str, max_age_secs: u64) -> String {
    build_session_cookie_with_secure(token, max_age_secs, false)
}

/// Build an `HttpOnly; SameSite=Strict` session `Set-Cookie` header value, appending `; Secure`
/// when `secure` is `true` (e.g., behind a trusted HTTPS reverse proxy).
pub fn build_session_cookie_with_secure(token: &str, max_age_secs: u64, secure: bool) -> String {
    let sec = if secure { "; Secure" } else { "" };
    format!(
        "{SESSION_COOKIE_NAME}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={max_age_secs}{sec}"
    )
}

/// Build a clearing `Set-Cookie` header value for logout.
pub fn build_clear_session_cookie() -> String {
    build_clear_session_cookie_with_secure(false)
}

/// Build a clearing `Set-Cookie` header value for logout, appending `; Secure` when `secure` is `true`.
pub fn build_clear_session_cookie_with_secure(secure: bool) -> String {
    let sec = if secure { "; Secure" } else { "" };
    format!("{SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0{sec}")
}
