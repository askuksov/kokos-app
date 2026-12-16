//! Sealing of the master password under a Windows Hello signature.
//!
//! Windows Hello keys can only sign, never decrypt, so the key that seals the
//! password is derived from a signature over a per-vault random salt: the
//! signature is deterministic (RSA PKCS#1 v1.5), so signing the same salt
//! again gives the same key, and Windows produces it only after the user
//! passes Hello. The sealed blob is not secret on its own.
//!
//! Layout: `version (1) | salt (32) | nonce (24) | ciphertext + tag (16)`,
//! XChaCha20-Poly1305 under `HKDF-SHA256(ikm = signature, salt = salt,
//! info = "kokos-hello-v1")`. The salt and version are authenticated as
//! associated data.

// Only the Windows Hello store uses it outside tests.
#![cfg_attr(not(windows), allow(dead_code))]

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use rand::RngCore;
use sha2::Sha256;
use zeroize::Zeroizing;

pub const BLOB_V1: u8 = 1;
const SALT_LEN: usize = 32;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const HEADER_LEN: usize = 1 + SALT_LEN;
const INFO: &[u8] = b"kokos-hello-v1";

fn cipher(signature: &[u8], salt: &[u8; SALT_LEN]) -> XChaCha20Poly1305 {
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(salt), signature)
        .expand(INFO, key.as_mut())
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    XChaCha20Poly1305::new(key.as_ref().into())
}

/// Seals `pw` under the key derived from `signature` (Hello's signature over
/// `salt`). A fresh random nonce every time.
pub fn seal(signature: &[u8], salt: &[u8; SALT_LEN], pw: &[u8]) -> Vec<u8> {
    let mut nonce = [0u8; NONCE_LEN];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let mut header = Vec::with_capacity(HEADER_LEN);
    header.push(BLOB_V1);
    header.extend_from_slice(salt);
    let sealed = cipher(signature, salt)
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: pw, aad: &header })
        .expect("XChaCha20-Poly1305 encryption of an in-memory buffer cannot fail");
    let mut blob = header;
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&sealed);
    blob
}

/// The salt Hello has to sign to open `blob`, if it is a blob this version
/// knows.
pub fn salt_of(blob: &[u8]) -> Option<[u8; SALT_LEN]> {
    if blob.len() < HEADER_LEN + NONCE_LEN + TAG_LEN || blob[0] != BLOB_V1 {
        return None;
    }
    blob[1..HEADER_LEN].try_into().ok()
}

/// Opens `blob` with Hello's `signature` over its salt. Every failure (wrong
/// signature, damaged or foreign blob) is the same `Err(())`.
pub fn open(signature: &[u8], blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, ()> {
    let salt = salt_of(blob).ok_or(())?;
    let (header, rest) = blob.split_at(HEADER_LEN);
    let (nonce, sealed) = rest.split_at(NONCE_LEN);
    cipher(signature, &salt)
        .decrypt(XNonce::from_slice(nonce), Payload { msg: sealed, aad: header })
        .map(Zeroizing::new)
        .map_err(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SIG: &[u8] = &[7u8; 256];
    const SALT: [u8; 32] = [3u8; 32];

    #[test]
    fn roundtrip() {
        let blob = seal(SIG, &SALT, b"master pw");
        assert_eq!(blob[0], BLOB_V1);
        assert_eq!(blob.len(), 1 + 32 + 24 + 9 + 16);
        assert_eq!(open(SIG, &blob).unwrap().as_slice(), b"master pw");
    }

    #[test]
    fn two_seals_differ() {
        assert_ne!(seal(SIG, &SALT, b"pw"), seal(SIG, &SALT, b"pw"), "fresh nonce each time");
    }

    #[test]
    fn wrong_signature_fails() {
        let blob = seal(SIG, &SALT, b"master pw");
        assert!(open(&[8u8; 256], &blob).is_err());
    }

    #[test]
    fn tampered_ciphertext_fails() {
        let mut blob = seal(SIG, &SALT, b"master pw");
        let last = blob.len() - 1;
        blob[last] ^= 1;
        assert!(open(SIG, &blob).is_err());
    }

    #[test]
    fn tampered_salt_fails() {
        let mut blob = seal(SIG, &SALT, b"master pw");
        blob[1] ^= 1;
        assert!(open(SIG, &blob).is_err());
    }

    #[test]
    fn unknown_version_fails() {
        let mut blob = seal(SIG, &SALT, b"master pw");
        blob[0] = 2;
        assert!(open(SIG, &blob).is_err());
        assert_eq!(salt_of(&blob), None);
    }

    #[test]
    fn truncated_blob_fails() {
        let blob = seal(SIG, &SALT, b"");
        assert_eq!(blob.len(), 1 + 32 + 24 + 16);
        assert!(open(SIG, &blob).is_ok(), "an empty secret still opens");
        assert!(open(SIG, &blob[..blob.len() - 1]).is_err());
        assert!(open(SIG, &[]).is_err());
        assert_eq!(salt_of(&blob[..20]), None);
    }

    #[test]
    fn salt_of_reads_header() {
        let blob = seal(SIG, &SALT, b"master pw");
        assert_eq!(salt_of(&blob), Some(SALT));
    }
}
