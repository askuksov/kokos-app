//! WebAuthn authenticator: the pieces the app needs to act as a passkey
//! provider for the browser extension. ES256 and EdDSA (Ed25519), attestation
//! "none", signature counter 0, backup flags BE=1/BS=1 (the vault file is a
//! portable, synced copy, like other password managers' passkeys).
//!
//! The trust model: the browser extension's background page supplies the
//! page origin (`sender.origin`), never the page itself. Everything that is
//! signed is built here from that origin:
//!
//! - `check_rp_id`: the rpId must be the origin's host or a registrable
//!   suffix of it, never a public suffix; https only (http for localhost).
//!   Related Origin Requests are not supported.
//! - `client_data_json`: built from the trusted origin, not by the page.
//! - `auth_data`, `cose_key`, `attestation_object`: a hand-written CBOR
//!   encoder for the only shapes an authenticator has to produce.
//! - `prf_eval`: the WebAuthn PRF extension, from a per-passkey secret.
//!
//! Cross-origin iframes are refused: the extension only hooks the top frame,
//! and the app refuses again in case it is asked anyway.
//!
//! Storage of the keys lives in `store`.

pub mod store;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hmac::{Hmac, Mac};
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{Signature, SigningKey};
use p256::pkcs8::{DecodePrivateKey as _, EncodePrivateKey as _, EncodePublicKey as _};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// COSE algorithm id of ES256 (ECDSA P-256 with SHA-256).
pub const COSE_ES256: i64 = -7;
/// COSE algorithm id of EdDSA; Kokos uses it with Ed25519 only.
pub const COSE_EDDSA: i64 = -8;

/// True for the COSE algorithms Kokos signs with.
pub fn is_supported_alg(alg: i64) -> bool {
    alg == COSE_ES256 || alg == COSE_EDDSA
}

/// The algorithm for a new passkey: the first of the site's
/// `pubKeyCredParams` Kokos supports, in the site's order of preference, as
/// WebAuthn asks. An empty list is the spec's default (ES256, then RS256).
pub fn pick_alg(offered: &[i64]) -> Option<i64> {
    if offered.is_empty() {
        return Some(COSE_ES256);
    }
    offered.iter().copied().find(|a| is_supported_alg(*a))
}

/// Length of a passkey's PRF secret (and of each PRF result).
pub const PRF_SECRET_LEN: usize = 32;

/// Longest PRF input accepted. The spec sets no limit; sites send 32 bytes.
pub const MAX_PRF_INPUT_LEN: usize = 4096;

pub const FLAG_UP: u8 = 0x01;
pub const FLAG_UV: u8 = 0x04;
pub const FLAG_BE: u8 = 0x08;
pub const FLAG_BS: u8 = 0x10;
pub const FLAG_AT: u8 = 0x40;

/// Kokos's authenticator AAGUID (6470bb45-cf1c-4242-80d0-91a94da2d70e).
pub const AAGUID: [u8; 16] = [
    0x64, 0x70, 0xbb, 0x45, 0xcf, 0x1c, 0x42, 0x42, 0x80, 0xd0, 0x91, 0xa9, 0x4d, 0xa2, 0xd7, 0x0e,
];

/// Length of a credential id Kokos makes. Imported ones may differ.
pub const CREDENTIAL_ID_LEN: usize = 16;

/// Longest challenge accepted. The spec asks for at least 16 bytes and RPs
/// send 32 or 64; anything this large is not a real request.
pub const MAX_CHALLENGE_LEN: usize = 1024;

/// Longest credential id accepted from an import or a request (CTAP2 caps
/// it at 1023 bytes).
pub const MAX_CREDENTIAL_ID_LEN: usize = 1023;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasskeyError {
    /// The origin is not `scheme://host[:port]`, or its host is an IP.
    BadOrigin,
    /// Not https (http is allowed for localhost only).
    InsecureOrigin,
    /// The rpId is neither the origin's host nor a parent domain of it.
    NotSuffix,
    /// The rpId is a public suffix (`com`, `github.io`).
    PublicSuffix,
    /// The request came from a cross-origin frame.
    CrossOrigin,
    /// The challenge is empty or too long.
    BadChallenge,
    /// The stored private key does not parse as a PKCS#8 key of its
    /// algorithm, or the algorithm is not one Kokos signs with.
    BadKey,
}

pub fn b64u(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Decodes base64url, tolerating padding.
pub fn from_b64u(s: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(s.trim_end_matches('=')).ok()
}

/// `(scheme, host)` of a WebAuthn origin: exactly `scheme://host[:port]`,
/// nothing after the authority, no userinfo. The host is lowercased ASCII.
fn origin_parts(origin: &str) -> Result<(String, String), PasskeyError> {
    let (scheme, rest) = origin.split_once("://").ok_or(PasskeyError::BadOrigin)?;
    if rest.is_empty() || rest.contains(['/', '\\', '?', '#', '@']) || rest.contains(char::is_whitespace) {
        return Err(PasskeyError::BadOrigin);
    }
    let host = crate::url_match::host_of(origin).ok_or(PasskeyError::BadOrigin)?;
    if host.starts_with('[') || host.parse::<std::net::Ipv4Addr>().is_ok() {
        return Err(PasskeyError::BadOrigin);
    }
    Ok((scheme.to_ascii_lowercase(), host))
}

fn is_localhost(host: &str) -> bool {
    host == "localhost" || host.ends_with(".localhost")
}

/// A bare domain as lowercase ASCII (IDN to punycode), or `None`: no scheme,
/// port, path, brackets, edge dots or spaces. Says nothing about whether it
/// is allowed for an origin; that is `check_rp_id`.
pub fn normalize_rp_id(rp_id: &str) -> Option<String> {
    let bad_char = |c: char| c.is_whitespace() || matches!(c, '/' | '\\' | ':' | '@' | '[' | ']' | '?' | '#');
    if rp_id.is_empty() || rp_id.starts_with('.') || rp_id.ends_with('.') || rp_id.contains(bad_char) {
        return None;
    }
    crate::url_match::ascii_host(rp_id).filter(|h| !h.contains(bad_char))
}

/// The rpId used when the RP names none: the origin's host.
pub fn default_rp_id(origin: &str) -> Result<String, PasskeyError> {
    origin_parts(origin).map(|(_, h)| h)
}

/// Checks that `rp_id` may be used from `origin` and returns it normalized
/// (lowercase ASCII, no trailing dot): the value to hash and to store.
///
/// WebAuthn's "is a registrable domain suffix of or is equal to" rule, minus
/// Related Origin Requests: the rpId is the origin's host or a parent domain
/// of it, and has a registrable domain of its own (a public suffix such as
/// `co.uk` or `github.io` does not). Only https origins, except localhost.
pub fn check_rp_id(origin: &str, rp_id: &str) -> Result<String, PasskeyError> {
    let (scheme, host) = origin_parts(origin)?;
    let localhost = is_localhost(&host);
    if scheme != "https" && !(scheme == "http" && localhost) {
        return Err(PasskeyError::InsecureOrigin);
    }
    let rp = normalize_rp_id(rp_id).ok_or(PasskeyError::NotSuffix)?;
    if host != rp && !host.ends_with(&format!(".{rp}")) {
        return Err(PasskeyError::NotSuffix);
    }
    if localhost {
        return Ok(rp);
    }
    // A registrable domain must exist at or above the rpId; a bare public
    // suffix has none of its own.
    match psl::domain_str(&rp) {
        Some(d) if rp == d || rp.ends_with(&format!(".{d}")) => Ok(rp),
        _ => Err(PasskeyError::PublicSuffix),
    }
}

/// `CollectedClientData` serialized in the spec's fixed member order
/// (type, challenge, origin, crossOrigin), as browsers do. Always same-origin:
/// cross-origin requests are refused before this point.
pub fn client_data_json(typ: &str, challenge: &[u8], origin: &str) -> String {
    format!(
        "{{\"type\":{},\"challenge\":{},\"origin\":{},\"crossOrigin\":false}}",
        serde_json::Value::from(typ),
        serde_json::Value::from(b64u(challenge)),
        serde_json::Value::from(origin),
    )
}

fn cbor_head(major: u8, len: usize, out: &mut Vec<u8>) {
    let m = major << 5;
    match len {
        0..=23 => out.push(m | len as u8),
        24..=0xff => out.extend([m | 24, len as u8]),
        0x100..=0xffff => {
            out.push(m | 25);
            out.extend((len as u16).to_be_bytes());
        }
        _ => {
            out.push(m | 26);
            out.extend((len as u32).to_be_bytes());
        }
    }
}

fn cbor_bytes(b: &[u8], out: &mut Vec<u8>) {
    cbor_head(2, b.len(), out);
    out.extend_from_slice(b);
}

fn cbor_text(t: &str, out: &mut Vec<u8>) {
    cbor_head(3, t.len(), out);
    out.extend_from_slice(t.as_bytes());
}

/// COSE_Key of an Ed25519 public key, CTAP2 canonical key order:
/// `{1: 1, 3: -8, -1: 6, -2: x}`.
pub fn cose_ed25519(key: &ed25519_dalek::VerifyingKey) -> Vec<u8> {
    let mut out = vec![0xa4];
    out.extend([0x01, 0x01]); // kty: OKP
    out.extend([0x03, 0x27]); // alg: -8
    out.extend([0x20, 0x06]); // crv: Ed25519
    out.push(0x21); // x
    cbor_bytes(key.as_bytes(), &mut out);
    out
}

/// COSE_Key of a P-256 public key, CTAP2 canonical key order:
/// `{1: 2, 3: -7, -1: 1, -2: x, -3: y}`.
pub fn cose_es256(key: &p256::PublicKey) -> Vec<u8> {
    use p256::elliptic_curve::sec1::ToSec1Point as _;
    let point = key.to_sec1_point(false);
    // An uncompressed point of a valid public key always has both coordinates.
    let (x, y) = (point.x().expect("uncompressed point has x"), point.y().expect("uncompressed point has y"));
    let mut out = vec![0xa5];
    out.extend([0x01, 0x02]); // kty: EC2
    out.extend([0x03, 0x26]); // alg: -7
    out.extend([0x20, 0x01]); // crv: P-256
    out.push(0x21); // x
    cbor_bytes(x, &mut out);
    out.push(0x22); // y
    cbor_bytes(y, &mut out);
    out
}

/// authenticatorData: rpIdHash ‖ flags ‖ signCount ‖ [attested credential
/// data: AAGUID ‖ credIdLen ‖ credId ‖ COSE key]. `AT` is set exactly when
/// attested credential data is present.
pub fn auth_data(rp_id: &str, flags: u8, sign_count: u32, attested: Option<(&[u8], &[u8])>) -> Vec<u8> {
    let mut out = Sha256::digest(rp_id.as_bytes()).to_vec();
    out.push((flags & !FLAG_AT) | if attested.is_some() { FLAG_AT } else { 0 });
    out.extend(sign_count.to_be_bytes());
    if let Some((cred_id, cose_key)) = attested {
        out.extend(AAGUID);
        out.extend((cred_id.len() as u16).to_be_bytes());
        out.extend_from_slice(cred_id);
        out.extend_from_slice(cose_key);
    }
    out
}

/// `{"fmt": "none", "attStmt": {}, "authData": h'…'}`, canonical key order.
pub fn attestation_object(auth_data: &[u8]) -> Vec<u8> {
    let mut out = vec![0xa3];
    cbor_text("fmt", &mut out);
    cbor_text("none", &mut out);
    cbor_text("attStmt", &mut out);
    out.push(0xa0);
    cbor_text("authData", &mut out);
    cbor_bytes(auth_data, &mut out);
    out
}

/// The flags every Kokos response carries, plus UV when the user was
/// verified (vault password, Touch ID or Windows Hello in this request).
pub fn response_flags(user_verified: bool) -> u8 {
    FLAG_UP | FLAG_BE | FLAG_BS | if user_verified { FLAG_UV } else { 0 }
}

/// A new ES256 key: (PKCS#8 DER private key, SPKI DER public key, COSE key).
pub fn new_es256() -> (Zeroizing<Vec<u8>>, Vec<u8>, Vec<u8>) {
    // OS randomness (getrandom), like the rest of the vault's keys.
    let sk = <SigningKey as p256::elliptic_curve::Generate>::generate();
    let pk = p256::PublicKey::from(sk.verifying_key());
    let pkcs8 = Zeroizing::new(sk.to_pkcs8_der().expect("a fresh P-256 key encodes").as_bytes().to_vec());
    let spki = pk.to_public_key_der().expect("a P-256 public key encodes").as_bytes().to_vec();
    (pkcs8, spki, cose_es256(&pk))
}

/// A new Ed25519 key: (PKCS#8 DER private key, SPKI DER public key, COSE
/// key). The PKCS#8 document is version 2, with the public key, as
/// KeePassXC and OpenSSL write it.
pub fn new_ed25519() -> (Zeroizing<Vec<u8>>, Vec<u8>, Vec<u8>) {
    use ed25519_dalek::pkcs8::{EncodePrivateKey as _, EncodePublicKey as _};
    let mut seed = Zeroizing::new([0u8; ed25519_dalek::SECRET_KEY_LENGTH]);
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, seed.as_mut());
    let sk = ed25519_dalek::SigningKey::from_bytes(&seed);
    let vk = sk.verifying_key();
    let pkcs8 = Zeroizing::new(sk.to_pkcs8_der().expect("a fresh Ed25519 key encodes").as_bytes().to_vec());
    let spki = vk.to_public_key_der().expect("an Ed25519 public key encodes").as_bytes().to_vec();
    (pkcs8, spki, cose_ed25519(&vk))
}

/// A new key of `alg`, which must be supported (`pick_alg`).
pub fn new_key(alg: i64) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>, Vec<u8>), PasskeyError> {
    match alg {
        COSE_ES256 => Ok(new_es256()),
        COSE_EDDSA => Ok(new_ed25519()),
        _ => Err(PasskeyError::BadKey),
    }
}

fn ed25519_key(pkcs8: &[u8]) -> Result<ed25519_dalek::SigningKey, PasskeyError> {
    use ed25519_dalek::pkcs8::DecodePrivateKey as _;
    ed25519_dalek::SigningKey::from_pkcs8_der(pkcs8).map_err(|_| PasskeyError::BadKey)
}

/// The public key of a stored PKCS#8 private key of `alg`: (SPKI DER, COSE
/// key).
pub fn public_of(alg: i64, pkcs8: &[u8]) -> Result<(Vec<u8>, Vec<u8>), PasskeyError> {
    match alg {
        COSE_ES256 => {
            let sk = SigningKey::from_pkcs8_der(pkcs8).map_err(|_| PasskeyError::BadKey)?;
            let pk = p256::PublicKey::from(sk.verifying_key());
            let spki = pk.to_public_key_der().map_err(|_| PasskeyError::BadKey)?.as_bytes().to_vec();
            Ok((spki, cose_es256(&pk)))
        }
        COSE_EDDSA => {
            use ed25519_dalek::pkcs8::EncodePublicKey as _;
            let vk = ed25519_key(pkcs8)?.verifying_key();
            let spki = vk.to_public_key_der().map_err(|_| PasskeyError::BadKey)?.as_bytes().to_vec();
            Ok((spki, cose_ed25519(&vk)))
        }
        _ => Err(PasskeyError::BadKey),
    }
}

/// The algorithm of a PKCS#8 private key Kokos can sign with, for imports
/// that do not name it (KeePassXC): ES256 for a P-256 key, EdDSA for an
/// Ed25519 one, `None` for anything else.
pub fn alg_of_key(pkcs8: &[u8]) -> Option<i64> {
    [COSE_ES256, COSE_EDDSA].into_iter().find(|a| public_of(*a, pkcs8).is_ok())
}

/// The signature over authData ‖ SHA-256(clientDataJSON) with a stored key of
/// `alg`: DER ECDSA for ES256, the raw 64 bytes for EdDSA.
pub fn sign(alg: i64, pkcs8: &[u8], auth_data: &[u8], client_data_json: &[u8]) -> Result<Vec<u8>, PasskeyError> {
    let mut msg = auth_data.to_vec();
    msg.extend(Sha256::digest(client_data_json));
    match alg {
        COSE_ES256 => {
            let sk = SigningKey::from_pkcs8_der(pkcs8).map_err(|_| PasskeyError::BadKey)?;
            let sig: Signature = sk.sign(&msg);
            Ok(sig.to_der().as_bytes().to_vec())
        }
        COSE_EDDSA => {
            let sig: ed25519_dalek::Signature = ed25519_dalek::Signer::sign(&ed25519_key(pkcs8)?, &msg);
            Ok(sig.to_bytes().to_vec())
        }
        _ => Err(PasskeyError::BadKey),
    }
}

/// DER ECDSA signature over authData ‖ SHA-256(clientDataJSON).
pub fn sign_es256(pkcs8: &[u8], auth_data: &[u8], client_data_json: &[u8]) -> Result<Vec<u8>, PasskeyError> {
    sign(COSE_ES256, pkcs8, auth_data, client_data_json)
}

/// A new PRF secret (the hmac-secret extension's CredRandom). One secret
/// per passkey, not one with and one without user verification: a passkey
/// in a synced vault must give a site the same result whichever way the user
/// was checked (Touch ID on one device, the vault password on another). The
/// app therefore gives PRF results only with user verification.
pub fn new_prf_secret() -> Zeroizing<Vec<u8>> {
    let mut s = Zeroizing::new(vec![0u8; PRF_SECRET_LEN]);
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut s);
    s
}

/// The PRF inputs of one request (`prf.eval`, or the entry of
/// `prf.evalByCredential` for the passkey used).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrfInputs {
    pub first: Vec<u8>,
    pub second: Option<Vec<u8>>,
}

/// The PRF results the page receives, wiped on drop.
pub struct PrfResults {
    pub first: Zeroizing<[u8; 32]>,
    pub second: Option<Zeroizing<[u8; 32]>>,
}

/// One PRF output: HMAC-SHA-256(secret, SHA-256("WebAuthn PRF" ‖ 0x00 ‖
/// input)). The salt is what the browser sends a security key's hmac-secret
/// extension; Kokos is browser and authenticator in one, so both steps run
/// here.
pub fn prf_eval(secret: &[u8], input: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut salt = Sha256::new();
    salt.update(b"WebAuthn PRF\x00");
    salt.update(input);
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(secret).expect("HMAC takes a key of any length");
    mac.update(&salt.finalize());
    Zeroizing::new(mac.finalize().into_bytes().into())
}

/// Both PRF outputs a request asks for.
pub fn prf_results(secret: &[u8], inputs: &PrfInputs) -> PrfResults {
    PrfResults {
        first: prf_eval(secret, &inputs.first),
        second: inputs.second.as_deref().map(|s| prf_eval(secret, s)),
    }
}

/// What the page receives for `navigator.credentials.create`, plus the key
/// and the PRF secret to store. Neither ever goes back to the extension.
pub struct Registration {
    pub rp_id: String,
    /// COSE algorithm of the key.
    pub algorithm: i64,
    pub credential_id: Vec<u8>,
    pub client_data_json: String,
    pub authenticator_data: Vec<u8>,
    pub attestation_object: Vec<u8>,
    /// SPKI DER, for `getPublicKey()`.
    pub public_key: Vec<u8>,
    pub private_key: Zeroizing<Vec<u8>>,
    pub prf_secret: Zeroizing<Vec<u8>>,
}

/// What the page receives for `navigator.credentials.get`.
pub struct Assertion {
    pub client_data_json: String,
    pub authenticator_data: Vec<u8>,
    pub signature: Vec<u8>,
}

/// The request's context as the trusted side (extension background, app)
/// knows it.
#[derive(Debug, Clone, Copy)]
pub struct Caller<'a> {
    pub origin: &'a str,
    pub cross_origin: bool,
}

fn check_request(caller: Caller<'_>, rp_id: &str, challenge: &[u8]) -> Result<String, PasskeyError> {
    if caller.cross_origin {
        return Err(PasskeyError::CrossOrigin);
    }
    if challenge.is_empty() || challenge.len() > MAX_CHALLENGE_LEN {
        return Err(PasskeyError::BadChallenge);
    }
    check_rp_id(caller.origin, rp_id)
}

/// Makes a new credential of `alg` (`pick_alg`) for `rp_id` (checked against
/// the caller's origin), with a PRF secret, and builds the `create()`
/// response with attestation "none".
pub fn make_credential(
    caller: Caller<'_>,
    rp_id: &str,
    challenge: &[u8],
    alg: i64,
    user_verified: bool,
) -> Result<Registration, PasskeyError> {
    let rp_id = check_request(caller, rp_id, challenge)?;
    let (private_key, public_key, cose) = new_key(alg)?;
    let mut credential_id = vec![0u8; CREDENTIAL_ID_LEN];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut credential_id);
    let authenticator_data = auth_data(&rp_id, response_flags(user_verified), 0, Some((&credential_id, &cose)));
    let attestation_object = attestation_object(&authenticator_data);
    let client_data_json = client_data_json("webauthn.create", challenge, caller.origin);
    Ok(Registration {
        rp_id,
        algorithm: alg,
        credential_id,
        client_data_json,
        authenticator_data,
        attestation_object,
        public_key,
        private_key,
        prf_secret: new_prf_secret(),
    })
}

/// Signs a `get()` challenge with a stored key of `alg` for `rp_id` (checked
/// against the caller's origin). The counter stays 0.
pub fn get_assertion(
    caller: Caller<'_>,
    rp_id: &str,
    challenge: &[u8],
    alg: i64,
    private_key: &[u8],
    user_verified: bool,
) -> Result<Assertion, PasskeyError> {
    let rp_id = check_request(caller, rp_id, challenge)?;
    let authenticator_data = auth_data(&rp_id, response_flags(user_verified), 0, None);
    let client_data_json = client_data_json("webauthn.get", challenge, caller.origin);
    let signature = sign(alg, private_key, &authenticator_data, client_data_json.as_bytes())?;
    Ok(Assertion { client_data_json, authenticator_data, signature })
}

#[cfg(test)]
mod tests;
