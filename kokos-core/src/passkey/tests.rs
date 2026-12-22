use super::store::{self, NewPasskey};
use super::*;
use crate::error::VaultError;
use crate::testutil::{both_dbs, seed_entry};
use p256::ecdsa::signature::Verifier as _;
use p256::ecdsa::VerifyingKey;
use p256::pkcs8::DecodePublicKey as _;

const SAME: Caller<'static> = Caller { origin: "https://login.example.com", cross_origin: false };

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// The P-256 key whose scalar is 1: its public key is the curve's base
/// point G, whose coordinates are published in SEC 2 / FIPS 186.
fn scalar_one() -> SigningKey {
    let mut d = [0u8; 32];
    d[31] = 1;
    SigningKey::from_bytes(&d.into()).unwrap()
}

#[test]
fn rp_id_must_be_the_host_or_a_registrable_parent() {
    assert_eq!(check_rp_id("https://login.example.com", "example.com"), Ok("example.com".into()));
    assert_eq!(check_rp_id("https://login.example.com", "login.example.com"), Ok("login.example.com".into()));
    assert_eq!(check_rp_id("https://example.com", "example.com"), Ok("example.com".into()));
    assert_eq!(check_rp_id("https://example.com:8443", "example.com"), Ok("example.com".into()));
    assert_eq!(check_rp_id("https://Login.Example.COM", "EXAMPLE.com"), Ok("example.com".into()));
}

#[test]
fn foreign_rp_id_is_refused() {
    assert_eq!(check_rp_id("https://example.com", "evil.com"), Err(PasskeyError::NotSuffix));
    assert_eq!(check_rp_id("https://badexample.com", "example.com"), Err(PasskeyError::NotSuffix));
    assert_eq!(check_rp_id("https://example.com", "login.example.com"), Err(PasskeyError::NotSuffix), "a child of the host");
    assert_eq!(check_rp_id("https://example.com.evil.com", "example.com"), Err(PasskeyError::NotSuffix));
    for bad in ["", ".example.com", "example.com.", "example.com:443", "https://example.com", "example.com/", " example.com"] {
        assert_eq!(check_rp_id("https://example.com", bad), Err(PasskeyError::NotSuffix), "{bad:?}");
    }
}

#[test]
fn public_suffix_rp_id_is_refused() {
    assert_eq!(check_rp_id("https://a.example.co.uk", "co.uk"), Err(PasskeyError::PublicSuffix));
    assert_eq!(check_rp_id("https://me.github.io", "github.io"), Err(PasskeyError::PublicSuffix));
    assert_eq!(check_rp_id("https://example.com", "com"), Err(PasskeyError::PublicSuffix));
    assert_eq!(check_rp_id("https://me.github.io", "me.github.io"), Ok("me.github.io".into()));
}

#[test]
fn only_https_origins_except_localhost() {
    assert_eq!(check_rp_id("http://example.com", "example.com"), Err(PasskeyError::InsecureOrigin));
    assert_eq!(check_rp_id("ftp://example.com", "example.com"), Err(PasskeyError::BadOrigin));
    assert_eq!(check_rp_id("http://localhost:8080", "localhost"), Ok("localhost".into()));
    assert_eq!(check_rp_id("http://app.localhost", "app.localhost"), Ok("app.localhost".into()));
    assert_eq!(check_rp_id("https://localhost", "localhost"), Ok("localhost".into()));
}

#[test]
fn malformed_and_ip_origins_are_refused() {
    for origin in [
        "example.com",
        "https://",
        "https://example.com/",
        "https://example.com/path",
        "https://user@example.com",
        "https://example.com?x",
        "https://127.0.0.1",
        "https://[::1]",
        "https://example.com:99999",
    ] {
        assert_eq!(check_rp_id(origin, "example.com"), Err(PasskeyError::BadOrigin), "{origin}");
    }
}

#[test]
fn idn_rp_id_compares_as_punycode() {
    assert_eq!(check_rp_id("https://xn--e1afmkfd.xn--p1ai", "пример.рф"), Ok("xn--e1afmkfd.xn--p1ai".into()));
}

#[test]
fn default_rp_id_is_the_host() {
    assert_eq!(default_rp_id("https://Login.Example.com:443"), Ok("login.example.com".into()));
}

#[test]
fn client_data_json_has_the_spec_member_order() {
    let j = client_data_json("webauthn.get", b"\x01\x02", "https://a.example");
    assert_eq!(j, r#"{"type":"webauthn.get","challenge":"AQI","origin":"https://a.example","crossOrigin":false}"#);
    // Strings are JSON-escaped, never spliced raw.
    let j = client_data_json("webauthn.create", b"", "https://a.example\"}");
    assert!(j.contains(r#""origin":"https://a.example\"}""#), "{j}");
}

#[test]
fn cose_key_vector_for_the_base_point() {
    let pk = p256::PublicKey::from(scalar_one().verifying_key());
    let expected = hex(
        "a5 01 02 03 26 20 01
         21 58 20 6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296
         22 58 20 4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
    );
    assert_eq!(cose_es256(&pk), expected);
}

#[test]
fn auth_data_vector_for_an_assertion() {
    let ad = auth_data("example.com", response_flags(true), 0, None);
    let expected = hex("a379a6f6eeafb9a55e378c118034e2751e682fab9f2d30ab13d2125586ce1947 1d 00000000");
    assert_eq!(ad, expected);
    // Without user verification: UP|BE|BS only.
    assert_eq!(auth_data("example.com", response_flags(false), 0, None)[32], 0x19);
}

#[test]
fn auth_data_vector_for_a_registration() {
    let pk = p256::PublicKey::from(scalar_one().verifying_key());
    let cose = cose_es256(&pk);
    let cred = [0xab_u8; 16];
    let ad = auth_data("example.com", response_flags(true), 0, Some((&cred, &cose)));
    let mut expected = hex(
        "a379a6f6eeafb9a55e378c118034e2751e682fab9f2d30ab13d2125586ce1947 5d 00000000
         6470bb45cf1c424280d091a94da2d70e 0010",
    );
    expected.extend(cred);
    expected.extend(&cose);
    assert_eq!(ad, expected);
    // AT follows the attested data, whatever the caller passed.
    assert_eq!(auth_data("example.com", FLAG_UP | FLAG_AT, 0, None)[32], FLAG_UP);
}

#[test]
fn attestation_object_vector() {
    let ad = [0x01, 0x02, 0x03];
    let expected = hex(
        "a3 63 666d74 64 6e6f6e65 67 61747453746d74 a0 68 6175746844617461 43 010203",
    );
    assert_eq!(attestation_object(&ad), expected);
}

#[test]
fn cbor_lengths_use_the_shortest_head() {
    let mut out = Vec::new();
    cbor_bytes(&[0u8; 23], &mut out);
    assert_eq!(out[0], 0x57);
    out.clear();
    cbor_bytes(&[0u8; 24], &mut out);
    assert_eq!(&out[..2], &[0x58, 24]);
    out.clear();
    cbor_bytes(&[0u8; 256], &mut out);
    assert_eq!(&out[..3], &[0x59, 0x01, 0x00]);
    out.clear();
    cbor_bytes(&vec![0u8; 0x10000], &mut out);
    assert_eq!(&out[..5], &[0x5a, 0x00, 0x01, 0x00, 0x00]);
}

#[test]
fn registration_and_assertion_verify_with_the_public_key() {
    let reg = make_credential(SAME, "example.com", b"0123456789abcdef", COSE_ES256, true).unwrap();
    assert_eq!((reg.rp_id.as_str(), reg.algorithm), ("example.com", COSE_ES256));
    assert_eq!(reg.credential_id.len(), CREDENTIAL_ID_LEN);
    assert_eq!(reg.authenticator_data[32], 0x5d, "UP|UV|BE|BS|AT");
    assert_eq!(&reg.authenticator_data[37..53], &AAGUID);
    assert_eq!(&reg.authenticator_data[55..71], reg.credential_id.as_slice());
    assert_eq!(attestation_object(&reg.authenticator_data), reg.attestation_object);
    assert!(reg.client_data_json.starts_with(r#"{"type":"webauthn.create","challenge":"MDEyMzQ1Njc4OWFiY2RlZg","origin":"https://login.example.com""#));
    let (spki, cose) = public_of(COSE_ES256, &reg.private_key).unwrap();
    assert_eq!(spki, reg.public_key);
    assert!(reg.authenticator_data.ends_with(&cose), "the attested key is the stored key");
    assert_eq!(reg.prf_secret.len(), PRF_SECRET_LEN);

    let a = get_assertion(SAME, "example.com", b"challenge-two-16", COSE_ES256, &reg.private_key, false).unwrap();
    assert_eq!(a.authenticator_data, auth_data("example.com", FLAG_UP | FLAG_BE | FLAG_BS, 0, None));
    let vk = VerifyingKey::from_public_key_der(&reg.public_key).unwrap();
    let mut msg = a.authenticator_data.clone();
    msg.extend(Sha256::digest(a.client_data_json.as_bytes()));
    vk.verify(&msg, &Signature::from_der(&a.signature).unwrap()).unwrap();

    // The signature covers clientDataJSON: another one does not verify.
    let mut other = a.authenticator_data.clone();
    other.extend(Sha256::digest(b"{}"));
    assert!(vk.verify(&other, &Signature::from_der(&a.signature).unwrap()).is_err());
}

#[test]
fn signature_of_a_known_key_verifies() {
    let sk = scalar_one();
    let pkcs8 = sk.to_pkcs8_der().unwrap();
    let ad = auth_data("example.com", FLAG_UP, 0, None);
    let der = sign_es256(pkcs8.as_bytes(), &ad, b"{}").unwrap();
    let mut msg = ad.clone();
    msg.extend(Sha256::digest(b"{}"));
    sk.verifying_key().verify(&msg, &Signature::from_der(&der).unwrap()).unwrap();
}

#[test]
fn requests_from_elsewhere_are_refused_before_any_key_is_used() {
    let (pkcs8, _, _) = new_es256();
    let es = COSE_ES256;
    let cross = Caller { origin: "https://login.example.com", cross_origin: true };
    assert_eq!(make_credential(cross, "example.com", b"c", es, true).err(), Some(PasskeyError::CrossOrigin));
    assert_eq!(get_assertion(cross, "example.com", b"c", es, &pkcs8, true).err(), Some(PasskeyError::CrossOrigin));
    let http = Caller { origin: "http://login.example.com", cross_origin: false };
    assert_eq!(make_credential(http, "example.com", b"c", es, true).err(), Some(PasskeyError::InsecureOrigin));
    assert_eq!(get_assertion(SAME, "evil.com", b"c", es, &pkcs8, true).err(), Some(PasskeyError::NotSuffix));
    assert_eq!(get_assertion(SAME, "com", b"c", es, &pkcs8, true).err(), Some(PasskeyError::PublicSuffix));
    assert_eq!(get_assertion(SAME, "example.com", b"", es, &pkcs8, true).err(), Some(PasskeyError::BadChallenge));
    let long = vec![0u8; MAX_CHALLENGE_LEN + 1];
    assert_eq!(make_credential(SAME, "example.com", &long, es, true).err(), Some(PasskeyError::BadChallenge));
    assert_eq!(get_assertion(SAME, "example.com", b"c", es, b"not a key", true).err(), Some(PasskeyError::BadKey));
    // A key of one algorithm does not sign as the other; RS256 is not made.
    assert_eq!(get_assertion(SAME, "example.com", b"c", COSE_EDDSA, &pkcs8, true).err(), Some(PasskeyError::BadKey));
    assert_eq!(make_credential(SAME, "example.com", b"c", -257, true).err(), Some(PasskeyError::BadKey));
}

/// RFC 8032 §7.1 test 1: the Ed25519 seed and its public key.
const RFC8032_SEED: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
const RFC8032_PUBLIC: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";

/// The RFC 8032 key as a version 1 PKCS#8 document (RFC 8410), the form
/// OpenSSL writes and KeePassXC stores in its PEM.
fn rfc8032_pkcs8() -> Vec<u8> {
    let mut der = hex("302e020100300506032b657004220420");
    der.extend(hex(RFC8032_SEED));
    der
}

#[test]
fn ed25519_key_of_a_known_seed_gives_its_public_key() {
    let pkcs8 = rfc8032_pkcs8();
    assert_eq!(alg_of_key(&pkcs8), Some(COSE_EDDSA));
    let (spki, cose) = public_of(COSE_EDDSA, &pkcs8).unwrap();
    let mut want_spki = hex("302a300506032b6570032100");
    want_spki.extend(hex(RFC8032_PUBLIC));
    assert_eq!(spki, want_spki);
    // {1: 1, 3: -8, -1: 6, -2: x}
    let mut want_cose = hex("a4 01 01 03 27 20 06 21 58 20");
    want_cose.extend(hex(RFC8032_PUBLIC));
    assert_eq!(cose, want_cose);
    assert!(public_of(COSE_ES256, &pkcs8).is_err());
    assert_eq!(alg_of_key(&scalar_one().to_pkcs8_der().unwrap().as_bytes().to_vec()), Some(COSE_ES256));
    assert_eq!(alg_of_key(b"not a key"), None);
}

#[test]
fn eddsa_registration_and_assertion_verify_with_the_public_key() {
    let reg = make_credential(SAME, "example.com", b"0123456789abcdef", COSE_EDDSA, true).unwrap();
    assert_eq!(reg.algorithm, COSE_EDDSA);
    let (spki, cose) = public_of(COSE_EDDSA, &reg.private_key).unwrap();
    assert_eq!(spki, reg.public_key);
    assert!(reg.authenticator_data.ends_with(&cose), "the attested key is the stored key");
    assert_eq!(alg_of_key(&reg.private_key), Some(COSE_EDDSA));

    let a = get_assertion(SAME, "example.com", b"challenge-two-16", COSE_EDDSA, &reg.private_key, true).unwrap();
    assert_eq!(a.signature.len(), 64, "raw Ed25519 signature, not DER");
    let x: [u8; 32] = cose[cose.len() - 32..].try_into().unwrap();
    let vk = ed25519_dalek::VerifyingKey::from_bytes(&x).unwrap();
    let mut msg = a.authenticator_data.clone();
    msg.extend(Sha256::digest(a.client_data_json.as_bytes()));
    let sig = ed25519_dalek::Signature::from_slice(&a.signature).unwrap();
    vk.verify_strict(&msg, &sig).unwrap();
    msg[0] ^= 1;
    assert!(vk.verify_strict(&msg, &sig).is_err());

    // The known RFC 8032 key signs too, and verifies with its published key.
    let sig = sign(COSE_EDDSA, &rfc8032_pkcs8(), b"ad", b"{}").unwrap();
    let vk = ed25519_dalek::VerifyingKey::from_bytes(&hex(RFC8032_PUBLIC).try_into().unwrap()).unwrap();
    let mut msg = b"ad".to_vec();
    msg.extend(Sha256::digest(b"{}"));
    vk.verify_strict(&msg, &ed25519_dalek::Signature::from_slice(&sig).unwrap()).unwrap();
}

#[test]
fn the_site_order_picks_the_algorithm() {
    assert_eq!(pick_alg(&[]), Some(COSE_ES256), "the spec's default list starts with ES256");
    assert_eq!(pick_alg(&[-8, -7, -257]), Some(COSE_EDDSA));
    assert_eq!(pick_alg(&[-7, -8]), Some(COSE_ES256));
    assert_eq!(pick_alg(&[-257, -8]), Some(COSE_EDDSA));
    assert_eq!(pick_alg(&[-257, -35]), None);
}

#[test]
fn prf_matches_the_webauthn_salt_and_hmac() {
    // HMAC-SHA-256(0x00..0x1f, SHA-256("WebAuthn PRF" || 0x00 || input)),
    // worked out independently.
    let secret: Vec<u8> = (0..32).collect();
    let got = prf_eval(&secret, b"kokos-prf-test");
    assert_eq!(got.to_vec(), hex("aa5bde0f16b981ff34ab3b2aa4a15f0e8c5c3e97909e967fbee4d3d476744179"));

    let both = prf_results(&secret, &PrfInputs { first: b"kokos-prf-test".to_vec(), second: Some(b"other".to_vec()) });
    assert_eq!(*both.first, *got);
    assert_ne!(*both.second.unwrap(), *got);
    assert!(prf_results(&secret, &PrfInputs { first: b"x".to_vec(), second: None }).second.is_none());
    // Each passkey has its own secret, so its own results.
    assert_ne!(*prf_eval(&new_prf_secret(), b"x"), *prf_eval(&new_prf_secret(), b"x"));
}

#[test]
fn base64url_round_trip_tolerates_padding() {
    assert_eq!(b64u(b"\xfb\xff"), "-_8");
    assert_eq!(from_b64u("-_8").unwrap(), b"\xfb\xff");
    assert_eq!(from_b64u("AQI=").unwrap(), b"\x01\x02");
    assert!(from_b64u("+/8").is_none(), "standard alphabet is not base64url");
}

// --- store ---

fn seed_login(conn: &rusqlite::Connection, id: &str) {
    seed_entry(conn, id, id, 0);
}

fn new_passkey(rp_id: &str, cred: &[u8]) -> NewPasskey {
    let (private_key, _, _) = new_es256();
    NewPasskey {
        credential_id: cred.to_vec(),
        rp_id: rp_id.into(),
        rp_name: Some("Example".into()),
        user_handle: Some(vec![1, 2, 3]),
        user_name: Some("quokka@example.com".into()),
        user_display_name: Some("Quokka".into()),
        algorithm: COSE_ES256,
        private_key,
        prf_secret: None,
        discoverable: true,
        created_at: None,
        hidden_at: None,
    }
}

#[test]
fn insert_list_touch_and_delete() {
    for (label, conn) in both_dbs() {
        seed_login(&conn, "pk-e1");
        let id = store::insert(&conn, "pk-e1", &new_passkey("Example.com", b"cred-1"), 100).unwrap().unwrap();
        let listed = store::list_for_entry(&conn, "pk-e1").unwrap();
        assert_eq!(listed.len(), 1, "[{label}]");
        let m = &listed[0];
        assert_eq!((m.id.as_str(), m.rp_id.as_str(), m.created_at, m.last_used_at), (id.as_str(), "example.com", 100, None), "[{label}] rpId normalized");
        assert_eq!(store::list_for_rp(&conn, "example.com").unwrap(), listed, "[{label}]");
        assert!(store::has_passkey(&conn, "pk-e1").unwrap());
        assert!(store::entries_with_passkeys(&conn).unwrap().contains("pk-e1"));

        let key = store::private_key(&conn, &id).unwrap().unwrap();
        assert!(public_of(COSE_ES256, &key).is_ok());
        assert!(store::touch(&conn, &id, 200).unwrap());
        assert_eq!(store::get(&conn, &id).unwrap().unwrap().last_used_at, Some(200));
        let count: i64 = conn.query_row("SELECT sign_count FROM entry_passkeys WHERE id = ?1", [&id], |r| r.get(0)).unwrap();
        assert_eq!(count, 0, "[{label}] the counter stays 0");

        assert!(store::delete(&conn, &id).unwrap());
        assert!(!store::delete(&conn, &id).unwrap());
        assert!(store::list_for_entry(&conn, "pk-e1").unwrap().is_empty());
    }
}

#[test]
fn the_same_credential_is_stored_once() {
    let conn = crate::db::create_fresh().unwrap();
    seed_login(&conn, "e1");
    seed_login(&conn, "e2");
    assert!(store::insert(&conn, "e1", &new_passkey("example.com", b"same"), 1).unwrap().is_some());
    assert!(store::insert(&conn, "e2", &new_passkey("example.com", b"same"), 1).unwrap().is_none());
    assert!(store::insert(&conn, "e2", &new_passkey("other.example", b"same"), 1).unwrap().is_some(), "another rpId");
}

#[test]
fn a_trashed_holder_gives_the_passkey_up() {
    let conn = crate::db::create_fresh().unwrap();
    seed_login(&conn, "e1");
    seed_login(&conn, "e2");
    let p = new_passkey("example.com", b"same");
    store::insert(&conn, "e1", &p, 1).unwrap().unwrap();
    conn.execute("UPDATE entries SET is_deleted = 1 WHERE id = 'e1'", []).unwrap();
    // Another key under the same id never destroys the trashed one.
    let mut other = new_passkey("example.com", b"same");
    other.private_key = crate::passkey::new_es256().0;
    assert!(store::insert(&conn, "e2", &other, 2).unwrap().is_none());
    assert_eq!(store::list_for_entry(&conn, "e1").unwrap().len(), 1);
    assert!(store::insert(&conn, "e2", &p, 2).unwrap().is_some());
    assert!(store::list_for_entry(&conn, "e1").unwrap().is_empty());
    assert_eq!(store::list_for_rp(&conn, "example.com").unwrap().len(), 1);
}

#[test]
fn only_a_live_login_takes_a_passkey() {
    let conn = crate::db::create_fresh().unwrap();
    seed_login(&conn, "e1");
    conn.execute(
        "INSERT INTO entries (id, title, entry_type, created_at, updated_at) VALUES ('card', 'Card', 'card', 1, 1)",
        [],
    )
    .unwrap();
    assert!(matches!(store::insert(&conn, "card", &new_passkey("example.com", b"c"), 1), Err(VaultError::PasskeyInvalid)));
    assert!(matches!(store::insert(&conn, "nope", &new_passkey("example.com", b"c"), 1), Err(VaultError::EntryNotFound)));
    conn.execute("UPDATE entries SET is_deleted = 1 WHERE id = 'e1'", []).unwrap();
    assert!(matches!(store::insert(&conn, "e1", &new_passkey("example.com", b"c"), 1), Err(VaultError::PasskeyInvalid)));
}

#[test]
fn bad_passkeys_are_refused() {
    let conn = crate::db::create_fresh().unwrap();
    seed_login(&conn, "e1");
    let refused = |p: NewPasskey| matches!(store::insert(&conn, "e1", &p, 1), Err(VaultError::PasskeyInvalid));
    // A P-256 key labelled EdDSA, an algorithm Kokos does not sign with, a
    // PRF secret of the wrong length.
    assert!(refused(NewPasskey { algorithm: COSE_EDDSA, ..new_passkey("example.com", b"c") }));
    assert!(refused(NewPasskey { algorithm: -257, ..new_passkey("example.com", b"c") }));
    assert!(refused(NewPasskey { prf_secret: Some(Zeroizing::new(vec![0; 16])), ..new_passkey("example.com", b"c") }));
    assert!(refused(NewPasskey { private_key: Zeroizing::new(vec![1, 2, 3]), ..new_passkey("example.com", b"c") }));
    assert!(refused(new_passkey("example.com", b"")));
    assert!(refused(new_passkey("example.com", &[0u8; MAX_CREDENTIAL_ID_LEN + 1])));
    assert!(refused(new_passkey("https://example.com", b"c")));
    assert!(refused(new_passkey("", b"c")));
    assert!(refused(NewPasskey { user_handle: Some(vec![0; 65]), ..new_passkey("example.com", b"c") }));
    assert!(refused(NewPasskey { user_name: Some("x".repeat(store::MAX_NAME_LEN + 1)), ..new_passkey("example.com", b"c") }));
    assert!(store::list_for_entry(&conn, "e1").unwrap().is_empty());
}

#[test]
fn trash_hides_passkeys_restore_brings_them_back_purge_removes_them() {
    for (label, conn) in both_dbs() {
        seed_login(&conn, "pk-e1");
        let id = store::insert(&conn, "pk-e1", &new_passkey("example.com", b"c1"), 1).unwrap().unwrap();

        assert!(crate::entries::soft_delete(&conn, "pk-e1", 5).unwrap());
        assert!(store::list_for_rp(&conn, "example.com").unwrap().is_empty(), "[{label}] trashed: not offered");
        assert!(store::private_key(&conn, &id).unwrap().is_none(), "[{label}] trashed: never signs");
        assert_eq!(store::list_for_entry(&conn, "pk-e1").unwrap().len(), 1, "[{label}] still stored");

        assert!(crate::trash::restore(&conn, "pk-e1", 6).unwrap());
        assert_eq!(store::list_for_rp(&conn, "example.com").unwrap().len(), 1, "[{label}] restored with the entry");
        assert!(store::private_key(&conn, &id).unwrap().is_some());

        crate::entries::soft_delete(&conn, "pk-e1", 7).unwrap();
        assert!(crate::trash::permanent_delete(&conn, "pk-e1").unwrap());
        let left: i64 = conn.query_row("SELECT COUNT(*) FROM entry_passkeys", [], |r| r.get(0)).unwrap();
        assert_eq!(left, 0, "[{label}] cascade");
    }
}

#[test]
fn matching_honours_allow_list_and_discoverability() {
    let conn = crate::db::create_fresh().unwrap();
    seed_login(&conn, "e1");
    store::insert(&conn, "e1", &new_passkey("example.com", b"a"), 1).unwrap();
    store::insert(&conn, "e1", &NewPasskey { discoverable: false, ..new_passkey("example.com", b"b") }, 2).unwrap();
    store::insert(&conn, "e1", &new_passkey("other.example", b"c"), 3).unwrap();

    let ids = |v: Vec<store::PasskeyMeta>| v.into_iter().map(|p| p.credential_id).collect::<Vec<_>>();
    assert_eq!(ids(store::matching(&conn, "example.com", &[]).unwrap()), vec![b"a".to_vec()], "discoverable only");
    assert_eq!(ids(store::matching(&conn, "example.com", &[b"b".to_vec()]).unwrap()), vec![b"b".to_vec()]);
    assert!(store::matching(&conn, "example.com", &[b"c".to_vec()]).unwrap().is_empty(), "another RP's credential");
    assert!(store::holds_any(&conn, "example.com", &[b"x".to_vec(), b"a".to_vec()]).unwrap());
    assert!(!store::holds_any(&conn, "example.com", &[b"c".to_vec()]).unwrap());
    assert!(!store::holds_any(&conn, "example.com", &[]).unwrap());
}

#[test]
fn a_new_registration_replaces_the_same_account() {
    let conn = crate::db::create_fresh().unwrap();
    seed_login(&conn, "e1");
    store::insert(&conn, "e1", &new_passkey("example.com", b"old"), 1).unwrap();
    store::insert(&conn, "e1", &NewPasskey { user_handle: Some(vec![9]), ..new_passkey("example.com", b"other") }, 1).unwrap();
    assert_eq!(store::delete_same_account(&conn, "example.com", &[1, 2, 3]).unwrap(), 1);
    assert_eq!(store::delete_same_account(&conn, "example.com", &[]).unwrap(), 0, "no handle, nothing to match");
    let left: Vec<Vec<u8>> = store::list_for_rp(&conn, "example.com").unwrap().into_iter().map(|p| p.credential_id).collect();
    assert_eq!(left, vec![b"other".to_vec()]);
}

#[test]
fn list_for_rp_puts_the_last_used_first() {
    let conn = crate::db::create_fresh().unwrap();
    seed_login(&conn, "e1");
    let old = store::insert(&conn, "e1", &new_passkey("example.com", b"a"), 10).unwrap().unwrap();
    let new = store::insert(&conn, "e1", &new_passkey("example.com", b"b"), 20).unwrap().unwrap();
    assert_eq!(store::list_for_rp(&conn, "example.com").unwrap()[0].id, new);
    store::touch(&conn, &old, 30).unwrap();
    assert_eq!(store::list_for_rp(&conn, "example.com").unwrap()[0].id, old);
}

// --- Signal API ---

fn hidden_of(conn: &rusqlite::Connection, id: &str) -> Option<i64> {
    store::get(conn, id).unwrap().unwrap().hidden_at
}

#[test]
fn an_unknown_credential_is_hidden_not_deleted() {
    let conn = crate::db::create_fresh().unwrap();
    seed_login(&conn, "e1");
    let id = store::insert(&conn, "e1", &new_passkey("example.com", b"gone"), 1).unwrap().unwrap();

    let out = store::hide_unknown(&conn, "example.com", b"gone", 50).unwrap();
    assert_eq!(out.hidden, 1);
    assert_eq!(hidden_of(&conn, &id), Some(50));
    assert!(store::list_for_rp(&conn, "example.com").unwrap().is_empty(), "not offered");
    assert!(store::matching(&conn, "example.com", &[]).unwrap().is_empty());
    assert!(store::holds_any(&conn, "example.com", &[b"gone".to_vec()]).unwrap(), "still excluded");
    assert_eq!(store::list_for_entry(&conn, "e1").unwrap().len(), 1, "the entry still shows it");

    // Again, another site, or an unknown id: nothing changes.
    assert!(!store::hide_unknown(&conn, "example.com", b"gone", 60).unwrap().changed());
    assert!(!store::hide_unknown(&conn, "other.example", b"gone", 60).unwrap().changed());
    assert!(!store::hide_unknown(&conn, "example.com", b"", 60).unwrap().changed());
    assert_eq!(hidden_of(&conn, &id), Some(50));

    assert!(store::set_hidden(&conn, &id, None).unwrap());
    assert_eq!(store::list_for_rp(&conn, "example.com").unwrap().len(), 1, "restored by the user");
}

#[test]
fn all_accepted_hides_the_rest_of_the_account_and_brings_listed_ones_back() {
    let conn = crate::db::create_fresh().unwrap();
    seed_login(&conn, "e1");
    let keep = store::insert(&conn, "e1", &new_passkey("example.com", b"keep"), 1).unwrap().unwrap();
    let drop_ = store::insert(&conn, "e1", &new_passkey("example.com", b"drop"), 1).unwrap().unwrap();
    let mut other_user = new_passkey("example.com", b"other-user");
    other_user.user_handle = Some(vec![9, 9]);
    let other = store::insert(&conn, "e1", &other_user, 1).unwrap().unwrap();

    let out = store::sync_accepted(&conn, "example.com", &[1, 2, 3], &[b"keep".to_vec()], 70).unwrap();
    assert_eq!((out.hidden, out.restored), (1, 0));
    assert_eq!(hidden_of(&conn, &keep), None);
    assert_eq!(hidden_of(&conn, &drop_), Some(70));
    assert_eq!(hidden_of(&conn, &other), None, "another account is untouched");

    let out = store::sync_accepted(&conn, "example.com", &[1, 2, 3], &[b"keep".to_vec(), b"drop".to_vec()], 80).unwrap();
    assert_eq!((out.hidden, out.restored), (0, 1));
    assert_eq!(hidden_of(&conn, &drop_), None);

    // No user handle: nothing to match on.
    assert!(!store::sync_accepted(&conn, "example.com", &[], &[], 90).unwrap().changed());
}

#[test]
fn current_user_details_rename_the_account() {
    let conn = crate::db::create_fresh().unwrap();
    seed_login(&conn, "e1");
    let id = store::insert(&conn, "e1", &new_passkey("example.com", b"c"), 1).unwrap().unwrap();

    let out = store::update_user_details(&conn, "example.com", &[1, 2, 3], "new@example.com", "").unwrap();
    assert_eq!(out.renamed, 1);
    let m = store::get(&conn, &id).unwrap().unwrap();
    assert_eq!(m.user_name.as_deref(), Some("new@example.com"));
    assert_eq!(m.user_display_name.as_deref(), Some("Quokka"), "an empty value keeps the old one");

    assert!(!store::update_user_details(&conn, "example.com", &[1, 2, 3], "new@example.com", "Quokka").unwrap().changed(), "same values");
    assert!(!store::update_user_details(&conn, "example.com", &[7], "x", "y").unwrap().changed(), "another account");
    let long = "x".repeat(store::MAX_NAME_LEN + 1);
    assert!(!store::update_user_details(&conn, "example.com", &[1, 2, 3], &long, "").unwrap().changed());
}

#[test]
fn a_trashed_login_is_not_touched_by_signals() {
    let conn = crate::db::create_fresh().unwrap();
    seed_login(&conn, "e1");
    let id = store::insert(&conn, "e1", &new_passkey("example.com", b"c"), 1).unwrap().unwrap();
    conn.execute("UPDATE entries SET is_deleted = 1 WHERE id = 'e1'", []).unwrap();
    assert!(!store::hide_unknown(&conn, "example.com", b"c", 5).unwrap().changed());
    assert!(!store::sync_accepted(&conn, "example.com", &[1, 2, 3], &[], 5).unwrap().changed());
    assert!(!store::update_user_details(&conn, "example.com", &[1, 2, 3], "n", "d").unwrap().changed());
    assert_eq!(hidden_of(&conn, &id), None);
}

#[test]
fn eddsa_passkeys_and_prf_secrets_are_stored() {
    for (label, conn) in both_dbs() {
        seed_login(&conn, "pk-ed");
        let (key, _, _) = new_ed25519();
        let secret = new_prf_secret();
        let p = NewPasskey {
            algorithm: COSE_EDDSA,
            private_key: key.clone(),
            prf_secret: Some(secret.clone()),
            ..new_passkey("example.com", b"ed")
        };
        let id = store::insert(&conn, "pk-ed", &p, 1).unwrap().unwrap();
        assert_eq!(store::get(&conn, &id).unwrap().unwrap().algorithm, COSE_EDDSA, "[{label}]");
        assert_eq!(store::private_key(&conn, &id).unwrap().unwrap(), key, "[{label}]");
        assert_eq!(store::prf_secret(&conn, &id).unwrap().unwrap(), secret, "[{label}]");

        // Without a secret: no PRF.
        let plain = store::insert(&conn, "pk-ed", &new_passkey("example.com", b"es"), 1).unwrap().unwrap();
        assert!(store::prf_secret(&conn, &plain).unwrap().is_none(), "[{label}]");

        // A copy keeps both secrets.
        let full = store::full_for_entry(&conn, "pk-ed").unwrap();
        let (meta, secrets) = full.into_iter().find(|(m, _)| m.id == id).unwrap();
        let copy = NewPasskey::from_stored(&meta, secrets);
        assert_eq!((copy.algorithm, copy.private_key, copy.prf_secret), (COSE_EDDSA, key, Some(secret)), "[{label}]");

        // A secret of another length (a vault not written by Kokos) is none.
        conn.execute("UPDATE entry_passkeys SET prf_secret = x'0102' WHERE id = ?1", [&plain]).unwrap();
        assert!(store::prf_secret(&conn, &plain).unwrap().is_none(), "[{label}]");

        // A trashed login gives no secret out.
        conn.execute("UPDATE entries SET is_deleted = 1 WHERE id = 'pk-ed'", []).unwrap();
        assert!(store::prf_secret(&conn, &id).unwrap().is_none(), "[{label}]");
    }
}
