//! An account registered with an older evnx-crypto can still log in.
//!
//! The fixture holds an SRP verifier written by evnx-crypto 0.1.0, as stored in
//! `users.srp_verifier` for every account registered before the upgrade. The
//! client half runs on the evnx-crypto in Cargo.lock; the server half is the
//! `srp` crate exactly as `routes/auth.rs` uses it. A change in the password
//! derivation (Argon2id parameters, the domain tag, SRP's `x`) would lock every
//! existing user out, and this is the test that fails first.
//!
//! No database or cache: it runs anywhere `cargo test` does.

use std::collections::HashMap;

use sha2::Sha256;
use srp::{groups::G_2048, server::SrpServer};

const PASSWORD: &[u8] = b"correct horse battery staple";

fn fixture() -> HashMap<String, String> {
    include_str!("fixtures/srp-evnx-crypto-0.1.0.txt")
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(|l| {
            let (k, v) = l.split_once('=').expect("KEY=value");
            (k.to_string(), v.to_string())
        })
        .collect()
}

fn salt(f: &HashMap<String, String>) -> [u8; 32] {
    evnx_crypto::salt_from_base64(&f["SALT"]).expect("fixture salt")
}

#[test]
fn the_current_client_derives_the_stored_verifier() {
    let f = fixture();
    let salt = salt(&f);
    let pw = evnx_crypto::derive_srp_password(PASSWORD, &salt).unwrap();
    let v = evnx_crypto::compute_verifier(&f["EMAIL"], pw, salt).unwrap();
    assert_eq!(v.verifier_hex(), f["VERIFIER"]);
}

#[test]
fn an_old_verifier_accepts_the_current_client_and_refuses_a_wrong_password() {
    let f = fixture();
    let email = f["EMAIL"].as_str();
    let salt = salt(&f);
    let verifier = hex::decode(&f["VERIFIER"]).unwrap();

    // Server half, as `/auth/srp/init` and `/auth/srp/verify` run it.
    let server = SrpServer::<Sha256>::new(&G_2048);
    let b = [9u8; 64];
    let b_pub = server.compute_public_ephemeral(&b, &verifier);

    let pw = evnx_crypto::derive_srp_password(PASSWORD, &salt).unwrap();
    let eph = evnx_crypto::generate_client_ephemeral().unwrap();
    let proof = evnx_crypto::compute_client_proof(email, pw, &salt, &b_pub, &eph).unwrap();
    let sv = server.process_reply(&b, &verifier, &eph.public_a).unwrap();
    sv.verify_client(&proof.client_proof)
        .expect("the server accepts the current client's proof");
    evnx_crypto::verify_server_proof(sv.proof(), &proof)
        .expect("the current client accepts the server's proof");

    let wrong = evnx_crypto::derive_srp_password(b"not the password", &salt).unwrap();
    let eph = evnx_crypto::generate_client_ephemeral().unwrap();
    let proof = evnx_crypto::compute_client_proof(email, wrong, &salt, &b_pub, &eph).unwrap();
    let sv = server.process_reply(&b, &verifier, &eph.public_a).unwrap();
    assert!(sv.verify_client(&proof.client_proof).is_err());
}
