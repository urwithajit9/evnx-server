//! The server's transport hash is the one clients compute.
//!
//! `services::transport::transport_hash` is a copy of `evnx_crypto::blob_hash`
//! (BLAKE3, lowercase hex). A push declares the hash and the server checks it;
//! if the two drifted, every push would be refused.

#[test]
fn the_server_and_the_client_hash_a_blob_the_same_way() {
    for blob in [
        &b""[..],
        b"x",
        &[0u8; 1024][..],
        b"nonce-and-ciphertext\x00\xff",
    ] {
        assert_eq!(
            evnx_server::services::transport::transport_hash(blob),
            evnx_crypto::blob_hash(blob)
        );
    }
}
