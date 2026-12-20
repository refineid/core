use refineid_cms::container::{RsaPkcs1Sha256, Signature};
use refineid_cms::rsa::RsaPublicKey;
use refineid_digest::SHA256_LEN;

fn misuse(key: &RsaPublicKey, raw: &[u8; SHA256_LEN], sig: &Signature<RsaPkcs1Sha256>) {
    let _ = key.verify_pkcs1v15_sha256_digest(raw, sig);
}

fn main() {}
