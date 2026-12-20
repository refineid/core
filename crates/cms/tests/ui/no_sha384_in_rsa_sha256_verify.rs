use refineid_cms::container::{RsaPkcs1Sha256, Signature};
use refineid_cms::rsa::RsaPublicKey;
use refineid_digest::Sha384;

fn misuse(key: &RsaPublicKey, digest: Sha384, sig: &Signature<RsaPkcs1Sha256>) {
    let _ = key.verify_pkcs1v15_sha256_digest(digest, sig);
}

fn main() {}
