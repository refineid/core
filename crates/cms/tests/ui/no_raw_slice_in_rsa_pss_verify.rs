use refineid_cms::container::{RsaPssSha256, Signature};
use refineid_cms::rsa::RsaPublicKey;

fn misuse(key: &RsaPublicKey, raw: &[u8], sig: &Signature<RsaPssSha256>) {
    let _ = key.verify_pss_sha256_digest(raw, sig);
}

fn main() {}
