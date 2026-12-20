use refineid_cms::x509::{SpkiDer, VerifiableDigest};
use refineid_digest::Sha256;

fn misuse(spki: SpkiDer<'_>, digest: Sha256, raw_sig: &[u8]) {
    let _ = spki.verify_digest_signature(VerifiableDigest::RsaPkcs1Sha256(digest), raw_sig);
}

fn main() {}
