use refineid_cms::x509::{SpkiDer, UnvalidatedSignature};
use refineid_digest::Sha384;

fn misuse(spki: SpkiDer<'_>, digest: Sha384, raw_sig: &[u8]) {
    let _ = spki.verify_ecdsa_digest_signature(digest, UnvalidatedSignature::new(raw_sig));
}

fn main() {}
