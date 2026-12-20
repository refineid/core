use refineid_cms::x509::{SpkiDer, UnvalidatedSignature};

fn misuse(spki: SpkiDer<'_>, raw_digest: &[u8], raw_sig: &[u8]) {
    let _ = spki.verify_ecdsa_digest_signature(raw_digest, UnvalidatedSignature::new(raw_sig));
}

fn main() {}
