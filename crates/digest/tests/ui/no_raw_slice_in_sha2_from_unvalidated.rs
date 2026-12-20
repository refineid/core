use refineid_digest::{DigestLengthMismatch, Sha2Alg, Sha2Digest};

fn misuse(raw: &[u8]) -> Result<Sha2Digest, DigestLengthMismatch> {
    Sha2Digest::from_unvalidated(Sha2Alg::Sha256, raw)
}

fn main() {}
