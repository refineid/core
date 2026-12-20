use refineid_digest::{EcdsaPrehash, EcdsaPrehashError};

fn misuse(raw: &[u8]) -> Result<EcdsaPrehash<'_>, EcdsaPrehashError> {
    EcdsaPrehash::from_unvalidated(raw)
}

fn main() {}
