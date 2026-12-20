use refineid_digest::{EcdsaPrehash, SHA384_LEN};

fn misuse(raw: &[u8; SHA384_LEN]) -> EcdsaPrehash<'_> {
    EcdsaPrehash::from(raw.as_slice())
}

fn main() {}
