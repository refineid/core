use refineid_digest::{SHA384_LEN, UnnamedDigest};

fn misuse(raw: [u8; SHA384_LEN]) -> UnnamedDigest {
    UnnamedDigest::from(raw)
}

fn main() {}
