use refineid_digest::{EcdsaPrehash, Sha384};

fn consume_sha384(_digest: Sha384) {}

fn misuse(prehash: EcdsaPrehash<'_>) {
    consume_sha384(prehash);
}

fn main() {}
