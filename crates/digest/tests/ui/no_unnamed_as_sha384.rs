use refineid_digest::{Sha384, UnnamedDigest};

fn consume_sha384(_digest: Sha384) {}

fn misuse(unnamed: UnnamedDigest) {
    consume_sha384(unnamed);
}

fn main() {}
