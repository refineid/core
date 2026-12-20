use refineid_digest::Sha224;
use refineid_remote::RsaPkcs1Digest;

fn misuse(digest: Sha224) -> RsaPkcs1Digest {
    RsaPkcs1Digest::from(digest)
}

fn main() {}
