use refineid_cms::x509::VerifiableDigest;
use refineid_digest::Sha224;

fn misuse(digest: Sha224) -> VerifiableDigest {
    VerifiableDigest::EcdsaSha224(digest)
}

fn main() {}
