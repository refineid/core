use refineid_digest::Sha256;
use refineid_remote::{SignaturePayload, SignatureRequest};

fn misuse(digest: Sha256) -> SignatureRequest {
    SignatureRequest {
        payload: SignaturePayload::RsaPssSha256(digest),
    }
}

fn main() {}
