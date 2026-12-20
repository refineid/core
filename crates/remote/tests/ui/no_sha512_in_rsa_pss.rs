use refineid_digest::Sha512;
use refineid_remote::{RemoteOperationError, SignatureRequest};

fn misuse(digest: Sha512) -> Result<SignatureRequest, RemoteOperationError> {
    SignatureRequest::rsa_pss_sha256(digest)
}

fn main() {}
