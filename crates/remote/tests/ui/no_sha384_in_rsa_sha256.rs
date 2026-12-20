use refineid_digest::Sha384;
use refineid_remote::{RemoteOperationError, SignatureRequest};

fn misuse(digest: Sha384) -> Result<SignatureRequest, RemoteOperationError> {
    SignatureRequest::rsa_pkcs1_sha256(digest)
}

fn main() {}
