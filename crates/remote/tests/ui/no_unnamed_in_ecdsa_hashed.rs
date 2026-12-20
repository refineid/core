use refineid_remote::{RemoteOperationError, SignatureRequest, UnnamedDigest};

fn misuse(digest: UnnamedDigest) -> Result<SignatureRequest, RemoteOperationError> {
    SignatureRequest::ecdsa_hashed(digest)
}

fn main() {}
