use refineid_remote::{RemoteOperationError, SignatureRequest};

fn misuse(raw: Vec<u8>) -> Result<SignatureRequest, RemoteOperationError> {
    SignatureRequest::ecdsa_raw(raw)
}

fn main() {}
