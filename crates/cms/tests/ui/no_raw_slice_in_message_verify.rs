use refineid_cms::x509::{MessageSignatureAlgorithm, SpkiDer, UnvalidatedSignature, VerifyError};

fn misuse(
    spki: SpkiDer<'_>,
    message: &[u8],
    signature: UnvalidatedSignature<'_>,
) -> Result<(), VerifyError> {
    spki.verify_message_signature(MessageSignatureAlgorithm::RsaPkcs1Sha256, message, signature)
}

fn main() {}
