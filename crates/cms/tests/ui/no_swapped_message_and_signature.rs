use refineid_cms::x509::{
    MessageSignatureAlgorithm, SignedMessage, SpkiDer, UnvalidatedSignature, VerifyError,
};

fn misuse(
    spki: SpkiDer<'_>,
    message: SignedMessage<'_>,
    signature: UnvalidatedSignature<'_>,
) -> Result<(), VerifyError> {
    spki.verify_message_signature(MessageSignatureAlgorithm::EcdsaSha384Raw, signature, message)
}

fn main() {}
