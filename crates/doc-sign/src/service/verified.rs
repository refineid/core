// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Only a signature verified with the selected leaf reaches assembly.

use refineid_cms::x509::{
    EcCurve, MessageSignatureAlgorithm, OwnedCert, PublicKeyAlgorithm, SignedMessage,
    UnvalidatedSignature,
};

const RSA_2048_BITS: usize = 2048;
const RSA_3072_BITS: usize = 3072;
const BITS_PER_BYTE: usize = u8::BITS as usize;
const SCALAR_BYTES: usize = 48;
const COMPONENTS: usize = 2;

enum Value {
    Rsa2048([u8; RSA_2048_BITS / BITS_PER_BYTE]),
    Rsa3072([u8; RSA_3072_BITS / BITS_PER_BYTE]),
    P384([[u8; SCALAR_BYTES]; COMPONENTS]),
}

pub(crate) struct VerifiedSignature {
    certificate: OwnedCert,
    value: Value,
}

impl VerifiedSignature {
    pub(crate) fn verify(
        certificate: &OwnedCert,
        algorithm: MessageSignatureAlgorithm,
        message: SignedMessage<'_>,
        signature: UnvalidatedSignature<'_>,
    ) -> Result<Self, String> {
        let view = certificate.view();
        view.spki
            .verify_message_signature(algorithm, message, signature)
            .map_err(|error| error.to_string())?;
        let bytes = signature.as_bytes();
        let width = || "signature width disagrees with the verified key".to_owned();
        let value = match view.spki.algorithm() {
            PublicKeyAlgorithm::Rsa {
                modulus_bits: RSA_2048_BITS,
            } => Value::Rsa2048(bytes.try_into().map_err(|_| width())?),
            PublicKeyAlgorithm::Rsa {
                modulus_bits: RSA_3072_BITS,
            } => Value::Rsa3072(bytes.try_into().map_err(|_| width())?),
            PublicKeyAlgorithm::Ec(EcCurve::Secp384r1) => {
                let (parts, rest) = bytes.as_chunks::<SCALAR_BYTES>();
                if !rest.is_empty() {
                    return Err(width());
                }
                Value::P384(parts.try_into().map_err(|_| width())?)
            }
            _ => return Err("unsupported document signature key".to_owned()),
        };
        Ok(Self {
            certificate: certificate.clone(),
            value,
        })
    }

    pub(crate) const fn certificate(&self) -> &OwnedCert {
        &self.certificate
    }

    pub(crate) const fn as_bytes(&self) -> &[u8] {
        match &self.value {
            Value::Rsa2048(value) => value,
            Value::Rsa3072(value) => value,
            Value::P384(parts) => parts.as_flattened(),
        }
    }
}
