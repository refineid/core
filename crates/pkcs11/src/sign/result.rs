// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Authentication outputs admitted under the requested signing scheme.

use crate::ck::{CKR_DEVICE_ERROR, CKR_MECHANISM_INVALID, CkRv};
use refineid_remote::{RsaPkcs1Hash, SignatureScheme};
use refineid_sign::{
    EcdsaP384, RsaPkcs1Sha256, RsaPkcs1Sha384, RsaPkcs1Sha512, RsaPssSha256, Signature,
};

/// PKCS#11 emits a single signature. The digest identity of each RSA
/// request survives the reader boundary. Raw ECDSA names no hash.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum AuthenticationSignature {
    RsaPssSha256(Signature<RsaPssSha256>),
    RsaSha256(Signature<RsaPkcs1Sha256>),
    RsaSha384(Signature<RsaPkcs1Sha384>),
    RsaSha512(Signature<RsaPkcs1Sha512>),
    EcdsaP384(Signature<EcdsaP384>),
}

impl AuthenticationSignature {
    /// The installed source returns wire bytes. Use the scheme of the
    /// request we sent, never a guess from the length of the reply.
    pub(crate) fn from_phone(scheme: SignatureScheme, reply: Vec<u8>) -> Result<Self, CkRv> {
        match scheme {
            SignatureScheme::RsaPkcs1(RsaPkcs1Hash::Sha256) => {
                Signature::from_card_bytes(reply).map(Self::RsaSha256)
            }
            SignatureScheme::RsaPkcs1(RsaPkcs1Hash::Sha384) => {
                Signature::from_card_bytes(reply).map(Self::RsaSha384)
            }
            SignatureScheme::RsaPkcs1(RsaPkcs1Hash::Sha512) => {
                Signature::from_card_bytes(reply).map(Self::RsaSha512)
            }
            SignatureScheme::EcdsaRaw(_) => Signature::from_card_bytes(reply).map(Self::EcdsaP384),
            SignatureScheme::RsaPssSha256 => {
                Signature::from_card_bytes(reply).map(Self::RsaPssSha256)
            }
            SignatureScheme::EcdsaHashed(_) => {
                return Err(CKR_MECHANISM_INVALID);
            }
        }
        .map_err(|_| CKR_DEVICE_ERROR)
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        match self {
            Self::RsaPssSha256(signature) => signature.as_bytes(),
            Self::RsaSha256(signature) => signature.as_bytes(),
            Self::RsaSha384(signature) => signature.as_bytes(),
            Self::RsaSha512(signature) => signature.as_bytes(),
            Self::EcdsaP384(signature) => signature.as_bytes(),
        }
    }
}
