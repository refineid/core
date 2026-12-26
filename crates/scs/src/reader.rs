// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Translate a bound SCS operation into the platform backend request
//! exactly once. Transaction keys stay in the transaction manager.

use crate::backend::{BackendFailure, SignOperation, SignRequest, SigningBackend};
use crate::cms::DetachedCms;
use crate::purpose::SignPurpose;
use crate::transaction::AgreedTransaction;
use refineid_cms::x509::SignedMessage;
use refineid_digest::{HashAlg, SHA256_LEN};
use refineid_remote::DocumentReader;

/// Only public transaction facts cross the reader boundary.
pub(crate) struct Agreement<'a> {
    origin: &'a str,
    purpose: SignPurpose,
    leaf: [u8; SHA256_LEN],
}

impl<'a> From<&'a AgreedTransaction> for Agreement<'a> {
    fn from(state: &'a AgreedTransaction) -> Self {
        Self {
            origin: &state.origin,
            purpose: state.purpose,
            leaf: state.leaf_cert_sha256,
        }
    }
}

pub(crate) enum Operation<'a> {
    Direct {
        purpose: SignPurpose,
        origin: Option<&'a str>,
        message: SignedMessage<'a>,
        hash: HashAlg,
    },
    Begin {
        agreement: Agreement<'a>,
        input: &'a str,
        hash: HashAlg,
    },
    Execute {
        agreement: Agreement<'a>,
        message: SignedMessage<'a>,
        hash: HashAlg,
    },
    Cms {
        agreement: Agreement<'a>,
        plan: &'a DetachedCms,
    },
}

pub(crate) struct ScsReader<'a>(pub(crate) &'a dyn SigningBackend);

const fn kind(purpose: SignPurpose) -> SignOperation {
    match purpose {
        SignPurpose::Authentication => SignOperation::AuthenticationChallenge,
        SignPurpose::Qualified => SignOperation::Document,
    }
}

impl<'a> DocumentReader for ScsReader<'a> {
    type Request = Operation<'a>;
    type Output = Vec<u8>;
    type Error = BackendFailure;

    fn execute(&mut self, request: Self::Request) -> Result<Self::Output, Self::Error> {
        let (agreement, data, hash, operation, consent) = match request {
            Operation::Direct {
                purpose,
                origin,
                message,
                hash,
            } => {
                return self.0.sign(SignRequest {
                    purpose,
                    hash,
                    data: message.as_bytes().to_vec(),
                    origin: origin.map(str::to_owned),
                    operation: kind(purpose),
                    consent_digest: None,
                    expected_leaf_cert_sha256: None,
                });
            }
            Operation::Begin {
                agreement,
                input,
                hash,
            } => (
                agreement,
                input.as_bytes(),
                hash,
                SignOperation::BeginHandshake,
                None,
            ),
            Operation::Execute {
                agreement,
                message,
                hash,
            } => {
                let operation = kind(agreement.purpose);
                (agreement, message.as_bytes(), hash, operation, None)
            }
            Operation::Cms { agreement, plan } => {
                if agreement.purpose != SignPurpose::Qualified {
                    return Err(BackendFailure::SigningUnavailable(
                        "CMS requires the qualified key".to_owned(),
                    ));
                }
                let digest = plan.consent_digest();
                (
                    agreement,
                    plan.signed_attributes(),
                    digest.alg(),
                    SignOperation::CmsPades,
                    Some(digest),
                )
            }
        };
        self.0.sign(SignRequest {
            purpose: agreement.purpose,
            hash,
            data: data.to_vec(),
            origin: Some(agreement.origin.to_owned()),
            operation,
            consent_digest: consent.map(|digest| digest.as_bytes().to_vec()),
            expected_leaf_cert_sha256: Some(agreement.leaf),
        })
    }
}
