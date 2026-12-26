// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! One platform key, consent and response chain per SCS operation.

use crate::TransactionError;
use crate::backend::{BackendFailure, Consent, SignOperation, SignRequest, SigningBackend};
use crate::cms::DetachedCms;
use crate::purpose::{KeyAlgorithm, SignPurpose};
use crate::transaction::AgreedTransaction;
use refineid_cms::VerifiedSignature;
use refineid_cms::x509::{
    EcCurve, MessageSignatureAlgorithm as Algorithm, OwnedCert, PublicKeyAlgorithm, SignedMessage,
};
use refineid_digest::{HashAlg, Sha256};
use refineid_remote::DocumentReader;

pub(crate) enum Operation<'a> {
    Direct {
        message: SignedMessage<'a>,
        hash: HashAlg,
    },
    Begin {
        input: &'a str,
        hash: HashAlg,
    },
    Execute {
        message: SignedMessage<'a>,
        hash: HashAlg,
    },
    Cms {
        plan: &'a DetachedCms,
    },
}

enum Session<'a> {
    Direct(Option<&'a str>),
    Begin(&'a str),
    Resumed(&'a AgreedTransaction),
}

pub(crate) struct ScsReader<'a> {
    backend: &'a dyn SigningBackend,
    purpose: SignPurpose,
    leaf: OwnedCert,
    issuers: Vec<OwnedCert>,
    algorithm: KeyAlgorithm,
    session: Session<'a>,
}

impl<'a> ScsReader<'a> {
    pub(crate) fn select(
        backend: &'a dyn SigningBackend,
        purpose: SignPurpose,
        origin: Option<&'a str>,
    ) -> Result<Self, TransactionError> {
        Self::open(backend, purpose, Session::Direct(origin))
    }

    fn open(
        backend: &'a dyn SigningBackend,
        purpose: SignPurpose,
        session: Session<'a>,
    ) -> Result<Self, TransactionError> {
        let mut chain = backend.certificate_chain(purpose).into_iter();
        let leaf = chain.next().ok_or_else(|| {
            TransactionError::internal_error("signing backend returned no end-user certificate")
        })?;
        if let Session::Resumed(state) = &session
            && Sha256::of(&leaf.to_der()) != state.leaf_cert_sha256
        {
            return Err(TransactionError::forbidden(
                "signing certificate changed during transaction",
            ));
        }
        let key = leaf.view().spki.algorithm();
        if !VerifiedSignature::supports_key(key) {
            return Err(TransactionError::not_implemented("unsupported signing key"));
        }
        let algorithm = match key {
            PublicKeyAlgorithm::Rsa { .. } => KeyAlgorithm::Rsa,
            PublicKeyAlgorithm::Ec(EcCurve::Secp384r1) => KeyAlgorithm::Ecdsa,
            _ => return Err(TransactionError::not_implemented("unsupported signing key")),
        };
        Ok(Self {
            backend,
            purpose,
            leaf,
            issuers: chain.collect(),
            algorithm,
            session,
        })
    }

    pub(crate) fn begin(
        backend: &'a dyn SigningBackend,
        purpose: SignPurpose,
        origin: &'a str,
    ) -> Result<Self, TransactionError> {
        Self::open(backend, purpose, Session::Begin(origin))
    }

    pub(crate) fn resume(
        backend: &'a dyn SigningBackend,
        state: &'a AgreedTransaction,
    ) -> Result<Self, TransactionError> {
        Self::open(backend, state.purpose, Session::Resumed(state))
    }

    pub(crate) const fn algorithm(&self) -> KeyAlgorithm {
        self.algorithm
    }
    pub(crate) fn fingerprint(&self) -> Sha256 {
        Sha256::of(&self.leaf.to_der())
    }
    pub(crate) fn chain(&self) -> impl Iterator<Item = &OwnedCert> {
        core::iter::once(&self.leaf).chain(&self.issuers)
    }
    pub(crate) fn encoded_chain(&self) -> Vec<String> {
        self.chain()
            .map(|cert| crate::base64::encode(&cert.to_der()))
            .collect()
    }
    pub(crate) const fn leaf(&self) -> &OwnedCert {
        &self.leaf
    }
    pub(crate) fn issuers(&self) -> &[OwnedCert] {
        &self.issuers
    }
}

fn signature_algorithm(key: KeyAlgorithm, hash: HashAlg) -> Result<Algorithm, BackendFailure> {
    Ok(match (key, hash) {
        (KeyAlgorithm::Rsa, HashAlg::Sha256) => Algorithm::RsaPkcs1Sha256,
        (KeyAlgorithm::Rsa, HashAlg::Sha384) => Algorithm::RsaPkcs1Sha384,
        (KeyAlgorithm::Rsa, HashAlg::Sha512) => Algorithm::RsaPkcs1Sha512,
        (KeyAlgorithm::Ecdsa, HashAlg::Sha256) => Algorithm::EcdsaSha256Raw,
        (KeyAlgorithm::Ecdsa, HashAlg::Sha384) => Algorithm::EcdsaSha384Raw,
        (KeyAlgorithm::Ecdsa, HashAlg::Sha512) => Algorithm::EcdsaSha512Raw,
        (_, HashAlg::Sha1) => {
            return Err(BackendFailure::SigningUnavailable(
                "unsupported hash".into(),
            ));
        }
    })
}

impl<'a> DocumentReader for &'a ScsReader<'_> {
    type Request = Operation<'a>;
    type Output = VerifiedSignature;
    type Error = BackendFailure;

    fn execute(&mut self, operation: Operation<'a>) -> Result<Self::Output, Self::Error> {
        let origin = match (&self.session, &operation) {
            (Session::Direct(origin), Operation::Direct { .. }) => *origin,
            (Session::Begin(origin), Operation::Begin { .. }) => Some(*origin),
            (Session::Resumed(state), Operation::Execute { .. } | Operation::Cms { .. }) => {
                Some(state.origin.as_str())
            }
            _ => {
                return Err(BackendFailure::SigningUnavailable(
                    "operation does not match the selected transaction".into(),
                ));
            }
        };
        let kind = match self.purpose {
            SignPurpose::Authentication => SignOperation::AuthenticationChallenge,
            SignPurpose::Qualified => SignOperation::Document,
        };
        let attributes;
        let (operation, message, digest) = match operation {
            Operation::Direct { message, hash } | Operation::Execute { message, hash } => {
                (kind, message, Consent::Message(hash))
            }
            Operation::Begin { input, hash } => (
                SignOperation::BeginHandshake,
                SignedMessage::new(input.as_bytes()),
                Consent::Message(hash),
            ),
            Operation::Cms { plan } => {
                if self.purpose != SignPurpose::Qualified || plan.leaf() != &self.leaf {
                    return Err(BackendFailure::SigningUnavailable(
                        "CMS signing identity mismatch".into(),
                    ));
                }
                attributes = plan.signed_attributes().map_err(|_| {
                    BackendFailure::SigningUnavailable("CMS attributes unavailable".into())
                })?;
                (
                    SignOperation::CmsPades,
                    SignedMessage::new(&attributes),
                    Consent::Document(plan.consent_digest()),
                )
            }
        };
        let request = SignRequest {
            purpose: self.purpose,
            message,
            origin,
            algorithm: signature_algorithm(
                self.algorithm,
                match digest {
                    Consent::Message(hash) => hash,
                    Consent::Document(digest) => digest.alg(),
                },
            )?,
            operation,
            digest,
            leaf: &self.leaf,
        };
        self.backend.sign(&request)?.finish(&request)
    }
}
