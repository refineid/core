// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{BackendFailure, SignRequest, SigningBackend};
use crate::reader::{Operation, ScsReader};
use crate::test_support::ScriptedBackend;
use crate::{KeyAlgorithm, SignOperation, SignPurpose};
use refineid_cms::x509::{OwnedCert, SignedMessage};
use refineid_digest::HashAlg;
use refineid_remote::DocumentReader;
use std::sync::atomic::{AtomicUsize, Ordering};

struct WrongMessage {
    selected: ScriptedBackend,
    reads: AtomicUsize,
    calls: AtomicUsize,
}

impl SigningBackend for WrongMessage {
    fn certificate_chain(&self, purpose: SignPurpose) -> Vec<OwnedCert> {
        assert_eq!(self.reads.fetch_add(1, Ordering::Relaxed), 0);
        self.selected.certificate_chain(purpose)
    }
    fn sign<'a>(
        &self,
        request: &'a SignRequest<'a>,
    ) -> Result<crate::VerifiedReply<'a>, BackendFailure> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        assert_eq!(request.operation(), SignOperation::Document);
        assert_eq!(
            request.effective_digest(),
            HashAlg::Sha256.digest(b"selected")
        );
        let wrong = refineid_cms::testkit::TestKey::rsa_2048().sign_raw_with(
            refineid_cms::signed_data::HashAlgorithm::Sha256,
            b"another document",
        );
        request.verify(refineid_cms::x509::UnvalidatedSignature::new(&wrong))
    }
}

#[test]
fn wrong_message_is_rejected_without_retry_or_reselection() {
    let backend = WrongMessage {
        selected: ScriptedBackend::serving(KeyAlgorithm::Rsa),
        reads: AtomicUsize::new(0),
        calls: AtomicUsize::new(0),
    };
    let reader = ScsReader::select(&backend, SignPurpose::Qualified, None).expect("selection");
    let result = (&reader)
        .bind(Operation::Direct {
            message: SignedMessage::new(b"selected"),
            hash: HashAlg::Sha256,
        })
        .run();
    assert!(matches!(result, Err(BackendFailure::SigningUnavailable(_))));
    assert_eq!(backend.calls.load(Ordering::Relaxed), 1);
}

#[test]
fn direct_selection_does_not_authorize_transaction_execution() {
    let backend = ScriptedBackend::serving(KeyAlgorithm::Rsa);
    let reader = ScsReader::select(&backend, SignPurpose::Qualified, None).expect("selection");
    let result = (&reader)
        .bind(Operation::Execute {
            message: SignedMessage::new(b"selected"),
            hash: HashAlg::Sha256,
        })
        .run();
    assert!(matches!(result, Err(BackendFailure::SigningUnavailable(_))));
    assert!(backend.signed().is_empty());
}

#[test]
fn same_curve_wrong_key_cannot_sign_a_handshake_transaction_or_cms() {
    use crate::transaction::AgreedTransaction;
    const ORIGIN: &str = "https://example.com";
    const SIGNED_AT: i64 = 1_700_000_000;
    const CONTENT: &[u8] = b"selected";
    const HASH: HashAlg = HashAlg::Sha384;
    let backend = ScriptedBackend::mismatched_key();
    let begin = ScsReader::begin(&backend, SignPurpose::Qualified, ORIGIN).expect("selection");
    assert!(matches!(
        (&begin)
            .bind(Operation::Begin {
                input: "handshake",
                hash: HASH
            })
            .run(),
        Err(BackendFailure::SigningUnavailable(_))
    ));
    // Independently model an agreement made before the key was switched.
    let agreement = AgreedTransaction::new(
        zeroize::Zeroizing::new([0; crate::values::TRANSACTION_KEY_LENGTH]),
        ORIGIN.to_owned(),
        SignPurpose::Qualified,
        String::new(),
        begin.fingerprint(),
    );
    let reader = ScsReader::resume(&backend, &agreement).expect("same certificate");
    assert!(matches!(
        (&reader)
            .bind(Operation::Execute {
                message: SignedMessage::new(CONTENT),
                hash: HASH,
            })
            .run(),
        Err(BackendFailure::SigningUnavailable(_))
    ));
    let plan = crate::cms::prepare_typed(
        HASH.digest(CONTENT),
        reader.leaf(),
        reader.issuers(),
        reader.algorithm(),
        SIGNED_AT,
    )
    .expect("CMS plan");
    assert!(plan.signed_data(&reader).is_err());
    let operations = backend
        .signed()
        .into_iter()
        .map(|call| call.operation)
        .collect::<Vec<_>>();
    assert_eq!(
        operations,
        [
            SignOperation::BeginHandshake,
            SignOperation::Document,
            SignOperation::CmsPades
        ]
    );
}
