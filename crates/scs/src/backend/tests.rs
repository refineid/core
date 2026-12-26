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
    fn sign(&self, mut request: SignRequest<'_>) -> Result<Vec<u8>, BackendFailure> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        assert_eq!(request.operation(), SignOperation::Document);
        assert_eq!(
            request.effective_digest(),
            HashAlg::Sha256.digest(b"selected")
        );
        request.message = SignedMessage::new(b"another document");
        self.selected.sign(request)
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
