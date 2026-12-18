// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    Duration, Instant, Patience, RemoteOffer, RemoteSignError, RemoteTokenSource,
    SessionCertificate, WakeGate,
};
use std::sync::Mutex;
use std::sync::mpsc::{Sender, channel};

/// The bound the tested gates grant a reading.
const TEST_WAIT: Duration = Duration::from_millis(200);
/// The tested gates' rest after a wait that raised the token.
const TEST_MEMO: Duration = Duration::from_millis(300);
/// The tested gates' rest after a wait that raised none.
const TEST_QUIET: Duration = Duration::from_millis(600);
/// How long into a wait an answering phone's session confirms the
/// card.
const ANSWERS_AFTER: Duration = Duration::from_millis(50);
/// What the scheduler may add to a reading beyond its wait.
const SCHEDULING_SLACK: Duration = Duration::from_millis(500);
/// Expected count of granted waits after a second reading wakes the gate.
const TWO_GRANTED_WAITS: usize = 2;

fn test_gate() -> WakeGate {
    WakeGate::new(TEST_WAIT, TEST_MEMO, TEST_QUIET)
}

/// A phone the gate is read against: its session confirms the card
/// `answers_after` into a wait long enough, or never, and it holds
/// a wait it cannot answer to its end, as a source must not exceed.
struct GatePhone {
    answers_after: Option<Duration>,
    raised: Mutex<bool>,
    waits: Mutex<Vec<Duration>>,
    /// Told when a reading starts a wait.
    began: Mutex<Option<Sender<()>>>,
}

impl GatePhone {
    fn new(answers_after: Option<Duration>) -> Self {
        Self {
            answers_after,
            raised: Mutex::new(false),
            waits: Mutex::new(Vec::new()),
            began: Mutex::new(None),
        }
    }

    fn offer(raised: bool) -> RemoteOffer {
        let cert_der = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/test-certs/fineid-intermediate-01-citizen-g4e.der"
        ))
        .expect("read test certificate fixture");
        RemoteOffer::new(
            crate::slot_kind::RemoteSlotId::parse(&"a5".repeat(crate::slot_kind::PAIR_ID_SIZE))
                .expect("valid pair id"),
            "Alpha Phone".to_owned(),
            refineid_remote::DisplayText::new("alpha-desk".to_owned()).expect("bounded text"),
            raised.then(|| SessionCertificate::new(&cert_der).expect("valid test certificate")),
        )
    }

    /// The waits granted that were not zero.
    fn granted(&self) -> Vec<Duration> {
        self.waits
            .lock()
            .expect("waits lock")
            .iter()
            .copied()
            .filter(|wait| !wait.is_zero())
            .collect()
    }
}

impl RemoteTokenSource for GatePhone {
    fn offered(&self, wait: Duration) -> Option<RemoteOffer> {
        self.waits.lock().expect("waits lock").push(wait);
        let raised = *self.raised.lock().expect("raised lock");
        if raised || wait.is_zero() {
            return Some(Self::offer(raised));
        }
        if let Some(began) = self.began.lock().expect("began lock").as_ref() {
            let _ = began.send(());
        }
        match self.answers_after {
            Some(after) if after <= wait => {
                std::thread::sleep(after);
                *self.raised.lock().expect("raised lock") = true;
                Some(Self::offer(true))
            }
            _ => {
                std::thread::sleep(wait);
                Some(Self::offer(false))
            }
        }
    }

    fn sign(
        &self,
        _pair_id: &crate::slot_kind::RemoteSlotId,
        _request: &refineid_remote::SignatureRequest,
        _context: &refineid_remote::DisplayText,
        _deadline: Duration,
    ) -> Result<Vec<u8>, RemoteSignError> {
        Err(RemoteSignError::Unreachable)
    }

    fn stop(&self) {}
}

fn carries_token(offer: Option<&RemoteOffer>) -> bool {
    offer.and_then(RemoteOffer::certificate).is_some()
}

/// A phone out of reach holds a reading no longer than the bound,
/// and the readings after it answer at once until the quiet ends;
/// then a reading may wait again.
#[test]
fn an_absent_phone_holds_one_reading_per_quiet() {
    let gate = test_gate();
    let phone = GatePhone::new(None);
    let started = Instant::now();
    assert!(!carries_token(gate.read(&phone, Patience::Wake).as_ref()));
    assert!(started.elapsed() < TEST_WAIT + SCHEDULING_SLACK);

    let again = Instant::now();
    assert!(!carries_token(gate.read(&phone, Patience::Wake).as_ref()));
    assert!(!carries_token(gate.read(&phone, Patience::Wake).as_ref()));
    assert!(again.elapsed() < SCHEDULING_SLACK);
    assert_eq!(phone.granted().len(), 1);
    assert!(phone.granted().iter().all(|wait| *wait <= TEST_WAIT));

    std::thread::sleep(TEST_QUIET);
    let _ = gate.read(&phone, Patience::Wake);
    assert_eq!(phone.granted().len(), TWO_GRANTED_WAITS);
}

/// A phone that answers raises the token within the bound, and the
/// readings after it are granted no wait until the memo ends.
#[test]
fn a_raised_token_answers_the_readings_after_it_at_once() {
    let gate = test_gate();
    let phone = GatePhone::new(Some(ANSWERS_AFTER));
    let started = Instant::now();
    assert!(carries_token(gate.read(&phone, Patience::Wake).as_ref()));
    assert!(started.elapsed() < TEST_WAIT);
    assert!(carries_token(gate.read(&phone, Patience::Wake).as_ref()));
    assert_eq!(phone.granted().len(), 1);

    std::thread::sleep(TEST_MEMO);
    assert!(carries_token(gate.read(&phone, Patience::Wake).as_ref()));
    assert_eq!(phone.granted().len(), TWO_GRANTED_WAITS);
}

/// A reading that arrives while another waits shares that wait:
/// it answers within the bound from its own start, and starts no
/// wait of its own.
#[test]
fn a_reading_during_a_wait_shares_it() {
    let gate = std::sync::Arc::new(test_gate());
    let phone = std::sync::Arc::new(GatePhone::new(None));
    let (began, waiting) = channel();
    *phone.began.lock().expect("began lock") = Some(began);
    let first = {
        let gate = std::sync::Arc::clone(&gate);
        let phone = std::sync::Arc::clone(&phone);
        std::thread::spawn(move || gate.read(phone.as_ref(), Patience::Wake))
    };
    waiting.recv().expect("the first reading waits");
    let started = Instant::now();
    assert!(!carries_token(
        gate.read(phone.as_ref(), Patience::Wake).as_ref()
    ));
    assert!(started.elapsed() < TEST_WAIT + SCHEDULING_SLACK);
    assert!(!carries_token(
        first.join().expect("first reading").as_ref()
    ));
    assert_eq!(phone.granted().len(), 1);
}

/// A reading that must not block is granted no wait, even with the
/// gate open.
#[test]
fn a_reading_that_must_not_block_waits_for_nothing() {
    let gate = test_gate();
    let phone = GatePhone::new(None);
    let started = Instant::now();
    assert!(!carries_token(gate.read(&phone, Patience::AtOnce).as_ref()));
    assert!(started.elapsed() < SCHEDULING_SLACK);
    assert!(phone.granted().is_empty());
}
use crate::ck::{
    CKR_DEVICE_ERROR, CKR_DEVICE_REMOVED, CKR_FUNCTION_CANCELED, CKR_MECHANISM_INVALID,
    CKR_PIN_INCORRECT, CKR_PIN_LOCKED, CKR_TOKEN_NOT_PRESENT,
};

#[test]
fn every_error_maps_as_the_table_says() {
    let expected = [
        (RemoteSignError::Unreachable, CKR_DEVICE_REMOVED),
        (RemoteSignError::Withdrawn, CKR_DEVICE_REMOVED),
        (RemoteSignError::CardAbsent, CKR_TOKEN_NOT_PRESENT),
        (RemoteSignError::Cancelled, CKR_FUNCTION_CANCELED),
        (RemoteSignError::Expired, CKR_FUNCTION_CANCELED),
        (RemoteSignError::CredentialRejected, CKR_PIN_INCORRECT),
        (RemoteSignError::CredentialLocked, CKR_PIN_LOCKED),
        (RemoteSignError::Unsupported, CKR_MECHANISM_INVALID),
        (RemoteSignError::Ambiguous, CKR_DEVICE_ERROR),
    ];
    assert_eq!(expected.len(), RemoteSignError::ALL.len());
    for (error, rv) in expected {
        assert_eq!(error.ck_rv(), rv, "{error}");
        assert!(RemoteSignError::ALL.contains(&error));
    }
}

#[test]
fn session_certificate_rejects_non_der() {
    assert!(SessionCertificate::new(b"confirmed certificate").is_err());
}
