// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

pub(super) use super::{
    FineidCardObservation, ModuleState, ReaderIdentity, SlotRecord, session_state,
};

pub(super) use crate::ck::{
    CKF_RW_SESSION, CKF_SERIAL_SESSION, CKS_RO_PUBLIC_SESSION, CKS_RO_USER_FUNCTIONS,
    CKS_RW_USER_FUNCTIONS, CkSlotId,
};

pub(super) use crate::pin::PinBytes;

pub(super) use crate::slot_kind::{PAIR_ID_SIZE, RemoteSlotId, SlotKind};

pub(super) use refineid_pcsc::ReaderId;

pub(super) use refineid_remote::DisplayText;

mod insertions;
mod registry;
pub(crate) use insertions::check_suspended_offer;
mod part_1;

mod part_2;

/// Build module state without touching hardware by injecting a
/// fixed slot table. Every slot is a local PC/SC reader, which is
/// the only kind the PC/SC enumeration border can admit.
fn state_with_slots(names: &[&str]) -> ModuleState {
    let mut slots = Vec::new();
    let mut next: CkSlotId = 1;
    for name in names {
        slots.push(SlotRecord {
            id: next,
            kind: SlotKind::Local {
                reader: ReaderId::new((*name).to_owned()),
            },
            card_present: true,
            reader_identity: ReaderIdentity::default(),
        });
        next = next.saturating_add(1);
    }
    ModuleState::from_parts_for_test(slots, next)
}

/// A pairing admitted by the host's source, for the remote-slot
/// assertions.
fn remote_slot(pair_hex: &str) -> SlotRecord {
    SlotRecord {
        id: 1,
        kind: SlotKind::Remote {
            pair_id: RemoteSlotId::parse(pair_hex).expect("valid pair id"),
            label: "Alpha Phone".to_owned(),
            context: DisplayText::new("alpha-desk".to_owned()).expect("bounded text"),
        },
        card_present: true,
        reader_identity: ReaderIdentity::default(),
    }
}

/// A source whose offer the test scripts, counting every call.
struct ScriptedSource {
    offer: std::sync::Mutex<Option<crate::remote::RemoteOffer>>,
    offered_calls: std::sync::atomic::AtomicUsize,
    sign_calls: std::sync::atomic::AtomicUsize,
}

impl ScriptedSource {
    fn offering(offer: Option<crate::remote::RemoteOffer>) -> Self {
        Self {
            offer: std::sync::Mutex::new(offer),
            offered_calls: std::sync::atomic::AtomicUsize::new(0),
            sign_calls: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    fn set(&self, offer: Option<crate::remote::RemoteOffer>) {
        *self.offer.lock().expect("offer lock") = offer;
    }

    fn offered_calls(&self) -> usize {
        self.offered_calls.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn sign_calls(&self) -> usize {
        self.sign_calls.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl crate::remote::RemoteTokenSource for ScriptedSource {
    fn offered(&self, _wait: core::time::Duration) -> Option<crate::remote::RemoteOffer> {
        self.offered_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.offer.lock().expect("offer lock").clone()
    }

    fn sign(
        &self,
        _pair_id: &RemoteSlotId,
        _request: &refineid_remote::SignatureRequest,
        _context: &DisplayText,
        _deadline: core::time::Duration,
    ) -> Result<Vec<u8>, crate::remote::RemoteSignError> {
        self.sign_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Err(crate::remote::RemoteSignError::Unreachable)
    }

    fn stop(&self) {}
}

fn session_fixture(name: &str) -> crate::remote::SessionCertificate {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("test-certs")
        .join(name);
    let der = std::fs::read(path).expect("read test certificate");
    crate::remote::SessionCertificate::new(&der).expect("session certificate")
}

fn offered_cert() -> crate::remote::SessionCertificate {
    session_fixture("fineid-intermediate-01-citizen-g4e.der")
}

fn replacement_cert() -> crate::remote::SessionCertificate {
    session_fixture("dvv-gov-root-ca-g3-ecc.der")
}

fn offer(
    pair_hex: &str,
    certificate: Option<&crate::remote::SessionCertificate>,
) -> crate::remote::RemoteOffer {
    crate::remote::RemoteOffer::new(
        RemoteSlotId::parse(pair_hex).expect("valid pair id"),
        "Alpha Phone".to_owned(),
        DisplayText::new("alpha-desk".to_owned()).expect("bounded text"),
        certificate.cloned(),
    )
}

/// Scripted [`SlotProber`]: one card-present reader whose
/// probe / object-build answers are fixed by the test.
struct ScriptedProber {
    observation: FineidCardObservation,
    objects_ok: bool,
}

/// The insertion and removal count a reader that saw no card move
/// keeps reporting.
const STEADY_READER_EVENTS: u32 = 0;

/// A reader whose probe and physical event count are independent.
struct CountingProber {
    reader: &'static str,
    card_events: u32,
    observation: FineidCardObservation,
    certificate: Option<refineid_cms::x509::OwnedCert>,
}

impl super::SlotProber for CountingProber {
    fn enumerate(&self) -> Result<Vec<refineid_pcsc::ReaderInfo>, super::CkRv> {
        Ok(vec![refineid_pcsc::ReaderInfo {
            id: refineid_pcsc::ReaderId::new(self.reader.to_owned()),
            card_present: true,
            card_mute: false,
            card_events: self.card_events,
        }])
    }

    fn probe(
        &self,
        _reader: &refineid_pcsc::ReaderId,
        _profile: Option<refineid_card_ops::document::AuthenticationProfile>,
        _chip: Option<&refineid_pkcs15::TokenSerial>,
    ) -> FineidCardObservation {
        self.observation
    }

    fn build_objects(
        &self,
        _scan: &refineid_card_ops::document::LocalScan,
        _reader: &refineid_pcsc::ReaderInfo,
        _profile: &mut Option<refineid_card_ops::document::AuthenticationProfile>,
    ) -> Result<(crate::token::TokenObjects, ReaderIdentity), super::CkRv> {
        let cert = self
            .certificate
            .clone()
            .ok_or(crate::ck::CKR_DEVICE_ERROR)?;
        crate::token::admitted_token(cert).map(|objects| (objects, ReaderIdentity::default()))
    }
}

struct EmptyProber(Result<(), super::CkRv>);

impl super::SlotProber for EmptyProber {
    fn enumerate(&self) -> Result<Vec<refineid_pcsc::ReaderInfo>, super::CkRv> {
        self.0?;
        Ok(Vec::new())
    }

    fn probe(
        &self,
        _reader: &refineid_pcsc::ReaderId,
        _profile: Option<refineid_card_ops::document::AuthenticationProfile>,
        _chip: Option<&refineid_pkcs15::TokenSerial>,
    ) -> FineidCardObservation {
        FineidCardObservation::Absent
    }

    fn build_objects(
        &self,
        _scan: &refineid_card_ops::document::LocalScan,
        _reader: &refineid_pcsc::ReaderInfo,
        _profile: &mut Option<refineid_card_ops::document::AuthenticationProfile>,
    ) -> Result<(crate::token::TokenObjects, ReaderIdentity), super::CkRv> {
        Err(crate::ck::CKR_DEVICE_ERROR)
    }
}

impl super::SlotProber for ScriptedProber {
    fn enumerate(&self) -> Result<Vec<refineid_pcsc::ReaderInfo>, super::CkRv> {
        Ok(vec![refineid_pcsc::ReaderInfo {
            id: refineid_pcsc::ReaderId::new("Scripted Reader".to_owned()),
            card_present: true,
            card_mute: false,
            card_events: STEADY_READER_EVENTS,
        }])
    }

    fn probe(
        &self,
        _reader: &refineid_pcsc::ReaderId,
        _profile: Option<refineid_card_ops::document::AuthenticationProfile>,
        _chip: Option<&refineid_pkcs15::TokenSerial>,
    ) -> FineidCardObservation {
        self.observation
    }

    fn build_objects(
        &self,
        _scan: &refineid_card_ops::document::LocalScan,
        _reader: &refineid_pcsc::ReaderInfo,
        _profile: &mut Option<refineid_card_ops::document::AuthenticationProfile>,
    ) -> Result<(crate::token::TokenObjects, ReaderIdentity), super::CkRv> {
        // A scripted prober cannot mint real TokenObjects (they
        // parse a certificate); the tests below only exercise
        // REFUSAL paths, so `objects_ok` must stay false.
        assert!(
            !self.objects_ok,
            "scripted prober cannot produce TokenObjects"
        );
        Err(crate::ck::CKR_DEVICE_ERROR)
    }
}

struct ScriptedProbeTransport {
    steps: Vec<(Vec<u8>, Result<refineid_apdu::ResponseApdu, &'static str>)>,
    cursor: usize,
}

impl ScriptedProbeTransport {
    fn new(steps: Vec<(Vec<u8>, Result<refineid_apdu::ResponseApdu, &'static str>)>) -> Self {
        Self { steps, cursor: 0 }
    }

    fn assert_drained(&self) {
        assert_eq!(
            self.cursor,
            self.steps.len(),
            "all scripted probe steps must be consumed"
        );
    }
}

impl refineid_apdu::CardTransport for ScriptedProbeTransport {
    type Error = &'static str;

    fn transmit(
        &mut self,
        command: &refineid_apdu::CommandApdu,
    ) -> Result<refineid_apdu::TransportOutcome, Self::Error> {
        let (expected, reply) = self
            .steps
            .get(self.cursor)
            .expect("scripted probe transport exhausted");
        assert_eq!(
            expected.as_slice(),
            command.as_bytes(),
            // codeql[rust/cleartext-logging]: Unit-test assertion on a non-credential probe APDU.
            "unexpected probe APDU at step {}",
            self.cursor
        );
        self.cursor += 1;
        Ok(refineid_apdu::TransportOutcome::Response(reply.clone()?))
    }

    fn transmit_credential(
        &mut self,
        _command: refineid_apdu::CredentialCommand,
    ) -> Result<refineid_apdu::TransportOutcome, Self::Error> {
        std::panic::panic_any("probe must never transmit a credential command")
    }
}

fn probe_reply(body: &[u8], sw: refineid_apdu::StatusWord) -> refineid_apdu::ResponseApdu {
    let [sw1, sw2] = sw.as_u16().to_be_bytes();
    refineid_apdu::ResponseApdu {
        body: body.to_vec(),
        sw1,
        sw2,
    }
}
