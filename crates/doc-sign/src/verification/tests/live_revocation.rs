// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Live OCSP and CRL revocation lookup verification tests.

use super::archive_helpers::{EXPIRED, verify_expired};
use super::fixtures::{
    DIRECT_SIGNER_SERIAL, ENDS, NOW, REVOKED_LATER, ROOT, STAMPED, Signer, Stamp,
    TWO_OCSP_RESPONDERS, anchor, only, verify_under,
};
use super::world::World;
use crate::testkit::{OcspSpec, ResponderName, day, ocsp_response, tlv};
use crate::validation::ValidationMaterial;
use crate::verification::{AnchorRole, DocumentReport, Revocation, TrustAnchors};
use refineid_cms::x509::OwnedCert;

/// What a scripted OCSP responder answers, in turn.
#[derive(Debug, Clone, Copy)]
enum Responder {
    /// Bytes that are no OCSP response.
    Garbage,
    /// A good answer echoing the request's nonce, produced on the day.
    Good(u8),
    /// A revoked answer echoing the request's nonce.
    Revoked(u8),
    /// A good answer whose nonce is not the request's.
    ChangedNonce,
    /// A good pre-produced answer that echoes no nonce.
    NoNonce,
}

/// Bytes a responder returns that are no OCSP response.
const NOT_AN_ANSWER: &[u8] = b"not an answer";
/// A nonce no request carried.
const OTHER_NONCE: &[u8] = b"another request's nonce";

/// The value of the nonce extension `request` carries: the content of
/// its `extnValue` (RFC 8954 sec.2.1).
fn request_nonce(request: &[u8]) -> Vec<u8> {
    let oid = crate::ocsp::OID_OCSP_NONCE.as_bytes();
    let at = request
        .windows(oid.len())
        .position(|window| window == oid)
        .expect("the request carries a nonce")
        .saturating_add(oid.len());
    refineid_ber::BerTlvAny::parse(&request[at..])
        .expect("extnValue")
        .value()
        .to_vec()
}

/// Answers from scripted responders, counting the exchanges.
struct ScriptedAnswers<'w> {
    world: &'w World,
    ocsp: Vec<Responder>,
    crls: Vec<Vec<u8>>,
    ocsp_asked: core::cell::Cell<usize>,
    crl_asked: core::cell::Cell<usize>,
}

impl<'w> ScriptedAnswers<'w> {
    fn new(world: &'w World, ocsp: Vec<Responder>, crls: Vec<Vec<u8>>) -> Self {
        Self {
            world,
            ocsp,
            crls,
            ocsp_asked: core::cell::Cell::new(0),
            crl_asked: core::cell::Cell::new(0),
        }
    }

    /// The root's answer about the direct signer, echoing `nonce`.
    fn root_answer(&self, nonce: Option<&[u8]>, revoked: Option<u8>, produced: u8) -> Vec<u8> {
        let nonce_oid = crate::ocsp::OID_OCSP_NONCE;
        let issuer = OwnedCert::from_der(&self.world.root).expect("issuer parses");
        ocsp_response(&OcspSpec {
            responder_key: &self.world.root_key,
            responder: ResponderName::ByName(ROOT),
            issuer: &issuer,
            serial: DIRECT_SIGNER_SERIAL,
            revoked: revoked.map(day),
            produced_at: day(produced),
            this_update: day(produced),
            next_update: None,
            embedded: Vec::new(),
            cert_id: crate::testkit::CertIdAlgorithm::Sha1,
            revocation_reason: None,
            response_extensions: nonce
                .map(|nonce| {
                    crate::testkit::extension(
                        refineid_cms::oid::Oid::const_new(nonce_oid.as_bytes()),
                        false,
                        nonce,
                    )
                })
                .into_iter()
                .collect(),
        })
    }
}

impl crate::verification::live::AnswerSource for ScriptedAnswers<'_> {
    fn ocsp(&self, _url: &crate::uri::Uri, request: &[u8]) -> Option<Vec<u8>> {
        let turn = self.ocsp_asked.get();
        self.ocsp_asked.set(turn.saturating_add(1));
        let echoed = request_nonce(request);
        Some(match *self.ocsp.get(turn)? {
            Responder::Garbage => NOT_AN_ANSWER.to_vec(),
            Responder::Good(produced) => self.root_answer(Some(&echoed), None, produced),
            Responder::Revoked(on) => self.root_answer(Some(&echoed), Some(on), NOW),
            Responder::ChangedNonce => self.root_answer(
                Some(&tlv(crate::testkit::OCTET_STRING, OTHER_NONCE)),
                None,
                NOW,
            ),
            Responder::NoNonce => self.root_answer(None, None, NOW),
        })
    }

    fn crl(&self, _url: &crate::uri::Uri) -> Option<Vec<u8>> {
        let turn = self.crl_asked.get();
        self.crl_asked.set(turn.saturating_add(1));
        self.crls.get(turn).cloned()
    }
}

/// The direct signer's PDF, unstamped, judged at [`NOW`].
fn unstamped_direct(world: &World) -> DocumentReport {
    let pdf = world.pdf(Signer::Direct, Stamp::None, &ValidationMaterial::default());
    world.verify(pdf).expect("report")
}

#[test]
fn a_live_lookup_judges_what_the_responders_answer() {
    let world = World::new();
    let anchors = world.anchors();
    let report = unstamped_direct(&world);
    let signature = only(&report);
    assert_eq!(signature.revocation(), Revocation::Unavailable);
    for (what, ocsp, expected) in [
        (
            "good",
            vec![Responder::Good(NOW)],
            Revocation::Good { at: day(NOW) },
        ),
        (
            "revoked",
            vec![Responder::Revoked(REVOKED_LATER)],
            Revocation::Revoked {
                at: day(REVOKED_LATER),
                reason: None,
            },
        ),
        ("silent", Vec::new(), Revocation::Unavailable),
    ] {
        let source = ScriptedAnswers::new(&world, ocsp, Vec::new());
        let live =
            crate::verification::live::live_revocation_from(signature, &anchors, day(NOW), &source);
        assert_eq!(live, expected, "{what}");
    }
}

#[test]
fn a_live_lookup_asks_the_next_responder_after_one_that_does_not_hold_up() {
    let world = World::new();
    let anchors = world.anchors();
    let report = unstamped_direct(&world);
    let source = ScriptedAnswers::new(
        &world,
        vec![Responder::Garbage, Responder::Good(NOW)],
        Vec::new(),
    );
    let live =
        crate::verification::live::live_revocation_from(only(&report), &anchors, day(NOW), &source);
    assert_eq!(live, Revocation::Good { at: day(NOW) });
    assert_eq!(
        source.ocsp_asked.get(),
        TWO_OCSP_RESPONDERS,
        "both responders were asked"
    );
    assert_eq!(
        source.crl_asked.get(),
        1,
        "all bounded sources are checked so a revocation outweighs an earlier good answer"
    );
}

#[test]
fn a_live_revoked_crl_overrides_an_earlier_good_ocsp() {
    let world = World::new();
    let anchors = world.anchors();
    let report = unstamped_direct(&world);
    let list = crate::testkit::crl(
        ROOT,
        &world.root_key,
        day(NOW),
        Some(day(ENDS)),
        &[DIRECT_SIGNER_SERIAL],
        day(REVOKED_LATER),
    );
    let source = ScriptedAnswers::new(
        &world,
        vec![Responder::Good(NOW), Responder::Good(NOW)],
        vec![list],
    );
    let live =
        crate::verification::live::live_revocation_from(only(&report), &anchors, day(NOW), &source);
    assert_eq!(
        live,
        Revocation::Revoked {
            at: day(REVOKED_LATER),
            reason: None,
        }
    );
    assert_eq!(source.ocsp_asked.get(), TWO_OCSP_RESPONDERS);
    assert_eq!(source.crl_asked.get(), 1);
}

#[test]
fn a_live_lookup_falls_back_to_the_crl_when_no_responder_holds_up() {
    let world = World::new();
    let anchors = world.anchors();
    let report = unstamped_direct(&world);
    let list = crate::testkit::crl(
        ROOT,
        &world.root_key,
        day(NOW),
        Some(day(ENDS)),
        &[DIRECT_SIGNER_SERIAL],
        day(REVOKED_LATER),
    );
    let source = ScriptedAnswers::new(
        &world,
        vec![Responder::Garbage, Responder::Garbage],
        vec![list],
    );
    let live =
        crate::verification::live::live_revocation_from(only(&report), &anchors, day(NOW), &source);
    assert_eq!(
        live,
        Revocation::Revoked {
            at: day(REVOKED_LATER),
            reason: None,
        }
    );
    assert_eq!(source.ocsp_asked.get(), TWO_OCSP_RESPONDERS);
    assert_eq!(source.crl_asked.get(), 1);
}

#[test]
fn a_live_answer_whose_nonce_changed_is_no_answer() {
    let world = World::new();
    let anchors = world.anchors();
    let report = unstamped_direct(&world);
    let source = ScriptedAnswers::new(&world, vec![Responder::ChangedNonce], Vec::new());
    let live =
        crate::verification::live::live_revocation_from(only(&report), &anchors, day(NOW), &source);
    assert_eq!(live, Revocation::Unavailable);
}

#[test]
fn a_live_answer_that_echoes_no_nonce_is_an_answer() {
    let world = World::new();
    let anchors = world.anchors();
    let report = unstamped_direct(&world);
    let source = ScriptedAnswers::new(&world, vec![Responder::NoNonce], Vec::new());
    let live =
        crate::verification::live::live_revocation_from(only(&report), &anchors, day(NOW), &source);
    assert_eq!(live, Revocation::Good { at: day(NOW) });
}

#[test]
fn a_live_lookup_judges_the_path_at_the_proof_of_existence() {
    let world = World::new();
    let anchors = world.anchors();
    let pdf = world.pdf(
        Signer::Direct,
        Stamp::Anchored,
        &ValidationMaterial::default(),
    );
    let report = verify_expired(pdf, &anchors);
    let signature = only(&report);
    assert_eq!(signature.validation_time(), day(STAMPED));
    assert!(signature.chain_anchored());
    // Answered on the signer's last valid day, asked a day later.
    let source = ScriptedAnswers::new(&world, vec![Responder::Good(ENDS)], Vec::new());
    let live =
        crate::verification::live::live_revocation_from(signature, &anchors, day(EXPIRED), &source);
    assert_eq!(
        live,
        Revocation::Good { at: day(ENDS) },
        "the signer expired before now and was valid at the proven time"
    );
}

#[test]
fn a_live_lookup_asks_nothing_for_an_unanchored_chain() {
    let world = World::new();
    let pdf = world.pdf(Signer::Direct, Stamp::None, &ValidationMaterial::default());
    let strangers = TrustAnchors::new(vec![anchor(
        &world.stranger,
        AnchorRole::CertificateIssuing,
    )]);
    let report = verify_under(pdf, &strangers).expect("report");
    let source = ScriptedAnswers::new(&world, vec![Responder::Revoked(REVOKED_LATER)], Vec::new());
    let live = crate::verification::live::live_revocation_from(
        only(&report),
        &strangers,
        day(NOW),
        &source,
    );
    assert_eq!(live, Revocation::Unavailable);
    assert_eq!(source.ocsp_asked.get(), 0);
}
