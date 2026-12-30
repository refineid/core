// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::serve;
use crate::{
    Can, CardOperation, Challenge, CitizenNfc, Failure, LocalDocumentReader, LocalLogin,
    LoginDigest, Origin, OwnedCert, Platform, Proof, RemoteOffer, RemoteSource, Request,
};
use base64ct::{Base64, Encoding as _};
use refineid_card_ops::document::{
    AuthenticationKey, PAIR_ID_SIZE, RemoteSlotId, SessionCertificate,
};
use refineid_cms::testkit::{CertificateSpec, TestCurve, TestKey, certificate};
use refineid_cms::x509::DateTime;
use refineid_pcsc::{PcscCard, ReaderAccessCap, ReaderBackend, ReaderId, ReaderInfo};
use refineid_remote::DisplayText;
use serde_json::Value;
use std::cell::Cell;

const SITE: &str = "https://example.test";
const NONCE: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqr";

fn frames(payload: &[u8]) -> (Value, Value) {
    let len = u32::try_from(payload.len()).expect("test request");
    let mut input = len.to_ne_bytes().to_vec();
    input.extend_from_slice(payload);
    let mut output = Vec::new();
    let platform = Phone::new(Outcome::NoRequest);
    serve(
        input.as_slice(),
        &mut output,
        "https://example.test/v",
        &platform,
    )
    .expect("pipe");
    let mut rest = output.as_slice();
    let mut take = || {
        let prefix: [u8; size_of::<u32>()] = rest
            .split_off(..size_of::<u32>())
            .expect("frame header")
            .try_into()
            .expect("header");
        let size = usize::try_from(u32::from_ne_bytes(prefix)).expect("size");
        serde_json::from_slice::<Value>(rest.split_off(..size).expect("frame length"))
            .expect("reply")
    };
    let result = (take(), take());
    assert!(rest.is_empty());
    assert_eq!(platform.calls.get(), 0);
    result
}

#[test]
fn handshake_and_quit_touch_no_card() {
    let (hello, reply) = frames(br#"{"command":"quit","arguments":{}}"#);
    assert_eq!(hello["version"], "2.6.0");
    assert_eq!(reply, Value::Object(serde_json::Map::new()));
}

#[test]
fn reject_ambiguous_commands_and_caller_digests_without_touching_a_card() {
    for frame in [
        br#"["quit",{}]"#.as_slice(),
        br#"{"command":{"authenticate":null},"arguments":{"origin":"https://example.test","challengeNonce":"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqr"}}"#,
        br#"{"command":"quit","arguments":[]}"#,
        br#"{"command":"authenticate","arguments":["https://example.test","ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqr",null]}"#,
        br#"{"command":"sign","arguments":{}}"#.as_slice(),
        br#"{"command":"quit","arguments":{"unexpected":1}}"#,
        br#"{"command":"authenticate","arguments":{"origin":"https://example.test","challengeNonce":"short"}}"#,
        br#"{"command":"authenticate","arguments":{"origin":"https://example.test","origin":"https://other.example","challengeNonce":"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqr"}}"#,
        br#"{"command":"authenticate","arguments":{"origin":"https://example.test","digest":"test","challengeNonce":"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqr"}}"#,
        br#"{"command":"authenticate","arguments":{"origin":"https://example.test/path","challengeNonce":"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqr"}}"#,
        &[0; super::MAX_REQUEST + 1],
    ] {
        let (_, reply) = frames(frame);
        assert_eq!(reply["error"]["code"], "ERR_WEBEID_NATIVE_INVALID_ARGUMENT");
        assert!(!reply.to_string().contains(SITE));
    }
}

fn leaf(key: &TestKey) -> OwnedCert {
    const ISSUE_YEAR: u16 = 2026;
    const EXPIRY_YEAR: u16 = 2030;
    let spec = CertificateSpec {
        serial: 1,
        subject: "Test",
        issuer: "Test",
        not_before: DateTime::new(ISSUE_YEAR, 1, 1, 0, 0, 0).expect("start"),
        not_after: DateTime::new(EXPIRY_YEAR, 1, 1, 0, 0, 0).expect("end"),
        extensions: Vec::new(),
    };
    OwnedCert::from_der(&certificate(&spec, key, key)).expect("certificate")
}

#[test]
fn card_profile_fixes_token_algorithm_and_signature_width() {
    for (key, jose) in [
        (TestKey::derive(TestCurve::P256, b"web"), "ES256"),
        (TestKey::derive(TestCurve::P384, b"web"), "ES384"),
        (TestKey::rsa_2048(), "RS256"),
    ] {
        let cert = leaf(&key);
        let auth = AuthenticationKey::from_certificate(&cert).expect("profile");
        let req = request();
        let proof = Proof::bind(&auth, req.origin, req.challenge).expect("login");
        assert_eq!(proof.jose(), jose);
        let value = proof.digest();
        let digest: &[u8] = match &value {
            LoginDigest::Es256(d) | LoginDigest::Rs256(d) => d.as_bytes(),
            LoginDigest::Es384(d) => d.as_bytes(),
        };
        let sig = key.sign_digest_raw(digest);
        assert_eq!(sig.len(), proof.width());
        cert.view()
            .spki
            .verify_digest_signature(proof.verifier(), crate::UnvalidatedSignature::new(&sig))
            .expect("verified");
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Outcome {
    NoRequest,
    Signed,
    WrongSite,
    Cancelled,
    LocalArrival,
    Withdrawn,
    DifferentPhone,
    DifferentContext,
    InventoryLost,
    Disconnected,
    Expired,
}

struct Phone {
    outcome: Outcome,
    key: TestKey,
    calls: Cell<usize>,
}

impl Phone {
    fn new(outcome: Outcome) -> Self {
        Self {
            outcome,
            key: TestKey::derive(TestCurve::P384, b"phone"),
            calls: Cell::new(0),
        }
    }
}

impl ReaderBackend for &Phone {
    type Transport = PcscCard;
    type Error = &'static str;
    fn enumerate(&self) -> Result<Vec<ReaderInfo>, Self::Error> {
        if self.outcome == Outcome::InventoryLost && self.calls.get() != 0 {
            return Err("interrupted");
        }
        if self.outcome == Outcome::LocalArrival && self.calls.get() != 0 {
            Ok(vec![ReaderInfo {
                id: ReaderId::new("contact".into()),
                card_events: 1,
                card_present: true,
                card_mute: false,
            }])
        } else {
            Ok(Vec::new())
        }
    }

    fn card_events(&self, _: &ReaderId) -> Result<u32, Self::Error> {
        Err("absent")
    }
    fn open_exclusive(&self, _: &ReaderId, _: ReaderAccessCap) -> Result<PcscCard, Self::Error> {
        Err("absent")
    }
}

impl Platform for Phone {
    fn active(&self) -> bool {
        assert!(self.outcome != Outcome::NoRequest);
        self.outcome != Outcome::Expired
            && (self.outcome != Outcome::Disconnected || self.calls.get() == 0)
    }
    fn access_number(&self, _: CitizenNfc) -> Option<Can> {
        None
    }
    fn sign_local(&self, _: LocalLogin<'_>, _: &mut [u8]) -> Result<(), Failure> {
        Err(Failure::Unavailable)
    }
    fn phone(&self) -> Option<RemoteOffer> {
        assert!(self.outcome != Outcome::Expired);
        if self.outcome == Outcome::Withdrawn && self.calls.get() > 0 {
            return None;
        }
        let after = self.calls.get() > 0;
        let pair = if after && self.outcome == Outcome::DifferentPhone {
            u8::MAX
        } else {
            1
        };
        let context = if after && self.outcome == Outcome::DifferentContext {
            "Changed"
        } else {
            "Test"
        };
        Some(RemoteOffer::new(
            RemoteSlotId::from_array([pair; PAIR_ID_SIZE]),
            "Test".into(),
            DisplayText::new(context.into()).ok()?,
            Some(SessionCertificate::from_certificate(leaf(&self.key))),
        ))
    }
    fn sign_phone(
        &self,
        source: &RemoteSource,
        operation: CardOperation,
        output: &mut [u8],
    ) -> Result<(), Failure> {
        self.calls.set(self.calls.get() + 1);
        assert_eq!(
            source.pairing(),
            &RemoteSlotId::from_array([1; PAIR_ID_SIZE])
        );
        let CardOperation::WebEidAuthenticate {
            origin,
            digest,
            nonce_hash,
            certificate_fingerprint,
            ..
        } = operation
        else {
            return Err(Failure::Unavailable);
        };
        assert_eq!(origin.as_str(), SITE);
        assert_eq!(
            nonce_hash,
            refineid_digest::Sha384::of(NONCE.as_bytes())
                .as_bytes()
                .as_slice()
        );
        assert_eq!(
            certificate_fingerprint,
            refineid_rapp::CertificateFingerprint::of_certificate(&leaf(&self.key).to_der())
        );
        if self.outcome == Outcome::Cancelled {
            return Err(Failure::Cancelled);
        }
        let other = request()
            .challenge
            .sha384(Origin::parse("https://other.example").expect("origin"));
        let signed: &[u8] = if self.outcome == Outcome::WrongSite {
            other.digest()
        } else {
            &digest
        };
        output.copy_from_slice(&self.key.sign_digest_raw(signed));
        Ok(())
    }
}

fn request() -> Request<'static> {
    Request {
        origin: Origin::parse(SITE).expect("test origin"),
        challenge: Challenge::parse(NONCE).expect("test challenge"),
    }
}

#[test]
fn release_only_a_proof_for_the_selected_origin_key_and_live_source() {
    for outcome in [
        Outcome::Signed,
        Outcome::WrongSite,
        Outcome::Cancelled,
        Outcome::LocalArrival,
        Outcome::Withdrawn,
        Outcome::DifferentPhone,
        Outcome::DifferentContext,
        Outcome::InventoryLost,
        Outcome::Disconnected,
    ] {
        let platform = Phone::new(outcome);
        let mut reader = LocalDocumentReader::new(&platform);
        reader.inventory().expect("empty");
        let result = request().complete(&mut reader, &platform);
        match outcome {
            Outcome::Signed => {
                let token = result.expect("valid proof");
                assert_eq!(token.algorithm, "ES384");
                assert_eq!(token.format, "web-eid:1.0");
                let cert = Base64::decode_vec(&token.unverified_certificate).expect("base64");
                assert_eq!(
                    OwnedCert::from_der(&cert).expect("leaf"),
                    leaf(&platform.key)
                );
            }
            Outcome::Cancelled | Outcome::Disconnected => {
                assert!(matches!(result, Err(Failure::Cancelled)))
            }
            _ => assert!(matches!(result, Err(Failure::Unavailable))),
        }
        assert_eq!(platform.calls.get(), 1);
    }
}

#[test]
fn cancellation_before_discovery_never_contacts_the_phone() {
    let platform = Phone::new(Outcome::Expired);
    let mut reader = LocalDocumentReader::new(&platform);
    reader.inventory().expect("empty");
    assert!(matches!(
        request().complete(&mut reader, &platform),
        Err(Failure::Cancelled)
    ));
    assert_eq!(platform.calls.get(), 0);
}

#[test]
fn framed_login_accepts_one_request_only_and_refuses_truncation() {
    let platform = Phone::new(Outcome::Signed);
    let mut reader = LocalDocumentReader::new(&platform);
    reader.inventory().expect("empty");
    let payload = r#"{"command":"authenticate","arguments":{"origin":"https://example.test","challengeNonce":"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqr","lang":"et"}}"#;
    let mut input = u32::try_from(payload.len())
        .expect("width")
        .to_ne_bytes()
        .to_vec();
    input.extend_from_slice(payload.as_bytes());
    let mut output = Vec::new();
    let truncated = &input[..input.len() - 1];
    super::exchange(truncated, &mut output, "release", |_| panic!("truncated")).expect("pipe");
    assert!(String::from_utf8_lossy(&output).contains("ERR_WEBEID_NATIVE_INVALID_ARGUMENT"));
    output.clear();
    let second = input.clone();
    input.extend_from_slice(&second);
    let mut cancelled = input.as_slice();
    super::exchange(&mut cancelled, &mut output, "release", |req| {
        assert_eq!(req.origin.as_str(), SITE);
        Err(Failure::Cancelled)
    })
    .expect("pipe");
    assert_eq!(cancelled, second);
    let reply = String::from_utf8_lossy(&output);
    assert!(reply.contains("ERR_WEBEID_USER_CANCELLED"));
    assert!(!reply.contains("signature"));
    output.clear();
    let mut frames = input.as_slice();
    super::exchange(&mut frames, &mut output, "release", |req| {
        req.complete(&mut reader, &platform)
    })
    .expect("pipe");
    assert_eq!(frames, second);
    assert_eq!(platform.calls.get(), 1);
    let reply = String::from_utf8_lossy(&output);
    assert!(reply.contains("\"format\":\"web-eid:1.0\""));
    assert!(reply.contains("\"appVersion\":\"release\""));
    assert!(!reply.contains(NONCE));
}
