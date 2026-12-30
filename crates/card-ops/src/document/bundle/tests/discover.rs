// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::super::{IssuerPath, LeafSlot};
use super::{issued, key};
use refineid_apdu::{
    CardTransport, CommandApdu, CredentialCommand, FileId, ResponseApdu, StatusWord,
    TransportOutcome,
};
use refineid_ber::{BerEncoder, tlv};
use refineid_cms::testkit::{ca_extensions, day};
use refineid_cms::x509::OwnedCert;
use refineid_pkcs15::{CertSlot, EF_ODF_FID, PKCS15_AID, Pkcs15Error};
use std::collections::BTreeMap;

/// ISO/IEC 7816-4 SELECT FILE.
const INS_SELECT: u8 = 0xA4;
/// ISO/IEC 7816-4 READ BINARY.
const INS_READ_BINARY: u8 = 0xB0;
/// ISO/IEC 7816-4 SELECT FILE.
const SELECT_BY_AID: u8 = 0x04;
const SELECT_BY_FID: u8 = 0x00;
const SELECT_CHILD_EF: u8 = 0x02;
const SELECT_PATH_FROM_MF: u8 = 0x08;
const SELECT_PATH_FROM_DF: u8 = 0x09;
const TAG_SEQUENCE: u8 = 0x30;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_UTF8_STRING: u8 = 0x0C;
const TAG_TYPE_ATTRIBUTES: u8 = 0xA1;
const TAG_ODF_TRUSTED_CERTS: u8 = 0xA5;
const CDF_TRUSTED_FID: FileId = FileId::new([0x44, 0x05]);
const RSA_ISSUING_CA_FID: FileId = FileId::new([0x43, 0x39]);
const VALID_DAY: u8 = 15;
const EXPIRED_DAY: u8 = 29;
const ENTRY_ID_ISSUER: u8 = 1;
const ENTRY_ID_LEAF_LOOP: u8 = 2;
const SHORT_READ_MAX_LEN: usize = 256;
const APDU_HEADER_LEN: usize = 4;
/// ISO/IEC 7816-4 command header (CLA, INS, P1, P2).
const APDU_INS_INDEX: usize = 1;
/// ISO/IEC 7816-4 command header (CLA, INS, P1, P2).
const APDU_P1_INDEX: usize = 2;
/// ISO/IEC 7816-4 command header (CLA, INS, P1, P2).
const APDU_P2_INDEX: usize = 3;
const APDU_LC_OR_LE_INDEX: usize = 4;
const APDU_DATA_START_INDEX: usize = 5;
const FID_LEN: usize = 2;
/// ISO/IEC 7816-4 response status bytes SW1 and SW2.
const SW1_CONDITIONS_NOT_SATISFIED: u8 = 0x69;
/// ISO/IEC 7816-4 response status bytes SW1 and SW2.
const SW2_CONDITIONS_NOT_SATISFIED: u8 = 0x85;
/// ISO/IEC 7816-4 response status bytes SW1 and SW2.
const SW1_INS_NOT_SUPPORTED: u8 = 0x6D;
/// ISO/IEC 7816-4 response trailer, synthetic SW2 for this fixture.
const SW2_ZERO: u8 = 0x00;

fn response(body: Vec<u8>, status: StatusWord) -> TransportOutcome {
    let [sw1, sw2] = status.as_u16().to_be_bytes();
    TransportOutcome::Response(ResponseApdu { body, sw1, sw2 })
}

fn raw_response(body: Vec<u8>, sw1: u8, sw2: u8) -> TransportOutcome {
    TransportOutcome::Response(ResponseApdu { body, sw1, sw2 })
}

fn encode_pkcs15_path(steps: &[FileId]) -> Vec<u8> {
    let mut raw = Vec::new();
    for fid in steps {
        raw.extend_from_slice(fid.as_bytes());
    }
    let mut inner = BerEncoder::default();
    inner
        .push_tlv(TAG_OCTET_STRING, &raw)
        .expect("path octet string");
    tlv(TAG_SEQUENCE, &inner.finish()).expect("path sequence")
}

fn encode_odf_trusted_cdf(cdf_fid: FileId) -> Vec<u8> {
    let path = encode_pkcs15_path(&[cdf_fid]);
    tlv(TAG_ODF_TRUSTED_CERTS, &path).expect("odf trusted certificates")
}

fn encode_cdf_entry(label: &str, id: u8, steps: &[FileId]) -> Vec<u8> {
    let common = tlv(
        TAG_SEQUENCE,
        &tlv(TAG_UTF8_STRING, label.as_bytes()).expect("label"),
    )
    .expect("common attributes");
    let class = tlv(
        TAG_SEQUENCE,
        &tlv(TAG_OCTET_STRING, &[id]).expect("object id"),
    )
    .expect("class attributes");
    let attrs = tlv(TAG_SEQUENCE, &encode_pkcs15_path(steps)).expect("cert attributes");
    let type_attrs = tlv(TAG_TYPE_ATTRIBUTES, &attrs).expect("type attributes");
    let mut body = common;
    body.extend_from_slice(&class);
    body.extend_from_slice(&type_attrs);
    tlv(TAG_SEQUENCE, &body).expect("cdf x509 entry")
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum MockDir {
    Mf,
    Pkcs15,
}

#[derive(Clone)]
enum MockFailure {
    Outcome(TransportOutcome),
    Transport,
}

struct MockCard {
    mf_files: BTreeMap<[u8; FID_LEN], Vec<u8>>,
    pkcs15_files: BTreeMap<[u8; FID_LEN], Vec<u8>>,
    current_dir: MockDir,
    selected: Option<(MockDir, FileId)>,
    read_fids: Vec<(MockDir, FileId)>,
    fail_at: Option<(usize, MockFailure)>,
    commands_sent: usize,
}

impl MockCard {
    fn new() -> Self {
        Self {
            mf_files: BTreeMap::new(),
            pkcs15_files: BTreeMap::new(),
            current_dir: MockDir::Mf,
            selected: None,
            read_fids: Vec::new(),
            fail_at: None,
            commands_sent: 0,
        }
    }
    fn put_mf(&mut self, fid: FileId, bytes: Vec<u8>) {
        self.mf_files.insert(*fid.as_bytes(), bytes);
    }

    fn put_pkcs15(&mut self, fid: FileId, bytes: Vec<u8>) {
        self.pkcs15_files.insert(*fid.as_bytes(), bytes);
    }

    fn file_in(&self, dir: MockDir, fid: FileId) -> Option<&Vec<u8>> {
        match dir {
            MockDir::Mf => self.mf_files.get(fid.as_bytes()),
            MockDir::Pkcs15 => self.pkcs15_files.get(fid.as_bytes()),
        }
    }
}

impl CardTransport for MockCard {
    type Error = &'static str;

    fn transmit(&mut self, command: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
        self.commands_sent = self.commands_sent.saturating_add(1);
        if let Some((step, failure)) = &self.fail_at
            && self.commands_sent == *step
        {
            return match failure {
                MockFailure::Outcome(outcome) => Ok(outcome.clone()),
                MockFailure::Transport => Err("injected transport failure"),
            };
        }
        let wire = command.as_bytes();
        let ins = wire[APDU_INS_INDEX];
        let p1 = wire[APDU_P1_INDEX];
        let p2 = wire[APDU_P2_INDEX];
        match ins {
            INS_SELECT => {
                let lc = usize::from(*wire.get(APDU_LC_OR_LE_INDEX).unwrap_or(&0));
                let data = wire
                    .get(APDU_DATA_START_INDEX..APDU_DATA_START_INDEX.saturating_add(lc))
                    .unwrap_or(&[]);
                if p1 == SELECT_BY_AID {
                    if data == PKCS15_AID {
                        self.current_dir = MockDir::Pkcs15;
                        self.selected = None;
                        return Ok(response(Vec::new(), StatusWord::Success));
                    }
                    return Ok(response(Vec::new(), StatusWord::FileNotFound));
                }
                if p1 == SELECT_BY_FID && data == FileId::MF.as_bytes() {
                    self.current_dir = MockDir::Mf;
                    self.selected = None;
                    return Ok(response(Vec::new(), StatusWord::Success));
                }
                let target_dir = if p1 == SELECT_PATH_FROM_MF {
                    MockDir::Mf
                } else if p1 == SELECT_BY_FID || p1 == SELECT_CHILD_EF || p1 == SELECT_PATH_FROM_DF
                {
                    self.current_dir
                } else {
                    return Ok(response(Vec::new(), StatusWord::FileNotFound));
                };
                if data.len() == FID_LEN {
                    let fid = FileId::new([data[0], data[1]]);
                    if self.file_in(target_dir, fid).is_some() {
                        self.current_dir = target_dir;
                        self.selected = Some((target_dir, fid));
                        return Ok(response(Vec::new(), StatusWord::Success));
                    }
                }
                Ok(response(Vec::new(), StatusWord::FileNotFound))
            }
            INS_READ_BINARY => {
                let Some((dir, fid)) = self.selected else {
                    return Ok(raw_response(
                        Vec::new(),
                        SW1_CONDITIONS_NOT_SATISFIED,
                        SW2_CONDITIONS_NOT_SATISFIED,
                    ));
                };
                if !self.read_fids.contains(&(dir, fid)) {
                    self.read_fids.push((dir, fid));
                }
                let offset = usize::from(u16::from_be_bytes([p1, p2]));
                let Some(file) = self.file_in(dir, fid) else {
                    return Ok(response(Vec::new(), StatusWord::FileNotFound));
                };
                if offset >= file.len() {
                    return Ok(response(Vec::new(), StatusWord::WrongParametersP1P2));
                }
                let max_len = if wire.len() > APDU_HEADER_LEN {
                    let le = usize::from(wire[APDU_LC_OR_LE_INDEX]);
                    if le == 0 { SHORT_READ_MAX_LEN } else { le }
                } else {
                    file.len().saturating_sub(offset)
                };
                let end = offset.saturating_add(max_len).min(file.len());
                Ok(response(file[offset..end].to_vec(), StatusWord::Success))
            }
            _ => Ok(raw_response(Vec::new(), SW1_INS_NOT_SUPPORTED, SW2_ZERO)),
        }
    }

    fn transmit_credential(
        &mut self,
        _: CredentialCommand,
    ) -> Result<TransportOutcome, Self::Error> {
        Err("unexpected credential during issuer discovery")
    }
}

fn fixture_odf_card(leaf: &OwnedCert, issuer: &OwnedCert, root: &OwnedCert) -> MockCard {
    let mut cdf = encode_cdf_entry(
        "Leaf Loop",
        ENTRY_ID_LEAF_LOOP,
        &[LeafSlot::Authentication.fid()],
    );
    cdf.extend_from_slice(&encode_cdf_entry(
        "Org CA",
        ENTRY_ID_ISSUER,
        &[RSA_ISSUING_CA_FID],
    ));
    let mut card = MockCard::new();
    card.put_pkcs15(EF_ODF_FID, encode_odf_trusted_cdf(CDF_TRUSTED_FID));
    card.put_pkcs15(CDF_TRUSTED_FID, cdf);
    card.put_pkcs15(RSA_ISSUING_CA_FID, issuer.to_der());
    card.put_pkcs15(CertSlot::Authentication.fid(), leaf.to_der());
    card.put_mf(CertSlot::RootCa.fid(), root.to_der());
    card
}

#[test]
fn discover_finds_odf_cdf_issuer_and_root_fallback_and_excludes_leaf_slot() {
    let root_key = key(b"org-root");
    let issuer_key = key(b"org-issuer");
    let leaf_key = key(b"org-holder");
    let root = issued(
        "Org Root",
        "Org Root",
        &root_key,
        &root_key,
        ca_extensions(),
    );
    let issuer = issued(
        "Org CA",
        "Org Root",
        &issuer_key,
        &root_key,
        ca_extensions(),
    );
    let leaf = issued("Org Holder", "Org CA", &leaf_key, &issuer_key, vec![]);

    let mut card = fixture_odf_card(&leaf, &issuer, &root);
    let now = Some(day(VALID_DAY).unix_duration());
    let path = IssuerPath::discover_at(&mut card, &leaf, LeafSlot::Authentication, &[], now)
        .expect("discovery succeeds");
    assert_eq!(path.certificates(), &[issuer.clone(), root.clone()]);
    assert_eq!(path.intermediates(), core::slice::from_ref(&issuer));
    assert_eq!(
        path.complete(),
        Some((&root, core::slice::from_ref(&issuer)))
    );
    assert!(
        !card
            .read_fids
            .contains(&(MockDir::Pkcs15, CertSlot::Authentication.fid()))
    );
    assert_eq!(card.current_dir, MockDir::Mf);
}

#[test]
fn discover_falls_back_to_fixed_slots_and_reports_intermediates_without_root() {
    let root_key = key(b"fallback-root");
    let issuer_key = key(b"fallback-issuer");
    let leaf_key = key(b"fallback-holder");
    let issuer = issued(
        "Fallback CA",
        "Fallback Root",
        &issuer_key,
        &root_key,
        ca_extensions(),
    );
    let leaf = issued("Holder", "Fallback CA", &leaf_key, &issuer_key, vec![]);

    // Card has no EF.ODF and no root CA file, only the fixed issuing CA slot under MF.
    let mut card = MockCard::new();
    card.put_mf(CertSlot::IssuingCaEcc.fid(), issuer.to_der());

    let now = Some(day(VALID_DAY).unix_duration());
    let path = IssuerPath::discover_at(&mut card, &leaf, LeafSlot::Authentication, &[], now)
        .expect("fallback succeeds");
    assert_eq!(path.complete(), None);
    assert_eq!(path.intermediates(), core::slice::from_ref(&issuer));
    assert_eq!(path.certificates(), &[issuer]);
}

#[test]
fn discover_prefers_chain_containing_additional_anchor_over_directory_chain() {
    let issuer_key = key(b"pref-issuer");
    let dir_root_key = key(b"dir-root");
    let listed_root_key = key(b"listed-root");
    let dir_root = issued(
        "Dir Root",
        "Dir Root",
        &dir_root_key,
        &dir_root_key,
        ca_extensions(),
    );
    let listed_root = issued(
        "Listed Root",
        "Listed Root",
        &listed_root_key,
        &listed_root_key,
        ca_extensions(),
    );
    let dir_issuer = issued(
        "Shared CA",
        "Dir Root",
        &issuer_key,
        &dir_root_key,
        ca_extensions(),
    );
    let listed_issuer = issued(
        "Shared CA",
        "Listed Root",
        &issuer_key,
        &listed_root_key,
        ca_extensions(),
    );
    let leaf = issued(
        "Holder",
        "Shared CA",
        &key(b"pref-holder"),
        &issuer_key,
        vec![],
    );

    let mut card = fixture_odf_card(&leaf, &dir_issuer, &dir_root);
    card.put_mf(CertSlot::IssuingCaEcc.fid(), listed_issuer.to_der());
    let now = Some(day(VALID_DAY).unix_duration());
    let path = IssuerPath::discover_at(
        &mut card,
        &leaf,
        LeafSlot::Authentication,
        core::slice::from_ref(&listed_root),
        now,
    )
    .expect("discovery prefers listed anchor");
    assert_eq!(path.certificates(), &[listed_issuer.clone(), listed_root]);
    assert_eq!(path.intermediates(), core::slice::from_ref(&listed_issuer));
}

#[test]
fn discover_rejects_expired_on_card_ca() {
    let root_key = key(b"exp-root");
    let issuer_key = key(b"exp-issuer");
    let leaf_key = key(b"exp-holder");
    let issuer = issued(
        "Exp CA",
        "Exp Root",
        &issuer_key,
        &root_key,
        ca_extensions(),
    );
    let leaf = issued("Holder", "Exp CA", &leaf_key, &issuer_key, vec![]);

    let mut card = MockCard::new();
    card.put_mf(CertSlot::IssuingCaEcc.fid(), issuer.to_der());

    let expired = Some(day(EXPIRED_DAY).unix_duration());
    let path = IssuerPath::discover_at(&mut card, &leaf, LeafSlot::Authentication, &[], expired)
        .expect("expired CA skipped cleanly");
    assert!(path.certificates().is_empty());
    assert!(path.intermediates().is_empty());
}

#[test]
fn discover_stops_immediately_on_fatal_failure_at_every_apdu_step() {
    let root_key = key(b"fatal-root");
    let issuer_key = key(b"fatal-issuer");
    let leaf_key = key(b"fatal-holder");
    let root = issued(
        "Fatal Root",
        "Fatal Root",
        &root_key,
        &root_key,
        ca_extensions(),
    );
    let issuer = issued(
        "Fatal CA",
        "Fatal Root",
        &issuer_key,
        &root_key,
        ca_extensions(),
    );
    let leaf = issued("Holder", "Fatal CA", &leaf_key, &issuer_key, vec![]);
    let now = Some(day(VALID_DAY).unix_duration());

    let mut baseline = fixture_odf_card(&leaf, &issuer, &root);
    IssuerPath::discover_at(&mut baseline, &leaf, LeafSlot::Authentication, &[], now)
        .expect("baseline discovery succeeds");
    let total_steps = baseline.commands_sent;
    assert!(total_steps > 1);

    for step in 1..=total_steps {
        for failure in [
            MockFailure::Outcome(TransportOutcome::TimeoutUnknownState),
            MockFailure::Transport,
        ] {
            let mut card = fixture_odf_card(&leaf, &issuer, &root);
            card.fail_at = Some((step, failure.clone()));
            let err = IssuerPath::discover_at(&mut card, &leaf, LeafSlot::Authentication, &[], now)
                .expect_err("fatal failure must stop discovery");
            assert_eq!(card.commands_sent, step);
            match failure {
                MockFailure::Outcome(expected) => {
                    assert!(matches!(err, Pkcs15Error::Outcome(actual) if actual == expected));
                }
                MockFailure::Transport => {
                    assert!(matches!(err, Pkcs15Error::Transport(_)));
                }
            }
        }
    }
}
