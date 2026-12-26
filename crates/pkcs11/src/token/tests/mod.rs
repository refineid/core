// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

pub(super) use refineid_apdu::{PinRetries, StatusWord};

pub(super) use refineid_auth::PinStatus;

pub(super) use super::{
    DER_LONG_FORM_ONE_OCTET, DER_TAG_INTEGER, DER_TAG_OCTET_STRING, OBJ_CERTIFICATE,
    OBJ_PRIVATE_KEY, OBJ_PROFILE, OBJ_PUBLIC_KEY, ObjectKind, OwnedCert, der_integer,
    der_octet_string, pin1_verify_guard,
};

pub(super) use crate::ck::{CKR_DEVICE_ERROR, CKR_PIN_LOCKED};

mod part_1;

mod part_2;
pub(crate) use part_2::admitted_token;

mod part_3;

mod part_4;

mod part_5;

mod part_6;

mod part_7;

mod part_8;

mod helpers;
mod pin_change;
mod queued_login;

use helpers::{TOKEN_INFO_READ_CHUNK, apdu_response, der_tlv};

/// A source that answers every request with a fixed outcome and
/// records the request it was handed.
struct AnsweringSource {
    answer: Result<Vec<u8>, crate::remote::RemoteSignError>,
    seen: std::sync::Mutex<Option<(refineid_remote::SignatureRequest, String)>>,
}

impl AnsweringSource {
    fn answering(answer: Result<Vec<u8>, crate::remote::RemoteSignError>) -> Self {
        Self {
            answer,
            seen: std::sync::Mutex::new(None),
        }
    }

    fn seen(&self) -> Option<(refineid_remote::SignatureRequest, String)> {
        self.seen.lock().expect("seen lock").clone()
    }
}

impl crate::remote::RemoteTokenSource for AnsweringSource {
    fn offered(&self, _wait: core::time::Duration) -> Option<crate::remote::RemoteOffer> {
        None
    }

    fn sign(
        &self,
        _pair_id: &super::RemoteSlotId,
        request: &refineid_remote::SignatureRequest,
        context: &refineid_remote::DisplayText,
        deadline: core::time::Duration,
    ) -> Result<Vec<u8>, crate::remote::RemoteSignError> {
        assert_eq!(deadline, crate::remote::REMOTE_SIGN_DEADLINE);
        *self.seen.lock().expect("seen lock") = Some((*request, context.as_str().to_owned()));
        self.answer.clone()
    }

    fn stop(&self) {}
}

struct ScriptedLoginCard {
    plain_steps: Vec<(Vec<u8>, Result<refineid_apdu::ResponseApdu, String>)>,
    cursor: usize,
    credential_outcome: Option<Result<StatusWord, String>>,
    credentials_sent: usize,
    last_credential_wire: Option<Vec<u8>>,
    on_credential: Option<Box<dyn FnMut()>>,
}

impl ScriptedLoginCard {
    fn new(
        plain_steps: Vec<(Vec<u8>, Result<refineid_apdu::ResponseApdu, String>)>,
        credential_outcome: Option<Result<StatusWord, String>>,
    ) -> Self {
        Self {
            plain_steps,
            cursor: 0,
            credential_outcome,
            credentials_sent: 0,
            last_credential_wire: None,
            on_credential: None,
        }
    }

    fn with_credential_hook(mut self, hook: impl FnMut() + 'static) -> Self {
        self.on_credential = Some(Box::new(hook));
        self
    }

    fn assert_drained(&self) {
        assert_eq!(
            self.cursor,
            self.plain_steps.len(),
            "all scripted plain commands must be consumed"
        );
    }
}

impl super::CardTransport for ScriptedLoginCard {
    type Error = String;

    fn transmit(
        &mut self,
        command: &refineid_apdu::CommandApdu,
    ) -> Result<refineid_apdu::TransportOutcome, Self::Error> {
        if let Some(response) = refineid_auth::activation::configured_response(command) {
            return Ok(response);
        }
        let (expected, scripted) = self
            .plain_steps
            .get(self.cursor)
            .ok_or_else(|| format!("plain script exhausted at step {}", self.cursor))?;
        assert_eq!(
            expected,
            command.as_bytes(),
            // codeql[rust/cleartext-logging]: Unit-test assertion on a non-credential plain APDU.
            "unexpected plain APDU at step {}",
            self.cursor
        );
        self.cursor += 1;
        let reply = scripted.clone()?;
        Ok(refineid_apdu::TransportOutcome::Response(reply))
    }

    fn transmit_credential(
        &mut self,
        command: refineid_apdu::CredentialCommand,
    ) -> Result<refineid_apdu::TransportOutcome, Self::Error> {
        self.credentials_sent += 1;
        command.expose_wire(|wire| {
            self.last_credential_wire = Some(wire.to_vec());
        });
        if let Some(hook) = &mut self.on_credential {
            hook();
        }
        let outcome = self
            .credential_outcome
            .take()
            .ok_or_else(|| "unexpected credential command".to_owned())??;
        Ok(refineid_apdu::TransportOutcome::Response(apdu_response(
            &[],
            outcome,
        )))
    }
}

fn build_aod_record(
    auth_id: u8,
    pin_ref: u8,
    min_len: u8,
    stored_len: u8,
    max_len: u8,
    pad: Option<u8>,
) -> Vec<u8> {
    const PWD_FLAGS_NEEDS_PADDING_TLV: &[u8] = &[0x03, 0x02, 0x02, 0x04];
    const PWD_TYPE_ASCII_NUMERIC_TLV: &[u8] = &[0x0A, 0x01, 0x01];
    const DER_SIGN_BIT_THRESHOLD: u8 = 0x80;
    const DER_TAG_CONTEXT_PRIMITIVE_0: u8 = 0x80;
    const DER_TAG_UTF8_STRING: u8 = 0x0C;
    const DER_TAG_SEQUENCE: u8 = 0x30;
    const DER_TAG_CONTEXT_CONSTRUCTED_1: u8 = 0xA1;
    const ONE_OCTET_LEN: u8 = 0x01;
    const TWO_OCTET_LEN: u8 = 0x02;
    const POSITIVE_SIGN_PREFIX: u8 = 0x00;

    let mut attrs = Vec::new();
    // pwdFlags BIT STRING: needs-padding bit in octet 0 with two unused bits.
    attrs.extend_from_slice(PWD_FLAGS_NEEDS_PADDING_TLV);
    // pwdType ENUMERATED ascii-numeric.
    attrs.extend_from_slice(PWD_TYPE_ASCII_NUMERIC_TLV);
    // minLength, storedLength, maxLength.
    attrs.extend_from_slice(&[DER_TAG_INTEGER, ONE_OCTET_LEN, min_len]);
    attrs.extend_from_slice(&[DER_TAG_INTEGER, ONE_OCTET_LEN, stored_len]);
    attrs.extend_from_slice(&[DER_TAG_INTEGER, ONE_OCTET_LEN, max_len]);
    // [0] IMPLICIT INTEGER pwdReference (unsigned DER integer).
    if pin_ref >= DER_SIGN_BIT_THRESHOLD {
        attrs.extend_from_slice(&[
            DER_TAG_CONTEXT_PRIMITIVE_0,
            TWO_OCTET_LEN,
            POSITIVE_SIGN_PREFIX,
            pin_ref,
        ]);
    } else {
        attrs.extend_from_slice(&[DER_TAG_CONTEXT_PRIMITIVE_0, ONE_OCTET_LEN, pin_ref]);
    }
    // padChar.
    if let Some(pad_byte) = pad {
        attrs.extend_from_slice(&[DER_TAG_OCTET_STRING, ONE_OCTET_LEN, pad_byte]);
    }
    let mut body = Vec::new();
    body.extend_from_slice(&der_tlv(
        DER_TAG_SEQUENCE,
        &der_tlv(DER_TAG_UTF8_STRING, b"PIN1"),
    ));
    body.extend_from_slice(&der_tlv(
        DER_TAG_SEQUENCE,
        &der_tlv(DER_TAG_OCTET_STRING, &[auth_id]),
    ));
    body.extend_from_slice(&der_tlv(
        DER_TAG_CONTEXT_CONSTRUCTED_1,
        &der_tlv(DER_TAG_SEQUENCE, &attrs),
    ));
    der_tlv(DER_TAG_SEQUENCE, &body)
}

fn select_aid_wire(aid: &[u8]) -> Vec<u8> {
    refineid_apdu::iso7816::SelectByAidNoFci {
        aid: refineid_apdu::Aid::from_slice(aid).expect("valid AID"),
    }
    .into_apdu()
    .as_bytes()
    .to_vec()
}

fn select_mf_wire() -> Vec<u8> {
    refineid_apdu::iso7816::SelectFile {
        class: refineid_apdu::ApduClass::Plain,
        target: refineid_apdu::iso7816::SelectFileTarget::AnyByFileId(Some(
            refineid_apdu::FileId::MF,
        )),
        response_mode: refineid_apdu::iso7816::SelectFileResponseMode::None,
    }
    .into_apdu()
    .as_bytes()
    .to_vec()
}

/// Build a [`super::DirectoryAuthProfile`] purely through the
/// ISO/IEC 7816-15 parsers (`ObjectDirectory::of`,
/// `PrivateKeyDirectory::of`, `AuthenticationObjects::parse`),
/// honoring the border invariant that no raw constructors exist.
fn parsed_directory_profile(
    aid: &[u8],
    aod_fid: refineid_apdu::FileId,
    key_ref: u8,
    auth_id: u8,
    aod_bytes: &[u8],
    pin_ref: u8,
) -> super::DirectoryAuthProfile {
    const DER_TAG_UTF8_STRING: u8 = 0x0C;
    const DER_TAG_SEQUENCE: u8 = 0x30;
    const DER_TAG_CONTEXT_CONSTRUCTED_0: u8 = 0xA0;
    const DER_TAG_CONTEXT_CONSTRUCTED_1: u8 = 0xA1;
    const DER_TAG_ODF_AUTH_OBJECTS: u8 = 0xA8;
    const KEY_ID_BYTES: &[u8] = &[0x01];
    const KEY_USAGE_SIGN_BIT_STRING_TLV: &[u8] = &[0x03, 0x02, 0x05, 0x20];
    const ONE_OCTET_LEN: u8 = 0x01;

    let parse_path = |steps: &[refineid_apdu::FileId]| {
        let mut odf_raw_path = Vec::new();
        odf_raw_path.extend_from_slice(refineid_apdu::FileId::MF.as_bytes());
        for step in steps {
            odf_raw_path.extend_from_slice(step.as_bytes());
        }
        let odf_bytes = der_tlv(
            DER_TAG_ODF_AUTH_OBJECTS,
            &der_tlv(
                DER_TAG_SEQUENCE,
                &der_tlv(DER_TAG_OCTET_STRING, &odf_raw_path),
            ),
        );
        let refineid_pkcs15::ObjectDirectoryRead::Parsed(odf) =
            refineid_pkcs15::ObjectDirectory::of(refineid_pkcs15::FileContent::from_read(
                odf_bytes,
                refineid_pkcs15::FileEnd::Confirmed,
            ))
        else {
            std::panic::panic_any("synthetic EF.ODF parses")
        };
        odf.plain_file_paths(refineid_pkcs15::ObjectClass::AuthObjects)
            .expect("EF.AOD path present")[0]
            .clone()
    };
    let aod_path = parse_path(&[aod_fid]);
    let cert_path = parse_path(&[
        refineid_pkcs15::DF_ESTONIAN_AWP_FID,
        refineid_pkcs15::EF_ESTONIAN_2025_AUTH_CERT_FID,
    ]);

    let mut prkdf_coa = Vec::new();
    prkdf_coa.extend_from_slice(&der_tlv(DER_TAG_UTF8_STRING, b"Auth Key"));
    prkdf_coa.extend_from_slice(&der_tlv(DER_TAG_OCTET_STRING, &[auth_id]));
    let mut prkdf_cka = Vec::new();
    prkdf_cka.extend_from_slice(&der_tlv(DER_TAG_OCTET_STRING, KEY_ID_BYTES));
    prkdf_cka.extend_from_slice(KEY_USAGE_SIGN_BIT_STRING_TLV);
    prkdf_cka.extend_from_slice(&[DER_TAG_INTEGER, ONE_OCTET_LEN, key_ref]);
    let mut prkdf_body = Vec::new();
    prkdf_body.extend_from_slice(&der_tlv(DER_TAG_SEQUENCE, &prkdf_coa));
    prkdf_body.extend_from_slice(&der_tlv(DER_TAG_SEQUENCE, &prkdf_cka));
    prkdf_body.extend_from_slice(&der_tlv(
        DER_TAG_CONTEXT_CONSTRUCTED_1,
        &der_tlv(
            DER_TAG_SEQUENCE,
            &der_tlv(DER_TAG_SEQUENCE, &der_tlv(DER_TAG_OCTET_STRING, &[])),
        ),
    ));
    let prkdf_bytes = der_tlv(DER_TAG_CONTEXT_CONSTRUCTED_0, &prkdf_body);
    let refineid_pkcs15::PrivateKeyDirectoryRead::Parsed(prkdf) =
        refineid_pkcs15::PrivateKeyDirectory::of(refineid_pkcs15::FileContent::from_read(
            prkdf_bytes,
            refineid_pkcs15::FileEnd::Confirmed,
        ))
    else {
        std::panic::panic_any("synthetic EF.PrKDF parses")
    };
    let key_entry = &prkdf.entries()[0];
    let parsed_key_ref = key_entry
        .authentication_key_reference()
        .expect("authentication key reference present");
    let parsed_auth_id = key_entry.auth_id().expect("authId present").clone();

    let parsed_aod =
        refineid_pkcs15::AuthenticationObjects::parse(aod_bytes).expect("synthetic EF.AOD parses");
    let pin1_params = refineid_auth::CardPinParameters::from_aod(
        refineid_auth::PinReferenceScheme::Estonian,
        parsed_aod
            .unique_by_reference(pin_ref)
            .expect("PIN1 object present"),
    )
    .expect("synthetic EF.AOD parameters valid");

    super::DirectoryAuthProfile::new(
        refineid_apdu::Aid::from_slice(aid).expect("valid AID"),
        parsed_key_ref,
        refineid_pkcs15::DocumentNumber::from_ascii(part_8::DOC_NUMBER_TEXT.as_bytes())
            .expect("document"),
        cert_path,
        aod_path,
        parsed_auth_id,
        pin1_params,
    )
}

fn select_ef_wire(fid: refineid_apdu::FileId) -> Vec<u8> {
    refineid_apdu::iso7816::SelectEfNoFci { fid }
        .into_apdu()
        .as_bytes()
        .to_vec()
}

fn select_abs_path_no_fci_wire(fids: &[refineid_apdu::FileId]) -> Vec<u8> {
    let path = refineid_apdu::iso7816::AbsolutePath::new(fids.to_vec()).expect("valid path");
    refineid_apdu::iso7816::SelectFile {
        class: refineid_apdu::ApduClass::Plain,
        target: refineid_apdu::iso7816::SelectFileTarget::AbsolutePath(path),
        response_mode: refineid_apdu::iso7816::SelectFileResponseMode::None,
    }
    .into_apdu()
    .as_bytes()
    .to_vec()
}

fn read_binary_wire(offset: u16) -> Vec<u8> {
    let direct = refineid_apdu::iso7816::DirectOffset15::try_new(offset).expect("valid offset");
    refineid_apdu::iso7816::ReadBinary {
        class: refineid_apdu::ApduClass::Plain,
        offset: refineid_apdu::iso7816::ReadBinaryOffset::Direct(direct),
        le: TOKEN_INFO_READ_CHUNK,
    }
    .into_apdu()
    .as_bytes()
    .to_vec()
}

fn probe_ref_wire(reference: u8) -> Vec<u8> {
    refineid_apdu::CommandApdu::case_1(refineid_apdu::CommandHeader {
        class: refineid_apdu::ApduClass::Plain,
        instruction: refineid_auth::verify::VERIFY_INS,
        p1: refineid_auth::verify::VERIFY_P1,
        p2: reference,
    })
    .as_bytes()
    .to_vec()
}

fn phone_token(
    pairing: &crate::slot_kind::RemoteSlotId,
    certificate: &crate::remote::SessionCertificate,
) -> Result<super::TokenObjects, crate::ck::CkRv> {
    let mut registry = refineid_card_ops::document::DocumentRegistry::default();
    registry.observe(&[]);
    let offer = crate::remote::RemoteOffer::new(
        *pairing,
        "Phone".to_owned(),
        refineid_remote::DisplayText::new("desk".to_owned()).expect("context"),
        Some(certificate.clone()),
    );
    let scan = registry.begin_remote().expect("clear");
    assert!(registry.finish_remote(scan, Some(&offer)));
    super::phone_objects(registry.documents().first().ok_or(CKR_DEVICE_ERROR)?)
}

// Synthetic directory profile shared with the custom AOD change test in part_8.
// ISO/IEC 7816-15 EF.AOD, with deliberately nonstandard test identifiers.
mod directory_fixture {
    use super::{build_aod_record, parsed_directory_profile};
    pub(super) const CUSTOM_AID: &[u8] = b"TEST-AID";
    pub(super) const CUSTOM_AOD_EF: refineid_apdu::FileId = refineid_apdu::FileId::from_u16(0x5203);
    pub(super) const CUSTOM_AUTH_ID: u8 = 0x11;
    pub(super) const CUSTOM_KEY_REF: u8 = 0x01;
    pub(super) const CUSTOM_PIN1_REF: u8 = 0x84;
    pub(super) const CUSTOM_MIN: u8 = 5;
    pub(super) const CUSTOM_STORED: u8 = 8;
    pub(super) const CUSTOM_MAX: u8 = 8;
    pub(super) const CUSTOM_PAD: u8 = 0xFF;
    pub(crate) fn estonian_session() -> crate::token::CardSessionProfile {
        crate::token::CardSessionProfile::Directory(parameters())
    }

    pub(super) fn parameters() -> crate::token::DirectoryAuthProfile {
        let aod = build_aod_record(
            CUSTOM_AUTH_ID,
            CUSTOM_PIN1_REF,
            CUSTOM_MIN,
            CUSTOM_STORED,
            CUSTOM_MAX,
            Some(CUSTOM_PAD),
        );
        parsed_directory_profile(
            CUSTOM_AID,
            CUSTOM_AOD_EF,
            CUSTOM_KEY_REF,
            CUSTOM_AUTH_ID,
            &aod,
            CUSTOM_PIN1_REF,
        )
    }
}
pub(crate) use directory_fixture::estonian_session;
