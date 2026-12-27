// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::helpers::{
    DATA_INDEX, INS_INDEX, P1_INDEX, P2_INDEX, TRIES_BELOW_FLOOR, certificate_der, counting,
    respond, sign_on,
};
use super::{
    CardTransport, CommandApdu, CredentialCommand, PinReferenceScheme, PinRetries, PinSlot,
    ReaderSignError, SignSlot, StatusWord, SyntheticBackend, SyntheticCard, TestResult,
    TransportOutcome, check, check_true,
};

const TWO_DOCUMENTS: usize = 2;

#[test]
fn estonian_unchanged_initial_pin2_refuses_qualified_signing_before_prompting() -> TestResult {
    let card = SyntheticCard::estonian_signing(false)?;
    let backend = SyntheticBackend::one_reader(true, card.clone());
    let (mut pin, asked) = counting(|| {});
    let result = sign_on(&backend, SignSlot::Qualified, &mut pin)?;
    check_true(
        matches!(result, Err(ReaderSignError::Pin2ChangeRequired)),
        "Estonian unchanged initial PIN 2 refused before prompt",
    )?;
    check(&asked.get(), &0, "never prompts for PIN2")?;
    check(
        &card.credential_references().len(),
        &0,
        "zero credential APDUs transmitted",
    )
}

#[test]
fn estonian_changed_pin2_signs_qualified_documents() -> TestResult {
    let card = SyntheticCard::estonian_signing(true)?;
    let backend = SyntheticBackend::one_reader(true, card.clone());
    let (mut pin, asked) = counting(|| {});
    let report = sign_on(&backend, SignSlot::Qualified, &mut pin)??;
    check_true(report.local_verify.is_ok(), "signed and verified")?;
    check(&asked.get(), &1, "prompted once for PIN2")?;
    check(
        &card.credential_references(),
        &vec![PinReferenceScheme::Estonian.reference(PinSlot::Pin2)],
        "VERIFY targeted Estonian PIN2",
    )
}

#[test]
fn estonian_authentication_signing_succeeds_and_retains_pin1_at_three_try_limit() -> TestResult {
    let card = SyntheticCard::estonian_signing(false)?;
    let backend = SyntheticBackend::one_reader(true, card.clone());
    let (mut pin, asked) = counting(|| {});
    for _document in 0..TWO_DOCUMENTS {
        let report = sign_on(&backend, SignSlot::Authentication, &mut pin)??;
        check_true(report.local_verify.is_ok(), "signed and verified")?;
    }
    check(
        &asked.get(),
        &1,
        "PIN1 asked once and retained at Estonian three-try limit",
    )?;
    check(
        &card.credential_references(),
        &vec![
            PinReferenceScheme::Estonian.reference(PinSlot::Pin1),
            PinReferenceScheme::Estonian.reference(PinSlot::Pin1),
        ],
        "both VERIFY commands target Estonian PIN1",
    )
}

#[test]
fn estonian_unchanged_pin2_at_last_try_reports_retry_floor_not_change_required() -> TestResult {
    let card = SyntheticCard::estonian_signing(false)?;
    card.0
        .tries2
        .set(PinRetries::from_nibble(TRIES_BELOW_FLOOR).ok_or("valid retry count")?);
    let backend = SyntheticBackend::one_reader(true, card.clone());
    let (mut pin, asked) = counting(|| {});
    let result = sign_on(&backend, SignSlot::Qualified, &mut pin)?;
    check_true(
        matches!(result, Err(ReaderSignError::RetryFloor(_))),
        "1 try left reports RetryFloor instead of Pin2ChangeRequired",
    )?;
    check(&asked.get(), &0, "never prompts for PIN2")?;
    check(
        &card.credential_references().len(),
        &0,
        "zero credential APDUs transmitted",
    )
}

#[test]
fn estonian_default_adf2_fallback_reads_cert_and_fatal_error_aborts_immediately() -> TestResult {
    use super::super::super::read_slot_certificate;
    use refineid_apdu::iso7816::{ReadBinary, SelectFile};
    use refineid_pkcs15::{DF_ESTONIAN_QSCD_FID, EF_ESTONIAN_2025_SIGN_CERT_FID, PKCS15_AID};

    struct Adf2FallbackCard {
        cert: Vec<u8>,
        adf2_selected: bool,
        fatal_on_first: bool,
        transmits: usize,
    }

    impl CardTransport for Adf2FallbackCard {
        type Error = &'static str;

        fn transmit(&mut self, command: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
            self.transmits += 1;
            if self.fatal_on_first {
                return Err("card removed");
            }
            let wire = command.as_bytes();
            let ins = wire.get(INS_INDEX).copied();
            if ins == Some(SelectFile::INS) {
                let data = wire.get(DATA_INDEX..).unwrap_or_default();
                let mut adf2_path = Vec::new();
                adf2_path.extend_from_slice(DF_ESTONIAN_QSCD_FID.as_bytes());
                adf2_path.extend_from_slice(EF_ESTONIAN_2025_SIGN_CERT_FID.as_bytes());
                if data == PKCS15_AID {
                    self.adf2_selected = false;
                    return Ok(TransportOutcome::Response(respond(
                        Vec::new(),
                        StatusWord::Success,
                    )));
                }
                if data.starts_with(&adf2_path) {
                    self.adf2_selected = true;
                    return Ok(TransportOutcome::Response(respond(
                        Vec::new(),
                        StatusWord::Success,
                    )));
                }
                return Ok(TransportOutcome::Response(respond(
                    Vec::new(),
                    StatusWord::FileNotFound,
                )));
            }
            if ins == Some(ReadBinary::INS) && self.adf2_selected {
                let high = wire.get(P1_INDEX).copied().unwrap_or_default();
                let low = wire.get(P2_INDEX).copied().unwrap_or_default();
                let le = wire.last().copied().unwrap_or_default();
                let offset = usize::from(u16::from_be_bytes([high, low]));
                let end = offset.saturating_add(usize::from(le)).min(self.cert.len());
                let body = self
                    .cert
                    .get(offset..end)
                    .map_or_else(Vec::new, <[u8]>::to_vec);
                return Ok(TransportOutcome::Response(respond(
                    body,
                    StatusWord::Success,
                )));
            }
            Ok(TransportOutcome::Response(respond(
                Vec::new(),
                StatusWord::FileNotFound,
            )))
        }

        fn transmit_credential(
            &mut self,
            _command: CredentialCommand,
        ) -> Result<TransportOutcome, Self::Error> {
            Err("unexpected credential command")
        }
    }

    let cert_bytes = certificate_der();
    let mut fallback = Adf2FallbackCard {
        cert: cert_bytes.clone(),
        adf2_selected: false,
        fatal_on_first: false,
        transmits: 0,
    };
    let discovery = read_slot_certificate(&mut fallback, SignSlot::Qualified)?;
    check(
        &discovery.cert_owned,
        &refineid_cms::x509::OwnedCert::from_der(&cert_bytes)?,
        "read cert from ADF2/3421",
    )?;
    check_true(
        discovery.directory.is_none(),
        "default path supplies no directory key, application or PIN",
    )?;

    // Malformed EF.ODF (InvalidData) under PKCS15_AID terminates discovery
    // immediately and never bypasses ambiguity/validation via ADF2/3421.
    struct MalformedOdfCard {
        ef_odf_selected: bool,
        adf2_selected: bool,
    }
    const BAD_ODF_BYTE: u8 = 0xFF;
    impl CardTransport for MalformedOdfCard {
        type Error = &'static str;

        fn transmit(&mut self, command: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
            let wire = command.as_bytes();
            let ins = wire.get(INS_INDEX).copied();
            if ins == Some(SelectFile::INS) {
                let data = wire.get(DATA_INDEX..).unwrap_or_default();
                if data == PKCS15_AID {
                    self.ef_odf_selected = false;
                    return Ok(TransportOutcome::Response(respond(
                        Vec::new(),
                        StatusWord::Success,
                    )));
                }
                if data == refineid_pkcs15::EF_ODF_FID.as_bytes() {
                    self.ef_odf_selected = true;
                    return Ok(TransportOutcome::Response(respond(
                        Vec::new(),
                        StatusWord::Success,
                    )));
                }
                let mut adf2_path = Vec::new();
                adf2_path.extend_from_slice(DF_ESTONIAN_QSCD_FID.as_bytes());
                adf2_path.extend_from_slice(EF_ESTONIAN_2025_SIGN_CERT_FID.as_bytes());
                if data.starts_with(&adf2_path) {
                    self.adf2_selected = true;
                    return Ok(TransportOutcome::Response(respond(
                        Vec::new(),
                        StatusWord::Success,
                    )));
                }
                return Ok(TransportOutcome::Response(respond(
                    Vec::new(),
                    StatusWord::FileNotFound,
                )));
            }
            if ins == Some(ReadBinary::INS) && self.ef_odf_selected {
                let high = wire.get(P1_INDEX).copied().unwrap_or_default();
                let low = wire.get(P2_INDEX).copied().unwrap_or_default();
                let offset = usize::from(u16::from_be_bytes([high, low]));
                let body = if offset == 0 {
                    vec![BAD_ODF_BYTE]
                } else {
                    Vec::new()
                };
                return Ok(TransportOutcome::Response(respond(
                    body,
                    StatusWord::Success,
                )));
            }
            Ok(TransportOutcome::Response(respond(
                Vec::new(),
                StatusWord::FileNotFound,
            )))
        }

        fn transmit_credential(
            &mut self,
            _command: CredentialCommand,
        ) -> Result<TransportOutcome, Self::Error> {
            Err("unexpected credential command")
        }
    }
    let mut malformed_odf = MalformedOdfCard {
        ef_odf_selected: false,
        adf2_selected: false,
    };
    let invalid_err = read_slot_certificate(&mut malformed_odf, SignSlot::Qualified);
    check_true(
        matches!(invalid_err, Err(ReaderSignError::CertUnavailable { .. })),
        "malformed EF.ODF aborts as CertUnavailable",
    )?;
    check_true(
        !malformed_odf.adf2_selected,
        "InvalidData from discovery never falls through to ADF2/3421",
    )?;

    let mut fatal = Adf2FallbackCard {
        cert: cert_bytes,
        adf2_selected: false,
        fatal_on_first: true,
        transmits: 0,
    };
    let err = read_slot_certificate(&mut fatal, SignSlot::Qualified);
    check_true(
        matches!(err, Err(ReaderSignError::CertUnavailable { .. })),
        "fatal error surfaces as CertUnavailable",
    )?;
    check(
        &fatal.transmits,
        &1,
        "fatal transport error aborts immediately without fallback probes",
    )
}

#[test]
fn same_card_reinserted_during_signing_prompt_cannot_receive_pin() -> TestResult {
    const REINSERTED: u32 = 2;
    let card = SyntheticCard::estonian_signing(true)?;
    let backend = SyntheticBackend::one_reader(true, card.clone());
    let events = backend.events.clone();
    let (mut pin, asked) = counting(move || events.set(REINSERTED));
    let result = sign_on(&backend, SignSlot::Qualified, &mut pin)?;
    check(&asked.get(), &1, "opened one PIN prompt")?;
    check_true(
        matches!(result, Err(ReaderSignError::DisplayedCard(_))),
        "reinserted card refused",
    )?;
    check_true(
        card.credential_references().is_empty(),
        "no credential after insertion change",
    )
}

#[test]
fn removal_after_the_signature_discards_the_response_without_a_retry() -> TestResult {
    let card = SyntheticCard::estonian_signing(true)?;
    let mut backend = SyntheticBackend::one_reader(true, card.clone());
    backend.remove_after_credential = true;
    let (mut pin, asked) = counting(|| ());
    let result = sign_on(&backend, SignSlot::Qualified, &mut pin)?;
    check(&asked.get(), &1, "one prompt")?;
    check(&card.credential_references().len(), &1, "one credential")?;
    check_true(
        matches!(result, Err(ReaderSignError::DisplayedCard(_))),
        "stale result discarded",
    )
}
