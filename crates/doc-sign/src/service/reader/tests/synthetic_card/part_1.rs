// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::helpers::{
    CITIZEN_TAIL, FIRST_DAY, MESSAGE, ORGANIZATIONAL_TAIL, SYNTHETIC_PIN, TRIES_AFTER_WRONG,
    TRIES_BELOW_FLOOR, TRIES_SERVED, counting, passed_verify, sign_on,
};
use super::{
    CARD_CHANGED_DURING_PROMPT, CardPin, PinReferenceScheme, PinRetries, PinRole, PinSlot, Rc,
    ReaderPickError, ReaderSignError, SelectByAidNoFci, Sha256, SignOptions, SignOutput, SignSlot,
    StatusWord, SyntheticBackend, SyntheticCard, TempDir, TestResult, UnvalidatedSecret,
    VERIFY_INS, check, check_true, commit_in_transaction, prepare_on_card, sign,
};

const TWO_DOCUMENTS: usize = 2;
const FOUR_TRIES: u8 = 4;
const FIVE_TRIES: u8 = 5;
const TWO_PROMPTS: usize = 2;
const THREE_PROMPTS: usize = 3;
const FOUR_PROMPTS: usize = 4;
const FIVE_PROMPTS: usize = 5;

#[test]
fn incomplete_activation_stops_before_requesting_either_pin() -> TestResult {
    for slot in [SignSlot::Authentication, SignSlot::Qualified] {
        let card = SyntheticCard::served()?;
        card.0.pin2_changed.set(false);
        let backend = SyntheticBackend::one_reader(true, card.clone());
        let (mut pin, asked) = counting(|| {});
        let result = sign_on(&backend, slot, &mut pin)?;
        check_true(
            matches!(result, Err(ReaderSignError::CertUnavailable { .. })),
            "activation",
        )?;
        check(&asked.get(), &0, "prompts")?;
        check_true(card.credential_references().is_empty(), "no credential")?;
    }
    Ok(())
}

#[test]
fn no_reader_fails_before_the_pin_is_asked() -> TestResult {
    let backend = SyntheticBackend {
        events: Default::default(),
        remove_after_credential: false,
        readers: Vec::new(),
        card: SyntheticCard::served()?,
    };
    let (mut pin, asked) = counting(|| {});
    let result = sign_on(&backend, SignSlot::Qualified, &mut pin)?;
    check_true(
        matches!(
            result,
            Err(ReaderSignError::ReaderPick(ReaderPickError::NoReaders))
        ),
        "no readers",
    )?;
    check(&asked.get(), &0, "prompts")
}

#[test]
fn no_card_fails_before_the_pin_is_asked() -> TestResult {
    let backend = SyntheticBackend::one_reader(false, SyntheticCard::served()?);
    let (mut pin, asked) = counting(|| {});
    let result = sign_on(&backend, SignSlot::Qualified, &mut pin)?;
    check_true(
        matches!(
            result,
            Err(ReaderSignError::ReaderPick(ReaderPickError::NoCardPresent))
        ),
        "no card",
    )?;
    check(&asked.get(), &0, "prompts")
}

#[test]
fn a_release_build_refuses_an_unreachable_signer_path_before_the_pin() -> TestResult {
    use crate::cades::SigningTime;
    use crate::document::Format;
    use crate::material::MaterialError;
    use crate::pades::SignatureMetadata;
    use crate::service::{DocumentRequest, MaterialPath, SignErrorKind, SigningBuild};

    // An anchor unrelated to the card's self-signed certificate.
    let unrelated_anchor = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/test-vectors/dvv-gov-root-ca-g3-ecc.der"
    ))?;
    /// A claimed signing time inside the certificate's validity.
    const SIGNING_YEAR: u16 = 2026;
    const SIGNING_MONTH: u8 = 1;

    let card = SyntheticCard::served()?;
    let backend = SyntheticBackend::one_reader(true, card.clone());
    let (mut pin, asked) = counting(|| {});
    let dir = TempDir::new("sign-unreachable-path")?;
    let input = dir.write("message.txt", MESSAGE)?;
    let output = dir.path().join("message.asice");
    let options = SignOptions {
        input,
        output: SignOutput::At(output.clone()),
        slot: SignSlot::Qualified,
        save_cert: None,
        reader_filter: None,
        can: None,
        expected_serial: None,
        document: Some(DocumentRequest {
            format: Format::AsicEXades,
            additional_inputs: Vec::new(),
            signing_time: SigningTime {
                year: SIGNING_YEAR,
                month: SIGNING_MONTH,
                day: FIRST_DAY,
                hour: 0,
                minute: 0,
                second: 0,
            },
            metadata: SignatureMetadata::default(),
            archive: true,
            long_term: true,
            signer_anchors: vec![unrelated_anchor.clone()],
            timestamp_anchors: vec![unrelated_anchor],
            timestamp_authorities: vec!["https://tsa.invalid/".to_owned()],
            timestamp_credentials: None,
            build: SigningBuild::Release,
        }),
    };
    let result = sign(&backend, options, &mut pin);
    check_true(
        matches!(
            result,
            Err(ReaderSignError::Document(SignErrorKind::Material {
                path: MaterialPath::Signer,
                error: MaterialError::NoIssuer(_),
            }))
        ),
        "refused for the signer path",
    )?;
    check(&asked.get(), &0, "prompts")?;
    check(&card.credential_references().len(), &0, "no VERIFY")?;
    check_true(!output.exists(), "nothing saved")?;
    check(
        &std::fs::read_dir(dir.path())?.count(),
        &1,
        "only the input, under no other name",
    )
}

#[test]
fn retry_floor_refuses_before_the_pin_is_asked() -> TestResult {
    let card = SyntheticCard::new(TRIES_BELOW_FLOOR, StatusWord::Success)?;
    let backend = SyntheticBackend::one_reader(true, card.clone());
    let (mut pin, asked) = counting(|| {});
    let result = sign_on(&backend, SignSlot::Qualified, &mut pin)?;
    check_true(
        matches!(result, Err(ReaderSignError::RetryFloor(_))),
        "retry floor",
    )?;
    check(&asked.get(), &0, "prompts")?;
    check(&card.credential_references().len(), &0, "no VERIFY")
}

#[test]
fn a_served_card_asks_for_the_pin_once_and_verifies_the_slots_pin() -> TestResult {
    for (slot, pin_slot) in [
        (SignSlot::Qualified, PinSlot::Pin2),
        (SignSlot::Authentication, PinSlot::Pin1),
    ] {
        let card = SyntheticCard::served()?;
        let backend = SyntheticBackend::one_reader(true, card.clone());
        let (mut pin, asked) = counting(|| {});
        let result = sign_on(&backend, slot, &mut pin)?;
        check_true(passed_verify(&result), "flow passed VERIFY")?;
        check(&asked.get(), &1, "prompts")?;
        check(
            &card.credential_references(),
            &vec![PinReferenceScheme::Citizen.reference(pin_slot)],
            "one VERIFY of the slot's PIN",
        )?;
    }
    Ok(())
}

#[test]
fn an_organization_card_verifies_pin2_in_esign_and_signs_there() -> TestResult {
    let card = SyntheticCard::organizational()?;
    let backend = SyntheticBackend::one_reader(true, card.clone());
    let (mut pin, asked) = counting(|| {});
    let result = sign_on(&backend, SignSlot::Qualified, &mut pin)?;
    check_true(passed_verify(&result), "flow passed VERIFY")?;
    check(&asked.get(), &1, "prompts")?;
    check(
        &card.credential_references(),
        &vec![PinReferenceScheme::Organizational.reference(PinSlot::Pin2)],
        "one VERIFY under the organization PIN 2 reference",
    )?;
    // SELECT MF, SELECT DF.ESIGN, the VERIFY's counter probe,
    // VERIFY PIN 2, MSE:Set and the one inline PSO:CDS, with
    // nothing between.
    let instructions = card.instructions();
    let tail = instructions
        .get(instructions.len().saturating_sub(ORGANIZATIONAL_TAIL.len())..)
        .ok_or("too few commands")?;
    check(&tail, &ORGANIZATIONAL_TAIL, "the qualified sequence")
}

#[test]
fn a_citizen_card_verifies_pin2_where_the_application_is_selected() -> TestResult {
    let card = SyntheticCard::served()?;
    let backend = SyntheticBackend::one_reader(true, card.clone());
    let (mut pin, _asked) = counting(|| {});
    let result = sign_on(&backend, SignSlot::Qualified, &mut pin)?;
    check_true(passed_verify(&result), "flow passed VERIFY")?;
    // The VERIFY's counter probe, VERIFY PIN 2, MSE:Set, PSO:HASH
    // and the empty PSO:CDS: no directory change.
    let instructions = card.instructions();
    let tail = instructions
        .get(instructions.len().saturating_sub(CITIZEN_TAIL.len())..)
        .ok_or("too few commands")?;
    check(&tail, &CITIZEN_TAIL, "the citizen sequence")
}

#[test]
fn a_card_changed_during_the_prompt_is_refused_before_verify() -> TestResult {
    let card = SyntheticCard::served()?;
    let backend = SyntheticBackend::one_reader(true, card.clone());
    let swapped = Rc::clone(&card.0);
    let (mut pin, asked) = counting(move || swapped.swapped.set(true));
    let result = sign_on(&backend, SignSlot::Qualified, &mut pin)?;
    check_true(
        matches!(
            &result,
            Err(ReaderSignError::DisplayedCard(detail))
                if detail == CARD_CHANGED_DURING_PROMPT
        ),
        "card changed",
    )?;
    check(&asked.get(), &1, "prompts")?;
    check(&card.credential_references().len(), &0, "no VERIFY")
}

#[test]
fn one_source_asks_once_for_several_documents() -> TestResult {
    let card = SyntheticCard::signing()?;
    let backend = SyntheticBackend::one_reader(true, card.clone());
    let (mut pin, asked) = counting(|| {});
    for _document in 0..TWO_DOCUMENTS {
        let report = sign_on(&backend, SignSlot::Qualified, &mut pin)??;
        check_true(report.local_verify.is_ok(), "signed and verified")?;
    }
    check(&asked.get(), &1, "asked once")?;
    check(
        &card.credential_references().len(),
        &TWO_DOCUMENTS,
        "VERIFY per document",
    )
}

#[test]
fn a_pin1_held_past_its_operation_requires_a_full_try_limit() -> TestResult {
    let card = SyntheticCard::signing()?;
    let backend = SyntheticBackend::one_reader(true, card.clone());
    let (mut pin, asked) = counting(|| {});

    card.0
        .tries1
        .set(PinRetries::from_nibble(FOUR_TRIES).expect("test literal"));
    let report = sign_on(&backend, SignSlot::Authentication, &mut pin)??;
    check_true(report.local_verify.is_ok(), "signed and verified")?;
    check(&asked.get(), &1, "asked once for PIN1 at tries=4")?;

    let report = sign_on(&backend, SignSlot::Authentication, &mut pin)??;
    check_true(report.local_verify.is_ok(), "signed and verified")?;
    check(
        &asked.get(),
        &TWO_PROMPTS,
        "asked again because PIN1 was dropped at tries=4",
    )?;

    card.0
        .tries1
        .set(PinRetries::from_nibble(FIVE_TRIES).expect("test literal"));
    let report = sign_on(&backend, SignSlot::Authentication, &mut pin)??;
    check_true(report.local_verify.is_ok(), "signed and verified")?;
    check(
        &asked.get(),
        &THREE_PROMPTS,
        "asked again for PIN1 at tries=5",
    )?;

    let report = sign_on(&backend, SignSlot::Authentication, &mut pin)??;
    check_true(report.local_verify.is_ok(), "signed and verified")?;
    check(
        &asked.get(),
        &THREE_PROMPTS,
        "did not ask because PIN1 was retained at tries=5",
    )?;

    // Critical transition 5 -> 4
    card.0
        .tries1
        .set(PinRetries::from_nibble(FOUR_TRIES).expect("test literal"));
    let report = sign_on(&backend, SignSlot::Authentication, &mut pin)??;
    check_true(report.local_verify.is_ok(), "signed and verified")?;
    check(
        &asked.get(),
        &FOUR_PROMPTS,
        "asked again because PIN1 was dropped when reading 4 before prompt",
    )?;

    // PIN 2 batch behavior is unchanged
    card.0
        .tries2
        .set(PinRetries::from_nibble(FOUR_TRIES).expect("test literal"));
    let report = sign_on(&backend, SignSlot::Qualified, &mut pin)??;
    check_true(report.local_verify.is_ok(), "signed and verified")?;
    check(&asked.get(), &FIVE_PROMPTS, "asked once for PIN2")?;
    let report = sign_on(&backend, SignSlot::Qualified, &mut pin)??;
    check_true(report.local_verify.is_ok(), "signed and verified")?;
    check(
        &asked.get(),
        &FIVE_PROMPTS,
        "did not ask because PIN2 always held",
    )
}

#[test]
fn a_pin_typed_for_a_swapped_card_is_never_presented() -> TestResult {
    let card = SyntheticCard::served()?;
    let backend = SyntheticBackend::one_reader(true, card.clone());
    let swapped = Rc::clone(&card.0);
    let (mut pin, asked) = counting(move || swapped.swapped.set(true));
    let refused = sign_on(&backend, SignSlot::Qualified, &mut pin)?;
    check_true(
        matches!(&refused, Err(ReaderSignError::DisplayedCard(_))),
        "card changed",
    )?;
    let second = sign_on(&backend, SignSlot::Qualified, &mut pin)?;
    check_true(passed_verify(&second), "the new card is signed with")?;
    check(&asked.get(), &TWO_PROMPTS, "asked again for the new card")?;
    check(
        &card.credential_references().len(),
        &1,
        "one VERIFY, with the PIN typed for the new card",
    )
}

#[test]
fn a_pin_held_for_one_slot_is_not_given_to_the_other() -> TestResult {
    let card = SyntheticCard::signing()?;
    let backend = SyntheticBackend::one_reader(true, card.clone());
    let (mut pin, asked) = counting(|| {});
    for slot in [SignSlot::Qualified, SignSlot::Authentication] {
        let report = sign_on(&backend, slot, &mut pin)??;
        check_true(report.local_verify.is_ok(), "signed and verified")?;
    }
    check(&asked.get(), &TWO_PROMPTS, "asked for each slot's PIN")?;
    check(
        &card.credential_references(),
        &vec![
            PinReferenceScheme::Citizen.reference(PinSlot::Pin2),
            PinReferenceScheme::Citizen.reference(PinSlot::Pin1),
        ],
        "each VERIFY targets its own slot",
    )
}

#[test]
fn the_pin_transaction_selects_the_application_before_verify() -> TestResult {
    let dir = TempDir::new("sign-select-first")?;
    let input = dir.write("message.txt", MESSAGE)?;
    let options = SignOptions {
        input,
        output: SignOutput::At(dir.path().join("signature.bin")),
        slot: SignSlot::Qualified,
        save_cert: None,
        reader_filter: None,
        can: None,
        expected_serial: None,
        document: None,
    };
    let mut card = SyntheticCard::served()?;
    let prepared = prepare_on_card(&mut card, &options, MESSAGE)?;
    card.0.instructions.borrow_mut().clear();
    let pin = CardPin::reconstruct(
        PinRole::Pin2,
        UnvalidatedSecret::from_owned_bytes(SYNTHETIC_PIN.to_vec()),
    )?;
    let committed = commit_in_transaction(
        &mut card,
        SignSlot::Qualified,
        &prepared,
        pin,
        MESSAGE,
        Sha256::of(MESSAGE),
    );
    check_true(
        matches!(
            committed,
            Err(ReaderSignError::LocalVerifyFailed(_)
                | ReaderSignError::UnexpectedSignatureLength(_))
        ),
        "passed VERIFY",
    )?;
    let instructions = card.instructions();
    check(
        &instructions.first().copied(),
        &Some(SelectByAidNoFci::INS),
        "the transaction opens with a SELECT",
    )?;
    let verify = instructions
        .iter()
        .rposition(|ins| *ins == VERIFY_INS)
        .ok_or("no VERIFY")?;
    check_true(verify > 0, "VERIFY after the SELECT")
}

#[test]
fn a_refused_pin_is_asked_again_for_the_next_document() -> TestResult {
    let wrong = StatusWord::PinIncorrect {
        retries: PinRetries::from_nibble(TRIES_AFTER_WRONG).ok_or("counter")?,
    };
    let card = SyntheticCard::new(TRIES_SERVED, wrong)?;
    let backend = SyntheticBackend::one_reader(true, card);
    let (mut pin, asked) = counting(|| {});
    for _document in 0..TWO_DOCUMENTS {
        let result = sign_on(&backend, SignSlot::Qualified, &mut pin)?;
        check_true(
            matches!(result, Err(ReaderSignError::PinRejected { .. })),
            "PIN refused",
        )?;
    }
    check(&asked.get(), &TWO_PROMPTS, "asked again after the refusal")
}
