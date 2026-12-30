// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    CertSlot, ChipSerial, EcCurve, KeyRef, ReaderSignError, SignError, SignSlot, StatusWord,
    TestResult, VerifyOutcome, check, check_true, ensure_expected_serial, pin_retries,
    sign_err_to_kind,
};

const TWO_RETRIES_LEFT: u8 = 2;
/// ISO/IEC 7816-4 response status bytes SW1 and SW2.
const SW_REFERENCED_DATA_NOT_FOUND: u16 = 0x6A88;
const EXPECTED_SW_OTHER_STR: &str = "0x6A88";
/// ISO/IEC 7816-4 response status bytes SW1 and SW2.
const SW_WRONG_DATA: u16 = 0x6A80;
const EXPECTED_PSO_HASH_SW_STR: &str = "PSO:HASH: SW=0x6A80";
const SHORT_SIG_LEN: usize = 256;
/// ISO/IEC 7816-4 response status bytes SW1 and SW2.
const SW_SECURITY_STATUS_NOT_SATISFIED: u16 = 0x6982;
const TRUNCATED_SIG_LEN: usize = 48;
const EXPECTED_RSA_SIG_LEN: usize = 384;

#[test]
fn signing_is_bound_to_the_displayed_card() -> TestResult {
    let displayed = ChipSerial::new("displayed-card".to_owned());
    let same = ChipSerial::new("displayed-card".to_owned());
    let replacement = ChipSerial::new("replacement-card".to_owned());
    ensure_expected_serial(&displayed, Some(&same))?;
    check_true(
        ensure_expected_serial(&displayed, Some(&replacement)).is_err(),
        "card swap is refused",
    )?;
    check_true(
        ensure_expected_serial(&displayed, None).is_err(),
        "missing live serial is refused",
    )
}

#[test]
fn pin_rejected_display_renders_the_pin_and_outcome() -> TestResult {
    let wrong = ReaderSignError::PinRejected {
        slot: SignSlot::Qualified,
        outcome: VerifyOutcome::WrongPin {
            retries_left: pin_retries(TWO_RETRIES_LEFT)?,
        },
    }
    .to_string();
    check_true(wrong.contains("PIN2"), "wrong-pin label")?;
    check_true(wrong.contains("wrong PIN"), "wrong-pin reason")?;
    check_true(wrong.contains("retries left"), "wrong-pin counter")?;

    let locked = ReaderSignError::PinRejected {
        slot: SignSlot::Qualified,
        outcome: VerifyOutcome::Locked,
    }
    .to_string();
    check_true(locked.contains("PIN2"), "locked label")?;
    check_true(locked.contains("blocked"), "locked reason")?;

    let other = ReaderSignError::PinRejected {
        slot: SignSlot::Qualified,
        outcome: VerifyOutcome::Other(StatusWord::Other(SW_REFERENCED_DATA_NOT_FOUND)),
    }
    .to_string();
    check_true(other.contains(EXPECTED_SW_OTHER_STR), "other sw rendered")?;

    // The internal "can't happen" arm still renders a line
    // rather than panicking.
    let internal = ReaderSignError::PinRejected {
        slot: SignSlot::Qualified,
        outcome: VerifyOutcome::Ok,
    }
    .to_string();
    check_true(internal.contains("internal"), "ok-outcome guard")
}

#[test]
fn sign_chain_and_crypto_error_display() -> TestResult {
    check_true(
        ReaderSignError::SignSw {
            stage: "PSO:HASH",
            sw: SW_WRONG_DATA,
        }
        .to_string()
        .contains(EXPECTED_PSO_HASH_SW_STR),
        "sign sw stage + sw",
    )?;
    check_true(
        ReaderSignError::UnexpectedSignatureLength(SHORT_SIG_LEN)
            .to_string()
            .contains("256-byte signature; expected 384"),
        "bad sig length",
    )?;
    check_true(
        ReaderSignError::CertUnavailable {
            slot: SignSlot::Qualified,
            detail: "read: timeout".to_owned(),
        }
        .to_string()
        .contains("qualified-signature cert unavailable for local verify: read: timeout"),
        "cert unavailable",
    )?;
    check_true(
        ReaderSignError::UnsupportedKeyType(SignSlot::Qualified)
            .to_string()
            .contains("qualified-signature cert has an unsupported key type"),
        "unsupported key type",
    )?;
    check_true(
        ReaderSignError::UnsupportedCurve {
            slot: SignSlot::Qualified,
            curve: EcCurve::Secp256r1,
        }
        .to_string()
        .contains("only signs ECDSA on secp384r1"),
        "unsupported curve",
    )?;
    check_true(
        ReaderSignError::LocalVerifyFailed("digest mismatch".to_owned())
            .to_string()
            .contains("local verify failed: digest mismatch"),
        "local verify failed",
    )?;
    check_true(
        ReaderSignError::Transport("reader vanished".to_owned())
            .to_string()
            .contains("transport: reader vanished"),
        "transport",
    )
}

// ---- sign_err_to_kind: SignError -> ReaderSignError, shared by
// the RSA and ECDSA branches. ----

#[test]
fn sign_err_to_kind_maps_each_variant() -> TestResult {
    check_true(
        matches!(
            sign_err_to_kind(SignError::<&str>::Transport("boom")),
            ReaderSignError::Transport(_)
        ),
        "transport",
    )?;
    check_true(
        matches!(
            sign_err_to_kind(SignError::<&str>::Status(
                "PSO:CDS",
                StatusWord::from_u16(SW_SECURITY_STATUS_NOT_SATISFIED)
            )),
            ReaderSignError::SignSw {
                stage: "PSO:CDS",
                sw: SW_SECURITY_STATUS_NOT_SATISFIED
            }
        ),
        "sw",
    )?;
    check_true(
        matches!(
            sign_err_to_kind(SignError::<&str>::UnexpectedSignatureLength {
                got: TRUNCATED_SIG_LEN,
                expected: EXPECTED_RSA_SIG_LEN
            }),
            ReaderSignError::UnexpectedSignatureLength(TRUNCATED_SIG_LEN)
        ),
        "unexpected length",
    )
}

#[test]
fn each_slot_names_its_own_key_and_certificate() -> TestResult {
    check(
        &SignSlot::Authentication.key_ref(),
        &KeyRef::Auth,
        "auth key",
    )?;
    check(&SignSlot::Qualified.key_ref(), &KeyRef::Sign, "sign key")?;
    check(
        &SignSlot::Authentication.cert_slot(),
        &CertSlot::Authentication,
        "auth cert",
    )?;
    check(
        &SignSlot::Qualified.cert_slot(),
        &CertSlot::Signature,
        "sign cert",
    )
}
