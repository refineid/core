// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::*;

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
            retries_left: pin_retries(2)?,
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
        outcome: VerifyOutcome::Other(StatusWord::Other(0x6A88)),
    }
    .to_string();
    check_true(other.contains("0x6A88"), "other sw rendered")?;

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
            sw: 0x6A80,
        }
        .to_string()
        .contains("PSO:HASH: SW=0x6A80"),
        "sign sw stage + sw",
    )?;
    check_true(
        ReaderSignError::UnexpectedSignatureLength(256)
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
                StatusWord::from_u16(0x6982)
            )),
            ReaderSignError::SignSw {
                stage: "PSO:CDS",
                sw: 0x6982
            }
        ),
        "sw",
    )?;
    check_true(
        matches!(
            sign_err_to_kind(SignError::<&str>::UnexpectedSignatureLength {
                got: 48,
                expected: 384
            }),
            ReaderSignError::UnexpectedSignatureLength(48)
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
