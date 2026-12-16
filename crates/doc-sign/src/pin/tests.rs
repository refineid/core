// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{CredentialInputError, PinEntryError, PinRole, PinSource, PromptedPin};

/// A synthetic PIN in the shape every PIN role accepts.
const SYNTHETIC_PIN: &[u8] = b"123456";
/// A synthetic PIN shorter than the minimum length accepted by any PIN role.
const TOO_SHORT_PIN: &[u8] = b"12";

/// A boxed PIN prompt.
type Prompt = Box<dyn FnMut(PinRole) -> Result<Vec<u8>, PinEntryError>>;

fn counting() -> (PromptedPin<Prompt>, std::rc::Rc<core::cell::Cell<usize>>) {
    let asked = std::rc::Rc::new(core::cell::Cell::new(0));
    let counter = std::rc::Rc::clone(&asked);
    let source = PromptedPin::new(Box::new(move |_role| {
        counter.set(counter.get() + 1);
        Ok(SYNTHETIC_PIN.to_vec())
    }) as Prompt);
    (source, asked)
}

#[test]
fn a_prompted_pin_asks_only_when_needed_and_then_once() {
    let (mut source, asked) = counting();
    assert_eq!(asked.get(), 0, "nothing asked before use");
    let first = source.pin(PinRole::Pin2).expect("first pin");
    assert_eq!(first.role(), PinRole::Pin2);
    assert_eq!(format!("{first:?}"), "CardPin::Pin2([redacted])");
    let second = source.pin(PinRole::Pin2).expect("second pin");
    assert_eq!(second.role(), PinRole::Pin2);
    assert_eq!(asked.get(), 1, "asked once for every use");
}

#[test]
fn a_forgotten_pin_is_asked_again() {
    let (mut source, asked) = counting();
    assert!(source.pin(PinRole::Pin2).is_ok());
    source.forget();
    assert!(source.pin(PinRole::Pin2).is_ok());
    const EXPECTED_PROMPTS_AFTER_FORGET: usize = 2;
    assert_eq!(
        asked.get(),
        EXPECTED_PROMPTS_AFTER_FORGET,
        "asked again after the card refused it"
    );
}

#[test]
fn a_held_pin_is_never_given_for_the_other_role() {
    let roles = std::rc::Rc::new(core::cell::RefCell::new(Vec::new()));
    let seen = std::rc::Rc::clone(&roles);
    let mut source = PromptedPin::new(move |role| {
        seen.borrow_mut().push(role);
        Ok(SYNTHETIC_PIN.to_vec())
    });
    assert_eq!(
        source.pin(PinRole::Pin2).expect("pin2").role(),
        PinRole::Pin2
    );
    assert_eq!(
        source.pin(PinRole::Pin1).expect("pin1").role(),
        PinRole::Pin1
    );
    assert_eq!(
        source.pin(PinRole::Pin1).expect("pin1").role(),
        PinRole::Pin1
    );
    assert_eq!(
        *roles.borrow(),
        vec![PinRole::Pin2, PinRole::Pin1],
        "the other role is asked for, the same role is not"
    );
}

#[test]
fn a_failed_or_invalid_prompt_is_not_remembered() {
    const INVALID_PIN_ATTEMPT: usize = 2;
    let mut attempts = 0;
    let mut source = PromptedPin::new(move |_role| {
        attempts += 1;
        match attempts {
            1 => Err(PinEntryError::Cancelled),
            INVALID_PIN_ATTEMPT => Ok(TOO_SHORT_PIN.to_vec()),
            _ => Ok(SYNTHETIC_PIN.to_vec()),
        }
    });
    assert_eq!(
        source.pin(PinRole::Pin2).err(),
        Some(PinEntryError::Cancelled)
    );
    assert!(matches!(
        source.pin(PinRole::Pin2),
        Err(PinEntryError::NotAPin(
            CredentialInputError::WrongLength { .. }
        ))
    ));
    assert_eq!(
        source.pin(PinRole::Pin2).expect("pin2").role(),
        PinRole::Pin2
    );
    assert_eq!(format!("{source:?}"), "PromptedPin([redacted])");
}
