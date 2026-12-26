// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{installed_module, phone_cert_der};
use crate::ck::{CKF_SERIAL_SESSION, CKR_SESSION_READ_ONLY, CkSessionHandle, CkSlotId, CkUlong};
use crate::state::{ModuleState, SlotRecord};
use crate::token::{KeyGate, TokenObjects};

fn change(session: CkSessionHandle) -> crate::ck::CkRv {
    const DIGIT: u8 = b'3';
    let mut input = [DIGIT; super::super::PIN1_MIN_DIGITS];
    let len = CkUlong::try_from(input.len()).expect("fixture length");
    // SAFETY: both read-only input ranges are valid for the duration of this call.
    unsafe { super::super::c_set_pin(session, input.as_mut_ptr(), len, input.as_mut_ptr(), len) }
}

#[test]
fn direct_calls_cannot_override_the_session_or_profile() {
    const SLOT_ID: CkSlotId = 1;
    const NEXT_SLOT: CkSlotId = 2;
    let slot = SlotRecord::local_for_test(SLOT_ID, "Synthetic reader");
    let mut state = ModuleState::from_parts_for_test(vec![slot], NEXT_SLOT);
    let objects = TokenObjects::from_cert(
        refineid_cms::x509::OwnedCert::from_der(&phone_cert_der()).expect("certificate"),
        KeyGate::Login,
    )
    .expect("unclassified local token");
    state.raise_token_for_test(SLOT_ID, objects);
    let read = state.open_session(SLOT_ID, CKF_SERIAL_SESSION);
    #[cfg(not(feature = "pin-change"))]
    let write = state.open_session(SLOT_ID, CKF_SERIAL_SESSION | crate::ck::CKF_RW_SESSION);
    let _installed = installed_module(state);
    assert_eq!(change(read), CKR_SESSION_READ_ONLY);
    #[cfg(not(feature = "pin-change"))]
    assert_eq!(change(write), crate::ck::CKR_FUNCTION_NOT_SUPPORTED);
}
