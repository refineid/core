// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{PhoneScript, installed_module, script_phone, test_pair_id};

#[test]
fn panic_inside_ffi_entry_point_returns_general_error() {
    use crate::ck::CKR_GENERAL_ERROR;

    const NEXT_SLOT: crate::ck::CkSlotId = 2;
    let slot = crate::state::SlotRecord::remote_for_test(1, test_pair_id(), "Phone", "desk", false);
    let _installed = installed_module(crate::state::ModuleState::from_parts_for_test(
        vec![slot],
        NEXT_SLOT,
    ));
    script_phone(PhoneScript {
        panic_on_read: true,
        ..PhoneScript::default()
    });
    let mut info: crate::ck::CkSlotInfo = unsafe { core::mem::zeroed() };
    let rv = unsafe { super::super::c_get_slot_info(1, &mut info) };
    assert_eq!(rv, CKR_GENERAL_ERROR);

    script_phone(PhoneScript {
        offer: Some(super::phone_offer(Some(&super::phone_cert_der()))),
        ..PhoneScript::default()
    });
    crate::remote::reset_wake_gate_for_test();
    let _ = crate::remote::read_installed(crate::remote::Patience::Wake);
    assert_eq!(super::granted_waits().len(), 1);
}
