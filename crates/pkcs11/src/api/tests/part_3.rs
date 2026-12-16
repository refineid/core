// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{MODULE_TESTS, PhoneScript, install_test_phone, script_phone};

#[test]
fn panic_inside_ffi_entry_point_returns_general_error() {
    use crate::ck::CKR_GENERAL_ERROR;

    let _turn = MODULE_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    install_test_phone();
    script_phone(PhoneScript {
        panic_on_read: true,
        ..PhoneScript::default()
    });
    *crate::state::MODULE.lock().expect("module lock") = None;

    let rv = unsafe { super::super::c_initialize(core::ptr::null_mut()) };
    assert_eq!(rv, CKR_GENERAL_ERROR);

    script_phone(PhoneScript::default());
}
