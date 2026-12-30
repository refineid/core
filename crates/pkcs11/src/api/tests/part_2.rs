// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    CKF_USER_PIN_COUNT_LOW, CKF_USER_PIN_FINAL_TRY, CKF_USER_PIN_LOCKED, CKR_OK, CkInfo, CkUlong,
    CkUtf8Char, KeyGate, MODULE_TESTS, PHONE_SCRIPT, PhoneScript, PinRetries, PinStatus,
    c_get_info, install_test_phone, installed_module, padded_field, phone_cert_der, phone_offer,
    script_phone, test_pair_id, token_info_value, ulong_of, user_pin_status_flags,
};

/// A token the phone stops offering leaves at the next call that
/// could show it: a search begun on it finds nothing more, and its
/// certificate is no longer read.
#[test]
fn a_withdrawn_phone_token_is_not_shown_again() {
    use crate::ck::{
        CK_INVALID_HANDLE, CKA_CLASS, CKA_VALUE, CKF_SERIAL_SESSION, CKO_CERTIFICATE,
        CKR_TOKEN_NOT_PRESENT, CkAttribute, CkObjectHandle,
    };
    use crate::state::{ModuleState, SlotRecord};
    use crate::token::ObjectKind;

    const NEXT_SLOT_ID: crate::ck::CkSlotId = 2;

    let slot = SlotRecord::remote_for_test(1, test_pair_id(), "Alpha Phone", "alpha-desk", true);
    let mut state = ModuleState::from_parts_for_test(vec![slot], NEXT_SLOT_ID);
    let cert_der = phone_cert_der();
    let token = state.raise_remote_token_for_test(
        1,
        &crate::remote::SessionCertificate::new(&cert_der).expect("valid test certificate"),
    );
    let certificate = token.handle(ObjectKind::Certificate);
    let session = state.open_session(1, CKF_SERIAL_SESSION);
    let _module = installed_module(state);
    script_phone(PhoneScript {
        offer: Some(phone_offer(Some(&cert_der))),
        ..PhoneScript::default()
    });
    let mut class = CKO_CERTIFICATE;
    let mut find = CkAttribute {
        attr_type: CKA_CLASS,
        p_value: (&raw mut class).cast(),
        ul_value_len: ulong_of(core::mem::size_of_val(&class)),
    };
    assert_eq!(
        unsafe { super::super::c_find_objects_init(session, &mut find, 1) },
        CKR_OK
    );

    // A session reports the card gone, so nothing is waited for.
    script_phone(PhoneScript {
        offer: Some(phone_offer(None)),
        answer: Some((core::time::Duration::ZERO, phone_offer(None))),
        ..PhoneScript::default()
    });
    let mut found: CkObjectHandle = CK_INVALID_HANDLE;
    let mut count: CkUlong = 0;
    assert_eq!(
        unsafe { super::super::c_find_objects(session, &mut found, 1, &mut count) },
        CKR_OK
    );
    assert_eq!(count, 0);
    assert_eq!(
        unsafe { super::super::c_find_objects_final(session) },
        CKR_OK
    );
    let mut der = vec![0_u8; cert_der.len()];
    let mut read = CkAttribute {
        attr_type: CKA_VALUE,
        p_value: der.as_mut_ptr().cast(),
        ul_value_len: ulong_of(der.len()),
    };
    assert_eq!(
        unsafe { super::super::c_get_attribute_value(session, certificate, &mut read, 1) },
        CKR_TOKEN_NOT_PRESENT
    );
}

/// The profile object is found without any login, on a token
/// whose key a login gates: by NSS's own template (a token object
/// of class `CKO_PROFILE`), by class alone and by an empty
/// template; it answers the public-certificates profile and no
/// other profile object exists.
#[test]
fn the_profile_object_is_found_without_login() {
    use crate::ck::{
        CK_FALSE, CK_INVALID_HANDLE, CK_TRUE, CKA_CLASS, CKA_MODIFIABLE, CKA_PRIVATE,
        CKA_PROFILE_ID, CKA_TOKEN, CKF_SERIAL_SESSION, CKO_PROFILE, CKP_AUTHENTICATION_TOKEN,
        CKP_PUBLIC_CERTIFICATES_TOKEN, CKS_RO_PUBLIC_SESSION, CkAttribute, CkBbool, CkObjectHandle,
        CkSessionInfo,
    };
    use crate::state::{ModuleState, SlotRecord};
    use crate::token::{KeyGate, ObjectKind, TokenObjects};

    /// More handles than the token has objects.
    const HANDLE_ROOM: usize = 64;
    const NEXT_SLOT_ID: crate::ck::CkSlotId = 2;

    let slot = SlotRecord::local_for_test(1, "Test Reader 00 00");
    let mut state = ModuleState::from_parts_for_test(vec![slot], NEXT_SLOT_ID);
    let objects = TokenObjects::from_cert(
        refineid_cms::x509::OwnedCert::from_der(&phone_cert_der()).expect("phone certificate"),
        KeyGate::Login,
    )
    .expect("token objects from cert der");
    let token = state.raise_token_for_test(1, objects);
    let profile = token.handle(ObjectKind::Profile);
    let session = state.open_session(1, CKF_SERIAL_SESSION);
    let _module = installed_module(state);

    let mut info: CkSessionInfo = unsafe { core::mem::zeroed() };
    assert_eq!(
        unsafe { super::super::c_get_session_info(session, &mut info) },
        CKR_OK
    );
    let session_state = info.state;
    assert_eq!(session_state, CKS_RO_PUBLIC_SESSION);

    let mut missing = CkAttribute {
        attr_type: crate::ck::CKA_ID,
        p_value: core::ptr::null_mut(),
        ul_value_len: 1,
    };
    assert_eq!(
        unsafe { super::super::c_find_objects_init(session, &mut missing, 1) },
        crate::ck::CKR_ARGUMENTS_BAD
    );

    let find = |template: &mut [CkAttribute]| {
        assert_eq!(
            unsafe {
                super::super::c_find_objects_init(
                    session,
                    template.as_mut_ptr(),
                    ulong_of(template.len()),
                )
            },
            CKR_OK
        );
        let mut found = vec![CK_INVALID_HANDLE; HANDLE_ROOM];
        let mut count: CkUlong = 0;
        assert_eq!(
            unsafe {
                super::super::c_find_objects(
                    session,
                    found.as_mut_ptr(),
                    ulong_of(found.len()),
                    &mut count,
                )
            },
            CKR_OK
        );
        assert_eq!(
            unsafe { super::super::c_find_objects_final(session) },
            CKR_OK
        );
        found.truncate(usize::try_from(count).expect("a count the buffer held"));
        found
    };
    let attribute = |attr_type, value: *mut u8, len| {
        let mut read = CkAttribute {
            attr_type,
            p_value: value.cast(),
            ul_value_len: ulong_of(len),
        };
        assert_eq!(
            unsafe { super::super::c_get_attribute_value(session, profile, &mut read, 1) },
            CKR_OK
        );
        let value_len = read.ul_value_len;
        assert_eq!(value_len, ulong_of(len));
    };

    // NSS's template: a token object of class CKO_PROFILE.
    let mut token_object: CkBbool = CK_TRUE;
    let mut class = CKO_PROFILE;
    let mut nss_template = [
        CkAttribute {
            attr_type: CKA_TOKEN,
            p_value: (&raw mut token_object).cast(),
            ul_value_len: ulong_of(core::mem::size_of_val(&token_object)),
        },
        CkAttribute {
            attr_type: CKA_CLASS,
            p_value: (&raw mut class).cast(),
            ul_value_len: ulong_of(core::mem::size_of_val(&class)),
        },
    ];
    assert_eq!(find(&mut nss_template), vec![profile]);
    let mut by_class = [nss_template[1]];
    assert_eq!(find(&mut by_class), vec![profile]);
    assert!(find(&mut []).contains(&profile));

    let mut profile_id: CkUlong = 0;
    attribute(
        CKA_PROFILE_ID,
        (&raw mut profile_id).cast(),
        core::mem::size_of_val(&profile_id),
    );
    assert_eq!(profile_id, CKP_PUBLIC_CERTIFICATES_TOKEN);
    for (attr_type, expected) in [
        (CKA_TOKEN, CK_TRUE),
        (CKA_PRIVATE, CK_FALSE),
        (CKA_MODIFIABLE, CK_FALSE),
    ] {
        let mut flag: CkBbool = !expected;
        attribute(attr_type, &raw mut flag, core::mem::size_of_val(&flag));
        assert_eq!(flag, expected);
    }

    // No object claims the authentication-token profile.
    let mut forbidden = CKP_AUTHENTICATION_TOKEN;
    let mut by_forbidden_id = [CkAttribute {
        attr_type: CKA_PROFILE_ID,
        p_value: (&raw mut forbidden).cast(),
        ul_value_len: ulong_of(core::mem::size_of_val(&forbidden)),
    }];
    assert_eq!(find(&mut by_forbidden_id), Vec::<CkObjectHandle>::new());
}

#[test]
fn padded_field_is_space_padded_and_truncated() {
    const PADDED_FIELD_LEN: usize = 4;
    const TRUNCATED_FIELD_LEN: usize = 2;

    let field: [u8; PADDED_FIELD_LEN] = padded_field("AB");
    assert_eq!(&field, b"AB  ");
    let truncated: [u8; TRUNCATED_FIELD_LEN] = padded_field("ABCD");
    assert_eq!(&truncated, b"AB");
    assert_eq!(&padded_field::<TRUNCATED_FIELD_LEN>("Aä"), b"A ");
    assert_eq!(
        &super::super::abi::tail_padded_field::<TRUNCATED_FIELD_LEN>("äB"),
        b"B "
    );
}

#[test]
fn manufacturer_names_refineid() {
    const MANUFACTURER_ID_LEN: usize = 32;
    const PRISTINE_RETRY_COUNT: u8 = 5;

    let expected: [CkUtf8Char; MANUFACTURER_ID_LEN] = padded_field("RefineID");
    let retries = PinRetries::from_nibble(PRISTINE_RETRY_COUNT)
        .expect("test retry count fits the status-word nibble");
    let token = token_info_value(
        "TEST123",
        PinStatus::Remaining(retries),
        KeyGate::Login,
        &crate::token::CardSessionProfile::Fineid,
    );
    assert_eq!(token.manufacturer_id, expected);
    let mut info: CkInfo = unsafe { core::mem::zeroed() };
    assert_eq!(unsafe { c_get_info(&mut info) }, CKR_OK);
    assert_eq!(info.manufacturer_id, expected);
}

#[test]
fn user_pin_flags_follow_live_five_try_policy() {
    const FIVE_RETRIES: u8 = 5;
    const FOUR_RETRIES: u8 = 4;
    const THREE_RETRIES: u8 = 3;
    const TWO_RETRIES: u8 = 2;

    let retries = |count| {
        PinRetries::from_nibble(count).expect("test retry count fits the status-word nibble")
    };

    assert_eq!(
        user_pin_status_flags(PinStatus::Remaining(retries(FIVE_RETRIES)), None),
        0
    );
    assert_eq!(
        user_pin_status_flags(PinStatus::Remaining(retries(FOUR_RETRIES)), None),
        CKF_USER_PIN_COUNT_LOW
    );
    assert_eq!(
        user_pin_status_flags(PinStatus::Remaining(retries(THREE_RETRIES)), None),
        CKF_USER_PIN_COUNT_LOW
    );
    assert_eq!(
        user_pin_status_flags(PinStatus::Remaining(retries(TWO_RETRIES)), None),
        CKF_USER_PIN_COUNT_LOW
    );
    assert_eq!(
        user_pin_status_flags(PinStatus::Remaining(retries(1)), None),
        CKF_USER_PIN_COUNT_LOW | CKF_USER_PIN_FINAL_TRY
    );
    assert_eq!(
        user_pin_status_flags(PinStatus::Remaining(retries(0)), None),
        CKF_USER_PIN_COUNT_LOW | CKF_USER_PIN_LOCKED
    );
    assert_eq!(
        user_pin_status_flags(PinStatus::Locked, None),
        CKF_USER_PIN_LOCKED
    );
    assert_eq!(user_pin_status_flags(PinStatus::NoInfo, None), 0);
    let estonian = Some(refineid_auth::PinReferenceScheme::Estonian);
    let estonian_pristine = refineid_auth::PinReferenceScheme::Estonian.pin_retry_limit();
    const ESTONIAN_ONE_SPENT: u8 = 2;
    const ESTONIAN_LAST_TRY: u8 = 1;
    assert_eq!(
        user_pin_status_flags(PinStatus::Remaining(retries(estonian_pristine)), estonian),
        0
    );
    assert_eq!(
        user_pin_status_flags(PinStatus::Remaining(retries(ESTONIAN_ONE_SPENT)), estonian),
        CKF_USER_PIN_COUNT_LOW
    );
    assert_eq!(
        user_pin_status_flags(PinStatus::Remaining(retries(ESTONIAN_LAST_TRY)), estonian),
        CKF_USER_PIN_COUNT_LOW | CKF_USER_PIN_FINAL_TRY
    );
}

/// A caller's PIN buffer is read up to one octet past the longest
/// PIN: an overlong PIN stays overlong and is refused for its
/// length, and a PIN of the longest length is read whole.
#[test]
fn a_caller_pin_is_read_up_to_one_past_the_longest() {
    use crate::pin::{PinBytes, PinRoleError};

    /// The digit every fixture PIN octet holds.
    const DIGIT: u8 = b'5';
    let read = |buffer: &mut [u8]| {
        let pin_len = CkUlong::try_from(buffer.len()).expect("fixture length fits");
        // SAFETY: the buffer holds `pin_len` octets and outlives the
        // call.
        PinBytes::new(unsafe { super::super::caller_pin(buffer.as_mut_ptr(), pin_len) })
    };

    let mut longest = vec![DIGIT; PinBytes::MAX_LENGTH];
    assert!(read(&mut longest).is_ok());
    const OVERLONG_MULTIPLIER: usize = 2;
    let mut overlong =
        vec![DIGIT; super::super::PIN_READ_LIMIT.saturating_mul(OVERLONG_MULTIPLIER)];
    assert!(matches!(
        read(&mut overlong),
        Err(PinRoleError::WrongLength { .. })
    ));
}

/// `C_SetPIN` bounds both PIN buffer reads to [`PIN_READ_LIMIT`]
/// and rejects null PIN pointers before reading either buffer.
#[test]
fn set_pin_bounds_both_caller_buffers_and_rejects_null_pointers() {
    use crate::ck::{CK_INVALID_HANDLE, CKR_ARGUMENTS_BAD, CKR_PIN_LEN_RANGE};

    /// Synthetic ASCII digit filling the fixture buffers.
    const DIGIT: u8 = b'5';

    let mut valid_pin = [DIGIT; super::super::PIN1_MIN_DIGITS];
    let valid_len = CkUlong::try_from(valid_pin.len()).expect("fixture length fits");
    let mut bounded_buffer = [DIGIT; super::super::PIN_READ_LIMIT];

    assert_eq!(
        unsafe {
            super::super::c_set_pin(
                CK_INVALID_HANDLE,
                core::ptr::null_mut(),
                valid_len,
                valid_pin.as_mut_ptr(),
                valid_len,
            )
        },
        CKR_ARGUMENTS_BAD
    );
    assert_eq!(
        unsafe {
            super::super::c_set_pin(
                CK_INVALID_HANDLE,
                valid_pin.as_mut_ptr(),
                valid_len,
                core::ptr::null_mut(),
                valid_len,
            )
        },
        CKR_ARGUMENTS_BAD
    );
    // SAFETY: `bounded_buffer` holds `PIN_READ_LIMIT` readable
    // octets, which satisfies `caller_pin`'s bounded-read contract
    // even when the caller passes `CkUlong::MAX`.
    assert_eq!(
        unsafe {
            super::super::c_set_pin(
                CK_INVALID_HANDLE,
                bounded_buffer.as_mut_ptr(),
                CkUlong::MAX,
                valid_pin.as_mut_ptr(),
                valid_len,
            )
        },
        CKR_PIN_LEN_RANGE
    );
    assert_eq!(
        unsafe {
            super::super::c_set_pin(
                CK_INVALID_HANDLE,
                valid_pin.as_mut_ptr(),
                valid_len,
                bounded_buffer.as_mut_ptr(),
                CkUlong::MAX,
            )
        },
        CKR_PIN_LEN_RANGE
    );
}

#[test]
fn initialize_refuses_no_os_threads_when_remote_source_requires_them() {
    use crate::ck::{
        CKF_LIBRARY_CANT_CREATE_OS_THREADS, CKR_NEED_TO_CREATE_THREADS, CkCInitializeArgs,
    };

    let _turn = MODULE_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    install_test_phone();
    script_phone(PhoneScript {
        requires_os_threads: true,
        ..PhoneScript::default()
    });
    *crate::state::MODULE.lock().expect("module lock") = None;

    let mut args = CkCInitializeArgs {
        create_mutex: core::ptr::null_mut(),
        destroy_mutex: core::ptr::null_mut(),
        lock_mutex: core::ptr::null_mut(),
        unlock_mutex: core::ptr::null_mut(),
        flags: CKF_LIBRARY_CANT_CREATE_OS_THREADS,
        p_reserved: core::ptr::null_mut(),
    };
    let rv = unsafe { super::super::c_initialize((&raw mut args).cast()) };
    assert_eq!(rv, CKR_NEED_TO_CREATE_THREADS);
}

#[test]
fn forked_child_resets_inherited_state_and_may_reinitialize() {
    use crate::ck::{CK_FALSE, CKR_CRYPTOKI_NOT_INITIALIZED, CKR_OK};

    let mut state = crate::state::ModuleState::from_parts_for_test(Vec::new(), 1);
    let parent_pid = std::process::id().wrapping_add(1);
    state.set_owner_pid_for_test(parent_pid);
    let _guard = installed_module(state);

    // Before C_Initialize in the forked child, calls observe
    // CKR_CRYPTOKI_NOT_INITIALIZED and notify the remote source.
    let mut count: CkUlong = 0;
    let rv =
        unsafe { super::super::c_get_slot_list(CK_FALSE, core::ptr::null_mut(), &raw mut count) };
    assert_eq!(rv, CKR_CRYPTOKI_NOT_INITIALIZED);
    let resets = PHONE_SCRIPT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .as_ref()
        .map_or(0, |s| s.fork_resets);
    assert_eq!(resets, 1);

    // Calling C_Initialize in the child succeeds cleanly.
    let rv = unsafe { super::super::c_initialize(core::ptr::null_mut()) };
    assert_eq!(rv, CKR_OK);
    let rv = unsafe { super::super::c_finalize(core::ptr::null_mut()) };
    assert_eq!(rv, CKR_OK);
}
