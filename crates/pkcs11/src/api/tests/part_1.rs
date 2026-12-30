// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    CKA_ID, CKF_USER_PIN_COUNT_LOW, CKR_OK, CkBytePtr, CkRv, CkSessionHandle, CkUlong, CkUlongPtr,
    CkVersion, FUNCTION_LIST, KeyGate, PHONE_ANSWERS_AFTER, PHONE_SIGNATURE_BYTE, PhoneScript,
    PinRetries, PinStatus, SCHEDULING_SLACK, c_sign, describe_template, granted_waits,
    installed_module, padded_field, phone_cert_der, phone_offer, phone_requests,
    phone_slot_present, script_phone, test_pair_id, token_info_value, ulong_of,
};

/// The diagnostic rendering of a find template names each
/// attribute type and its value length; the value bytes themselves
/// never appear, in any encoding.
#[test]
fn describe_template_names_types_and_lengths_only() {
    let value = refineid_digest::Sha1::of(b"template-fixture")
        .as_bytes()
        .to_vec();
    let rendered = describe_template(&[crate::api::FindAttribute::fixture(CKA_ID, &value)]);
    assert_eq!(
        rendered,
        format!("{CKA_ID:#06x}:len={}", refineid_digest::SHA1_LEN)
    );
    assert!(!rendered.contains(&hex::encode(&value)));
}

#[test]
fn describe_template_of_an_empty_template_is_empty() {
    assert_eq!(describe_template(&[]), "");
}

#[test]
fn versions_are_calver_and_v240() {
    const PKCS11_MAJOR_VERSION: u8 = 2;
    const PKCS11_MINOR_VERSION: u8 = 40;

    assert_eq!(
        FUNCTION_LIST.version,
        CkVersion {
            major: PKCS11_MAJOR_VERSION,
            minor: PKCS11_MINOR_VERSION
        }
    );
}

#[test]
fn function_list_sign_slot_points_at_c_sign() {
    // The C_Sign slot must point at our single-part c_sign, and
    // must be a distinct pointer from the multi-part C_SignUpdate
    // slot.
    let expected: unsafe extern "C" fn(
        CkSessionHandle,
        CkBytePtr,
        CkUlong,
        CkBytePtr,
        CkUlongPtr,
    ) -> CkRv = c_sign;
    assert!(core::ptr::fn_addr_eq(FUNCTION_LIST.C_Sign, expected));
    assert!(!core::ptr::fn_addr_eq(
        FUNCTION_LIST.C_Sign,
        FUNCTION_LIST.C_SignUpdate
    ));
}

/// A phone verifies PIN 1 itself, so `C_Login` on its slot succeeds
/// without reading a PIN: a null pointer is never dereferenced,
/// and the session is then in the user state.
#[test]
fn login_on_a_remote_slot_reads_no_pin() {
    use crate::ck::{
        CKF_SERIAL_SESSION, CKR_USER_ALREADY_LOGGED_IN, CKS_RO_PUBLIC_SESSION,
        CKS_RO_USER_FUNCTIONS, CKU_USER, CkSessionInfo,
    };
    use crate::slot_kind::{PAIR_ID_SIZE, RemoteSlotId};
    use crate::state::{ModuleState, SlotRecord};

    const ABSENT_SLOT_ID: crate::ck::CkSlotId = 2;
    const NEXT_SLOT_ID: crate::ck::CkSlotId = 3;

    let pair_id = RemoteSlotId::parse(&"a5".repeat(PAIR_ID_SIZE)).expect("valid pair id");
    let present = SlotRecord::remote_for_test(1, pair_id, "Alpha Phone", "alpha-desk", true);
    let absent =
        SlotRecord::remote_for_test(ABSENT_SLOT_ID, pair_id, "Alpha Phone", "alpha-desk", false);
    let mut state = ModuleState::from_parts_for_test(vec![present, absent], NEXT_SLOT_ID);
    let with_token = state.open_session(1, CKF_SERIAL_SESSION);
    let without_token = state.open_session(ABSENT_SLOT_ID, CKF_SERIAL_SESSION);
    let _module = installed_module(state);
    let cert_der = phone_cert_der();
    script_phone(PhoneScript {
        offer: Some(phone_offer(Some(&cert_der))),
        ..PhoneScript::default()
    });

    let session_state = |session: CkSessionHandle| {
        let mut info: CkSessionInfo = unsafe { core::mem::zeroed() };
        assert_eq!(
            unsafe { super::super::c_get_session_info(session, &mut info) },
            CKR_OK
        );
        info.state
    };

    assert_eq!(session_state(with_token), CKS_RO_PUBLIC_SESSION);
    let rv = unsafe { super::super::c_login(with_token, CKU_USER, core::ptr::null_mut(), 0) };
    assert_eq!(rv, CKR_OK);
    assert_eq!(session_state(with_token), CKS_RO_USER_FUNCTIONS);
    let rv = unsafe { super::super::c_login(with_token, CKU_USER, core::ptr::null_mut(), 0) };
    assert_eq!(rv, CKR_USER_ALREADY_LOGGED_IN);
    assert_eq!(unsafe { super::super::c_logout(with_token) }, CKR_OK);
    assert_eq!(session_state(with_token), CKS_RO_PUBLIC_SESSION);

    // A slot whose token was withdrawn has no card to be logged
    // into, and the session stays public.
    assert_eq!(session_state(without_token), CKS_RO_PUBLIC_SESSION);
    let rv = unsafe { super::super::c_login(without_token, CKU_USER, core::ptr::null_mut(), 0) };
    assert_eq!(rv, crate::ck::CKR_TOKEN_NOT_PRESENT);
    assert_eq!(session_state(without_token), CKS_RO_PUBLIC_SESSION);
}

/// The token flags follow the key gate: a token gated by `C_Login`
/// requires a login; a phone-served token requires none and reports
/// the protected authentication path a login would take.
#[test]
fn the_token_flags_follow_the_key_gate() {
    use crate::ck::{
        CKF_LOGIN_REQUIRED, CKF_PROTECTED_AUTHENTICATION_PATH, CKF_TOKEN_INITIALIZED,
        CKF_USER_PIN_INITIALIZED, CKF_WRITE_PROTECTED,
    };
    const FINNISH_PRISTINE_RETRIES: u8 = 5;
    const CUSTOM_PIN_MIN_LEN: u8 = 5;
    const CUSTOM_PIN_MAX_LEN: u8 = 8;

    let pristine = PinStatus::Remaining(
        PinRetries::from_nibble(FINNISH_PRISTINE_RETRIES)
            .expect("test retry count fits the status-word nibble"),
    );
    use crate::token::CardSessionProfile;
    use refineid_card_ops::document::DocumentKind::FinnishOrganizationV50;
    let org =
        CardSessionProfile::fineid(FinnishOrganizationV50, crate::sign::KeyProfile::Rsa, None);
    let phone = token_info_value(
        "REMOTE-a5a5a5a5",
        PinStatus::Verified,
        KeyGate::Device,
        &org,
    );
    let phone_flags = phone.flags;
    assert_eq!(
        phone_flags,
        CKF_USER_PIN_INITIALIZED
            | CKF_TOKEN_INITIALIZED
            | CKF_WRITE_PROTECTED
            | CKF_PROTECTED_AUTHENTICATION_PATH
    );
    assert_eq!(phone.label, padded_field(super::super::TOKEN_LABEL_PHONE));
    let local = |profile| token_info_value("TEST123", pristine, KeyGate::Login, &profile);
    let gate = KeyGate::Platform(crate::platform::PlatformCard::Fineid);
    let platform = token_info_value("TEST123", pristine, gate, &CardSessionProfile::Fineid);
    assert_eq!(platform.flags & CKF_LOGIN_REQUIRED, 0);
    assert_ne!(platform.flags & CKF_PROTECTED_AUTHENTICATION_PATH, 0);
    assert_eq!(platform.label, padded_field("PIN1"));
    let card = local(CardSessionProfile::Fineid);
    assert!(card.flags & CKF_LOGIN_REQUIRED != 0);
    assert_eq!(card.flags & CKF_PROTECTED_AUTHENTICATION_PATH, 0);
    assert_eq!(card.label, padded_field(super::super::TOKEN_LABEL_IDENTIFY));
    assert_eq!(card.label, padded_field("PIN1"));
    #[cfg(feature = "pin-change")]
    assert_eq!(card.flags & CKF_WRITE_PROTECTED, 0);
    #[cfg(not(feature = "pin-change"))]
    assert!(card.flags & CKF_WRITE_PROTECTED != 0);
    let token = local(org);
    assert_eq!(token.flags & CKF_WRITE_PROTECTED, 0);
    assert!(token.flags & CKF_LOGIN_REQUIRED != 0);

    let estonian_limit = refineid_auth::PinReferenceScheme::Estonian.pin_retry_limit();
    let estonian_pin = PinStatus::Remaining(
        PinRetries::from_nibble(estonian_limit)
            .expect("test retry count fits the status-word nibble"),
    );
    let estonian = token_info_value(
        "TEST123",
        estonian_pin,
        KeyGate::Login,
        &crate::token::estonian_session(),
    );
    assert_eq!(
        estonian.model,
        padded_field(super::super::TOKEN_MODEL_ESTONIAN)
    );
    assert_eq!(estonian.flags & CKF_USER_PIN_COUNT_LOW, 0);
    #[cfg(feature = "pin-change")]
    assert_eq!(estonian.flags & CKF_WRITE_PROTECTED, 0);
    #[cfg(not(feature = "pin-change"))]
    assert!(estonian.flags & CKF_WRITE_PROTECTED != 0);
    let estonian_min_pin_len = estonian.ul_min_pin_len;
    let estonian_max_pin_len = estonian.ul_max_pin_len;
    assert_eq!(estonian_min_pin_len, CkUlong::from(CUSTOM_PIN_MIN_LEN));
    assert_eq!(estonian_max_pin_len, CkUlong::from(CUSTOM_PIN_MAX_LEN));
}

/// A phone-served token signs in a public session and in a user
/// session alike: no login gates the key, its objects are public
/// and found before a login, the session state reports the login
/// as it stands, and every `C_Sign` reaches the phone once.
#[test]
fn a_remote_slot_signs_with_or_without_login() {
    use crate::ck::{
        CK_FALSE, CK_INVALID_HANDLE, CK_TRUE, CKA_CLASS, CKA_PRIVATE, CKF_SERIAL_SESSION,
        CKM_ECDSA, CKO_PRIVATE_KEY, CKS_RO_PUBLIC_SESSION, CKS_RO_USER_FUNCTIONS, CKU_USER,
        CkAttribute, CkBbool, CkMechanism, CkObjectHandle, CkSessionInfo,
    };
    use crate::slot_kind::{PAIR_ID_SIZE, RemoteSlotId};
    use crate::state::{ModuleState, SlotRecord};
    use crate::token::ObjectKind;

    const NEXT_SLOT_ID: crate::ck::CkSlotId = 2;

    let pair_id = RemoteSlotId::parse(&"a5".repeat(PAIR_ID_SIZE)).expect("valid pair id");
    let slot = SlotRecord::remote_for_test(1, pair_id, "Alpha Phone", "alpha-desk", true);
    let mut state = ModuleState::from_parts_for_test(vec![slot], NEXT_SLOT_ID);
    let cert_der = phone_cert_der();
    let token = state.raise_remote_token_for_test(
        1,
        &crate::remote::SessionCertificate::new(&cert_der).expect("valid test certificate"),
    );
    let key = token.handle(ObjectKind::PrivateKey);
    let session = state.open_session(1, CKF_SERIAL_SESSION);
    let _module = installed_module(state);
    script_phone(PhoneScript {
        offer: Some(phone_offer(Some(&cert_der))),
        ..PhoneScript::default()
    });

    let session_state = || {
        let mut info: CkSessionInfo = unsafe { core::mem::zeroed() };
        assert_eq!(
            unsafe { super::super::c_get_session_info(session, &mut info) },
            CKR_OK
        );
        info.state
    };
    let sign = || {
        let mut mechanism = CkMechanism {
            mechanism: CKM_ECDSA,
            p_parameter: core::ptr::null_mut(),
            ul_parameter_len: 0,
        };
        assert_eq!(
            unsafe { super::super::c_sign_init(session, &mut mechanism, key) },
            CKR_OK
        );
        let mut digest: [u8; refineid_digest::SHA384_LEN] = core::array::from_fn(|index| {
            u8::try_from(index.saturating_add(1)).expect("a digest byte")
        });
        let mut signature = vec![0_u8; crate::sign::ECDSA_P384_SIGNATURE_BYTES];
        let mut signature_len = ulong_of(signature.len());
        let rv = unsafe {
            c_sign(
                session,
                digest.as_mut_ptr(),
                ulong_of(digest.len()),
                signature.as_mut_ptr(),
                &mut signature_len,
            )
        };
        (rv, signature)
    };
    let phone_signature = vec![PHONE_SIGNATURE_BYTE; crate::sign::ECDSA_P384_SIGNATURE_BYTES];

    // The key is a public object, visible to a public session.
    let mut class = CKO_PRIVATE_KEY;
    let mut find = CkAttribute {
        attr_type: CKA_CLASS,
        p_value: (&raw mut class).cast(),
        ul_value_len: ulong_of(core::mem::size_of_val(&class)),
    };
    assert_eq!(
        unsafe { super::super::c_find_objects_init(session, &mut find, 1) },
        CKR_OK
    );
    let mut found: CkObjectHandle = CK_INVALID_HANDLE;
    let mut count: CkUlong = 0;
    assert_eq!(
        unsafe { super::super::c_find_objects(session, &mut found, 1, &mut count) },
        CKR_OK
    );
    assert_eq!((found, count), (key, 1));
    assert_eq!(
        unsafe { super::super::c_find_objects_final(session) },
        CKR_OK
    );
    let mut private: CkBbool = CK_TRUE;
    let mut read = CkAttribute {
        attr_type: CKA_PRIVATE,
        p_value: (&raw mut private).cast(),
        ul_value_len: ulong_of(core::mem::size_of_val(&private)),
    };
    assert_eq!(
        unsafe { super::super::c_get_attribute_value(session, key, &mut read, 1) },
        CKR_OK
    );
    assert_eq!(private, CK_FALSE);

    assert_eq!(session_state(), CKS_RO_PUBLIC_SESSION);
    let before = phone_requests();
    assert_eq!(sign(), (CKR_OK, phone_signature.clone()));
    assert_eq!(session_state(), CKS_RO_PUBLIC_SESSION);

    let rv = unsafe { super::super::c_login(session, CKU_USER, core::ptr::null_mut(), 0) };
    assert_eq!(rv, CKR_OK);
    assert_eq!(session_state(), CKS_RO_USER_FUNCTIONS);
    assert_eq!(sign(), (CKR_OK, phone_signature.clone()));

    assert_eq!(unsafe { super::super::c_logout(session) }, CKR_OK);
    assert_eq!(session_state(), CKS_RO_PUBLIC_SESSION);
    assert_eq!(sign(), (CKR_OK, phone_signature));

    // The login never contacted the phone: one request per
    // signature.
    const SIGNATURES: usize = 3;
    assert_eq!(phone_requests(), before + SIGNATURES);
}

/// The first login through a paired phone needs no slot listing:
/// the calls NSS makes during a handshake on a slot it found
/// without a token (`C_GetSlotInfo`, `C_GetTokenInfo`,
/// `C_OpenSession`, the certificate search and its read) raise the
/// token the phone confirms meanwhile, within the bound, and only
/// the first of them waits.
#[test]
fn a_handshake_without_a_slot_listing_raises_the_phone_token_within_the_bound() {
    use crate::ck::{
        CK_INVALID_HANDLE, CKA_CLASS, CKA_VALUE, CKF_SERIAL_SESSION, CKO_CERTIFICATE, CkAttribute,
        CkObjectHandle, CkTokenInfo,
    };
    use crate::remote::REMOTE_WAKE_WAIT;
    use crate::state::{ModuleState, SlotRecord};

    const NEXT_SLOT_ID: crate::ck::CkSlotId = 2;

    let slot = SlotRecord::remote_for_test(1, test_pair_id(), "Alpha Phone", "alpha-desk", false);
    let _module = installed_module(ModuleState::from_parts_for_test(vec![slot], NEXT_SLOT_ID));
    let cert_der = phone_cert_der();
    script_phone(PhoneScript {
        offer: Some(phone_offer(None)),
        answer: Some((PHONE_ANSWERS_AFTER, phone_offer(Some(&cert_der)))),
        ..PhoneScript::default()
    });
    let started = std::time::Instant::now();

    let (present, took) = phone_slot_present(1);
    assert!(
        present,
        "the phone's token was raised by the presence check"
    );
    assert!(took < REMOTE_WAKE_WAIT, "{took:?}");

    let mut token: CkTokenInfo = unsafe { core::mem::zeroed() };
    assert_eq!(
        unsafe { super::super::c_get_token_info(1, &mut token) },
        CKR_OK
    );
    let mut session: CkSessionHandle = CK_INVALID_HANDLE;
    assert_eq!(
        unsafe {
            super::super::c_open_session(
                1,
                CKF_SERIAL_SESSION,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                &mut session,
            )
        },
        CKR_OK
    );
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
    let mut found: CkObjectHandle = CK_INVALID_HANDLE;
    let mut count: CkUlong = 0;
    assert_eq!(
        unsafe { super::super::c_find_objects(session, &mut found, 1, &mut count) },
        CKR_OK
    );
    assert_eq!(
        unsafe { super::super::c_find_objects_final(session) },
        CKR_OK
    );
    assert!(count != 0, "the certificate is found");
    let mut der = vec![0_u8; cert_der.len()];
    let mut read = CkAttribute {
        attr_type: CKA_VALUE,
        p_value: der.as_mut_ptr().cast(),
        ul_value_len: ulong_of(der.len()),
    };
    assert_eq!(
        unsafe { super::super::c_get_attribute_value(session, found, &mut read, 1) },
        CKR_OK
    );
    assert_eq!(der, cert_der, "the certificate the phone confirmed");

    assert!(started.elapsed() < REMOTE_WAKE_WAIT);
    let granted = granted_waits();
    assert_eq!(granted.len(), 1, "one wait in the handshake: {granted:?}");
    assert!(granted.iter().all(|wait| *wait <= REMOTE_WAKE_WAIT));
}

/// A phone out of reach holds one call of a handshake, and that
/// one no longer than the bound: the presence check reports no
/// token at the bound, and the calls after it, the presence check
/// again included, answer at once without a wait of their own.
#[test]
fn an_absent_phone_holds_one_call_and_that_one_within_the_bound() {
    use crate::ck::{CK_INVALID_HANDLE, CKF_SERIAL_SESSION, CKR_TOKEN_NOT_PRESENT, CkTokenInfo};
    use crate::remote::REMOTE_WAKE_WAIT;
    use crate::state::{ModuleState, SlotRecord};

    const NEXT_SLOT_ID: crate::ck::CkSlotId = 2;

    let slot = SlotRecord::remote_for_test(1, test_pair_id(), "Alpha Phone", "alpha-desk", false);
    let _module = installed_module(ModuleState::from_parts_for_test(vec![slot], NEXT_SLOT_ID));
    script_phone(PhoneScript {
        offer: Some(phone_offer(None)),
        ..PhoneScript::default()
    });

    let (present, took) = phone_slot_present(1);
    assert!(!present);
    assert!(took < REMOTE_WAKE_WAIT + SCHEDULING_SLACK, "{took:?}");

    let started = std::time::Instant::now();
    let mut token: CkTokenInfo = unsafe { core::mem::zeroed() };
    assert_eq!(
        unsafe { super::super::c_get_token_info(1, &mut token) },
        CKR_TOKEN_NOT_PRESENT
    );
    let mut session: CkSessionHandle = CK_INVALID_HANDLE;
    assert_eq!(
        unsafe {
            super::super::c_open_session(
                1,
                CKF_SERIAL_SESSION,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                &mut session,
            )
        },
        CKR_TOKEN_NOT_PRESENT
    );
    let (present, _) = phone_slot_present(1);
    assert!(!present);
    assert!(started.elapsed() < SCHEDULING_SLACK);

    let granted = granted_waits();
    assert_eq!(granted.len(), 1, "one wait in the handshake: {granted:?}");
    assert!(granted.iter().all(|wait| *wait <= REMOTE_WAKE_WAIT));
}

#[test]
fn only_searches_that_can_return_issuers_require_discovery() {
    use super::super::objects::SearchScope;
    use crate::api::FindAttribute;
    use crate::ck::{
        CKA_CLASS, CKO_CERTIFICATE, CKO_NSS_TRUST, CKO_PRIVATE_KEY, CKO_PROFILE, CKO_PUBLIC_KEY,
    };
    let class = |value: CkUlong| FindAttribute::fixture(CKA_CLASS, &value.to_ne_bytes());
    assert_eq!(SearchScope::for_template(&[]), SearchScope::IncludeIssuers);
    assert_eq!(
        SearchScope::for_template(&[FindAttribute::fixture(CKA_ID, b"opaque")]),
        SearchScope::IncludeIssuers
    );
    for predicate in [
        class(CKO_NSS_TRUST),
        class(CKO_PROFILE),
        class(CKO_PRIVATE_KEY),
        class(CKO_PUBLIC_KEY),
        FindAttribute::fixture(CKA_CLASS, &[]),
    ] {
        assert_eq!(
            SearchScope::for_template(&[class(CKO_CERTIFICATE), predicate]),
            SearchScope::TokenOnly
        );
    }
    for value in [CKO_CERTIFICATE, CKO_NSS_TRUST] {
        assert_eq!(
            SearchScope::for_template(&[class(value)]),
            SearchScope::IncludeIssuers
        );
    }
}
