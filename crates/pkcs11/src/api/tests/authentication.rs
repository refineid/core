// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::super::{c_sign, c_sign_init};
use super::{
    PhoneScript, installed_module, phone_cert_der, phone_offer, phone_requests, script_phone,
    test_pair_id, ulong_of,
};
use crate::ck::{
    CKF_SERIAL_SESSION, CKM_ECDSA, CKR_BUFFER_TOO_SMALL, CKR_DEVICE_REMOVED, CKR_OK,
    CKR_OPERATION_NOT_INITIALIZED, CKR_SESSION_CLOSED, CkMechanism, CkObjectHandle, CkRv,
    CkSessionHandle,
};
use crate::sign::ECDSA_P384_SIGNATURE_BYTES;
use crate::state::{MODULE, ModuleState, SlotRecord};
use crate::token::ObjectKind;

fn opened_phone() -> (ModuleState, CkSessionHandle, CkObjectHandle) {
    const NEXT_SLOT: crate::ck::CkSlotId = 2;
    let slot = SlotRecord::remote_for_test(1, test_pair_id(), "Alpha Phone", "alpha-desk", true);
    let mut state = ModuleState::from_parts_for_test(vec![slot], NEXT_SLOT);
    let leaf = crate::remote::SessionCertificate::new(&phone_cert_der()).expect("fixture");
    let token = state.raise_remote_token_for_test(1, &leaf);
    let session = state.open_session(1, CKF_SERIAL_SESSION);
    (state, session, token.handle(ObjectKind::PrivateKey))
}

fn withdraw() {
    script_phone(PhoneScript::default());
}

fn other_context() -> crate::remote::RemoteOffer {
    crate::remote::RemoteOffer::new(
        test_pair_id(),
        "Alpha Phone".to_owned(),
        refineid_remote::DisplayText::new("other-desk".to_owned()).expect("context"),
        Some(crate::remote::SessionCertificate::new(&phone_cert_der()).expect("fixture")),
    )
}

fn change_context() {
    script_phone(PhoneScript {
        offer: Some(other_context()),
        ..PhoneScript::default()
    });
}

#[test]
fn same_key_in_a_different_phone_context_cannot_receive_an_old_answer() {
    authenticate_after_change(change_context, false, CKR_DEVICE_REMOVED);
}

fn admit_new_context() {
    // The sign call still sees the previous snapshot from the host.
    let mut guard = MODULE.lock().expect("module");
    guard
        .as_mut()
        .expect("initialized")
        .admit_remote(crate::remote::RemoteReading::Offer(Some(other_context())));
}

#[test]
fn an_old_phone_snapshot_cannot_undo_a_concurrent_admission() {
    authenticate_after_change(admit_new_context, false, CKR_DEVICE_REMOVED);
}

fn insert_local() {
    let mut guard = MODULE.lock().expect("module");
    guard
        .as_mut()
        .expect("initialized")
        .retire_local_slot(&refineid_pcsc::ReaderId::new("Contact".to_owned()));
}

#[test]
fn a_local_arrival_ends_an_in_flight_phone_operation() {
    authenticate_after_change(insert_local, false, CKR_DEVICE_REMOVED);
}

#[test]
fn a_local_arrival_after_sizing_sends_no_phone_request() {
    // The operation has been retired already when the final call arrives.
    authenticate_after_change(insert_local, true, CKR_OPERATION_NOT_INITIALIZED);
}

fn reinitialize() {
    *MODULE.lock().expect("module") = Some(opened_phone().0);
}

fn authenticate_after_change(change: fn(), before: bool, expected: CkRv) {
    const UNTOUCHED: u8 = 0xA7;
    let (state, session, key) = opened_phone();
    let _installed = installed_module(state);
    script_phone(PhoneScript {
        offer: Some(phone_offer(Some(&phone_cert_der()))),
        on_sign: (!before).then_some(change),
        ..PhoneScript::default()
    });
    let mut mechanism = CkMechanism {
        mechanism: CKM_ECDSA,
        p_parameter: core::ptr::null_mut(),
        ul_parameter_len: 0,
    };
    let calls = phone_requests();
    assert_eq!(unsafe { c_sign_init(session, &mut mechanism, key) }, CKR_OK);
    let mut data = core::array::from_fn::<_, { refineid_digest::SHA384_LEN }, _>(|i| {
        u8::try_from(i + 1).expect("digest byte")
    });
    let mut sign = |out, length| unsafe {
        c_sign(
            session,
            data.as_mut_ptr(),
            ulong_of(data.len()),
            out,
            length,
        )
    };
    let mut out = [UNTOUCHED; ECDSA_P384_SIGNATURE_BYTES];
    let mut length = 0;
    assert_eq!(sign(core::ptr::null_mut(), &mut length), CKR_OK);
    assert_eq!(length, ulong_of(out.len()));
    length = 1;
    assert_eq!(sign(out.as_mut_ptr(), &mut length), CKR_BUFFER_TOO_SMALL);
    assert_eq!(length, ulong_of(out.len()));
    assert_eq!(phone_requests(), calls);
    if before {
        change();
    }
    assert_eq!(sign(out.as_mut_ptr(), &mut length), expected);
    assert_eq!(out, [UNTOUCHED; ECDSA_P384_SIGNATURE_BYTES]);
    assert_eq!(
        sign(out.as_mut_ptr(), &mut length),
        CKR_OPERATION_NOT_INITIALIZED
    );
    assert_eq!(phone_requests(), calls + usize::from(!before));
    if expected == CKR_DEVICE_REMOVED {
        let guard = MODULE.lock().expect("module");
        let state = guard.as_ref().expect("state");
        // Even a withdrawal first observed by C_Sign must end this
        // generation. A newer discovery may already have replaced it.
        assert!(
            state
                .token_ref(1)
                .ok()
                .is_none_or(|token| token.kind_of(key).is_none())
        );
    }
}

#[test]
fn withdrawal_between_init_and_sign_sends_no_request() {
    authenticate_after_change(withdraw, true, CKR_DEVICE_REMOVED);
}

#[test]
fn phone_withdrawal_during_sign_discards_the_response() {
    authenticate_after_change(withdraw, false, CKR_DEVICE_REMOVED);
}

#[test]
fn reinitialized_module_with_same_handles_cannot_receive_an_old_answer() {
    authenticate_after_change(reinitialize, false, CKR_SESSION_CLOSED);
}

#[test]
fn phone_responses_keep_the_requested_scheme_and_reject_zero_components() {
    use crate::ck::CKR_DEVICE_ERROR;
    use crate::sign::{AuthenticationSignature, RSA3072_SIGNATURE_BYTES};
    use refineid_remote::{DigestLength, RsaPkcs1Hash, SignatureScheme};
    for hash in [
        RsaPkcs1Hash::Sha256,
        RsaPkcs1Hash::Sha384,
        RsaPkcs1Hash::Sha512,
    ] {
        let scheme = SignatureScheme::RsaPkcs1(hash);
        let signature =
            AuthenticationSignature::from_phone(scheme, vec![1; RSA3072_SIGNATURE_BYTES])
                .expect("RSA");
        assert!(matches!(
            (hash, signature),
            (RsaPkcs1Hash::Sha256, AuthenticationSignature::RsaSha256(_))
                | (RsaPkcs1Hash::Sha384, AuthenticationSignature::RsaSha384(_))
                | (RsaPkcs1Hash::Sha512, AuthenticationSignature::RsaSha512(_))
        ));
        assert_eq!(
            AuthenticationSignature::from_phone(scheme, vec![0; RSA3072_SIGNATURE_BYTES]),
            Err(CKR_DEVICE_ERROR)
        );
    }
    let scheme = SignatureScheme::EcdsaRaw(DigestLength::Bytes48);
    for (r, s) in [(0, 1), (1, 0)] {
        let raw = [
            vec![r; refineid_sign::P384_ORDER_BYTES],
            vec![s; refineid_sign::P384_ORDER_BYTES],
        ]
        .concat();
        assert_eq!(
            AuthenticationSignature::from_phone(scheme, raw),
            Err(CKR_DEVICE_ERROR)
        );
    }
}
