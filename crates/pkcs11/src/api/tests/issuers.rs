// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    CKR_OK, PhoneScript, installed_module, phone_cert_der, phone_offer, script_phone, test_pair_id,
    ulong_of,
};

#[test]
fn paged_phone_search_returns_the_issuer_once_even_if_another_search_resolved_it() {
    use crate::ck::{
        CK_INVALID_HANDLE, CKA_CLASS, CKF_SERIAL_SESSION, CKO_CERTIFICATE, CkAttribute,
    };
    use crate::state::{MODULE, ModuleState, SlotRecord};
    use crate::token::ObjectKind;
    use refineid_cms::x509::OwnedCert;
    const NEXT_SLOT: crate::ck::CkSlotId = 2;
    let slot = SlotRecord::remote_for_test(1, test_pair_id(), "Alpha Phone", "alpha-desk", true);
    let mut state = ModuleState::from_parts_for_test(vec![slot], NEXT_SLOT);
    let der = phone_cert_der();
    let leaf = crate::remote::SessionCertificate::new(&der).expect("fixture");
    let token = state.raise_remote_token_for_test(1, &leaf);
    let session = state.open_session(1, CKF_SERIAL_SESSION);
    let _module = installed_module(state);
    script_phone(PhoneScript {
        offer: Some(phone_offer(Some(&der))),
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
    let next = || {
        let mut handle = CK_INVALID_HANDLE;
        let mut count = 0;
        assert_eq!(
            unsafe { super::super::c_find_objects(session, &mut handle, 1, &mut count) },
            CKR_OK
        );
        (count, handle)
    };
    assert_eq!(next(), (1, token.handle(ObjectKind::Certificate)));
    let root_der = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/test-certs/dvv-gov-root-ca-g3-ecc.der"
    ))
    .expect("read root");
    let root = OwnedCert::from_der(&root_der).expect("root");
    {
        let mut guard = MODULE.lock().expect("lock");
        let module = guard.as_mut().expect("module");
        assert!(module.token_ref(1).expect("phone").pending_phone());
        module.observe_grants(vec![root.clone()]);
        let stale = module
            .issuer_read(1)
            .expect("live")
            .expect("pending")
            .read();
        module.observe_grants(Vec::new());
        assert_eq!(stale.publish(module), Err(crate::ck::CKR_FUNCTION_FAILED));
        assert!(module.token_ref(1).expect("phone").pending_phone());
        module.observe_grants(vec![root.clone()]);
        let request = module.issuer_read(1).expect("live").expect("pending");
        drop(guard);
        let result = request.read();
        let mut guard = MODULE.lock().expect("lock");
        result
            .publish(guard.as_mut().expect("module"))
            .expect("resolve once");
    }
    assert_eq!(next(), (1, token.handle(ObjectKind::Ca(0))));
    assert_eq!(next(), (0, CK_INVALID_HANDLE));
    let trust = token.handle(ObjectKind::Trust(0));
    let read = |grants| {
        let guard = super::super::objects::for_attributes(session, trust, |_| grants)
            .expect("retained trust handle");
        let current = guard.as_ref().expect("module").token_ref(1).expect("phone");
        assert_eq!(current.handle(ObjectKind::Trust(0)), trust);
        current.delegates_trust(0)
    };
    assert!(!read(Vec::new()));
    assert!(read(vec![root]));
    assert_eq!(
        unsafe { super::super::c_find_objects_final(session) },
        CKR_OK
    );
}

#[test]
fn replacing_a_phone_token_rejects_an_outstanding_read() {
    use crate::state::{ModuleState, SlotRecord};
    const NEXT_SLOT: crate::ck::CkSlotId = 2;
    let slot = SlotRecord::remote_for_test(1, test_pair_id(), "Alpha Phone", "alpha-desk", true);
    let mut state = ModuleState::from_parts_for_test(vec![slot], NEXT_SLOT);
    let leaf = crate::remote::SessionCertificate::new(&phone_cert_der()).expect("fixture");
    state.raise_remote_token_for_test(1, &leaf);
    let request = state.issuer_read(1).expect("live").expect("pending");
    state.raise_remote_token_for_test(1, &leaf);
    assert_eq!(
        request.read().publish(&mut state),
        Err(crate::ck::CKR_DEVICE_REMOVED)
    );
    assert!(state.token_ref(1).expect("phone").pending_phone());
}
