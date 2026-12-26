// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::super::mechanism::admit;
use super::ulong_of;
use crate::ck::{
    CKR_DATA_INVALID, CKR_DATA_LEN_RANGE, CKR_MECHANISM_INVALID, CKR_MECHANISM_PARAM_INVALID,
    CkMechanism, CkMechanismType, CkRsaPkcsPssParams, CkUlong,
};
use crate::sign::{
    AuthenticationSignature, CardSignInput, KeyProfile, Mechanism, RSA3072_SIGNATURE_BYTES,
    UnvalidatedPkcs11Input,
};
use refineid_card_ops::document::RemoteKey;
use refineid_digest::Sha256;
use refineid_remote::SignatureScheme;

// Independent PKCS#11 v2.40 pkcs11t.h values and TLS 1.3 §4.2.3 salt length.
const RSA_PSS: CkMechanismType = 0x0000_000d;
const RSA_PKCS: CkMechanismType = 0x0000_0001;
const SHA256: CkMechanismType = 0x0000_0250;
const MGF1_SHA256: CkUlong = 0x0000_0002;
const SALT_OCTETS: CkUlong = 32;
const TLS_PSS: CkRsaPkcsPssParams = CkRsaPkcsPssParams {
    hash_alg: SHA256,
    mgf: MGF1_SHA256,
    salt_len: SALT_OCTETS,
};

fn descriptor(p: &mut CkRsaPkcsPssParams) -> CkMechanism {
    CkMechanism {
        mechanism: RSA_PSS,
        p_parameter: core::ptr::from_mut(p).cast(),
        ul_parameter_len: ulong_of(size_of::<CkRsaPkcsPssParams>()),
    }
}

#[test]
fn profiles_separate_rsa_padding_from_key_identity() {
    assert_eq!(
        KeyProfile::Rsa
            .mechanisms()
            .iter()
            .map(|m| m.ck_type())
            .collect::<Vec<_>>(),
        [RSA_PKCS, RSA_PSS]
    );
    assert_eq!(KeyProfile::P384.mechanisms(), &[Mechanism::Ecdsa]);
    let mut params = TLS_PSS;
    // SAFETY: the live descriptor owns no pointer after admission.
    let mechanism = unsafe { admit(descriptor(&mut params)) }.expect("TLS PSS");
    assert_eq!(mechanism, Mechanism::RsaPssSha256);
    assert_eq!(mechanism.signature_len(), RSA3072_SIGNATURE_BYTES);
}

#[test]
fn pss_rejects_malformed_and_unsupported_parameters_before_reader_selection() {
    let mut params = TLS_PSS;
    let valid = descriptor(&mut params);
    for raw in [
        CkMechanism {
            p_parameter: core::ptr::null_mut(),
            ..valid
        },
        CkMechanism {
            ul_parameter_len: 0,
            ..valid
        },
        CkMechanism {
            ul_parameter_len: valid.ul_parameter_len + 1,
            ..valid
        },
        CkMechanism {
            mechanism: RSA_PKCS,
            ..valid
        },
    ] {
        // SAFETY: an invalid size or null pointer must fail before any read.
        assert_eq!(unsafe { admit(raw) }, Err(CKR_MECHANISM_PARAM_INVALID));
    }
    for mut unsupported in [
        CkRsaPkcsPssParams {
            hash_alg: 0,
            ..TLS_PSS
        },
        CkRsaPkcsPssParams { mgf: 0, ..TLS_PSS },
        CkRsaPkcsPssParams {
            salt_len: 0,
            ..TLS_PSS
        },
        CkRsaPkcsPssParams {
            salt_len: SALT_OCTETS + 1,
            ..TLS_PSS
        },
    ] {
        // SAFETY: each descriptor borrows its complete native parameter block.
        assert_eq!(
            unsafe { admit(descriptor(&mut unsupported)) },
            Err(CKR_MECHANISM_PARAM_INVALID)
        );
    }
}

#[test]
fn prehash_is_preserved_and_no_reader_accepts_framing_or_sentinels() {
    let digest = Sha256::of(b"TLS CertificateVerify fixture");
    let mechanism = Mechanism::RsaPssSha256;
    let input = UnvalidatedPkcs11Input::for_mechanism(mechanism, digest.as_bytes());
    assert!(CardSignInput::parse(input).is_ok());
    let request = crate::token::remote_signature_request(RemoteKey::Rsa3072, input).expect("PSS");
    assert_eq!(request.scheme(), SignatureScheme::RsaPssSha256);
    assert_eq!(request.digest(), digest.as_bytes());
    assert_eq!(
        crate::token::remote_signature_request(RemoteKey::EcdsaP384, input),
        Err(CKR_MECHANISM_INVALID)
    );
    assert!(matches!(
        AuthenticationSignature::from_phone(request.scheme(), vec![1; RSA3072_SIGNATURE_BYTES]),
        Ok(AuthenticationSignature::RsaPssSha256(_))
    ));
    assert!(
        AuthenticationSignature::from_phone(request.scheme(), vec![0; RSA3072_SIGNATURE_BYTES])
            .is_err()
    );
    let der = crate::sign::tests::digest_info_sha256_with_null();
    let zero = [0; refineid_digest::SHA256_LEN];
    for (bytes, error) in [
        (der.as_slice(), CKR_DATA_LEN_RANGE),
        (&[][..], CKR_DATA_LEN_RANGE),
        (zero.as_slice(), CKR_DATA_INVALID),
    ] {
        let input = UnvalidatedPkcs11Input::for_mechanism(mechanism, bytes);
        assert_eq!(CardSignInput::parse(input).err(), Some(error));
        assert_eq!(
            crate::token::remote_signature_request(RemoteKey::Rsa3072, input),
            Err(error)
        );
    }
}

// Public fixtures generated together with .NET RSA.Create(3072), SHA256
// and SignData using Pss and Pkcs1 padding. Only the public certificate
// and signatures over this fixed test message are retained.
fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("test-certs")
            .join(name),
    )
    .expect("public test vector")
}

pub(super) fn pss_signature() -> Vec<u8> {
    fixture("pss-sha256.sig")
}

pub(super) fn fixture_digest() -> Sha256 {
    Sha256::of(b"RefineID synthetic TLS prehash test")
}

#[test]
fn phone_pss_retains_the_selected_scheme_and_verifies_the_signed_prehash() {
    use super::super::{
        c_get_mechanism_info, c_get_mechanism_list, c_sign, c_sign_init, c_verify, c_verify_init,
    };
    use super::{
        PhoneScript, installed_module, phone_offer, phone_requests, script_phone, test_pair_id,
    };
    use crate::ck::{
        CKF_SERIAL_SESSION, CKF_SIGN, CKF_VERIFY, CKR_BUFFER_TOO_SMALL, CKR_OK,
        CKR_SIGNATURE_INVALID, CKR_SIGNATURE_LEN_RANGE, CkMechanismInfo,
    };
    use crate::state::{ModuleState, SlotRecord};
    use crate::token::ObjectKind;
    const NEXT_SLOT: crate::ck::CkSlotId = 2;
    let slot = SlotRecord::remote_for_test(1, test_pair_id(), "Alpha Phone", "alpha-desk", true);
    let mut state = ModuleState::from_parts_for_test(vec![slot], NEXT_SLOT);
    let certificate = fixture("synthetic-rsa3072.der");
    let leaf = crate::remote::SessionCertificate::new(&certificate).expect("fixture");
    let token = state.raise_remote_token_for_test(1, &leaf);
    let private = token.handle(ObjectKind::PrivateKey);
    let public = token.handle(ObjectKind::PublicKey);
    let session = state.open_session(1, CKF_SERIAL_SESSION);
    let _installed = installed_module(state);
    script_phone(PhoneScript {
        offer: Some(phone_offer(Some(&certificate))),
        ..PhoneScript::default()
    });
    let calls = phone_requests();
    let mut types = [0; [RSA_PKCS, RSA_PSS].len()];
    let mut count = 0;
    let mut info = CkMechanismInfo {
        ul_min_key_size: 0,
        ul_max_key_size: 0,
        flags: 0,
    };
    // SAFETY: all pointers describe live arrays, native fields or size queries.
    unsafe {
        assert_eq!(
            c_get_mechanism_list(1, core::ptr::null_mut(), &mut count),
            CKR_OK
        );
        assert_eq!(count, ulong_of(types.len()));
        count = 1;
        assert_eq!(
            c_get_mechanism_list(1, types.as_mut_ptr(), &mut count),
            CKR_BUFFER_TOO_SMALL
        );
        assert_eq!(count, ulong_of(types.len()));
        assert_eq!(
            c_get_mechanism_list(1, types.as_mut_ptr(), &mut count),
            CKR_OK
        );
        assert_eq!(types, [RSA_PKCS, RSA_PSS]);
        assert_eq!(c_get_mechanism_info(1, RSA_PSS, &mut info), CKR_OK);
    }
    let flags = info.flags;
    assert_eq!(flags, CKF_SIGN | CKF_VERIFY);
    let mut data = fixture_digest().into_bytes();
    let mut out = [0; RSA3072_SIGNATURE_BYTES];
    let mut length = 0;
    {
        let mut params = TLS_PSS;
        let mut raw = descriptor(&mut params);
        assert_eq!(unsafe { c_sign_init(session, &mut raw, private) }, CKR_OK);
    }
    let mut sign = |ptr, length| unsafe {
        c_sign(
            session,
            data.as_mut_ptr(),
            ulong_of(data.len()),
            ptr,
            length,
        )
    };
    assert_eq!(sign(core::ptr::null_mut(), &mut length), CKR_OK);
    assert_eq!(length, ulong_of(out.len()));
    assert_eq!(phone_requests(), calls);
    assert_eq!(sign(out.as_mut_ptr(), &mut length), CKR_OK);
    assert_eq!(phone_requests(), calls + 1);
    assert_eq!(out.as_slice(), pss_signature());
    let verify = |mut raw, bytes: &mut [u8], sig: &mut [u8]| unsafe {
        assert_eq!(c_verify_init(session, &mut raw, public), CKR_OK);
        c_verify(
            session,
            bytes.as_mut_ptr(),
            ulong_of(bytes.len()),
            sig.as_mut_ptr(),
            ulong_of(sig.len()),
        )
    };
    let mut params = TLS_PSS;
    let pss = descriptor(&mut params);
    assert_eq!(verify(pss, &mut data, &mut out), CKR_OK);
    let mut other = Sha256::of(b"different message").into_bytes();
    assert_eq!(verify(pss, &mut other, &mut out), CKR_SIGNATURE_INVALID);
    assert_eq!(verify(pss, &mut data, &mut []), CKR_SIGNATURE_LEN_RANGE);
    let mut pkcs_sig = fixture("pkcs1-sha256.sig");
    assert_eq!(verify(pss, &mut data, &mut pkcs_sig), CKR_SIGNATURE_INVALID);
    let pkcs = CkMechanism {
        mechanism: RSA_PKCS,
        p_parameter: core::ptr::null_mut(),
        ul_parameter_len: 0,
    };
    let mut framed = [
        crate::sign::tests::SHA256_DIGEST_INFO_PREFIX_WITH_NULL,
        &data,
    ]
    .concat();
    assert_eq!(verify(pkcs, &mut framed, &mut pkcs_sig), CKR_OK);
    assert_eq!(verify(pkcs, &mut framed, &mut out), CKR_SIGNATURE_INVALID);
    assert_eq!(phone_requests(), calls + 1);
}
