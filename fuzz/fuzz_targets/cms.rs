// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! CMS and X.509 borders: arbitrary bytes as a certificate, a
//! SubjectPublicKeyInfo, an extensions block, a SignedData, or a raw
//! ECDSA signature parse or refuse with a typed error; an owned wrapper
//! that accepted its bytes hands out its borrowed view.

#![no_main]

use refineid_cms::container::{EcdsaDer, Signature};
use refineid_cms::oid::{Oid, OwnedOid};
use refineid_cms::signed_data::{OwnedSignedData, SignedData};
use refineid_cms::x509::{
    Certificate, OwnedCert, OwnedSpki, SpkiDer, extract_basic_constraints,
    extract_extended_key_usage, extract_extended_key_usage_meta, extract_key_usage,
    extract_key_usage_meta, extract_rsa_public_key, parse_subject_public_key_info,
};

libfuzzer_sys::fuzz_target!(|bytes: &[u8]| {
    if let Ok(certificate) = Certificate::from_der(bytes) {
        let _ = parse_subject_public_key_info(certificate.spki.as_der());
        let _ = extract_rsa_public_key(certificate.spki.as_der());
        if let Some(extensions) = certificate.extensions {
            check_extensions(extensions);
        }
        let _ = certificate.verify_signed_by(certificate);
        let owned = OwnedCert::from_der(bytes).expect("an accepted certificate is accepted again");
        assert_eq!(owned.view().raw_der, certificate.raw_der);
    } else {
        assert!(OwnedCert::from_der(bytes).is_err());
    }
    let _ = parse_subject_public_key_info(bytes);
    let _ = extract_rsa_public_key(bytes);
    match Oid::new(bytes) {
        Ok(oid) => {
            let owned = OwnedOid::new(bytes).expect("an accepted OID is accepted again");
            assert_eq!(owned.as_oid(), oid);
        }
        Err(err) => assert_eq!(OwnedOid::new(bytes), Err(err)),
    }
    if let Ok(spki) = SpkiDer::try_from(bytes) {
        let owned = OwnedSpki::new(bytes).expect("an accepted SPKI is accepted again");
        assert_eq!(owned.as_der(), bytes);
        assert_eq!(owned.as_der(), spki.as_der());
        assert_eq!(owned.view().as_der(), spki.as_der());
    } else {
        assert!(OwnedSpki::new(bytes).is_err());
    }
    check_extensions(bytes);

    if let Ok(signed_data) = SignedData::parse(bytes) {
        let signer = signed_data.signer();
        let _ = (
            signed_data.certificates().len(),
            signed_data.revocation_info().len(),
            signer.signer_identifier(),
            signer.signed_attributes().len(),
            signer.unsigned_attributes().len(),
            signer.signed_attributes_der(),
        );
        let owned =
            OwnedSignedData::from_der(bytes).expect("an accepted SignedData is accepted again");
        let _ = owned.view();
    } else {
        assert!(OwnedSignedData::from_der(bytes).is_err());
    }

    let _ = Signature::<EcdsaDer>::from_raw_concatenation(bytes);
});

fn check_extensions(extensions: &[u8]) {
    let _ = extract_key_usage(extensions);
    let _ = extract_key_usage_meta(extensions);
    let _ = extract_extended_key_usage(extensions);
    let _ = extract_extended_key_usage_meta(extensions);
    let _ = extract_basic_constraints(extensions);
}
