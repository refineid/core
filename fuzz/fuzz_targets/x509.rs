// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Certificate public-key border: arbitrary bytes as an unvalidated
//! certificate yield a typed key or a typed error; an accepted key
//! re-serialises as a SubjectPublicKeyInfo, and that SubjectPublicKeyInfo
//! in a certificate shell reconstructs the same key.

#![no_main]

use refineid_ber::{BerTag, BitString, Integer, Sequence, tlv};
use refineid_x509::{PublicKey, UnvalidatedCertificate};

/// The RFC 5280 section 4.1 TBSCertificate SEQUENCE fields between
/// serialNumber and subjectPublicKeyInfo when the explicit version is
/// absent: signature, issuer, validity and subject.
const TBS_SEQUENCES_BEFORE_SPKI: usize = 4;

/// The shell's serialNumber: a positive INTEGER of one octet (RFC 5280
/// section 4.1.2.2).
const SHELL_SERIAL_NUMBER: u8 = 1;

/// Leading unused-bits count for a byte-aligned `signatureValue` BIT STRING
/// (ITU-T X.690 section 8.6.2.2).
const ZERO_UNUSED_BITS: u8 = 0;

libfuzzer_sys::fuzz_target!(|bytes: &[u8]| {
    let certificate = UnvalidatedCertificate::new(bytes.to_vec());
    let Ok(key) = PublicKey::from_certificate(certificate) else {
        return;
    };
    if let PublicKey::Rsa(rsa) = &key {
        assert!(rsa.modulus().bit_length() > 0);
    }
    let spki = key.to_spki_der().expect("an accepted key re-serialises");
    let shell = certificate_around(&spki);
    assert_eq!(
        PublicKey::from_certificate(UnvalidatedCertificate::new(shell)),
        Ok(key)
    );
});

/// A certificate SEQUENCE carrying `TBSCertificate` (one-octet
/// serialNumber, empty SEQUENCEs for signature, issuer, validity and
/// subject, then `spki`), an empty `signatureAlgorithm` SEQUENCE, and an
/// empty `signatureValue` BIT STRING (RFC 5280 section 4.1).
fn certificate_around(spki: &[u8]) -> Vec<u8> {
    let sequence_tag = u8::try_from(<Sequence as BerTag>::TAG).expect("a universal tag");
    let integer_tag = u8::try_from(<Integer as BerTag>::TAG).expect("a universal tag");
    let bit_string_tag = u8::try_from(<BitString as BerTag>::TAG).expect("a universal tag");
    let mut tbs_value = tlv(integer_tag, &[SHELL_SERIAL_NUMBER]).expect("a serial encodes");
    for _ in 0..TBS_SEQUENCES_BEFORE_SPKI {
        let empty = tlv(sequence_tag, &[]).expect("an empty SEQUENCE encodes");
        tbs_value.extend_from_slice(&empty);
    }
    tbs_value.extend_from_slice(spki);
    let tbs = tlv(sequence_tag, &tbs_value).expect("a TBSCertificate encodes");
    let sig_alg = tlv(sequence_tag, &[]).expect("an empty signatureAlgorithm encodes");
    let sig_val = tlv(bit_string_tag, &[ZERO_UNUSED_BITS]).expect("an empty BIT STRING encodes");
    let mut cert_value = Vec::with_capacity(tbs.len() + sig_alg.len() + sig_val.len());
    cert_value.extend_from_slice(&tbs);
    cert_value.extend_from_slice(&sig_alg);
    cert_value.extend_from_slice(&sig_val);
    tlv(sequence_tag, &cert_value).expect("a certificate encodes")
}
