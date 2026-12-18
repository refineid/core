// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{OcspResponse, testkit};

const SHA256_HASH_LEN: usize = 32;
const SHA1_HASH_LEN: usize = 20;
const SHA256_NAME_HASH_FILL: [u8; SHA256_HASH_LEN] = [1_u8; SHA256_HASH_LEN];
const SHA256_KEY_HASH_FILL: [u8; SHA256_HASH_LEN] = [2_u8; SHA256_HASH_LEN];
const SHA1_KEY_HASH_ZERO: [u8; SHA1_HASH_LEN] = [0_u8; SHA1_HASH_LEN];

#[test]
fn single_response_rejects_duplicate_next_update_and_critical_single_extensions() {
    let cert_id = testkit::tlv(
        testkit::SEQUENCE,
        &[
            testkit::tlv(
                testkit::SEQUENCE,
                &[
                    testkit::tlv(
                        super::super::TAG_OID,
                        refineid_cms::oid::known::SHA256.as_bytes(),
                    ),
                    testkit::tlv(testkit::NULL, &[]),
                ]
                .concat(),
            ),
            testkit::tlv(testkit::OCTET_STRING, &SHA256_NAME_HASH_FILL),
            testkit::tlv(testkit::OCTET_STRING, &SHA256_KEY_HASH_FILL),
            testkit::tlv(testkit::INTEGER, &[1_u8]),
        ]
        .concat(),
    );
    let good = testkit::tlv(super::super::TAG_CONTEXT_0_PRIMITIVE, &[]);
    let this_update = testkit::tlv(super::super::TAG_GENERALIZED_TIME, b"20260401000000Z");
    let next_update = testkit::tlv(
        super::super::TAG_CONTEXT_0,
        &testkit::tlv(super::super::TAG_GENERALIZED_TIME, b"20260402000000Z"),
    );

    let build = |tail: &[Vec<u8>]| {
        let mut body = Vec::new();
        body.extend_from_slice(&cert_id);
        body.extend_from_slice(&good);
        body.extend_from_slice(&this_update);
        for item in tail {
            body.extend_from_slice(item);
        }
        testkit::tlv(testkit::SEQUENCE, &body)
    };

    // Valid single nextUpdate + non-critical singleExtension.
    let non_critical_ext = testkit::tlv(
        super::super::TAG_CONTEXT_1,
        &testkit::tlv(
            testkit::SEQUENCE,
            &testkit::extension(
                crate::oids::CERTIFICATE_POLICIES,
                false,
                &testkit::tlv(testkit::SEQUENCE, &[]),
            ),
        ),
    );
    assert!(
        super::super::OcspHelpers::parse_single_response(&build(&[
            next_update.clone(),
            non_critical_ext.clone(),
        ]))
        .is_ok()
    );

    // Duplicate nextUpdate is refused.
    assert!(
        super::super::OcspHelpers::parse_single_response(&build(&[
            next_update.clone(),
            next_update.clone(),
        ]))
        .is_err()
    );

    // Out-of-order singleExtensions before nextUpdate is refused.
    assert!(
        super::super::OcspHelpers::parse_single_response(&build(&[
            non_critical_ext,
            next_update.clone(),
        ]))
        .is_err()
    );

    // Critical singleExtension is refused.
    let critical_ext = testkit::tlv(
        super::super::TAG_CONTEXT_1,
        &testkit::tlv(
            testkit::SEQUENCE,
            &testkit::extension(
                crate::oids::CERTIFICATE_POLICIES,
                true,
                &testkit::tlv(testkit::SEQUENCE, &[]),
            ),
        ),
    );
    assert!(
        super::super::OcspHelpers::parse_single_response(&build(&[next_update, critical_ext]))
            .is_err()
    );
}

#[test]
fn trailing_fields_and_duplicate_response_extensions_are_refused() {
    use super::super::BasicOcspResponse;
    use crate::testkit;
    use refineid_cms::x509::X509Error;

    // Duplicate non-nonce OCSP response extension is rejected.
    let non_nonce_ext = testkit::extension(
        crate::oids::CERTIFICATE_POLICIES,
        false,
        &testkit::tlv(testkit::SEQUENCE, &[]),
    );
    let dup_exts = testkit::tlv(
        testkit::SEQUENCE,
        &[non_nonce_ext.as_slice(), non_nonce_ext.as_slice()].concat(),
    );
    assert!(super::super::OcspHelpers::nonce_from_extensions(&dup_exts).is_err());

    // Trailing TLV inside a successful OCSPResponse SEQUENCE is rejected.
    let status = testkit::tlv(testkit::ENUMERATED, &[testkit::OCSP_SUCCESSFUL]);
    let response_bytes = testkit::tlv(
        super::super::TAG_CONTEXT_0,
        &testkit::tlv(
            testkit::SEQUENCE,
            &[
                testkit::tlv(
                    super::super::TAG_OID,
                    crate::oids::CERTIFICATE_POLICIES.as_bytes(),
                ),
                testkit::tlv(testkit::OCTET_STRING, &[]),
            ]
            .concat(),
        ),
    );
    let valid_resp = testkit::tlv(
        testkit::SEQUENCE,
        &[status.as_slice(), response_bytes.as_slice()].concat(),
    );
    assert!(OcspResponse::parse(&valid_resp).is_ok());
    let trailing_resp = testkit::tlv(
        testkit::SEQUENCE,
        &[
            status.as_slice(),
            response_bytes.as_slice(),
            testkit::tlv(testkit::NULL, &[]).as_slice(),
        ]
        .concat(),
    );
    assert_eq!(
        OcspResponse::parse(&trailing_resp).map(|_parsed| ()),
        Err(X509Error::UnexpectedStructure(
            "trailing fields in OCSPResponse"
        ))
    );

    // Trailing TLV inside ResponseBytes SEQUENCE is rejected.
    let trailing_rb = testkit::tlv(
        testkit::SEQUENCE,
        &[
            status.as_slice(),
            testkit::tlv(
                super::super::TAG_CONTEXT_0,
                &testkit::tlv(
                    testkit::SEQUENCE,
                    &[
                        testkit::tlv(
                            super::super::TAG_OID,
                            crate::oids::CERTIFICATE_POLICIES.as_bytes(),
                        ),
                        testkit::tlv(testkit::OCTET_STRING, &[]),
                        testkit::tlv(testkit::NULL, &[]),
                    ]
                    .concat(),
                ),
            )
            .as_slice(),
        ]
        .concat(),
    );
    assert_eq!(
        OcspResponse::parse(&trailing_rb).map(|_parsed| ()),
        Err(X509Error::UnexpectedStructure(
            "trailing fields in OCSP ResponseBytes"
        ))
    );

    // Trailing TLV inside BasicOCSPResponse SEQUENCE is rejected.
    let resp_data = testkit::tlv(
        testkit::SEQUENCE,
        &[
            testkit::tlv(
                super::super::TAG_CONTEXT_2,
                &testkit::tlv(testkit::OCTET_STRING, &SHA1_KEY_HASH_ZERO),
            ),
            testkit::tlv(super::super::TAG_GENERALIZED_TIME, b"20260401000000Z"),
            testkit::tlv(testkit::SEQUENCE, &[]),
        ]
        .concat(),
    );
    let sig_alg = testkit::tlv(
        testkit::SEQUENCE,
        &testkit::tlv(
            super::super::TAG_OID,
            refineid_cms::oid::known::ECDSA_WITH_SHA256.as_bytes(),
        ),
    );
    let sig = testkit::bit_string(&[1_u8]);
    let certs = testkit::tlv(
        super::super::TAG_CONTEXT_0,
        &testkit::tlv(testkit::SEQUENCE, &[]),
    );
    let trailing_basic = testkit::tlv(
        testkit::SEQUENCE,
        &[
            resp_data.as_slice(),
            sig_alg.as_slice(),
            sig.as_slice(),
            certs.as_slice(),
            testkit::tlv(testkit::NULL, &[]).as_slice(),
        ]
        .concat(),
    );
    assert_eq!(
        BasicOcspResponse::parse(&trailing_basic).map(|_parsed| ()),
        Err(X509Error::UnexpectedStructure(
            "trailing fields in BasicOCSPResponse"
        ))
    );
}
