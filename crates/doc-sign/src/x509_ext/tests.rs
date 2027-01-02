// Copyright Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    DER_BOOLEAN_TRUE, OID_AD_CA_ISSUERS, OID_AD_OCSP, OID_AUTHORITY_INFO_ACCESS,
    OID_CRL_DISTRIBUTION_POINTS, TAG_DP_DISTRIBUTION_POINT_NAME, TAG_DP_FULL_NAME, TAG_GN_URI,
    extract_ca_issuers_urls, extract_crl_distribution_urls, extract_ocsp_urls, rfc4514_name,
};
use crate::ber::tlv;
use crate::test_util::{TestResult, check};
use refineid_cms::oid::{Oid, known};

const DER_TAG_BOOLEAN: u8 = 0x01;
const DER_TAG_OCTET_STRING: u8 = 0x04;
const DER_TAG_NULL: u8 = 0x05;
const DER_TAG_OID: u8 = 0x06;
const DER_TAG_UTF8_STRING: u8 = 0x0C;
const DER_TAG_SEQUENCE: u8 = 0x30;
const DER_TAG_SET: u8 = 0x31;
const NON_DER_BOOLEAN_VALUE: &[u8] = &[0x01];
const OVERLONG_BOOLEAN_VALUE: &[u8] = &[0x00, 0x00];
const TRUNCATED_OID_LEN: u8 = 5;
const TRUNCATED_INNER_TLV: &[u8] = &[DER_TAG_OID, TRUNCATED_OID_LEN];

const TEST_OCSP_URL: &str = "http://ocsp.example.com/";
const TEST_CA_ISSUERS_URL: &str = "http://ca.example.com/issuer.crt";
const TEST_CRL_URL: &str = "http://crl.example.com/example.crl";

fn tag_byte(tag: u16) -> Result<u8, String> {
    u8::try_from(tag).map_err(|err| format!("tag fits u8: {err}"))
}

fn extension(oid: Oid<'_>, critical: bool, inner_der: &[u8], trailing: Option<&[u8]>) -> Vec<u8> {
    let mut body = tlv(DER_TAG_OID, oid.as_bytes());
    if critical {
        body.extend_from_slice(&tlv(DER_TAG_BOOLEAN, &[DER_BOOLEAN_TRUE]));
    }
    body.extend_from_slice(&tlv(DER_TAG_OCTET_STRING, inner_der));
    if let Some(extra) = trailing {
        body.extend_from_slice(extra);
    }
    tlv(DER_TAG_SEQUENCE, &body)
}

fn access_description(
    method: Oid<'_>,
    uri: &str,
    trailing: Option<&[u8]>,
) -> Result<Vec<u8>, String> {
    let gn_uri_tag = tag_byte(TAG_GN_URI)?;
    let mut body = tlv(DER_TAG_OID, method.as_bytes());
    body.extend_from_slice(&tlv(gn_uri_tag, uri.as_bytes()));
    if let Some(extra) = trailing {
        body.extend_from_slice(extra);
    }
    Ok(tlv(DER_TAG_SEQUENCE, &body))
}

fn cdp_value(uri: &str) -> Result<Vec<u8>, String> {
    let gn = tlv(tag_byte(TAG_GN_URI)?, uri.as_bytes());
    let dp_full = tlv(tag_byte(TAG_DP_FULL_NAME)?, &gn);
    let dp_name = tlv(tag_byte(TAG_DP_DISTRIBUTION_POINT_NAME)?, &dp_full);
    let dp = tlv(DER_TAG_SEQUENCE, &dp_name);
    Ok(tlv(DER_TAG_SEQUENCE, &dp))
}

#[test]
fn find_extension_skips_empty_and_malformed_sibling_extensions() -> TestResult {
    let empty_sibling = tlv(DER_TAG_SEQUENCE, &[]);
    let malformed_sibling = tlv(DER_TAG_SEQUENCE, TRUNCATED_INNER_TLV);
    let aia_seq = tlv(
        DER_TAG_SEQUENCE,
        &access_description(OID_AD_OCSP, TEST_OCSP_URL, None)?,
    );
    let aia_ext = extension(OID_AUTHORITY_INFO_ACCESS, false, &aia_seq, None);
    let cdp_ext = extension(
        OID_CRL_DISTRIBUTION_POINTS,
        false,
        &cdp_value(TEST_CRL_URL)?,
        None,
    );

    let mut extensions = Vec::new();
    extensions.extend_from_slice(&empty_sibling);
    extensions.extend_from_slice(&malformed_sibling);
    extensions.extend_from_slice(&aia_ext);
    extensions.extend_from_slice(&cdp_ext);

    let ocsp: Vec<String> = extract_ocsp_urls(&extensions)
        .iter()
        .map(ToString::to_string)
        .collect();
    let crls: Vec<String> = extract_crl_distribution_urls(&extensions)
        .iter()
        .map(ToString::to_string)
        .collect();
    check(
        &ocsp,
        &vec![TEST_OCSP_URL.to_owned()],
        "OCSP URL extracted after malformed siblings",
    )?;
    check(
        &crls,
        &vec![TEST_CRL_URL.to_owned()],
        "CRL URL extracted after malformed siblings",
    )
}

#[test]
fn find_extension_rejects_trailing_fields_in_extension_sequence() -> TestResult {
    let trailing_null = tlv(DER_TAG_NULL, &[]);
    let aia_seq = tlv(
        DER_TAG_SEQUENCE,
        &access_description(OID_AD_OCSP, TEST_OCSP_URL, None)?,
    );
    let non_critical_trailing = extension(
        OID_AUTHORITY_INFO_ACCESS,
        false,
        &aia_seq,
        Some(&trailing_null),
    );
    let critical_trailing = extension(
        OID_AUTHORITY_INFO_ACCESS,
        true,
        &aia_seq,
        Some(&trailing_null),
    );

    check(
        &extract_ocsp_urls(&non_critical_trailing),
        &Vec::new(),
        "non-critical Extension with trailing TLV is rejected",
    )?;
    check(
        &extract_ocsp_urls(&critical_trailing),
        &Vec::new(),
        "critical Extension with trailing TLV is rejected",
    )
}

#[test]
fn aia_skips_access_description_with_trailing_fields() -> TestResult {
    let trailing_null = tlv(DER_TAG_NULL, &[]);
    let bad_ocsp = access_description(OID_AD_OCSP, TEST_OCSP_URL, Some(&trailing_null))?;
    let good_ca_issuers = access_description(OID_AD_CA_ISSUERS, TEST_CA_ISSUERS_URL, None)?;

    let mut aia_body = Vec::new();
    aia_body.extend_from_slice(&bad_ocsp);
    aia_body.extend_from_slice(&good_ca_issuers);
    let aia_ext = extension(
        OID_AUTHORITY_INFO_ACCESS,
        false,
        &tlv(DER_TAG_SEQUENCE, &aia_body),
        None,
    );

    check(
        &extract_ocsp_urls(&aia_ext),
        &Vec::new(),
        "AccessDescription with trailing TLV is skipped",
    )?;
    let issuers: Vec<String> = extract_ca_issuers_urls(&aia_ext)
        .iter()
        .map(ToString::to_string)
        .collect();
    check(
        &issuers,
        &vec![TEST_CA_ISSUERS_URL.to_owned()],
        "valid sibling AccessDescription still extracts",
    )
}

#[test]
fn find_extension_rejects_malformed_boolean_and_duplicate_fallthrough() -> TestResult {
    let aia_seq = tlv(
        DER_TAG_SEQUENCE,
        &access_description(OID_AD_OCSP, TEST_OCSP_URL, None)?,
    );
    for bad_bool in [NON_DER_BOOLEAN_VALUE, OVERLONG_BOOLEAN_VALUE, &[][..]] {
        let mut body = tlv(DER_TAG_OID, OID_AUTHORITY_INFO_ACCESS.as_bytes());
        body.extend_from_slice(&tlv(DER_TAG_BOOLEAN, bad_bool));
        body.extend_from_slice(&tlv(DER_TAG_OCTET_STRING, &aia_seq));
        let malformed = tlv(DER_TAG_SEQUENCE, &body);
        check(
            &extract_ocsp_urls(&malformed),
            &Vec::new(),
            "non-DER critical BOOLEAN is rejected",
        )?;
    }

    // Double BOOLEAN fails closed even if a valid duplicate extension follows.
    let mut double_bool = tlv(DER_TAG_OID, OID_AUTHORITY_INFO_ACCESS.as_bytes());
    double_bool.extend_from_slice(&tlv(DER_TAG_BOOLEAN, &[DER_BOOLEAN_TRUE]));
    double_bool.extend_from_slice(&tlv(DER_TAG_BOOLEAN, &[DER_BOOLEAN_TRUE]));
    double_bool.extend_from_slice(&tlv(DER_TAG_OCTET_STRING, &aia_seq));
    let mut duplicate_stream = tlv(DER_TAG_SEQUENCE, &double_bool);
    duplicate_stream.extend_from_slice(&extension(
        OID_AUTHORITY_INFO_ACCESS,
        false,
        &aia_seq,
        None,
    ));
    check(
        &extract_ocsp_urls(&duplicate_stream),
        &Vec::new(),
        "malformed matched extension fails closed without falling through to duplicate",
    )?;

    // Two valid AIA extensions (duplicate OID, RFC 5280 §4.2) fail closed.
    let mut valid_duplicate = extension(OID_AUTHORITY_INFO_ACCESS, false, &aia_seq, None);
    valid_duplicate.extend_from_slice(&extension(OID_AUTHORITY_INFO_ACCESS, false, &aia_seq, None));
    check(
        &extract_ocsp_urls(&valid_duplicate),
        &Vec::new(),
        "duplicate valid AIA extension fails closed",
    )?;

    // Truncated trailing outer extension framing fails closed.
    let mut truncated_after = extension(OID_AUTHORITY_INFO_ACCESS, false, &aia_seq, None);
    truncated_after.extend_from_slice(&[DER_TAG_SEQUENCE, TRUNCATED_OID_LEN]);
    check(
        &extract_ocsp_urls(&truncated_after),
        &Vec::new(),
        "truncated trailing outer extension fails closed",
    )
}

#[test]
fn rfc4514_name_rejects_trailing_fields_in_attribute_type_and_value() -> TestResult {
    let mut valid_atv = tlv(DER_TAG_OID, known::COMMON_NAME.as_bytes());
    valid_atv.extend_from_slice(&tlv(DER_TAG_UTF8_STRING, b"Alice"));
    let valid_dn = tlv(
        DER_TAG_SEQUENCE,
        &tlv(DER_TAG_SET, &tlv(DER_TAG_SEQUENCE, &valid_atv)),
    );

    let mut trailing_atv = valid_atv;
    trailing_atv.extend_from_slice(&tlv(DER_TAG_NULL, &[]));
    let trailing_dn = tlv(
        DER_TAG_SEQUENCE,
        &tlv(DER_TAG_SET, &tlv(DER_TAG_SEQUENCE, &trailing_atv)),
    );

    check(
        &rfc4514_name(&valid_dn),
        &Some("CN=Alice".to_owned()),
        "valid DN formats cleanly",
    )?;
    check(
        &rfc4514_name(&trailing_dn),
        &None,
        "ATV with trailing TLV is rejected",
    )
}

#[test]
fn crl_distribution_points_skip_reason_restricted_and_indirect_entries() -> TestResult {
    const TEST_DIRECT_CRL_URL: &str = "http://crl.example.test/full.crl";
    const TEST_REASON_CRL_URL: &str = "http://crl.example.test/reasons.crl";
    const TEST_INDIRECT_CRL_URL: &str = "http://crl.example.test/indirect.crl";
    const REASON_FLAGS_BITS: &[u8] = &[0x01, 0x80];

    let dp_name = |url: &str| {
        tlv(
            TAG_DP_DISTRIBUTION_POINT_NAME as u8,
            &tlv(
                TAG_DP_FULL_NAME as u8,
                &tlv(TAG_GN_URI as u8, url.as_bytes()),
            ),
        )
    };
    let mut reason_dp = dp_name(TEST_REASON_CRL_URL);
    reason_dp.extend_from_slice(&tlv(super::TAG_DP_REASONS as u8, REASON_FLAGS_BITS));

    let mut indirect_dp = dp_name(TEST_INDIRECT_CRL_URL);
    indirect_dp.extend_from_slice(&tlv(
        super::TAG_DP_CRL_ISSUER as u8,
        &tlv(TAG_GN_URI as u8, b"http://issuer.example.test"),
    ));

    let direct_dp = dp_name(TEST_DIRECT_CRL_URL);

    let mut dp_seq = tlv(DER_TAG_SEQUENCE, &reason_dp);
    dp_seq.extend_from_slice(&tlv(DER_TAG_SEQUENCE, &indirect_dp));
    dp_seq.extend_from_slice(&tlv(DER_TAG_SEQUENCE, &direct_dp));
    let ext = extension(
        OID_CRL_DISTRIBUTION_POINTS,
        false,
        &tlv(DER_TAG_SEQUENCE, &dp_seq),
        None,
    );
    let urls = extract_crl_distribution_urls(&ext);
    check(
        &urls,
        &vec![super::Uri::parse(TEST_DIRECT_CRL_URL.to_owned()).expect("valid test URL")],
        "only unrestricted direct CRL distribution points are extracted",
    )
}
