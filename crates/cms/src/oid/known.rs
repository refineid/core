// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Static, well-known OIDs refineid recognises. Defined once
//! here; modules that need a particular OID re-export the
//! constant they care about rather than duplicating the byte
//! arrays.
//!
//! Each constant is written in its dotted-decimal notation and
//! parsed to DER value bytes at compile time by `const_oid`, so
//! the OID's *identity* is what appears in source -- no
//! hand-transcribed hex to mis-key.

use super::Oid;

// ---- AIA access methods ----

/// `1.3.6.1.5.5.7.48.2` -- id-ad-caIssuers.
pub const AD_CA_ISSUERS: Oid<'static> =
    Oid::const_new(::const_oid::ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.2").as_bytes());

/// `1.3.6.1.5.5.7.48.1` -- id-ad-ocsp.
pub const AD_OCSP: Oid<'static> =
    Oid::const_new(::const_oid::ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1").as_bytes());

// ---- PKIX private extensions (RFC 5280, id-pkix.1) ----

/// `1.3.6.1.5.5.7.1.1` -- id-pe-authorityInfoAccess.
pub const AUTHORITY_INFO_ACCESS: Oid<'static> =
    Oid::const_new(::const_oid::ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.1.1").as_bytes());

// ---- X.509 standard extensions (RFC 5280, id-ce = 2.5.29) ----

/// `2.5.29.35` -- id-ce-authorityKeyIdentifier.
pub const AUTHORITY_KEY_IDENTIFIER: Oid<'static> =
    Oid::const_new(::const_oid::ObjectIdentifier::new_unwrap("2.5.29.35").as_bytes());

/// `2.5.29.19` -- id-ce-basicConstraints (critical in FINEID S2).
pub const BASIC_CONSTRAINTS: Oid<'static> =
    Oid::const_new(::const_oid::ObjectIdentifier::new_unwrap("2.5.29.19").as_bytes());

/// `2.5.29.32` -- id-ce-certificatePolicies.
pub const CERTIFICATE_POLICIES: Oid<'static> =
    Oid::const_new(::const_oid::ObjectIdentifier::new_unwrap("2.5.29.32").as_bytes());

// ---- Named elliptic curves ----

/// `1.3.36.3.3.2.8.1.1.7` -- brainpoolP256r1.
pub const BRAINPOOL_P256R1: Oid<'static> =
    Oid::const_new(::const_oid::ObjectIdentifier::new_unwrap("1.3.36.3.3.2.8.1.1.7").as_bytes());

/// `1.3.36.3.3.2.8.1.1.11` -- brainpoolP384r1.
pub const BRAINPOOL_P384R1: Oid<'static> =
    Oid::const_new(::const_oid::ObjectIdentifier::new_unwrap("1.3.36.3.3.2.8.1.1.11").as_bytes());

// ---- X.500 directory attribute types (RFC 4519, X.520) ----

/// `2.5.4.3` -- id-at-commonName.
pub const COMMON_NAME: Oid<'static> =
    Oid::const_new(::const_oid::ObjectIdentifier::new_unwrap("2.5.4.3").as_bytes());

/// `2.5.4.6` -- id-at-countryName.
pub const COUNTRY_NAME: Oid<'static> =
    Oid::const_new(::const_oid::ObjectIdentifier::new_unwrap("2.5.4.6").as_bytes());

/// `2.5.4.10` -- id-at-organizationName.
pub const ORGANIZATION_NAME: Oid<'static> =
    Oid::const_new(::const_oid::ObjectIdentifier::new_unwrap("2.5.4.10").as_bytes());

/// `2.5.29.31` -- id-ce-cRLDistributionPoints.
pub const CRL_DISTRIBUTION_POINTS: Oid<'static> =
    Oid::const_new(::const_oid::ObjectIdentifier::new_unwrap("2.5.29.31").as_bytes());

/// `2.5.29.21` -- id-ce-cRLReason.
pub const CRL_REASON: Oid<'static> =
    Oid::const_new(::const_oid::ObjectIdentifier::new_unwrap("2.5.29.21").as_bytes());

/// `1.2.840.10045.4.3.2` -- ecdsa-with-SHA256.
pub const ECDSA_WITH_SHA256: Oid<'static> =
    Oid::const_new(::const_oid::ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2").as_bytes());

/// `1.2.840.10045.4.3.3` -- ecdsa-with-SHA384 (FINEID ECC cert signature alg).
pub const ECDSA_WITH_SHA384: Oid<'static> =
    Oid::const_new(::const_oid::ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3").as_bytes());

/// `1.2.840.10045.4.3.4` -- ecdsa-with-SHA512.
pub const ECDSA_WITH_SHA512: Oid<'static> =
    Oid::const_new(::const_oid::ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.4").as_bytes());

/// `1.2.840.10045.2.1` -- ecPublicKey.
pub const EC_PUBLIC_KEY: Oid<'static> =
    Oid::const_new(::const_oid::ObjectIdentifier::new_unwrap("1.2.840.10045.2.1").as_bytes());

/// `2.5.29.37` -- id-ce-extKeyUsage.
pub const EXT_KEY_USAGE: Oid<'static> =
    Oid::const_new(::const_oid::ObjectIdentifier::new_unwrap("2.5.29.37").as_bytes());

/// `2.5.4.42` -- id-at-givenName.
pub const GIVEN_NAME: Oid<'static> =
    Oid::const_new(::const_oid::ObjectIdentifier::new_unwrap("2.5.4.42").as_bytes());

/// `2.5.29.15` -- id-ce-keyUsage (critical in FINEID S2).
pub const KEY_USAGE: Oid<'static> =
    Oid::const_new(::const_oid::ObjectIdentifier::new_unwrap("2.5.29.15").as_bytes());

/// `2.5.29.30` -- id-ce-nameConstraints.
pub const NAME_CONSTRAINTS: Oid<'static> =
    Oid::const_new(::const_oid::ObjectIdentifier::new_unwrap("2.5.29.30").as_bytes());

// ---- Extended key usage purposes (RFC 5280) ----

/// `1.3.6.1.5.5.7.3.2` -- id-kp-clientAuth.
pub const KP_CLIENT_AUTH: Oid<'static> =
    Oid::const_new(::const_oid::ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.2").as_bytes());

/// `1.3.6.1.5.5.7.3.3` -- id-kp-codeSigning.
pub const KP_CODE_SIGNING: Oid<'static> =
    Oid::const_new(::const_oid::ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.3").as_bytes());

/// `1.3.6.1.5.5.7.3.4` -- id-kp-emailProtection.
pub const KP_EMAIL_PROTECTION: Oid<'static> =
    Oid::const_new(::const_oid::ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.4").as_bytes());

/// `1.3.6.1.5.5.7.3.9` -- id-kp-OCSPSigning.
pub const KP_OCSP_SIGNING: Oid<'static> =
    Oid::const_new(::const_oid::ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.9").as_bytes());

/// `1.3.6.1.5.5.7.48.1.5` -- id-pkix-ocsp-nocheck.
pub const OCSP_NO_CHECK: Oid<'static> =
    Oid::const_new(::const_oid::ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1.5").as_bytes());

/// `1.3.6.1.5.5.7.3.1` -- id-kp-serverAuth.
pub const KP_SERVER_AUTH: Oid<'static> =
    Oid::const_new(::const_oid::ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.1").as_bytes());

/// `1.3.6.1.5.5.7.3.8` -- id-kp-timeStamping.
pub const KP_TIME_STAMPING: Oid<'static> =
    Oid::const_new(::const_oid::ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.8").as_bytes());

/// `2.5.29.37.0` -- anyExtendedKeyUsage (RFC 5280 §4.2.1.12).
pub const ANY_EXTENDED_KEY_USAGE: Oid<'static> =
    Oid::const_new(::const_oid::ObjectIdentifier::new_unwrap("2.5.29.37.0").as_bytes());

/// `1.3.6.1.4.1.311.10.3.12` -- szOID_DOCUMENT_SIGNING (Microsoft Document Signing).
pub const KP_DOCUMENT_SIGNING: Oid<'static> =
    Oid::const_new(::const_oid::ObjectIdentifier::new_unwrap("1.3.6.1.4.1.311.10.3.12").as_bytes());

/// `1.2.840.113583.1.1.5` -- Adobe Authentic Documents / Document Vault.
pub const KP_ADOBE_AUTHENTIC_DOCUMENTS: Oid<'static> =
    Oid::const_new(::const_oid::ObjectIdentifier::new_unwrap("1.2.840.113583.1.1.5").as_bytes());

/// `1.3.6.1.5.5.7.3.36` -- id-kp-documentSigning (RFC 9336).
pub const KP_RFC9336_DOCUMENT_SIGNING: Oid<'static> =
    Oid::const_new(::const_oid::ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.36").as_bytes());

// ---- Signature & public-key algorithms (PKCS #1, ANSI X9.62) ----
//
// FINEID S2 v5.2 §6.2.2 / §6.3.7 pins the citizen-card set:
// - sha512WithRSAEncryption + rsaEncryption for RSA chains
// - ecdsa-with-SHA384 + ecPublicKey on secp256r1 / secp384r1
//   for ECC chains.

/// `1.2.840.113549.1.1.1` -- rsaEncryption (PKCS #1).
pub const RSA_ENCRYPTION: Oid<'static> =
    Oid::const_new(::const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1").as_bytes());

/// `1.2.840.113549.1.1.10` -- id-RSASSA-PSS (PKCS #1).
pub const RSASSA_PSS: Oid<'static> =
    Oid::const_new(::const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.10").as_bytes());

/// `1.2.840.10045.3.1.7` -- secp256r1 / prime256v1 (FINEID citizen ECC).
pub const SECP256R1: Oid<'static> =
    Oid::const_new(::const_oid::ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7").as_bytes());

/// `1.3.132.0.34` -- secp384r1 (FINEID citizen ECC and everything else ECC).
pub const SECP384R1: Oid<'static> =
    Oid::const_new(::const_oid::ObjectIdentifier::new_unwrap("1.3.132.0.34").as_bytes());

/// `2.5.4.5` -- id-at-serialNumber.
pub const SERIAL_NUMBER: Oid<'static> =
    Oid::const_new(::const_oid::ObjectIdentifier::new_unwrap("2.5.4.5").as_bytes());

/// `1.2.840.113549.1.1.11` -- sha256WithRSAEncryption.
pub const SHA256_WITH_RSA: Oid<'static> =
    Oid::const_new(::const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11").as_bytes());

/// `1.3.14.3.2.26` -- id-sha1 (OIW). Referenced only to PROVE
/// rejection: SHA-1 is not accepted anywhere on the citizen path.
pub const SHA1: Oid<'static> =
    Oid::const_new(::const_oid::ObjectIdentifier::new_unwrap("1.3.14.3.2.26").as_bytes());

/// `1.2.840.113549.1.1.12` -- sha384WithRSAEncryption.
pub const SHA384_WITH_RSA: Oid<'static> =
    Oid::const_new(::const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.12").as_bytes());

/// `1.2.840.113549.1.1.13` -- sha512WithRSAEncryption (FINEID RSA cert signature alg).
pub const SHA512_WITH_RSA: Oid<'static> =
    Oid::const_new(::const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.13").as_bytes());

/// `2.5.29.17` -- id-ce-subjectAltName.
pub const SUBJECT_ALT_NAME: Oid<'static> =
    Oid::const_new(::const_oid::ObjectIdentifier::new_unwrap("2.5.29.17").as_bytes());

/// `2.5.29.14` -- id-ce-subjectKeyIdentifier.
pub const SUBJECT_KEY_IDENTIFIER: Oid<'static> =
    Oid::const_new(::const_oid::ObjectIdentifier::new_unwrap("2.5.29.14").as_bytes());

/// `2.5.4.4` -- id-at-surname.
pub const SURNAME: Oid<'static> =
    Oid::const_new(::const_oid::ObjectIdentifier::new_unwrap("2.5.4.4").as_bytes());

// ---- Message-digest algorithms (NIST, FIPS 180-4) ----

/// `2.16.840.1.101.3.4.2.1` -- id-sha256.
pub const SHA256: Oid<'static> =
    Oid::const_new(::const_oid::ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1").as_bytes());

/// `2.16.840.1.101.3.4.2.2` -- id-sha384.
pub const SHA384: Oid<'static> =
    Oid::const_new(::const_oid::ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.2").as_bytes());

/// `2.16.840.1.101.3.4.2.3` -- id-sha512.
pub const SHA512: Oid<'static> =
    Oid::const_new(::const_oid::ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.3").as_bytes());

// ---- CMS / PKCS#7 (RFC 5652) ----

/// `1.2.840.113549.1.7.1` -- id-data.
pub const DATA: Oid<'static> =
    Oid::const_new(::const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.1").as_bytes());

/// `1.2.840.113549.1.7.2` -- id-signedData.
pub const SIGNED_DATA: Oid<'static> =
    Oid::const_new(::const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2").as_bytes());

/// `1.2.840.113549.1.9.3` -- id-contentType (CMS signed attribute).
pub const CONTENT_TYPE: Oid<'static> =
    Oid::const_new(::const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.3").as_bytes());

/// `1.2.840.113549.1.9.4` -- id-messageDigest (CMS signed attribute).
pub const MESSAGE_DIGEST: Oid<'static> =
    Oid::const_new(::const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4").as_bytes());

/// `1.2.840.113549.1.9.5` -- id-signingTime (CMS signed attribute).
pub const SIGNING_TIME: Oid<'static> =
    Oid::const_new(::const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.5").as_bytes());

/// `1.2.840.113549.1.9.16.1.4` -- id-ct-TSTInfo.
///
/// RFC 3161. This is the eContentType of a `TimeStampToken`'s CMS
/// `SignedData`; the signed eContent is a DER `TSTInfo`.
pub const TST_INFO: Oid<'static> = Oid::const_new(
    ::const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.1.4").as_bytes(),
);

/// `1.3.6.1.5.5.7.16.2` -- id-ri-ocsp-response.
///
/// RFC 5940. Names an OCSP response inside a CMS `crls` field,
/// which has no CHOICE for one of its own.
pub const OCSP_RESPONSE_REVOCATION_INFO: Oid<'static> =
    Oid::const_new(::const_oid::ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.16.2").as_bytes());

/// `1.2.840.113549.1.9.16.2.14` -- id-aa-signatureTimeStampToken.
///
/// RFC 3161 appendix A. Carries a TSA's token as an *unsigned*
/// attribute: it is computed over the signature, so it cannot be
/// inside what the signature covers.
pub const SIGNATURE_TIME_STAMP_TOKEN: Oid<'static> = Oid::const_new(
    ::const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.14").as_bytes(),
);

/// `1.2.840.113549.1.9.16.2.47` -- id-aa-signingCertificateV2.
///
/// RFC 5035 sec.3, and mandatory in `CAdES`: it binds the signature
/// to the one certificate that made it, so a signature cannot be
/// replayed against another certificate carrying the same key.
pub const SIGNING_CERTIFICATE_V2: Oid<'static> = Oid::const_new(
    ::const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.47").as_bytes(),
);

/// `1.2.840.113549.1.9.16.2.12` -- id-aa-signingCertificate.
///
/// RFC 2634 sec.5.4.1. This is the original SHA-1 ESS certificate
/// binding; RFC 3161 requires a signing-certificate attribute, while
/// RFC 5035 defines the SHA-2-capable v2 replacement above.
pub const SIGNING_CERTIFICATE: Oid<'static> = Oid::const_new(
    ::const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.12").as_bytes(),
);

/// `1.2.840.113549.1.9.16.2.48` -- id-aa-ets-archiveTimestampV2.
///
/// RFC 5126 sec.6.4.1. The CAdES-A archive timestamp of the
/// previous generation, an unsigned attribute over the signed data,
/// the signature and its validation material.
pub const ARCHIVE_TIME_STAMP_V2: Oid<'static> = Oid::const_new(
    ::const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.48").as_bytes(),
);

/// `0.4.0.1733.2.4` -- id-aa-ets-archiveTimestampV3.
///
/// ETSI EN 319 122-1 V1.3.1 clause 5.5.3. The archive-time-stamp-v3
/// unsigned attribute: a timestamp token over the signed data, the
/// signature and the material its ats-hash-index-v3 protects.
pub const ARCHIVE_TIME_STAMP_V3: Oid<'static> =
    Oid::const_new(::const_oid::ObjectIdentifier::new_unwrap("0.4.0.1733.2.4").as_bytes());

/// `0.4.0.19122.1.5` -- id-aa-ATSHashIndex-v3.
///
/// ETSI EN 319 122-1 V1.3.1 clause 5.5.2. The ats-hash-index-v3
/// unsigned attribute of an archive-time-stamp-v3 token: the hashes
/// of the certificates, revocation values and unsigned attribute
/// values the archive timestamp protects.
pub const ATS_HASH_INDEX_V3: Oid<'static> =
    Oid::const_new(::const_oid::ObjectIdentifier::new_unwrap("0.4.0.19122.1.5").as_bytes());

// ---- ICAO 9303 ----

/// `2.23.136.1.1.1` -- id-icao-mrtd-security-ldsSecurityObject
/// (ICAO 9303-10) -- the SOD eContentType.
pub const ICAO_LDS_SECURITY_OBJECT: Oid<'static> =
    Oid::const_new(::const_oid::ObjectIdentifier::new_unwrap("2.23.136.1.1.1").as_bytes());

// ---- OCSP response types (RFC 6960) ----

/// `1.3.6.1.5.5.7.48.1.1` -- id-pkix-ocsp-basic.
pub const BASIC_OCSP_RESPONSE: Oid<'static> =
    Oid::const_new(::const_oid::ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1.1").as_bytes());

// ---- PACE mechanism (BSI TR-03110-3) ----

/// `0.4.0.127.0.7.2.2.4.2.4` -- id-PACE-ECDH-GM-AES-CBC-CMAC-256.
/// The OID body (no DER tag/length): pasted into the MSE:Set AT
/// mechanism DO and wrapped in `06` for the PACE auth-tag MAC input.
pub const PACE_ECDH_GM_AES_CBC_CMAC_256: Oid<'static> =
    Oid::const_new(::const_oid::ObjectIdentifier::new_unwrap("0.4.0.127.0.7.2.2.4.2.4").as_bytes());
