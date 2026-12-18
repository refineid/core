// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! OCSP request/response codec for revocation checking (RFC 6960).
//!
//! This module owns ASN.1-level codec only:
//!
//! - [`build_request`] produces the DER bytes of an `OCSPRequest`
//!   ready to POST to the responder URL (`Content-Type:
//!   application/ocsp-request`). Needs the issuer's SHA-1 `Name`
//!   hash and `SPKI` hash and the cert's serial -- the hashes are
//!   the caller's responsibility (they live one layer up where
//!   `sha1` is wired in) so this module stays additive-dep-free.
//! - `parse_response` decodes an `OCSPResponse` body into a
//!   structured [`OcspResponse`] with the produced-at timestamp,
//!   producing responder ID hint, and the list of per-cert
//!   statuses.
//!
//! The request side also owns the nonce: [`OcspNonce`] draws the
//! RFC 8954 randomness and [`build_request_with_nonce`] encodes the
//! extension. [`VerifiedOcspResponse::verify`] authenticates and
//! authorizes the responder (RFC 6960 sec.4.2.2.2) before any status
//! can be read. Out of scope: the HTTP transport.

mod request;
mod response;
mod response_data;
mod types;
mod verify;

/// `id-pkix-ocsp-nonce` (RFC 8954 sec.2.1).
pub(crate) const OID_OCSP_NONCE: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1.2");

pub use request::{
    IssuerKeyHash, IssuerNameHash, OcspNonce, OcspRequest, build_request, build_request_with_nonce,
};
pub use response::{BasicOcspResponse, OcspResponse, OwnedOcspResponse};
pub use types::{
    CertId, CertIdHashes, CertStatus, OcspResponseStatus, ResponderId, ResponderKeyHash,
    ResponseNonce, SingleResponse,
};
pub use verify::{OcspVerifyError, VerifiedOcspResponse};

#[cfg(test)]
use refineid_cms::x509::X509Error;
#[cfg(test)]
use response_data::OcspHelpers;
use spki::der::asn1::ObjectIdentifier;
#[cfg(test)]
use types::{
    OID_SHA1, TAG_CONTEXT_0, TAG_CONTEXT_0_PRIMITIVE, TAG_CONTEXT_1, TAG_CONTEXT_2,
    TAG_GENERALIZED_TIME, TAG_INTEGER, TAG_NULL, TAG_OCTET_STRING, TAG_OID, TAG_SEQUENCE,
};

#[cfg(test)]
mod tests;

#[cfg(test)]
mod authorization_tests;
