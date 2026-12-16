// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! `XAdES`: the XML signature `ASiC-E` and `BDOC` carry.
//!
//! [`crate::cades`] signs octets. This signs a *document*, and the
//! difference is the whole problem. XML has more than one serialisation
//! for the same document -- `<a/>` and `<a></a>`, attributes in either
//! order, a namespace declared here or three levels up -- so before a
//! digest means anything the XML has to be reduced to one form. That
//! reduction is canonicalisation, and every verifier does it
//! independently. Ours has to land on the same octets theirs does.
//!
//! # Why there is no canonicaliser in this file
//!
//! The usual shape is: build a DOM, serialise it, parse it back,
//! canonicalise, digest. That needs an XML parser, a namespace-aware
//! node model, and an implementation of `Exclusive XML Canonicalization`
//! -- a few thousand lines whose only job is to undo the freedom the
//! serialiser just used.
//!
//! This module removes the freedom instead. Every element it writes is
//! already in canonical form: never self-closed, attributes in canonical
//! order, namespace declarations repeated at each subtree root that uses
//! them, and text escaped by the canonicalisation rules rather than the
//! looser XML ones. Canonicalising this output is the identity function,
//! so the bytes can be digested where they stand.
//!
//! That is a real constraint, not a convention, and it is why the string
//! literals below look redundant. See `canonical form` on each writer.
//!
//! # The rules being satisfied
//!
//! From `Exclusive XML Canonicalization 1.0` and `Canonical XML 1.0`
//! sec.2:
//!
//! - UTF-8, no XML declaration inside a canonicalised subset.
//! - Empty elements as a start/end pair: `<a></a>`, never `<a/>`.
//! - Attributes sorted: namespace declarations first, then by namespace
//!   URI and local name. Unprefixed attributes sort among themselves by
//!   name, which is the only case here.
//! - Attribute values escape `&`, `<`, `"` and the three whitespace
//!   characters -- but *not* `>` and *not* `'`. Text escapes `&`, `<`,
//!   `>` and carriage return. Escaping more than that is valid XML and
//!   is still wrong: the canonicaliser would unescape it.
//! - Exclusive canonicalisation renders a namespace declaration on the
//!   outermost element of the subset that visibly uses the prefix, and
//!   nowhere below it. So a subtree that gets digested on its own must
//!   carry its own declarations.
//!
//! # Conformance
//!
//! - `ETSI EN 319 132-1` (`XAdES`): the B-B profile -- `SigningTime`
//!   and `SigningCertificateV2` in `SignedProperties`, one
//!   `ds:Reference` per data object plus one over the properties.
//! - `ETSI EN 319 162-1` (`ASiC-E`): signatures under
//!   `META-INF/signatures*.xml`.
//! - `BDOC 2.1`: the same container, the same signature; see
//!   [`crate::asic`] for why one writer serves both.
//! - RFC 4051: the algorithm identifiers.

mod constants;
mod encoding;
mod plan;
mod writer;

pub(crate) use constants::{
    CANONICALIZATION_EXCLUSIVE, DIGEST_METHOD_SHA256, DIGEST_METHOD_SHA384, DIGEST_METHOD_SHA512,
    NAMESPACE_DSIG, NAMESPACE_XADES, NAMESPACE_XADES_141, SIGNATURE_METHOD_ECDSA_SHA256,
    SIGNATURE_METHOD_ECDSA_SHA384, SIGNATURE_METHOD_RSA_SHA256, SIGNATURE_METHOD_RSA_SHA384,
    TYPE_SIGNED_PROPERTIES,
};
pub use encoding::ecdsa_signature_to_xml;
pub(crate) use encoding::{escape_attribute, percent_encode_path};
pub use plan::{SignaturePlan, XadesError, plan};

#[cfg(test)]
use crate::asic::DataObject;
#[cfg(test)]
use crate::cades::SignerParameters;
#[cfg(test)]
use encoding::escape_text;
#[cfg(test)]
use writer::write_signed_properties;

#[cfg(test)]
mod tests;

/// The signature checked by a verifier that is not ours.
///
/// Every other test in this file inspects our own output with our own
/// expectations, which cannot catch the failure this module is built to
/// avoid: output that is well-formed XML but not in canonical form.
/// Only an independent canonicaliser can. `xmlsec1` canonicalises
/// `SignedInfo` itself, recomputes both reference digests, and checks
/// the signature -- so if it agrees, the octets we signed are the octets
/// a verifier computes.
///
/// Ignored by default -- needs `xmlsec1` and `openssl`. Run:
///
/// ```text
/// cargo test -p refineid-lib-core --lib sign::xades::xmlsec -- --ignored --nocapture
/// ```
#[cfg(test)]
mod xmlsec_interop;
