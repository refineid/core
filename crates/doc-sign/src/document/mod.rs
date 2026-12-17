// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! One flow for every signature format the CLI offers.
//!
//! The four format modules each expose the same two-phase shape --
//! build, sign, assemble -- because the key is behind a PIN. Each also
//! wants that shape spelled slightly differently: `PAdES` reserves a
//! hole and patches it, `ASiC` writes an archive, `CAdES` returns a
//! structure. A caller that supports all of them would otherwise carry
//! a five-way match at every step.
//!
//! This collapses that into [`plan`] and [`DocumentPlan::finish`]. What
//! is left in the caller is a choice of [`Format`] and a card.
//!
//! # The signature encoding
//!
//! [`DocumentPlan::finish`] takes the signature **exactly as the card
//! returned it**: PKCS#1 for RSA, and the raw `r || s` pair for ECDSA
//! (FINEID S1 v4.2 sec.3.8.3). Which encoding each format wants differs
//! -- CMS needs DER, XML needs the raw pair -- and converting is this
//! module's job, not the caller's. A caller signing with something that
//! already produces DER has to undo that first; see
//! [`crate::xades::ecdsa_signature_to_xml`].

mod build;
mod plan;
mod types;

pub use build::plan;
pub use plan::DocumentPlan;
pub use types::{DocumentError, Format};

#[cfg(test)]
use crate::asic::DataObject;
#[cfg(test)]
use crate::cades::SignerParameters;
#[cfg(test)]
use crate::pades::SignatureMetadata;

#[cfg(test)]
mod tests;

/// The routed formats, checked by the verifiers that judge each one.
///
/// The per-format modules each prove their own output. What is left
/// unproven by those is this module's wiring: it computes the digest
/// every format is planned around, so routing a format to the right
/// assembler with the wrong digest would pass every test above and
/// produce a document nothing accepts. Signing for real and handing
/// the result to `openssl` and `xmlsec1` is what closes that gap.
///
/// Ignored by default -- needs `openssl`, `xmlsec1` and `unzip`. Run:
///
/// ```text
/// cargo test -p refineid-lib-core --lib sign::document::interop -- --ignored --nocapture
/// ```
#[cfg(test)]
mod interop;
