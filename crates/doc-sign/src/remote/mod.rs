// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Document signing through the paired phone's card.
//!
//! The requester -- the computer's app -- drives RAPP itself and
//! implements [`RemoteSigner`] over it: [`RemoteSigner::signature_certificate`]
//! is `read_certificate` with kind `signature`, and
//! [`RemoteSigner::sign`] is one `sign_document` for a batch of one --
//! a single document, or a package carrying the names of the files it
//! holds -- or one `batch_sign_documents` for several single documents
//! (RAPP v26.12.26 section 9.3). The phone shows the document names, and
//! under a package's name every file it holds, asks for PIN 2 once on
//! its own screen, and its card signs each digest; no PIN reaches this
//! computer, and no document byte reaches the phone.
//!
//! [`sign_on_phone`] does everything else, sharing the local card
//! path's finish: it plans every document around the phone's
//! certificate, sends every digest in one call, verifies every
//! returned signature against that certificate before finishing any
//! document, and then finishes each with the same timestamp, long-term
//! material and output steps as a signature made in this computer's
//! reader.
//!
//! What the requester passes on the wire is read off the batch:
//! [`PhoneSigningBatch::key_profile`] and [`PhoneSigningBatch::algorithm`]
//! map name for name onto RAPP's `key_profile` and `algorithm`
//! (`rsa_2048`, `rsa_3072` or `ecdsa_p384`; `rsa_pkcs1_sha256` or
//! `ecdsa_sha384`), and each [`PhoneDocument::digest`] is sent as is.

mod flow;
mod types;

pub use flow::sign_on_phone;
pub use types::{
    ContainedFiles, DocumentName, PhoneCertificateError, PhoneDocument, PhoneDocumentOutcome,
    PhoneRefusal, PhoneSignOptions, PhoneSigningBatch, RemoteSigner, UnvalidatedPhoneCertificate,
    UnvalidatedPhoneSignature,
};

#[cfg(test)]
use flow::{PhoneSignatureCertificate, prepare_document};
#[cfg(test)]
use refineid_remote::{RemoteKeyProfile, RemoteSignatureAlgorithm};
#[cfg(test)]
use types::MAX_DOCUMENT_NAME_BYTES;

#[cfg(test)]
use crate::service::{DocumentRequest, SignErrorKind, SignOutput};

#[cfg(test)]
mod tests;
