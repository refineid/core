// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! The document-signing service: what a signature request is, how a
//! signed document is finished and how the signing is reported,
//! independent of the device that holds the private key.
//!
//! Two devices sign. A card in this computer's reader is driven by
//! `reader`, behind the `pcsc` feature; the paired phone's card by
//! [`crate::remote`]. Both plan the document around the signing
//! certificate (`document_signer`, `load_data_objects`), verify the
//! device's signature against that certificate
//! (`VerifiedSignature`) and finish on one path
//! (`finish_document`): the timestamps, the long-term material, the
//! archive timestamp and the output file. A platform with its own card
//! session builds without `pcsc` and brings its signature to that same
//! finish.
//!
//! [`SignErrorKind`] names the failures of this shared part; a device's
//! own failures live in its module.

mod assembly;
mod error;
mod evidence;
mod level;
#[cfg(feature = "pcsc")]
pub mod reader;
mod report;
mod request;
mod tsa;
mod verified;
pub(crate) use verified::VerifiedSignature;

pub use self::error::{MaterialPath, SignErrorKind};
pub use self::level::{BaselineLevel, BelowRequestedLevel, SigningBuild};
pub use self::report::{LocalVerifyOutcome, SignOutput, SignReport, SigningDevice};
pub use self::request::{DocumentRequest, SignSlot};
pub use self::tsa::{
    DEFAULT_TIMESTAMP_AUTHORITY, EU_QUALIFIED_TIMESTAMP_AUTHORITIES, TimestampCredentials,
};

#[cfg(feature = "pcsc")]
pub(crate) use self::assembly::AssembledDocument;
#[cfg(test)]
pub(crate) use self::assembly::archived_container;
pub(crate) use self::assembly::finish_document;
pub(crate) use self::request::{
    document_signer, ensure_visible_signature_format, load_data_objects,
};

#[cfg(all(test, debug_assertions))]
use self::assembly::level_below_failure;
#[cfg(test)]
use self::assembly::reported_timestamp_tokens;
#[cfg(test)]
use self::error::{
    ARCHIVE_TIMESTAMP_WITHOUT_EVIDENCE, ArchiveTimestampRefusal, NO_ARCHIVE_TIMESTAMP,
    NO_SIGNATURE_TIMESTAMP, SIGNATURE_TIMESTAMP_WITHOUT_EVIDENCE, TimestampEvidenceError,
};
#[cfg(test)]
use self::evidence::{
    authenticate_archive_timestamp_with, embedded_timestamp_path, merge_material,
    require_archive_path_covered, timestamp_validation_material,
};
#[cfg(test)]
use self::tsa::{
    TIMESTAMP_RETRY_MAX_ATTEMPTS, TIMESTAMP_RETRY_MAX_DELAY, TIMESTAMP_RETRY_TOTAL_BUDGET,
    request_token, require_live_timestamp_time, retry_timestamp_query,
    retry_transient_authority_failures,
};
#[cfg(test)]
use crate::cades::{DigestAlgorithm, SigningTime};
#[cfg(test)]
use crate::digest::Sha256;
#[cfg(test)]
use crate::document::{DocumentError, Format};
#[cfg(test)]
use crate::identity::CommonName;
#[cfg(test)]
use crate::material::MaterialError;
#[cfg(test)]
use crate::pades::SignatureMetadata;
#[cfg(test)]
use crate::pin::PinRole;
#[cfg(test)]
use crate::signed_name::PendingSignedName;
#[cfg(test)]
use crate::timestamp::VerifiedTimestampToken;
#[cfg(test)]
use crate::validation::ValidationMaterial;
#[cfg(test)]
use refineid_cms::x509::{DateTime, OwnedCert};

#[cfg(test)]
mod tests;
