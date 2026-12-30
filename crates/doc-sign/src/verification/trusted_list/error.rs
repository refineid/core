// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Error types, bounds, and classification enums for EU trusted lists.

use super::super::xades::XadesReadError;
use super::super::xml::XmlError;
use super::constants::{TSL_TYPE_EU_GENERIC, TSL_TYPE_EU_LIST_OF_THE_LISTS};

/// Why a list was not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustedListError {
    /// The list exceeds [`super::MAX_LIST_BYTES`].
    TooLarge,
    /// The bytes are not XML this crate reads.
    Xml(XmlError),
    /// The document element is not a `TrustServiceStatusList`.
    NotTrustedList,
    /// A field every list has is absent or does not read.
    Malformed(&'static str),
    /// The `TSLType` is neither the EU list of the lists nor an EU
    /// member state list.
    UnknownListType,
    /// The signed list uses an unsupported template version.
    UnknownVersion,
    /// A service status identifier is none of annex D.5.6.
    UnknownServiceStatus,
    /// A count exceeds its bound.
    Bound(ListBound),
    /// The list carries no `ds:Signature`, or more than one.
    NoSignature,
    /// The signature uses an algorithm, canonicalisation or reference
    /// this crate does not compute, so it cannot be verified.
    Unverifiable(&'static str),
    /// The signer certificate is none of the certificates entitled to
    /// sign this list.
    SignerNotEntitled,
    /// A reference digest or the signature value does not verify.
    SignatureInvalid,
    /// The list of the lists was asked for but not fetched.
    NotFetched,
    /// The list read as the list of the lists is not one.
    NotListOfTheLists,
    /// A fetched list rolls back a newer cached list (lower
    /// `TSLSequenceNumber`, or equal sequence number with an earlier
    /// `ListIssueDateTime`).
    Rollback,
    /// A fetched list is already past its `NextUpdate`.
    Expired,
}

impl From<XadesReadError> for TrustedListError {
    fn from(error: XadesReadError) -> Self {
        match error {
            XadesReadError::Xml(error) => Self::Xml(error),
            XadesReadError::NoSignature => Self::NoSignature,
            XadesReadError::Malformed(what) => Self::Malformed(what),
        }
    }
}

impl core::fmt::Display for TrustedListError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::TooLarge => f.write_str("the trusted list exceeds the size bound"),
            Self::Xml(error) => write!(f, "trusted list: {error}"),
            Self::NotTrustedList => f.write_str("the document is not a trusted list"),
            Self::Malformed(what) => write!(f, "malformed trusted list: {what}"),
            Self::UnknownVersion => f.write_str("unsupported trusted list template version"),
            Self::UnknownListType => f.write_str("the trusted list is of a type not read"),
            Self::UnknownServiceStatus => f.write_str("a service status is not one of the known"),
            Self::Bound(bound) => write!(f, "the trusted list exceeds its {bound} bound"),
            Self::NoSignature => f.write_str("the trusted list carries no single signature"),
            Self::Unverifiable(what) => {
                write!(f, "the trusted list signature cannot be verified: {what}")
            }
            Self::SignerNotEntitled => {
                f.write_str("the trusted list is signed by a certificate not entitled to sign it")
            }
            Self::SignatureInvalid => f.write_str("the trusted list signature does not verify"),
            Self::NotFetched => f.write_str("the list of the lists was not fetched"),
            Self::NotListOfTheLists => f.write_str("the list is not the list of the lists"),
            Self::Rollback => f.write_str("the trusted list rolls back a newer cached list"),
            Self::Expired => f.write_str("the trusted list is past its next update"),
        }
    }
}

impl core::error::Error for TrustedListError {}

/// A count a list exceeded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListBound {
    /// [`super::MAX_POINTERS`].
    Pointers,
    /// [`super::MAX_POINTER_SIGNERS`].
    PointerSigners,
    /// [`super::MAX_SERVICES`].
    Services,
    /// [`super::MAX_HISTORY`].
    History,
    /// [`super::MAX_IDENTITY_CERTIFICATES`].
    IdentityCertificates,
}

impl core::fmt::Display for ListBound {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Pointers => "pointer",
            Self::PointerSigners => "pointer signer",
            Self::Services => "service",
            Self::History => "history",
            Self::IdentityCertificates => "identity certificate",
        })
    }
}

/// The type of a list (TS 119 612 clause 5.3.3, annex D.5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListType {
    /// The Commission's compiled list of pointers to the member
    /// states' lists.
    EuListOfTheLists,
    /// A member state's list of supervised trust services.
    EuGeneric,
}

impl ListType {
    /// The type `uri` names.
    pub(super) fn from_uri(uri: &str) -> Option<Self> {
        match uri {
            TSL_TYPE_EU_LIST_OF_THE_LISTS => Some(Self::EuListOfTheLists),
            TSL_TYPE_EU_GENERIC => Some(Self::EuGeneric),
            _ => None,
        }
    }
}

/// The form a pointer says the list it points at takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListFormat {
    /// The machine-processable XML list.
    Xml,
    /// Another form, such as the human-readable PDF, or none stated.
    Other,
}

/// Why a national list the list of the lists points at yielded no
/// anchors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListFailure {
    /// The pointer's location is not a URL this crate fetches.
    NoLocation,
    /// The shell supplied no bytes for the location.
    NotFetched,
    /// The bytes did not read as a list signed by a pointer signer.
    Unreadable(TrustedListError),
    /// The list read is not a member state list.
    NotNational,
}

impl core::fmt::Display for ListFailure {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NoLocation => f.write_str("the pointer names no fetchable location"),
            Self::NotFetched => f.write_str("the list was not fetched"),
            Self::Unreadable(error) => write!(f, "{error}"),
            Self::NotNational => f.write_str("the list is not a member state list"),
        }
    }
}
