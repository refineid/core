// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Closed RAPP operation registry.
//!
//! Requests describe user-visible authorization goals. They never contain a
//! raw APDU or CAN/PIN/PUK value; card credentials are collected and retained
//! by the authorizer endpoint.

mod definition;
mod request;
mod scs;
mod types;
mod web_eid;

pub use definition::{CardOperation, ContainedFiles};
pub use request::{
    DEFAULT_OPERATION_LIFETIME_MS, OperationRequest, OperationRequestRefusal, RequestError,
};
pub use scs::{ScsForm, ScsRequest, UnvalidatedScsRequest};
pub use types::{
    CardIdentity, CardInspection, CardKeyProfile, CardOperationError, CardOperationResult,
    CertificateKind, CredentialKind, SignatureAlgorithm,
};
