// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! The SCS JSON documents (DVV SCS specification v1.3).
//!
//! Each document maps to and from a JSON value by hand: unknown fields
//! are ignored on the way in, and encoding emits stable key order
//! through the value map's ordering.

mod codec;
mod jose;
mod sign;
mod transaction;
mod version;

pub use jose::{JoseHeaderDocument, ResponseHeaderDocument};
#[allow(unused_imports)]
pub use sign::SignSelector;
pub use sign::{SignRequestDocument, SignResponseDocument};
pub use transaction::{
    BeginDocument, BeginResponseDocument, BeginSelector, ExecuteDocument, ExecuteResponseDocument,
};
pub use version::VersionDocument;

#[cfg(test)]
mod tests;
