// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Typed operation results and the registry of error names.

mod message;
mod registry;

#[cfg(test)]
use super::{CardInspection, CardOperation, CardOperationError, CardOperationResult, WireValue};

pub use message::{OperationResultMessage, ResultResponse};
pub use registry::{ProxyFailure, ResultError, ResultStatus};

#[cfg(test)]
mod tests;
