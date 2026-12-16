// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Scripted-transport tests for the PKCS#15 read flows.

#![expect(
    clippy::expect_used,
    reason = "integration test helpers panic on setup failure"
)]

mod certificates;
mod document_number;
mod estonian_discovery;
mod read_binary_confirmed;
mod support;
mod token_and_auth_objects;
