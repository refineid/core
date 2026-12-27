// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! End-to-end tests of [`super::verify`]: documents written by the
//! signing side of this crate, or assembled from the testkit, over
//! synthetic keys, certificates and evidence.

mod algorithms_and_identity;
mod archive_cades;
mod archive_helpers;
mod archive_xades_asic;
mod fixtures;
mod formats_and_pades;
mod live_revocation;
mod pdf_revision_objects;
mod pdf_revisions;
mod preservation;
mod timestamps;
mod trust_and_revocation;
mod world;
mod xades_c14n;
mod xades_counter_sig;
mod xades_helpers;
