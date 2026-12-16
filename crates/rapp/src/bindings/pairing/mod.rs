// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Opaque pairing ceremony lifecycle for generated Swift and Kotlin bindings.

mod cpace;
mod cpace_receive;
mod offer;
mod post_pake;
mod state;

pub(super) use state::PairingBridgeState;
pub use state::RappPairingBridge;
use state::{CpaceBridgeState, pairing_context};
