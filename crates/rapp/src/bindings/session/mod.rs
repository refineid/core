// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

mod authentication;
mod handshake;
mod helpers;

pub use handshake::RappSessionBridge;
pub(crate) use handshake::SessionBridgeState;
pub(crate) use helpers::fixed_array;
pub(super) use helpers::{
    display_name_input, pair_metadata, parse_profiles, store_error, transport_profile,
};
pub use helpers::{
    rapp_display_name_max_bytes, rapp_fresh_instance_name, rapp_pairing_busy_retry_after_ms,
    rapp_pairing_preamble, rapp_quit_withdrawal_bound_ms, rapp_redial_window_ms,
    rapp_stream_profile_name,
};
