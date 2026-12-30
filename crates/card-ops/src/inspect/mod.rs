// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Counter-safe contact and contactless (PACE) card inspection, plus
//! displayed-serial-bound management helpers.

mod contact;
mod contactless;

#[cfg(test)]
use contact::lengths_or_scheme_bounds;
pub use contact::{
    CardSnapshot, ReaderInventory, activate_displayed, change_pin_displayed, inspect,
    present_readers, unblock_pin_displayed,
};
pub use contactless::{ContactlessSnapshot, contactless_lookup_atr, inspect_contactless};

#[cfg(test)]
mod tests;
