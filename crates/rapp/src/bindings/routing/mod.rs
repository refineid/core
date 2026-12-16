// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

mod announcement;
mod ble_sar;
mod pair_record;
mod router;

pub use announcement::{
    RappAnnouncementCandidate, RappCardAnnouncement, RappTxtEntry, rapp_session_record,
    rapp_withdrawn_record,
};
pub use ble_sar::{RappBleSarReassembler, rapp_ble_sar_payload_capacity, rapp_ble_sar_segment};
pub(super) use pair_record::{decode_pair_record, encode_pair_record};
#[cfg(test)]
pub(super) use router::ROUTER_PREAUTH_BURST;
pub use router::{RappRoute, RappSessionRouter};
