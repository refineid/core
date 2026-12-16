// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Module and session state.
//!
//! One process-global [`MODULE`] holds the live [`ModuleState`]
//! between `C_Initialize` and `C_Finalize`: the stable slot table,
//! open sessions, the per-token PIN1 login state, and the cached
//! token objects. All access is serialised by a [`Mutex`]; the module
//! advertises Rust-side locking, so it accepts both a NULL
//! `C_Initialize` arg and `CKF_OS_LOCKING_OK`.
//!
//! PIN1 secrecy: the login secret lives only in [`crate::pin_cache::PinSafetyCache`] here,
//! is never logged or rendered, and has no idle window. Besides the
//! invalidation rules the cache enforces itself, it is dropped
//! (zeroized by `PinBytes`) on `C_Logout`, `C_CloseSession` of the last
//! session, card removal, and `C_Finalize`.

mod fork;
mod module;
mod probe;
mod refresh;
mod session;

use std::sync::Mutex;

use crate::ck::{CkObjectHandle, CkSessionHandle, CkSlotId};

#[cfg(test)]
use crate::ck::CkRv;
#[cfg(test)]
use probe::{FineidCardObservation, SlotProber, probe_card_transport};
#[cfg(test)]
use refineid_pcsc::ReaderIdentity;

/// First slot id handed out. Slot ids are stable per reader name for
/// the process lifetime; starting at 1 keeps 0 (a common "invalid"
/// sentinel in caller code) out of the slot-id space.
const SLOT_ID_BASE: CkSlotId = 1;
/// First session handle handed out. 0 is
/// [`crate::ck::CK_INVALID_HANDLE`] and must never be a live handle.
const SESSION_HANDLE_BASE: CkSessionHandle = 1;
/// The handle range of the first token raised; the range below it
/// holds objects of no raised token.
const FIRST_TOKEN_GENERATION: CkObjectHandle = 1;
/// The vendor a remote slot reports for its reader: this software,
/// which is what drives the phone.
const REMOTE_READER_VENDOR: &str = "RefineID";

/// PIN1 minimum length in ASCII digits accepted by `C_Login`
/// (DVV FINEID PIN1 policy).
pub const PIN1_MIN_DIGITS: usize = 4;
/// PIN1 maximum length in ASCII digits accepted by `C_Login`
/// (DVV FINEID PIN1 policy).
pub const PIN1_MAX_DIGITS: usize = 12;

/// The process-global module state, `Some` between `C_Initialize` and
/// `C_Finalize`. [`Mutex::new`] is `const`, so this needs no lazy
/// initialiser.
pub static MODULE: Mutex<Option<ModuleState>> = Mutex::new(None);

pub(crate) use fork::{clear_all_process_pin_caches, register_fork_handlers};
pub use module::ModuleState;
#[expect(
    unused_imports,
    reason = "re-exported to preserve state module surface across submodule split"
)]
pub use session::{FindState, SignState};
pub use session::{Session, SlotRecord, session_state};

#[cfg(test)]
mod tests;
