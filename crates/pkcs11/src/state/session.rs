// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Slot records, open PKCS#11 sessions, and per-session operation state.

#[cfg(test)]
use refineid_pcsc::ReaderId;
use refineid_pcsc::ReaderIdentity;

use crate::ck::{
    CKF_RW_SESSION, CKS_RO_PUBLIC_SESSION, CKS_RO_USER_FUNCTIONS, CKS_RW_PUBLIC_SESSION,
    CKS_RW_USER_FUNCTIONS, CkFlags, CkObjectHandle, CkSlotId, CkState,
};
use crate::sign::Mechanism;
use crate::slot_kind::SlotKind;
use std::sync::{Arc, Weak};

/// One PKCS#11 slot, bound to a device.
#[derive(Debug, Clone)]
pub struct SlotRecord {
    /// Stable slot id for this device for the process lifetime.
    pub(super) id: CkSlotId,
    /// What kind of device backs the slot, decided at the border that
    /// admitted it. Nothing downstream re-derives this from a name: a
    /// reader's driver-chosen name is not evidence of anything.
    pub(super) kind: SlotKind,
    /// Whether a validated FINEID card was present at the last
    /// slot-table refresh.
    pub(super) card_present: bool,
    /// The reader's own vendor / IFD-version attributes, read on the
    /// same shared session that admitted the token.
    /// Reported in `CK_SLOT_INFO`: the slot describes the physical
    /// reader, not this module.
    pub(super) reader_identity: ReaderIdentity,
}

impl SlotRecord {
    /// The device this slot is bound to.
    pub(crate) const fn kind(&self) -> &SlotKind {
        &self.kind
    }

    /// The text a caller sees for this slot.
    pub(crate) fn display_name(&self) -> String {
        self.kind.display_name()
    }

    /// Whether a card was present at the last slot-table refresh.
    pub(crate) const fn card_present(&self) -> bool {
        self.card_present
    }

    /// The reader's driver-reported identity attributes.
    pub(crate) const fn reader_identity(&self) -> &ReaderIdentity {
        &self.reader_identity
    }

    /// A local reader slot holding a card, for tests that drive the
    /// entry points without hardware.
    #[cfg(test)]
    pub(crate) fn local_for_test(id: CkSlotId, reader: &str) -> Self {
        Self {
            id,
            kind: SlotKind::Local {
                reader: ReaderId::new(reader.to_owned()),
            },
            card_present: true,
            reader_identity: ReaderIdentity::default(),
        }
    }

    /// A remote slot, for tests that need one without a source.
    #[cfg(test)]
    pub(crate) fn remote_for_test(
        id: CkSlotId,
        pair_id: crate::slot_kind::RemoteSlotId,
        label: &str,
        context: &str,
        card_present: bool,
    ) -> Self {
        Self {
            id,
            kind: SlotKind::Remote {
                pair_id,
                label: label.to_owned(),
                context: refineid_remote::DisplayText::new(context.to_owned())
                    .expect("bounded text"),
            },
            card_present,
            reader_identity: ReaderIdentity::default(),
        }
    }
}

/// An in-progress `C_FindObjects` operation on a session: the object
/// handles still to be returned.
#[derive(Debug, Clone, Default)]
pub struct FindState {
    /// Handles matching the active template not yet returned to the
    /// caller.
    remaining: Vec<CkObjectHandle>,
    // A distinct search identity, even when two searches name the same leaf.
    pending: Option<Arc<CkObjectHandle>>,
}

/// A validated key selection for one sign or verify operation.
#[derive(Debug, Clone, Copy)]
pub struct KeySelection {
    mechanism: Mechanism,
    key: CkObjectHandle,
}

impl KeySelection {
    pub(crate) const fn key(self) -> CkObjectHandle {
        self.key
    }

    pub(crate) const fn mechanism(self) -> Mechanism {
        self.mechanism
    }
}

/// Session handles may repeat across module initialization. The allocation
/// identity stays distinct while a reader has an outstanding operation.
#[derive(Debug, Default)]
pub(crate) struct SessionOrigin {
    slot: CkSlotId,
}

/// One open session on a slot.
#[derive(Debug, Default)]
pub struct Session {
    /// The slot this session belongs to.
    origin: Arc<SessionOrigin>,
    /// Session flags as passed to `C_OpenSession`.
    flags: CkFlags,
    /// Active find operation, if `C_FindObjectsInit` has run.
    find: Option<FindState>,
    /// Active sign operation, if `C_SignInit` has run.
    sign: Option<KeySelection>,
    /// Active software verify operation, if `C_VerifyInit` has
    /// run. Independent of `sign` per v2.40 (one active
    /// operation per category).
    verify: Option<KeySelection>,
}

impl Session {
    /// Construct a fresh session on `slot_id` with `flags`.
    pub(super) fn new(slot_id: CkSlotId, flags: CkFlags) -> Self {
        Self {
            origin: Arc::new(SessionOrigin { slot: slot_id }),
            flags,
            find: None,
            sign: None,
            verify: None,
        }
    }

    /// The slot this session belongs to.
    pub(crate) fn slot_id(&self) -> CkSlotId {
        self.origin.slot
    }

    pub(crate) fn origin(&self) -> Weak<SessionOrigin> {
        Arc::downgrade(&self.origin)
    }

    pub(crate) fn has_origin(&self, origin: &Weak<SessionOrigin>) -> bool {
        Weak::ptr_eq(&self.origin(), origin)
    }

    /// The session flags passed to `C_OpenSession`.
    pub(crate) const fn flags(&self) -> CkFlags {
        self.flags
    }

    /// The active sign operation, if any.
    pub(crate) const fn sign_state(&self) -> Option<KeySelection> {
        self.sign
    }

    /// Whether a sign operation is already active on this session.
    pub(crate) const fn has_active_sign(&self) -> bool {
        self.sign.is_some()
    }

    pub(crate) fn begin_find(&mut self, handles: Vec<CkObjectHandle>) {
        self.find = Some(FindState {
            remaining: handles,
            pending: None,
        });
    }

    /// The class-only certificate search always starts with the document leaf.
    pub(crate) fn begin_certificates(&mut self, leaf: CkObjectHandle) {
        self.find = Some(FindState {
            remaining: vec![leaf],
            pending: Some(Arc::new(leaf)),
        });
    }

    pub(crate) fn pending_issuers(&self, max: usize) -> Option<Arc<CkObjectHandle>> {
        let find = self.find.as_ref()?;
        if max <= find.remaining.len() {
            return None;
        }
        find.pending.clone()
    }

    pub(crate) fn append_issuers(
        &mut self,
        search: &Arc<CkObjectHandle>,
        handles: impl Iterator<Item = CkObjectHandle>,
    ) -> bool {
        let Some(find) = self.find.as_mut() else {
            return false;
        };
        if !find
            .pending
            .as_ref()
            .is_some_and(|pending| Arc::ptr_eq(pending, search))
        {
            return false;
        }
        find.pending = None;
        find.remaining.extend(handles);
        true
    }

    /// Return the next batch of up to `max` find handles, or `None`
    /// when no find operation is active.
    pub(crate) fn next_find_batch(&mut self, max: usize) -> Option<Vec<CkObjectHandle>> {
        let find = self.find.as_mut()?;
        let wanted = max.min(find.remaining.len());
        Some(find.remaining.drain(..wanted).collect())
    }

    /// Drop what the active find has yet to return, keeping it open
    /// for `C_FindObjectsFinal`.
    pub(crate) fn exhaust_find(&mut self) {
        if let Some(find) = self.find.as_mut() {
            find.remaining.clear();
            find.pending = None;
        }
    }

    /// End the active find operation, reporting whether one was
    /// active.
    pub(crate) fn take_find(&mut self) -> bool {
        self.find.take().is_some()
    }

    /// Begin a sign operation with the given mechanism.
    pub(crate) fn begin_sign(&mut self, mechanism: Mechanism, key: CkObjectHandle) {
        self.sign = Some(KeySelection { mechanism, key });
    }

    /// Clear any active sign operation.
    pub(crate) fn clear_sign(&mut self) {
        self.sign = None;
    }

    /// The active verify operation, if any.
    pub(crate) const fn verify_state(&self) -> Option<KeySelection> {
        self.verify
    }

    /// Whether a verify operation is already active on this session.
    pub(crate) const fn has_active_verify(&self) -> bool {
        self.verify.is_some()
    }

    /// Begin a verify operation with the given mechanism.
    pub(crate) fn begin_verify(&mut self, mechanism: Mechanism, key: CkObjectHandle) {
        self.verify = Some(KeySelection { mechanism, key });
    }

    /// Clear any active verify operation.
    pub(crate) fn clear_verify(&mut self) {
        self.verify = None;
    }
}

/// Derive the PKCS#11 session state ([`CkState`]) from the session's
/// read/write flag and the token's login state.
#[must_use]
pub fn session_state(flags: CkFlags, logged_in: bool) -> CkState {
    let read_write = flags & CKF_RW_SESSION != 0;
    match (read_write, logged_in) {
        (false, false) => CKS_RO_PUBLIC_SESSION,
        (false, true) => CKS_RO_USER_FUNCTIONS,
        (true, false) => CKS_RW_PUBLIC_SESSION,
        (true, true) => CKS_RW_USER_FUNCTIONS,
    }
}
