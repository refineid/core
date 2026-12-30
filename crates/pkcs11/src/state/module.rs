// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Live [`ModuleState`], session lifecycle, PIN1 custody, and token access.

use alloc::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use crate::ck::{
    CKR_DEVICE_ERROR, CKR_TOKEN_NOT_PRESENT, CkFlags, CkObjectHandle, CkRv, CkSessionHandle,
    CkSlotId,
};
use crate::pin_cache::PinSafetyCache;
use crate::slot_kind::SlotKind;
use crate::token::TokenObjects;
use refineid_card_ops::document::DocumentRegistry;

#[cfg(test)]
use crate::token::phone_objects;

use super::fork::get_or_create_process_pin_cache;
use super::session::{Session, SlotRecord};
use super::{FIRST_TOKEN_GENERATION, SESSION_HANDLE_BASE, SLOT_ID_BASE};

/// Live module state between `C_Initialize` and `C_Finalize`.
#[derive(Debug)]
pub struct ModuleState {
    /// Stable slot table; entries are appended, never removed, so
    /// slot ids stay stable per reader for the process lifetime.
    pub(super) slots: Vec<SlotRecord>,
    /// Next slot id to assign to a newly-seen reader.
    pub(super) next_slot_id: CkSlotId,
    /// Open sessions keyed by handle.
    sessions: BTreeMap<CkSessionHandle, Session>,
    /// Next session handle to assign.
    next_session_handle: CkSessionHandle,
    /// Per-slot held PIN1 plus process-lifetime rejection memory.
    /// Entries survive logout/removal so rejection fingerprints cannot
    /// be bypassed without restarting the process.
    pub(super) pin_caches: BTreeMap<CkSlotId, Arc<Mutex<PinSafetyCache>>>,
    /// Public list signatures are checked outside the module mutex.
    pub(crate) issuers:
        Arc<Mutex<refineid_doc_sign::verification::trusted_list::cache::IssuerRegistry>>,
    pub(super) grants: Arc<[refineid_cms::x509::OwnedCert]>,
    /// Cached token objects per slot while the same card stays
    /// present.
    pub(super) token_cache: BTreeMap<CkSlotId, TokenObjects>,
    /// Per-slot card presence as last reported through
    /// `C_WaitForSlotEvent`. Absent entry = never reported, so a
    /// slot's first sighting counts as an event (the caller has
    /// not seen it yet).
    pub(super) event_reported: BTreeMap<CkSlotId, bool>,
    /// Session state for device and platform authorization.
    pub(super) protected_logged_in: BTreeSet<CkSlotId>,
    /// Physical insertion lifetimes are independent of stable PKCS#11 slot IDs.
    pub(super) registry: DocumentRegistry,
    /// Presence-only check for the interval around an unlocked host call.
    pub(super) presence: fn() -> Result<Vec<refineid_pcsc::ReaderInfo>, CkRv>,
    /// Only issuance evidence survives non-admission. It is bound to the
    /// insertion, never to the slot name or to a user identity.
    pub(super) local_profiles: Vec<(
        refineid_pcsc::CardInsertion,
        refineid_card_ops::document::AuthenticationProfile,
    )>,
    /// The handle range the next raised token takes.
    next_token_generation: CkObjectHandle,
    /// Process id that initialized this [`ModuleState`]; a mismatch after
    /// `fork(2)` marks the inherited state invalid per PKCS#11 v2.40 s6.5.
    owner_pid: u32,
}

impl ModuleState {
    pub(super) fn retire_remote_operations(&mut self, slot: CkSlotId) {
        for session in self.sessions.values_mut().filter(|s| s.slot_id() == slot) {
            session.exhaust_find();
            session.clear_sign();
            session.clear_verify();
        }
    }

    /// Initialization starts no discovery. The first inventory establishes
    /// whether a phone read is permitted.
    #[must_use]
    pub(crate) fn new() -> Self {
        Self {
            slots: Vec::new(),
            next_slot_id: SLOT_ID_BASE,
            sessions: BTreeMap::new(),
            next_session_handle: SESSION_HANDLE_BASE,
            pin_caches: BTreeMap::new(),
            issuers: Arc::default(),
            grants: Arc::default(),
            token_cache: BTreeMap::new(),
            event_reported: BTreeMap::new(),
            protected_logged_in: BTreeSet::new(),
            registry: DocumentRegistry::default(),
            presence: || super::probe::SlotProber::enumerate(&super::probe::PcscProber),
            local_profiles: Vec::new(),
            next_token_generation: FIRST_TOKEN_GENERATION,
            owner_pid: std::process::id(),
        }
    }

    /// Process id that created this [`ModuleState`].
    #[must_use]
    pub(crate) const fn owner_pid(&self) -> u32 {
        self.owner_pid
    }

    /// Override the recorded owner PID to simulate a forked child in tests.
    #[cfg(test)]
    pub(crate) const fn set_owner_pid_for_test(&mut self, pid: u32) {
        self.owner_pid = pid;
    }

    /// Raise a token: place its objects in the next handle range and
    /// cache them for the slot. Returns the objects as cached.
    pub(super) fn cache_token(
        &mut self,
        slot_id: CkSlotId,
        objects: TokenObjects,
    ) -> Option<TokenObjects> {
        let source = match self.slot_kind(slot_id) {
            Some(SlotKind::Local { reader }) => self
                .registry
                .insertion(reader)
                .and_then(|card| self.registry.publish_local_key(card, objects.auth_cert())),
            Some(SlotKind::Remote {
                pair_id, context, ..
            }) => self
                .registry
                .publish_remote_key(pair_id, context, objects.auth_cert()),
            None => None,
        };
        let Some(source) = source else {
            self.withdraw_token(slot_id);
            return None;
        };
        Some(self.store_token(slot_id, objects, Some(source)))
    }

    fn store_token(
        &mut self,
        slot_id: CkSlotId,
        mut objects: TokenObjects,
        source: Option<refineid_card_ops::document::PublishedSource>,
    ) -> TokenObjects {
        objects.publish(self.next_token_generation, source);
        self.next_token_generation = self.next_token_generation.saturating_add(1);
        self.token_cache.insert(slot_id, objects.clone());
        objects
    }

    pub(crate) fn authentication(
        &self,
        token: &TokenObjects,
    ) -> Option<refineid_card_ops::document::AuthenticationOperation> {
        self.registry
            .authenticate_published(token.source()?, token.auth_cert())
    }

    pub(crate) fn pin_change(&self, token: &TokenObjects) -> Option<refineid_pcsc::CardInsertion> {
        self.registry.pin_change(token.source()?, token.auth_cert())
    }

    pub(crate) fn phone_source(&self) -> Option<&refineid_card_ops::document::RemoteSource> {
        self.registry.remote_source()
    }

    pub(super) fn remove_local_publication(&mut self, slot: CkSlotId) {
        if let Some(insertion) = self
            .slot_kind(slot)
            .and_then(SlotKind::local_reader)
            .and_then(|reader| self.registry.insertion(reader))
            .cloned()
            && let Some(scan) = self.registry.begin_local(&insertion)
        {
            self.registry.withdraw_local(scan);
        }
    }

    /// All slot ids in assignment order.
    #[must_use]
    pub(crate) fn slot_ids(&self) -> Vec<CkSlotId> {
        self.slots.iter().map(|s| s.id).collect()
    }

    /// Slot record for `id`, if it exists.
    #[must_use]
    pub(crate) fn slot(&self, id: CkSlotId) -> Option<&SlotRecord> {
        self.slots.iter().find(|s| s.id == id)
    }

    /// The device backing `slot_id`, if the slot exists.
    #[must_use]
    pub(crate) fn slot_kind(&self, slot_id: CkSlotId) -> Option<&SlotKind> {
        self.slot(slot_id).map(|s| s.kind())
    }

    /// Open a new session on `slot_id` and return its handle.
    pub(crate) fn open_session(&mut self, slot_id: CkSlotId, flags: CkFlags) -> CkSessionHandle {
        let handle = self.next_session_handle;
        self.next_session_handle = self.next_session_handle.saturating_add(1);
        self.sessions.insert(handle, Session::new(slot_id, flags));
        handle
    }

    /// Borrow a session by handle.
    #[must_use]
    pub(crate) fn session(&self, handle: CkSessionHandle) -> Option<&Session> {
        self.sessions.get(&handle)
    }

    /// Mutably borrow a session by handle.
    pub(crate) fn session_mut(&mut self, handle: CkSessionHandle) -> Option<&mut Session> {
        self.sessions.get_mut(&handle)
    }

    /// Close one session. Returns `false` if the handle was unknown.
    /// When a slot loses its last session, its PIN1 login is dropped.
    pub(crate) fn close_session(&mut self, handle: CkSessionHandle) -> bool {
        let Some(session) = self.sessions.remove(&handle) else {
            return false;
        };
        self.forget_login_if_no_sessions(session.slot_id());
        true
    }

    /// Close every session on `slot_id` and drop that slot's PIN1
    /// login.
    pub(crate) fn close_all_sessions(&mut self, slot_id: CkSlotId) {
        self.sessions
            .retain(|_handle, session| session.slot_id() != slot_id);
        self.logout(slot_id);
    }

    /// Drop a slot's PIN1 login once no sessions remain on it (per
    /// PKCS#11 the token login state ends when the last session
    /// closes).
    fn forget_login_if_no_sessions(&mut self, slot_id: CkSlotId) {
        let still_open = self
            .sessions
            .values()
            .any(|session| session.slot_id() == slot_id);
        if !still_open {
            self.logout(slot_id);
        }
    }

    /// Return the process-lifetime safety cache for a slot, creating it
    /// before card I/O when needed.
    pub(crate) fn pin_cache(
        &mut self,
        slot_id: CkSlotId,
    ) -> Result<Arc<Mutex<PinSafetyCache>>, CkRv> {
        let reader = self
            .slot_kind(slot_id)
            .and_then(SlotKind::local_reader)
            .ok_or(CKR_DEVICE_ERROR)?;
        if let Some(cache) = self.pin_caches.get(&slot_id) {
            return Ok(Arc::clone(cache));
        }
        let cache = get_or_create_process_pin_cache(reader.clone())?;
        self.pin_caches.insert(slot_id, Arc::clone(&cache));
        Ok(cache)
    }

    /// Drop a slot's PIN1 login state (`C_Logout`).
    pub(crate) fn logout(&mut self, slot_id: CkSlotId) {
        self.protected_logged_in.remove(&slot_id);
        if let Some(cache) = self.pin_caches.get(&slot_id) {
            cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clear_positive();
        }
    }

    pub(crate) fn platform_slot(&self, slot_id: CkSlotId) -> bool {
        self.token_cache
            .get(&slot_id)
            .is_some_and(|t| matches!(t.key_gate(), crate::token::KeyGate::Platform(_)))
    }

    /// Mark a protected reader slot as logged in.
    pub(crate) fn set_protected_logged_in(&mut self, slot_id: CkSlotId, logged_in: bool) {
        if logged_in {
            self.protected_logged_in.insert(slot_id);
        } else {
            self.protected_logged_in.remove(&slot_id);
        }
    }

    /// Whether a user is logged in on `slot_id`.
    #[must_use]
    pub(crate) fn is_logged_in(&self, slot_id: CkSlotId) -> bool {
        // A protected slot delegates PIN1 verification, so this
        // computer holds no secret to check: the slot is logged in
        // from `C_Login` until `C_Logout`, the last session's close,
        // or the token's withdrawal.
        if let Some(slot) = self.slot(slot_id)
            && (slot.kind().is_remote() || self.platform_slot(slot_id))
        {
            return slot.card_present() && self.protected_logged_in.contains(&slot_id);
        }
        self.pin_caches
            .get(&slot_id)
            .is_some_and(|cache| cache.lock().is_ok_and(|cache| cache.holds_pin1()))
    }

    pub(crate) fn clear_all_positive_pins(&self) {
        for cache in self.pin_caches.values() {
            cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clear_positive();
        }
    }

    /// Only a completed slot refresh can admit token objects. A cache miss
    /// cannot authorize fresh reads against a possibly different insertion.
    ///
    /// # Errors
    /// Returns `CKR_DEVICE_ERROR` for an unknown slot and
    /// `CKR_TOKEN_NOT_PRESENT` for a missing or unadmitted token.
    pub(crate) fn ensure_token(&self, slot_id: CkSlotId) -> Result<TokenObjects, CkRv> {
        self.token_ref(slot_id).cloned()
    }

    pub(crate) fn token_ref(&self, slot_id: CkSlotId) -> Result<&TokenObjects, CkRv> {
        let slot = self
            .slots
            .iter()
            .find(|s| s.id == slot_id)
            .ok_or(CKR_DEVICE_ERROR)?;
        if !slot.card_present {
            return Err(CKR_TOKEN_NOT_PRESENT);
        }
        self.token_cache.get(&slot_id).ok_or(CKR_TOKEN_NOT_PRESENT)
    }

    /// The number of open sessions (used by tests / diagnostics).
    #[cfg(test)]
    #[must_use]
    pub(crate) fn session_count(&self) -> usize {
        self.sessions.len()
    }

    /// Raise a phone-served token on a remote slot from a certificate,
    /// as an offer carrying it would, for tests that drive the entry
    /// points without a source.
    #[cfg(test)]
    pub(crate) fn raise_remote_token_for_test(
        &mut self,
        slot_id: CkSlotId,
        certificate: &crate::remote::SessionCertificate,
    ) -> TokenObjects {
        let pair_id = *self
            .slot_kind(slot_id)
            .and_then(SlotKind::remote_pair_id)
            .expect("a remote slot");
        let SlotKind::Remote { label, context, .. } = self.slot_kind(slot_id).expect("slot") else {
            unreachable!("remote fixture");
        };
        let offer = crate::remote::RemoteOffer::new(
            pair_id,
            label.clone(),
            context.clone(),
            Some(certificate.clone()),
        );
        let scan = self.registry.begin_remote().expect("clear inventory");
        assert!(self.registry.finish_remote(scan, Some(&offer)));
        let doc = self.registry.documents().first().expect("offered");
        let objects = phone_objects(doc).expect("a FINEID certificate");
        self.cache_token(slot_id, objects).expect("published")
    }

    /// Raise a token built elsewhere on a slot, as the slot refresh
    /// would after reading the card, for tests that drive the entry
    /// points without hardware.
    #[cfg(test)]
    pub(crate) fn raise_token_for_test(
        &mut self,
        slot_id: CkSlotId,
        objects: TokenObjects,
    ) -> TokenObjects {
        self.store_token(slot_id, objects, None)
    }

    /// Test-only constructor that injects a fixed slot table so the
    /// session / slot bookkeeping can be exercised without hardware.
    #[cfg(test)]
    pub(crate) fn from_parts_for_test(slots: Vec<SlotRecord>, next_slot_id: CkSlotId) -> Self {
        Self {
            slots,
            next_slot_id,
            sessions: BTreeMap::new(),
            next_session_handle: SESSION_HANDLE_BASE,
            pin_caches: BTreeMap::new(),
            issuers: Arc::default(),
            grants: Arc::default(),
            token_cache: BTreeMap::new(),
            event_reported: BTreeMap::new(),
            protected_logged_in: BTreeSet::new(),
            registry: {
                let mut registry = DocumentRegistry::default();
                registry.observe(&[]);
                registry
            },
            presence: || Ok(Vec::new()),
            local_profiles: Vec::new(),
            next_token_generation: FIRST_TOKEN_GENERATION,
            owner_pid: std::process::id(),
        }
    }
}
