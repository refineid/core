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
//! PIN1 secrecy: the login secret lives only in [`PinSafetyCache`] here,
//! is never logged or rendered, and has no idle window. Besides the
//! invalidation rules the cache enforces itself, it is dropped
//! (zeroized by `PinBytes`) on `C_Logout`, `C_CloseSession` of the last
//! session, card removal, and `C_Finalize`.

use alloc::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use refineid_apdu::CardTransport;
use refineid_pcsc::{
    PcscBackend, ReaderAccessCap, ReaderBackend as _, ReaderId, ReaderIdentity, ReaderInfo,
    read_reader_identity,
};
use refineid_pkcs15::{
    ApplicationLabel, ESTONIAN_EID_APPLICATION_LABEL, Pkcs15Error, Pkcs15Ops as _,
};

use crate::pin_cache::PinSafetyCache;
use crate::remote::{RemoteOffer, RemoteReading};
use crate::slot_kind::SlotKind;

use crate::ck::{
    CKF_RW_SESSION, CKR_DEVICE_ERROR, CKR_TOKEN_NOT_PRESENT, CKS_RO_PUBLIC_SESSION,
    CKS_RO_USER_FUNCTIONS, CKS_RW_PUBLIC_SESSION, CKS_RW_USER_FUNCTIONS, CkFlags, CkObjectHandle,
    CkRv, CkSessionHandle, CkSlotId, CkState,
};
use crate::sign::Mechanism;
use crate::token::{TokenObjects, build_token_objects, remote_token_objects};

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

/// Per-device rejection memory survives PKCS#11 finalize/reinitialize
/// for the lifetime of the hosting process. Keyed by
/// [`SlotKind::cache_key`], so a local reader and a paired phone can
/// never share an entry. Finalize clears positive secrets; fork clears
/// every entry so a child process inherits no parent PIN state.
static PROCESS_PIN_CACHES: Mutex<BTreeMap<String, Arc<Mutex<PinSafetyCache>>>> =
    Mutex::new(BTreeMap::new());

/// Zeroize and drop every process-level PIN cache entry (used when
/// detecting that the process has forked so a child never inherits a
/// parent's cached PIN 1 secrets).
pub(crate) fn clear_all_process_pin_caches() {
    let mut map = PROCESS_PIN_CACHES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for cache in map.values() {
        cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear_positive();
    }
    map.clear();
}

/// Register POSIX `pthread_atfork` handlers once so that if another thread
/// holds [`MODULE`], [`PROCESS_PIN_CACHES`], or [`crate::token::CARD_LANES`]
/// when `fork(2)` runs (as happens routinely in multi-threaded Firefox/NSS),
/// the child process never inherits a permanently locked mutex.
///
/// The `prepare` handler acquires all three mutexes in strict global lock
/// order (`MODULE` -> `PROCESS_PIN_CACHES` -> `CARD_LANES`) on the forking
/// thread before `fork(2)` snapshots memory; `parent` and `child` both drop
/// the held guards in reverse order without allocating or freeing heap
/// memory. Post-fork state teardown still runs safely in `lock_module()`
/// when the child next enters PKCS#11.
#[cfg(unix)]
pub(crate) fn register_fork_handlers() {
    use core::cell::UnsafeCell;
    use std::sync::{MutexGuard, Once};

    type ModuleGuard = MutexGuard<'static, Option<ModuleState>>;
    type PinCachesGuard = MutexGuard<'static, BTreeMap<String, Arc<Mutex<PinSafetyCache>>>>;
    type CardLanesGuard = MutexGuard<'static, BTreeMap<String, Arc<Mutex<()>>>>;

    struct ForkGuards {
        module: UnsafeCell<Option<ModuleGuard>>,
        pin_caches: UnsafeCell<Option<PinCachesGuard>>,
        card_lanes: UnsafeCell<Option<CardLanesGuard>>,
    }

    // SAFETY: `pthread_atfork` guarantees `prepare` runs in the forking
    // thread before `fork(2)`, `parent` runs in that exact same thread after
    // `fork(2)`, and `child` runs single-threaded in the child process.
    // Holding `MODULE` in `prepare` also serializes concurrent `fork(2)` calls
    // from different threads, so `ForkGuards` cells are never accessed
    // concurrently.
    unsafe impl Sync for ForkGuards {}

    static FORK_GUARDS: ForkGuards = ForkGuards {
        module: UnsafeCell::new(None),
        pin_caches: UnsafeCell::new(None),
        card_lanes: UnsafeCell::new(None),
    };

    unsafe extern "C" {
        fn pthread_atfork(
            prepare: Option<unsafe extern "C" fn()>,
            parent: Option<unsafe extern "C" fn()>,
            child: Option<unsafe extern "C" fn()>,
        ) -> core::ffi::c_int;
    }

    unsafe extern "C" fn atfork_prepare() {
        let module = MODULE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let pin_caches = PROCESS_PIN_CACHES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let card_lanes = crate::token::CARD_LANES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // SAFETY: `MODULE` is held by this thread, serializing access to
        // `FORK_GUARDS`.
        unsafe {
            *FORK_GUARDS.module.get() = Some(module);
            *FORK_GUARDS.pin_caches.get() = Some(pin_caches);
            *FORK_GUARDS.card_lanes.get() = Some(card_lanes);
        }
    }

    unsafe extern "C" fn atfork_release() {
        // SAFETY: Runs on the thread that acquired the guards in
        // `atfork_prepare` (in parent) or as the sole surviving thread (in
        // child). Dropping `MutexGuard` only unlocks the underlying mutex
        // with no heap allocation or deallocation.
        unsafe {
            let _ = (*FORK_GUARDS.card_lanes.get()).take();
            let _ = (*FORK_GUARDS.pin_caches.get()).take();
            let _ = (*FORK_GUARDS.module.get()).take();
        }
    }

    static REGISTER: Once = Once::new();
    REGISTER.call_once(|| {
        // SAFETY: All three callbacks are valid `extern "C"` functions with
        // static lifetimes and no Rust unwind across the C boundary.
        let _ = unsafe {
            pthread_atfork(
                Some(atfork_prepare),
                Some(atfork_release),
                Some(atfork_release),
            )
        };
    });
}

#[cfg(not(unix))]
pub(crate) fn register_fork_handlers() {}

/// One PKCS#11 slot, bound to a device.
#[derive(Debug, Clone)]
pub struct SlotRecord {
    /// Stable slot id for this device for the process lifetime.
    id: CkSlotId,
    /// What kind of device backs the slot, decided at the border that
    /// admitted it. Nothing downstream re-derives this from a name: a
    /// reader's driver-chosen name is not evidence of anything.
    kind: SlotKind,
    /// Whether a validated FINEID card was present at the last
    /// slot-table refresh.
    card_present: bool,
    /// The reader's own vendor / IFD-version attributes, read once
    /// when the slot is first seen (direct-mode, card-less).
    /// Reported in `CK_SLOT_INFO`: the slot describes the physical
    /// reader, not this module.
    reader_identity: ReaderIdentity,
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
}

/// An in-progress `C_Sign` operation on a session.
#[derive(Debug, Clone, Copy)]
pub struct SignState {
    /// The mechanism selected at `C_SignInit`.
    mechanism: Mechanism,
}

impl SignState {
    /// The mechanism selected at `C_SignInit`.
    pub(crate) const fn mechanism(self) -> Mechanism {
        self.mechanism
    }
}

/// One open session on a slot.
#[derive(Debug, Clone, Default)]
pub struct Session {
    /// The slot this session belongs to.
    slot_id: CkSlotId,
    /// Session flags as passed to `C_OpenSession`.
    flags: CkFlags,
    /// Active find operation, if `C_FindObjectsInit` has run.
    find: Option<FindState>,
    /// Active sign operation, if `C_SignInit` has run.
    sign: Option<SignState>,
    /// Active software verify operation, if `C_VerifyInit` has
    /// run. Independent of `sign` per v2.40 (one active
    /// operation per category).
    verify: Option<SignState>,
}

impl Session {
    /// The slot this session belongs to.
    pub(crate) const fn slot_id(&self) -> CkSlotId {
        self.slot_id
    }

    /// The session flags passed to `C_OpenSession`.
    pub(crate) const fn flags(&self) -> CkFlags {
        self.flags
    }

    /// The active sign operation, if any.
    pub(crate) const fn sign_state(&self) -> Option<SignState> {
        self.sign
    }

    /// Whether a sign operation is already active on this session.
    pub(crate) const fn has_active_sign(&self) -> bool {
        self.sign.is_some()
    }

    /// Begin a find operation with the given matching handles.
    pub(crate) fn begin_find(&mut self, handles: Vec<CkObjectHandle>) {
        self.find = Some(FindState { remaining: handles });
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
        }
    }

    /// End the active find operation, reporting whether one was
    /// active.
    pub(crate) fn take_find(&mut self) -> bool {
        self.find.take().is_some()
    }

    /// Begin a sign operation with the given mechanism.
    pub(crate) fn begin_sign(&mut self, mechanism: Mechanism) {
        self.sign = Some(SignState { mechanism });
    }

    /// Clear any active sign operation.
    pub(crate) fn clear_sign(&mut self) {
        self.sign = None;
    }

    /// The active verify operation, if any.
    pub(crate) const fn verify_state(&self) -> Option<SignState> {
        self.verify
    }

    /// Whether a verify operation is already active on this session.
    pub(crate) const fn has_active_verify(&self) -> bool {
        self.verify.is_some()
    }

    /// Begin a verify operation with the given mechanism.
    pub(crate) fn begin_verify(&mut self, mechanism: Mechanism) {
        self.verify = Some(SignState { mechanism });
    }

    /// Clear any active verify operation.
    pub(crate) fn clear_verify(&mut self) {
        self.verify = None;
    }
}

/// Live module state between `C_Initialize` and `C_Finalize`.
#[derive(Debug)]
pub struct ModuleState {
    /// Stable slot table; entries are appended, never removed, so
    /// slot ids stay stable per reader for the process lifetime.
    slots: Vec<SlotRecord>,
    /// Next slot id to assign to a newly-seen reader.
    next_slot_id: CkSlotId,
    /// Open sessions keyed by handle.
    sessions: BTreeMap<CkSessionHandle, Session>,
    /// Next session handle to assign.
    next_session_handle: CkSessionHandle,
    /// Per-slot held PIN1 plus process-lifetime rejection memory.
    /// Entries survive logout/removal so rejection fingerprints cannot
    /// be bypassed without restarting the process.
    pin_caches: BTreeMap<CkSlotId, Arc<Mutex<PinSafetyCache>>>,
    /// Cached token objects per slot while the same card stays
    /// present.
    token_cache: BTreeMap<CkSlotId, TokenObjects>,
    /// Per-slot card presence as last reported through
    /// `C_WaitForSlotEvent`. Absent entry = never reported, so a
    /// slot's first sighting counts as an event (the caller has
    /// not seen it yet).
    event_reported: BTreeMap<CkSlotId, bool>,
    /// Active login state for remote RAPP readers (authenticated via on-device protected path).
    remote_logged_in: BTreeSet<CkSlotId>,
    /// Per local slot, the reader's card insertion and removal count at
    /// the last refresh that acted on it.
    card_events: BTreeMap<CkSlotId, u32>,
    /// The handle range the next raised token takes.
    next_token_generation: CkObjectHandle,
    /// Process id that initialized this [`ModuleState`]; a mismatch after
    /// `fork(2)` marks the inherited state invalid per PKCS#11 v2.40 s6.5.
    owner_pid: u32,
}

impl ModuleState {
    /// Build empty module state with an initial slot-table refresh,
    /// admitting the paired phone as `remote` read it.
    #[must_use]
    pub(crate) fn new(remote: RemoteReading) -> Self {
        let mut state = Self {
            slots: Vec::new(),
            next_slot_id: SLOT_ID_BASE,
            sessions: BTreeMap::new(),
            next_session_handle: SESSION_HANDLE_BASE,
            pin_caches: BTreeMap::new(),
            token_cache: BTreeMap::new(),
            event_reported: BTreeMap::new(),
            remote_logged_in: BTreeSet::new(),
            card_events: BTreeMap::new(),
            next_token_generation: FIRST_TOKEN_GENERATION,
            owner_pid: std::process::id(),
        };
        state.refresh_slots(remote);
        state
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
    fn cache_token(&mut self, slot_id: CkSlotId, mut objects: TokenObjects) -> TokenObjects {
        objects.set_generation(self.next_token_generation);
        self.next_token_generation = self.next_token_generation.saturating_add(1);
        self.token_cache.insert(slot_id, objects.clone());
        objects
    }

    /// Re-enumerate readers, appending readers only after their
    /// inserted card proves that it is FINEID and updating FINEID-card
    /// presence. When a card leaves a slot -- seen absent, or seen
    /// through the reader's insertion and removal count to have left
    /// since the last refresh -- its cached objects and login state are
    /// dropped.
    ///
    /// Proof of FINEID has two stages. Answering the PKCS#15 AID
    /// SELECT ([`probe_fineid_card`]) is the cheap steady-state
    /// check, but it is not sufficient: an unrelated token could
    /// answer that SELECT and still surface as a slot to NSS. A card
    /// TRANSITIONING into presence must additionally yield a
    /// parseable authentication certificate
    /// ([`build_token_objects`]) -- the same bar the CLI reader
    /// picker sets -- and the parsed objects are cached for the new
    /// slot, so the stronger proof costs nothing extra
    /// ([`Self::ensure_token`] needed them anyway). A transient read
    /// failure on a genuine card self-heals on the next refresh
    /// (the transition re-runs until the proof succeeds).
    ///
    /// The paired phone is admitted as `remote`, read before the
    /// module lock was taken, found it.
    pub(crate) fn refresh_slots(&mut self, remote: RemoteReading) {
        let _ = self.refresh_slots_with(&PcscProber);
        self.admit_remote(remote);
    }

    /// [`Self::refresh_slots`] over an injected [`SlotProber`], so
    /// the admission logic (AID probe + cert-proven transition) is
    /// testable without PC/SC hardware.
    fn refresh_slots_with(&mut self, prober: &impl SlotProber) -> Result<(), CkRv> {
        let readers = match prober.enumerate() {
            Ok(readers) => readers,
            Err(error) => {
                self.clear_all_positive_pins();
                return Err(error);
            }
        };
        let seen_readers: Vec<ReaderId> = readers.iter().map(|reader| reader.id.clone()).collect();
        for reader in readers {
            let observation = if reader.card_present {
                prober.probe(&reader.id)
            } else {
                FineidCardObservation::Absent
            };
            if observation.preserves_last_known_state() {
                // Another process can temporarily own the PC/SC reader.
                // That is not evidence that the card changed or left.
                continue;
            }
            let aid_present = matches!(observation, FineidCardObservation::Present);
            if let Some(pos) = self
                .slots
                .iter()
                .position(|s| s.kind.local_reader() == Some(&reader.id))
            {
                let (id, mut was_present) = match self.slots.get(pos) {
                    Some(slot) => (slot.id, slot.card_present),
                    None => continue,
                };
                let card_moved = self
                    .card_events
                    .insert(id, reader.card_events)
                    .is_some_and(|last| last != reader.card_events);
                if card_moved && was_present {
                    // The card left since the last refresh, and the one
                    // in the reader now, if any, may be another: the
                    // slot loses its token and its PIN1 as on removal,
                    // and a card still there is raised again and
                    // reported once.
                    if let Some(slot) = self.slots.get_mut(pos) {
                        slot.card_present = false;
                    }
                    self.invalidate_slot(id);
                    self.event_reported
                        .entry(id)
                        .and_modify(|reported| *reported = false);
                    was_present = false;
                }
                if aid_present && !was_present {
                    // Transition into presence: demand the
                    // cert-proven objects before the slot reports a
                    // token.
                    let Ok(objects) = prober.build_objects(&reader.id) else {
                        continue;
                    };
                    if let Some(slot) = self.slots.get_mut(pos) {
                        slot.card_present = true;
                    }
                    self.invalidate_slot(id);
                    self.cache_token(id, objects);
                } else if was_present && !aid_present {
                    if let Some(slot) = self.slots.get_mut(pos) {
                        slot.card_present = false;
                    }
                    self.invalidate_slot(id);
                }
            } else if aid_present {
                // New reader with a card: same cert-proven bar
                // before a slot exists at all.
                let Ok(objects) = prober.build_objects(&reader.id) else {
                    continue;
                };
                let id = self.next_slot_id;
                self.next_slot_id = self.next_slot_id.saturating_add(1);
                self.slots.push(SlotRecord {
                    id,
                    kind: SlotKind::Local {
                        reader: reader.id.clone(),
                    },
                    card_present: true,
                    reader_identity: prober.reader_identity(&reader.id),
                });
                self.card_events.insert(id, reader.card_events);
                self.cache_token(id, objects);
            }
        }
        // Invalidate any local slot whose reader vanished from PC/SC
        // enumeration (USB unplugged or pcscd restarted): drop its cached
        // token and clear its PIN1 state, matching card departure.
        let vanished_slots: Vec<CkSlotId> = self
            .slots
            .iter()
            .filter(|slot| {
                slot.card_present
                    && slot
                        .kind
                        .local_reader()
                        .is_some_and(|reader| !seen_readers.contains(reader))
            })
            .map(|slot| slot.id)
            .collect();
        for id in vanished_slots {
            if let Some(slot) = self.slots.iter_mut().find(|slot| slot.id == id) {
                slot.card_present = false;
            }
            self.invalidate_slot(id);
            self.event_reported
                .entry(id)
                .and_modify(|reported| *reported = false);
        }
        Ok(())
    }

    /// Admit the paired phone as one reading of the host's installed
    /// source found it.
    ///
    /// The source is the only trust origin that may admit a
    /// [`SlotKind::Remote`]: an offer read from it is proof the host
    /// admitted the pairing, where a reader name reported by a USB
    /// device would only be a claim. With no source installed, no
    /// remote slot exists and no remote credential path is reachable.
    pub(crate) fn admit_remote(&mut self, remote: RemoteReading) {
        if let RemoteReading::Offer(offer) = remote {
            self.admit_remote_offer(offer);
        }
    }

    /// [`Self::admit_remote_offer`] over an injected source read at
    /// once, so the admission logic is testable without a host.
    #[cfg(test)]
    fn refresh_remote_slots_with(&mut self, source: &dyn crate::remote::RemoteTokenSource) {
        self.admit_remote_offer(source.offered(core::time::Duration::ZERO));
    }

    /// Admit the one offer a source made.
    ///
    /// At most one remote slot carries a token at a time, the one the
    /// offer names. A remote slot the offer no longer names keeps its
    /// id and loses its token. The token exists exactly while the
    /// offer carries a certificate that parses; a certificate that
    /// differs from the cached one withdraws the token and raises a
    /// new one, with new object handles, under the same slot id.
    fn admit_remote_offer(&mut self, offer: Option<RemoteOffer>) {
        let unnamed: Vec<CkSlotId> = self
            .slots
            .iter()
            .filter(|slot| {
                slot.card_present
                    && slot.kind.is_remote()
                    && offer
                        .as_ref()
                        .is_none_or(|offer| slot.kind.remote_pair_id() != Some(offer.pair_id()))
            })
            .map(|slot| slot.id)
            .collect();
        for id in unnamed {
            self.withdraw_token(id);
        }
        let Some(offer) = offer else {
            return;
        };
        let id = self.remote_slot_for(&offer);
        let Some(certificate) = offer.certificate() else {
            self.withdraw_token(id);
            return;
        };
        let cached_same_certificate = self
            .token_cache
            .get(&id)
            .is_some_and(|cached| cached.auth_cert_der() == certificate.as_der());
        if cached_same_certificate {
            return;
        }
        let Ok(objects) = remote_token_objects(offer.pair_id(), certificate) else {
            self.withdraw_token(id);
            return;
        };
        self.withdraw_token(id);
        self.cache_token(id, objects);
        if let Some(slot) = self.slots.iter_mut().find(|slot| slot.id == id) {
            slot.card_present = true;
        }
        // A token the caller was last told was present was withdrawn
        // and raised again within this refresh; the caller is told of
        // the new token once.
        self.event_reported
            .entry(id)
            .and_modify(|reported| *reported = false);
    }

    /// The slot of the offered pairing, appended on first sight and
    /// renamed when the phone's label changed.
    fn remote_slot_for(&mut self, offer: &RemoteOffer) -> CkSlotId {
        if let Some(slot) = self
            .slots
            .iter_mut()
            .find(|slot| slot.kind.remote_pair_id() == Some(offer.pair_id()))
        {
            if let SlotKind::Remote { label, context, .. } = &mut slot.kind {
                if label != offer.label() {
                    offer.label().clone_into(label);
                }
                if context != offer.context() {
                    *context = offer.context().clone();
                }
            }
            return slot.id;
        }
        let id = self.next_slot_id;
        self.next_slot_id = self.next_slot_id.saturating_add(1);
        self.slots.push(SlotRecord {
            id,
            kind: SlotKind::Remote {
                pair_id: *offer.pair_id(),
                label: offer.label().to_owned(),
                context: offer.context().clone(),
            },
            card_present: false,
            reader_identity: ReaderIdentity {
                vendor_name: Some(REMOTE_READER_VENDOR.to_owned()),
                ifd_version: None,
            },
        });
        id
    }

    /// Mark a slot's token absent, end its login, and drop what was
    /// cached for it.
    fn withdraw_token(&mut self, slot_id: CkSlotId) {
        if let Some(slot) = self.slots.iter_mut().find(|slot| slot.id == slot_id) {
            slot.card_present = false;
        }
        self.remote_logged_in.remove(&slot_id);
        self.invalidate_slot(slot_id);
    }

    /// Drop cached objects and PIN1 login for a slot (on card
    /// removal). Zeroizes the PIN1 secret via `PinBytes`'s drop.
    fn invalidate_slot(&mut self, slot_id: CkSlotId) {
        self.token_cache.remove(&slot_id);
        if let Some(cache) = self.pin_caches.get(&slot_id) {
            cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clear_positive();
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
        self.sessions.insert(
            handle,
            Session {
                slot_id,
                flags,
                find: None,
                sign: None,
                verify: None,
            },
        );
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
        self.forget_login_if_no_sessions(session.slot_id);
        true
    }

    /// Close every session on `slot_id` and drop that slot's PIN1
    /// login.
    pub(crate) fn close_all_sessions(&mut self, slot_id: CkSlotId) {
        self.sessions
            .retain(|_handle, session| session.slot_id != slot_id);
        self.logout(slot_id);
    }

    /// Drop a slot's PIN1 login once no sessions remain on it (per
    /// PKCS#11 the token login state ends when the last session
    /// closes).
    fn forget_login_if_no_sessions(&mut self, slot_id: CkSlotId) {
        let still_open = self
            .sessions
            .values()
            .any(|session| session.slot_id == slot_id);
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
        if let Some(cache) = self.pin_caches.get(&slot_id) {
            return Ok(Arc::clone(cache));
        }
        let cache_key = self
            .slot_kind(slot_id)
            .map(SlotKind::cache_key)
            .ok_or(CKR_DEVICE_ERROR)?;
        let mut process_caches = PROCESS_PIN_CACHES.lock().map_err(|_| CKR_DEVICE_ERROR)?;
        let cache = if let Some(cache) = process_caches.get(&cache_key) {
            Arc::clone(cache)
        } else {
            let cache = Arc::new(Mutex::new(
                PinSafetyCache::new().map_err(|_| CKR_DEVICE_ERROR)?,
            ));
            process_caches.insert(cache_key, Arc::clone(&cache));
            cache
        };
        drop(process_caches);
        self.pin_caches.insert(slot_id, Arc::clone(&cache));
        Ok(cache)
    }

    /// Drop a slot's PIN1 login state (`C_Logout`).
    pub(crate) fn logout(&mut self, slot_id: CkSlotId) {
        self.remote_logged_in.remove(&slot_id);
        if let Some(cache) = self.pin_caches.get(&slot_id) {
            cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clear_positive();
        }
    }

    /// Mark a remote RAPP reader slot as logged in (authenticated on-device).
    pub(crate) fn set_remote_logged_in(&mut self, slot_id: CkSlotId, logged_in: bool) {
        if logged_in {
            self.remote_logged_in.insert(slot_id);
        } else {
            self.remote_logged_in.remove(&slot_id);
        }
    }

    /// Whether a user is logged in on `slot_id`.
    #[must_use]
    pub(crate) fn is_logged_in(&self, slot_id: CkSlotId) -> bool {
        // A remote slot's PIN1 is verified on the device, so this
        // computer holds no secret to check: the slot is logged in
        // from `C_Login` until `C_Logout`, the last session's close,
        // or the token's withdrawal.
        if let Some(slot) = self.slot(slot_id)
            && slot.kind().is_remote()
        {
            return slot.card_present() && self.remote_logged_in.contains(&slot_id);
        }
        self.pin_caches
            .get(&slot_id)
            .is_some_and(|cache| cache.lock().is_ok_and(|cache| cache.holds_pin1()))
    }

    /// Report the next pending slot event: the first slot whose
    /// card presence differs from what `C_WaitForSlotEvent` last
    /// reported. Consumes the event (the snapshot is updated), so
    /// each change is reported exactly once. A slot never reported
    /// before counts as an event on first sighting.
    ///
    /// The caller refreshes the slot table first; this method is
    /// pure bookkeeping so it stays testable without hardware.
    pub(crate) fn take_slot_event(&mut self) -> Option<CkSlotId> {
        for slot in &self.slots {
            let last = self.event_reported.get(&slot.id).copied();
            if last != Some(slot.card_present) {
                self.event_reported.insert(slot.id, slot.card_present);
                return Some(slot.id);
            }
        }
        None
    }

    pub(crate) fn clear_all_positive_pins(&self) {
        for cache in self.pin_caches.values() {
            cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clear_positive();
        }
    }

    /// Return the cached token objects for `slot_id`, building and
    /// caching them from the card on first need.
    ///
    /// A remote slot's objects come from its offer alone, so an
    /// uncached remote slot has no token.
    ///
    /// # Errors
    /// [`CKR_TOKEN_NOT_PRESENT`] for a remote slot with no cached
    /// objects; [`CKR_DEVICE_ERROR`] if the slot is unknown or the
    /// card read / parse fails.
    pub(crate) fn ensure_token(&mut self, slot_id: CkSlotId) -> Result<TokenObjects, CkRv> {
        let Some(slot) = self.slots.iter().find(|s| s.id == slot_id) else {
            return Err(CKR_DEVICE_ERROR);
        };
        if !slot.card_present {
            return Err(CKR_TOKEN_NOT_PRESENT);
        }
        if let Some(cached) = self.token_cache.get(&slot_id) {
            return Ok(cached.clone());
        }
        if slot.kind.is_remote() {
            return Err(CKR_TOKEN_NOT_PRESENT);
        }
        let reader = slot.kind.local_reader().ok_or(CKR_DEVICE_ERROR)?.clone();
        let objects = build_token_objects(&reader)?;
        Ok(self.cache_token(slot_id, objects))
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
        let objects = remote_token_objects(&pair_id, certificate).expect("a FINEID certificate");
        self.cache_token(slot_id, objects)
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
        self.cache_token(slot_id, objects)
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
            token_cache: BTreeMap::new(),
            event_reported: BTreeMap::new(),
            remote_logged_in: BTreeSet::new(),
            card_events: BTreeMap::new(),
            next_token_generation: FIRST_TOKEN_GENERATION,
            owner_pid: std::process::id(),
        }
    }
}

/// Probe a card-present reader for the FINEID PKCS#15 application.
///
/// The module owns only FINEID tokens. A card-present reader can host an
/// unrelated token such as a `YubiKey`, which must never appear under the
/// `RefineID` NSS module.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FineidCardObservation {
    Present,
    Absent,
    TemporarilyUnavailable,
}

impl FineidCardObservation {
    const fn preserves_last_known_state(self) -> bool {
        matches!(self, Self::TemporarilyUnavailable)
    }
}

fn probe_fineid_card(reader: &ReaderId) -> FineidCardObservation {
    let backend = PcscBackend;
    let Ok(mut card) = backend.open_session(reader, ReaderAccessCap::Read) else {
        return FineidCardObservation::TemporarilyUnavailable;
    };
    probe_card_transport(&mut card)
}

/// Cheap admission probe over any [`CardTransport`]: accepts a card
/// answering SELECT on the standard PKCS#15 AID, or a card whose
/// EF.DIR publishes the Estonian eID application label under another
/// selectable AID. Unrelated tokens (such as a `YubiKey`) answer
/// neither and are reported [`FineidCardObservation::Absent`].
fn probe_card_transport<T: CardTransport>(card: &mut T) -> FineidCardObservation {
    match card.select_pkcs15_application() {
        Ok(()) => return FineidCardObservation::Present,
        Err(Pkcs15Error::Transport(_)) => return FineidCardObservation::TemporarilyUnavailable,
        Err(
            Pkcs15Error::Status(_)
            | Pkcs15Error::Outcome(_)
            | Pkcs15Error::Aid(_)
            | Pkcs15Error::Command(_)
            | Pkcs15Error::Empty
            | Pkcs15Error::TooLarge
            | Pkcs15Error::InvalidData(_),
        ) => {}
    }
    let Ok(label) = ApplicationLabel::try_from(ESTONIAN_EID_APPLICATION_LABEL) else {
        return FineidCardObservation::Absent;
    };
    let aid = match card.discover_application_by_label(&label) {
        Ok(aid) => aid,
        Err(Pkcs15Error::Transport(_)) => return FineidCardObservation::TemporarilyUnavailable,
        Err(
            Pkcs15Error::Status(_)
            | Pkcs15Error::Outcome(_)
            | Pkcs15Error::Aid(_)
            | Pkcs15Error::Command(_)
            | Pkcs15Error::Empty
            | Pkcs15Error::TooLarge
            | Pkcs15Error::InvalidData(_),
        ) => return FineidCardObservation::Absent,
    };
    match card.select_application(&aid) {
        Ok(()) => FineidCardObservation::Present,
        Err(Pkcs15Error::Transport(_)) => FineidCardObservation::TemporarilyUnavailable,
        Err(
            Pkcs15Error::Status(_)
            | Pkcs15Error::Outcome(_)
            | Pkcs15Error::Aid(_)
            | Pkcs15Error::Command(_)
            | Pkcs15Error::Empty
            | Pkcs15Error::TooLarge
            | Pkcs15Error::InvalidData(_),
        ) => FineidCardObservation::Absent,
    }
}

/// Seam over the hardware probes [`ModuleState::refresh_slots`]
/// drives, so the slot-admission logic (AID probe + cert-proven
/// transition) is testable without a PC/SC stack. Production is
/// [`PcscProber`]; tests script the answers.
trait SlotProber {
    /// Enumerate readers with their raw card-present flags.
    fn enumerate(&self) -> Result<Vec<ReaderInfo>, CkRv>;
    /// Cheap FINEID probe: does the inserted card answer the
    /// PKCS#15 AID SELECT?
    fn probe(&self, reader: &ReaderId) -> FineidCardObservation;
    /// Strong FINEID proof: read and parse the token objects
    /// (EF.TokenInfo + authentication certificate).
    fn build_objects(&self, reader: &ReaderId) -> Result<TokenObjects, CkRv>;
    /// The reader's own driver-reported identity attributes.
    fn reader_identity(&self, reader: &ReaderId) -> ReaderIdentity;
}

/// Production [`SlotProber`] over the live PC/SC stack.
struct PcscProber;

impl SlotProber for PcscProber {
    fn enumerate(&self) -> Result<Vec<ReaderInfo>, CkRv> {
        PcscBackend
            .enumerate()
            .map_err(|_enum_err| CKR_DEVICE_ERROR)
    }

    fn probe(&self, reader: &ReaderId) -> FineidCardObservation {
        probe_fineid_card(reader)
    }

    fn build_objects(&self, reader: &ReaderId) -> Result<TokenObjects, CkRv> {
        build_token_objects(reader)
    }

    fn reader_identity(&self, reader: &ReaderId) -> ReaderIdentity {
        read_reader_identity(reader)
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

#[cfg(test)]
mod tests;
