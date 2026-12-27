// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Process-lifetime negative PIN cache.
//!
//! A PIN1 or PIN2 value that a card has rejected is remembered until the
//! process exits and refused locally thereafter, so software never re-offers a
//! known-bad value and burns another card retry. A rejected value is retained
//! only as a keyed fingerprint under fresh process-local random material; the
//! raw PIN bytes are never stored by this cache, and the fingerprint
//! computation stays private to this crate.
//!
//! This module keeps no positive cache. Holding a PIN1 the card accepted is a
//! host's, under the credential custody contract: in process memory until an
//! invalidation event, with no idle window. PIN2 is never held between
//! operations.

use refineid_pkcs15::ChipSerial;
use subtle::ConstantTimeEq as _;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::credentials::{CACHE_FINGERPRINT_KEY_LEN, CACHE_FINGERPRINT_LEN, CachedPin, Pin1, Pin2};
use crate::verify::PinSlot;
use crate::{CardPinParameters, PinReferenceScheme, PinStatus, pin1_status_permits_reusable_cache};

/// The credential interpretation under which PIN1 was accepted. An EF.AOD
/// entry can only be reused with the same reference, encoding and bounds.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Pin1Binding {
    /// FINEID reference numbering.
    Scheme(PinReferenceScheme),
    /// Exact directory parameters including the credential role.
    Parameters(CardPinParameters),
}

/// Non-secret evidence for reuse of a card-confirmed PIN1. The host owns
/// the secret, checkout lifetime and transport-specific invalidation.
pub struct Pin1Scope {
    serial: ChipSerial,
    binding: Pin1Binding,
}

impl Pin1Scope {
    /// Record the identity and interpretation of the successful presentation.
    #[must_use]
    pub const fn new(serial: ChipSerial, binding: Pin1Binding) -> Self {
        Self { serial, binding }
    }

    /// Identity to invalidate if the checked-out credential is refused.
    #[must_use]
    pub const fn serial(&self) -> &ChipSerial {
        &self.serial
    }

    /// Require the same card, credential parameters and a verified or full
    /// retry state. A platform must also enforce its insertion lifetime.
    #[must_use]
    pub fn permits(&self, serial: &ChipSerial, binding: Pin1Binding, status: PinStatus) -> bool {
        let scheme = match binding {
            Pin1Binding::Scheme(scheme) => scheme,
            Pin1Binding::Parameters(parameters) => parameters.scheme(),
        };
        &self.serial == serial
            && self.binding == binding
            && pin1_status_permits_reusable_cache(status, scheme)
    }
}

/// Opaque keyed mark standing in for one card-rejected PIN value. Erases on
/// drop, so a discarded candidate mark leaves no residue.
#[derive(Zeroize, ZeroizeOnDrop)]
struct RejectedPinFingerprint([u8; CACHE_FINGERPRINT_LEN]);

/// Single-use update for a specific card and replacement PIN1. Dropping
/// this value on an unsuccessful or ambiguous change preserves every refusal.
#[must_use]
pub struct PendingPin1Change {
    current: RejectedPinFingerprint,
    replacement: RejectedPinFingerprint,
}

impl PendingPin1Change {
    /// Only a card-reported wrong current credential creates a new refusal.
    /// No state changes after local validation errors or ambiguous I/O.
    pub fn settle(self, cache: &mut PinSafetyCache, outcome: crate::ManageOutcome) {
        match outcome {
            crate::ManageOutcome::Ok => self.confirmed(cache),
            crate::ManageOutcome::WrongCredential { .. } => {
                cache.rejected_pin1.insert(self.current)
            }
            crate::ManageOutcome::Locked | crate::ManageOutcome::Other(_) => {}
        }
    }

    /// Retire the obsolete refusal only after the card confirms the change.
    /// This grants no login and does not retain the replacement PIN.
    fn confirmed(self, cache: &mut PinSafetyCache) {
        let ring = &mut cache.rejected_pin1;
        // Scan every retained mark. Close the gap in FIFO order so a
        // subsequent insert cannot evict an unrelated refusal early.
        let capacity = ring.entries.len();
        let oldest = (ring.next + capacity - ring.len) % capacity;
        let mut gap = None;
        for offset in 0..ring.len {
            let index = (oldest + offset) % capacity;
            let matched = ring.entries[index]
                .as_ref()
                .is_some_and(|known| bool::from(known.0.ct_eq(&self.replacement.0)));
            if let Some(empty) = gap {
                ring.entries.swap(empty, index);
                gap = Some(index);
            } else if matched {
                ring.entries[index] = None;
                gap = Some(index);
            }
        }
        if let Some(index) = gap {
            ring.next = index;
            ring.len -= 1;
        }
    }
}

/// Maximum rejected-PIN fingerprints retained per PIN slot before
/// oldest-first eviction.
const MAX_REJECTED_FINGERPRINTS_PER_SLOT: usize = 64;

/// Fixed-capacity ring buffer of rejected-PIN fingerprints: never reallocates
/// and never leaves evicted copies in spare capacity behind `len`.
struct RejectedRing {
    entries: Box<[Option<RejectedPinFingerprint>; MAX_REJECTED_FINGERPRINTS_PER_SLOT]>,
    next: usize,
    len: usize,
}

impl RejectedRing {
    fn new() -> Self {
        Self {
            entries: Box::new(core::array::from_fn(|_| None)),
            next: 0,
            len: 0,
        }
    }

    fn contains(&self, candidate: &RejectedPinFingerprint) -> bool {
        self.entries
            .iter()
            .flatten()
            .fold(subtle::Choice::from(0), |matched, known| {
                matched | known.0.ct_eq(&candidate.0)
            })
            .into()
    }

    fn insert(&mut self, fingerprint: RejectedPinFingerprint) {
        if self.contains(&fingerprint) {
            return;
        }
        // Replacing an occupied slot drops and zeroizes the evicted entry
        // immediately, leaving no copy in spare capacity.
        let slot = &mut self.entries[self.next];
        let was_empty = slot.is_none();
        *slot = Some(fingerprint);
        self.next = (self.next + 1) % MAX_REJECTED_FINGERPRINTS_PER_SLOT;
        if was_empty {
            self.len += 1;
        }
    }

    const fn len(&self) -> usize {
        self.len
    }
}

impl Zeroize for RejectedRing {
    fn zeroize(&mut self) {
        for slot in self.entries.iter_mut() {
            if let Some(entry) = slot.as_mut() {
                entry.zeroize();
            }
            *slot = None;
        }
        self.next = 0;
        self.len = 0;
    }
}

impl Drop for RejectedRing {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for RejectedRing {}

/// Process-lifetime memory of PIN values a card has already rejected.
///
/// The cache never stores a raw PIN: a rejected value is represented only by an
/// HMAC-SHA-256 fingerprint keyed with fresh random material per cache instance,
/// and membership scans run in constant time over the retained entries. Because
/// each cache draws its own random key, fingerprints cannot be correlated across
/// runs.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PinSafetyCache {
    fingerprint_key: [u8; CACHE_FINGERPRINT_KEY_LEN],
    rejected_pin1: RejectedRing,
    rejected_pin2: RejectedRing,
}

impl PinSafetyCache {
    /// Construct an empty cache with a fresh random fingerprint key.
    ///
    /// # Errors
    /// Returns the operating-system random-source failure rather than creating a
    /// predictable rejection-fingerprint key.
    pub fn new() -> Result<Self, getrandom::Error> {
        let mut fingerprint_key = [0_u8; CACHE_FINGERPRINT_KEY_LEN];
        if let Err(error) = getrandom::fill(&mut fingerprint_key) {
            fingerprint_key.zeroize();
            return Err(error);
        }
        Ok(Self {
            fingerprint_key,
            rejected_pin1: RejectedRing::new(),
            rejected_pin2: RejectedRing::new(),
        })
    }

    /// Prepare a card-scoped update before the operation consumes both PINs.
    /// A known wrong current PIN is refused without spending another attempt.
    #[must_use]
    pub fn prepare_pin1_change(
        &self,
        serial: &ChipSerial,
        current: &Pin1,
        replacement: &Pin1,
    ) -> Option<PendingPin1Change> {
        let current = self.fingerprint(serial, current);
        if self.rejected_pin1.contains(&current) {
            return None;
        }
        Some(PendingPin1Change {
            current,
            replacement: self.fingerprint(serial, replacement),
        })
    }

    /// Whether `pin` has already been rejected as PIN1 by the card identified
    /// by `serial`. The comparison runs in constant time.
    #[must_use]
    pub fn is_rejected_pin1(&self, serial: &ChipSerial, pin: &Pin1) -> bool {
        self.is_rejected(serial, pin)
    }

    /// Whether `pin` has already been rejected as PIN2 by the card identified
    /// by `serial`. The comparison runs in constant time.
    #[must_use]
    pub fn is_rejected_pin2(&self, serial: &ChipSerial, pin: &Pin2) -> bool {
        self.is_rejected(serial, pin)
    }

    /// Remember a card-side wrong-PIN1 response for the rest of this process,
    /// unless a confirmed change installs that exact value as PIN1. A value
    /// already remembered is not stored twice.
    pub fn record_rejected_pin1(&mut self, serial: &ChipSerial, pin: &Pin1) {
        self.record_rejected(serial, pin);
    }

    /// Remember a card-side wrong-PIN2 response for the rest of this process,
    /// so the same value is never offered again for this card and PIN2. A value
    /// already remembered is not stored twice.
    pub fn record_rejected_pin2(&mut self, serial: &ChipSerial, pin: &Pin2) {
        self.record_rejected(serial, pin);
    }

    fn is_rejected(&self, serial: &ChipSerial, pin: &impl CachedPin) -> bool {
        let candidate = self.fingerprint(serial, pin);
        self.contains_fingerprint(pin.slot(), &candidate)
    }

    fn contains_fingerprint(&self, slot: PinSlot, candidate: &RejectedPinFingerprint) -> bool {
        self.rejected(slot).contains(candidate)
    }

    fn record_rejected(&mut self, serial: &ChipSerial, pin: &impl CachedPin) {
        let fingerprint = self.fingerprint(serial, pin);
        self.record_fingerprint(pin.slot(), fingerprint);
    }

    fn record_fingerprint(&mut self, slot: PinSlot, fingerprint: RejectedPinFingerprint) {
        self.rejected_mut(slot).insert(fingerprint);
    }

    /// The keyed mark for `pin` on the card identified by `serial`. Computed
    /// inside this crate as an HMAC-SHA-256 over a domain-separated preimage,
    /// so no two `(serial, slot, pin)` triples share a mark and only this module
    /// can inspect or apply a fingerprint.
    fn fingerprint(&self, serial: &ChipSerial, pin: &impl CachedPin) -> RejectedPinFingerprint {
        RejectedPinFingerprint(
            pin.keyed_fingerprint(serial.as_str().as_bytes(), &self.fingerprint_key),
        )
    }

    const fn rejected(&self, slot: PinSlot) -> &RejectedRing {
        match slot {
            PinSlot::Pin1 => &self.rejected_pin1,
            PinSlot::Pin2 => &self.rejected_pin2,
        }
    }

    const fn rejected_mut(&mut self, slot: PinSlot) -> &mut RejectedRing {
        match slot {
            PinSlot::Pin1 => &mut self.rejected_pin1,
            PinSlot::Pin2 => &mut self.rejected_pin2,
        }
    }
}

impl core::fmt::Debug for PinSafetyCache {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PinSafetyCache")
            .field("rejected_pin1_count", &self.rejected_pin1.len())
            .field("rejected_pin2_count", &self.rejected_pin2.len())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
impl PinSafetyCache {
    /// Install a fixed fingerprint key so tests observe deterministic marks.
    fn with_fixed_fingerprint_key(fingerprint_key: [u8; CACHE_FINGERPRINT_KEY_LEN]) -> Self {
        Self {
            fingerprint_key,
            rejected_pin1: RejectedRing::new(),
            rejected_pin2: RejectedRing::new(),
        }
    }

    /// How many rejection fingerprints are retained for `slot`.
    fn rejected_count(&self, slot: PinSlot) -> usize {
        self.rejected(slot).len()
    }
}

#[cfg(test)]
mod tests;
