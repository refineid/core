// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Slot discovery, PC/SC refresh, remote offer admission, and token caching.

use refineid_card_ops::document::{RemoteScan, RemoteSource};
use refineid_pcsc::{ReaderId, ReaderIdentity, ReaderInfo};

use crate::ck::{CKR_DEVICE_REMOVED, CkRv, CkSlotId};
use crate::remote::{RemoteOffer, RemoteReading};
use crate::slot_kind::SlotKind;

use super::REMOTE_READER_VENDOR;
use super::module::ModuleState;
use super::probe::{FineidCardObservation, PcscProber, SlotProber};
use super::session::SlotRecord;

impl ModuleState {
    /// Re-enumerate readers, appending readers only after their
    /// inserted card proves that it is FINEID and updating FINEID-card
    /// presence. When a card leaves a slot -- seen absent, or seen
    /// through the reader's insertion and removal count to have left
    /// since the last refresh -- its cached objects and login state are
    /// dropped.
    ///
    /// On arrival, the card must pass application discovery and supply a
    /// parseable, eligible authentication certificate. For a known FINEID
    /// insertion, repeat the status and activation probes on each refresh.
    /// A setup-only insertion keeps only its issuance profile. It can
    /// become eligible without a physical removal. Withdrawing eligibility
    /// ends token sessions even if the insertion itself remains current.
    ///
    /// Local inventory precedes any phone read, including the first one.
    pub(crate) fn refresh_slots(&mut self) {
        let _ = self.refresh_slots_with(&PcscProber);
    }

    /// An independent arrival or removal ends the current token even
    /// when this platform cannot report event counts.
    pub(crate) fn retire_local_slot(&mut self, reader: &ReaderId) {
        self.registry.retire_slot(reader);
        self.withdraw_phones();
        self.local_profiles
            .retain(|(source, _)| self.registry.is_current(source));
        self.withdraw_token_for_reader(reader);
    }

    fn inventory(&mut self, prober: &impl SlotProber) -> Result<Vec<ReaderInfo>, CkRv> {
        self.observe_inventory(prober.enumerate())
    }

    fn observe_inventory(
        &mut self,
        result: Result<Vec<ReaderInfo>, CkRv>,
    ) -> Result<Vec<ReaderInfo>, CkRv> {
        let readers = match result {
            Ok(readers) => readers,
            Err(error) => {
                // A failed inventory cannot establish continuity. Stop
                // offering local tokens until they can be proved again.
                self.registry = refineid_card_ops::document::DocumentRegistry::default();
                self.withdraw_ended_insertions(&[]);
                self.withdraw_phones();
                self.clear_all_positive_pins();
                return Err(error);
            }
        };
        // Apply physical departures first. The replacement can be busy or
        // unsupported and still ends the old card's login and object lifetime.
        let ended = self.registry.observe(&readers);
        self.withdraw_ended_insertions(&ended);
        for reader in readers.iter().filter(|reader| reader.card_mute) {
            if let Some(slot) = self
                .slots
                .iter()
                .find(|slot| slot.card_present && slot.kind.local_reader() == Some(&reader.id))
            {
                self.suspend_local_token(slot.id);
            }
        }
        if self.registry.remote_source().is_none() {
            self.withdraw_phones();
        }
        Ok(readers)
    }

    /// [`Self::refresh_slots`] over an injected [`SlotProber`], so
    /// the admission logic (AID probe + cert-proven transition) is
    /// testable without PC/SC hardware.
    pub(super) fn refresh_slots_with(&mut self, prober: &impl SlotProber) -> Result<(), CkRv> {
        let mut probed = false;
        for reader in self.inventory(prober)? {
            let Some(source) = self.registry.insertion(&reader.id).cloned() else {
                continue;
            };
            let Some(scan) = self.registry.begin_local(&source) else {
                continue;
            };
            probed = true;
            let existing = self
                .slots
                .iter()
                .find(|slot| slot.kind.local_reader() == Some(&reader.id))
                .map(|slot| (slot.id, slot.card_present));
            let profile = self
                .local_profiles
                .iter()
                .find(|(insertion, _)| insertion == &source)
                .map(|(_, profile)| *profile);
            let cached = existing.and_then(|(id, _)| self.token_cache.get(&id));
            let chip = cached.and_then(crate::token::TokenObjects::chip);
            let observation = prober.probe(&reader.id, profile, chip);
            if let Some(token) = cached {
                let on_pad = token.key_gate()
                    == crate::token::KeyGate::Platform(crate::platform::PlatformCard::CitizenNfc);
                if observation == FineidCardObservation::NeedsCitizenAdmission
                    || observation == FineidCardObservation::CitizenPresent && !on_pad
                    || observation == FineidCardObservation::Present && on_pad
                {
                    // Never transfer a token's login or native prompt across interfaces.
                    self.retire_local_slot(&reader.id);
                    continue;
                }
            }
            if observation == FineidCardObservation::Ineligible {
                if let Some((id, true)) = existing {
                    self.suspend_local_token(id);
                }
                continue;
            }
            if observation.preserves_last_known_state() {
                continue;
            }
            if observation == FineidCardObservation::Absent {
                self.retire_local_slot(&reader.id);
                continue;
            }
            if matches!(existing, Some((_, true))) {
                continue;
            }
            // Only a new proof of readiness and the same full chip serial
            // can re-admit a suspended offer. Never reuse session handles.
            if let Some((id, false)) = existing
                && let Some(objects) = self.token_cache.remove(&id)
            {
                objects.register_local(&mut self.registry, scan);
                if self.cache_token(id, objects).is_none() {
                    continue;
                }
                if let Some(slot) = self.slots.iter_mut().find(|slot| slot.id == id) {
                    slot.card_present = true;
                }
                self.event_reported.remove(&id);
                continue;
            }
            let mut observed = None;
            let result = prober.build_objects(&scan, &reader, &mut observed);
            self.local_profiles.retain(|(old, _)| old != &source);
            if let Some(profile) = observed {
                self.local_profiles.push((source, profile));
            }
            let Ok((objects, reader_identity)) = result else {
                continue;
            };
            let id = if let Some((id, _)) = existing {
                if let Some(slot) = self.slots.iter_mut().find(|slot| slot.id == id) {
                    slot.card_present = true;
                    slot.reader_identity = reader_identity;
                }
                // A swap between two polls must raise one event even if the
                // previous presence notification was already consumed.
                self.event_reported.remove(&id);
                id
            } else {
                let id = self.next_slot_id;
                self.next_slot_id = self.next_slot_id.saturating_add(1);
                self.slots.push(SlotRecord {
                    id,
                    kind: SlotKind::Local {
                        reader: reader.id.clone(),
                    },
                    card_present: true,
                    reader_identity,
                });
                id
            };
            objects.register_local(&mut self.registry, scan);
            let _published = self.cache_token(id, objects);
        }
        // Probing one reader may take long enough for an already admitted
        // card in another to change. Recheck even the cached or busy slots
        // before any result escapes the module lock.
        if probed {
            self.inventory(prober)?;
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn on_current_insertion(
        &mut self,
        prober: &impl SlotProber,
        source: &refineid_pcsc::CardInsertion,
        read: impl FnOnce() -> Result<(), CkRv>,
    ) -> Result<(), CkRv> {
        self.check_insertion(prober, source)?;
        self.finish_read(prober, source, read())
    }

    pub(super) fn check_insertion(
        &mut self,
        prober: &impl SlotProber,
        source: &refineid_pcsc::CardInsertion,
    ) -> Result<(), CkRv> {
        self.inventory(prober)?;
        if self.registry.is_current(source) {
            Ok(())
        } else {
            Err(CKR_DEVICE_REMOVED)
        }
    }

    pub(super) fn finish_read(
        &mut self,
        prober: &impl SlotProber,
        source: &refineid_pcsc::CardInsertion,
        result: Result<(), CkRv>,
    ) -> Result<(), CkRv> {
        self.inventory(prober)?;
        if !self.registry.is_current(source) {
            return Err(CKR_DEVICE_REMOVED);
        }
        if result == Err(CKR_DEVICE_REMOVED) {
            self.retire_local_slot(source.reader());
        } else if result.is_err()
            && let Some(slot) = self
                .slots
                .iter()
                .find(|slot| slot.kind.local_reader() == Some(source.reader()))
        {
            self.suspend_local_token(slot.id);
        }
        result
    }

    /// Keep a chip-bound offer private while readiness is unknown. A
    /// failed inventory or an ended insertion drops even suspended offers.
    fn suspend_local_token(&mut self, id: CkSlotId) {
        let Some(token) = self
            .token_cache
            .get_mut(&id)
            .filter(|token| token.chip().is_some())
        else {
            self.withdraw_token(id);
            return;
        };
        token.suspend_issuers();
        self.remove_local_publication(id);
        if let Some(slot) = self.slots.iter_mut().find(|slot| slot.id == id) {
            slot.card_present = false;
        }
        self.close_all_sessions(id);
    }

    fn withdraw_token_for_reader(&mut self, reader: &ReaderId) {
        if let Some(slot) = self
            .slots
            .iter()
            .find(|slot| slot.kind.local_reader() == Some(reader))
        {
            self.withdraw_token(slot.id);
        }
    }

    fn withdraw_ended_insertions(&mut self, ended: &[refineid_pcsc::CardInsertion]) {
        self.local_profiles
            .retain(|(source, _)| self.registry.is_current(source));
        let departures: Vec<_> = self
            .slots
            .iter()
            .filter(|slot| {
                slot.kind.local_reader().is_some_and(|reader| {
                    self.registry.insertion(reader).is_none()
                        || ended.iter().any(|source| source.reader() == reader)
                })
            })
            .map(|slot| slot.id)
            .collect();
        for id in departures {
            self.withdraw_token(id);
        }
    }

    fn withdraw_phones(&mut self) {
        let ids: Vec<_> = self
            .slots
            .iter()
            .filter(|slot| slot.kind.is_remote() && slot.card_present)
            .map(|slot| slot.id)
            .collect();
        for id in ids {
            self.withdraw_token(id);
        }
    }

    /// Check PC/SC presence without probing, opening or selecting a card.
    pub(crate) fn check_presence(&mut self) -> Result<(), CkRv> {
        self.observe_inventory((self.presence)()).map(|_| ())
    }

    pub(crate) fn begin_remote(&mut self) -> Option<RemoteScan> {
        self.registry.begin_remote()
    }

    /// Apply a sign-time observation independently of the caller's session.
    pub(crate) fn confirm_remote(
        &mut self,
        scan: RemoteScan,
        source: &RemoteSource,
        reading: RemoteReading,
    ) -> bool {
        let offer = match &reading {
            RemoteReading::Offer(offer) => offer.as_ref(),
            RemoteReading::NoSource => None,
        };
        let current = self.registry.confirm_remote(scan, source, offer);
        if self.registry.remote_source().is_none() {
            self.withdraw_phones();
        }
        current
    }

    /// Reconcile the slot projection only for the winning registry reading.
    pub(crate) fn finish_remote(
        &mut self,
        scan: RemoteScan,
        reading: RemoteReading,
    ) -> Result<(), CkRv> {
        let offer = match reading {
            RemoteReading::Offer(offer) => offer,
            RemoteReading::NoSource => None,
        };
        let previous = self.registry.remote_source().cloned();
        if !self.registry.finish_remote(scan, offer.as_ref()) {
            // The caller must not consume the previous token while a
            // superseding observation is still pending.
            return Err(CKR_DEVICE_REMOVED);
        }
        self.project_phone(previous.as_ref(), offer);
        Ok(())
    }

    fn project_phone(&mut self, previous: Option<&RemoteSource>, offer: Option<RemoteOffer>) {
        let unchanged =
            previous.is_some_and(|source| self.registry.resolve_remote(source).is_some());
        if !unchanged {
            self.withdraw_phones();
        }
        let Some(offer) = offer else {
            return;
        };
        let id = self.remote_slot_for(&offer);
        let Some(source) = self.registry.remote_source() else {
            self.withdraw_token(id);
            return;
        };
        if unchanged && self.token_cache.contains_key(&id) {
            return;
        }
        let Some(doc) = self.registry.resolve_remote(source) else {
            return;
        };
        let Ok(objects) = crate::token::phone_objects(doc) else {
            self.withdraw_token(id);
            return;
        };
        if self.cache_token(id, objects).is_none() {
            return;
        }
        if let Some(slot) = self.slots.iter_mut().find(|slot| slot.id == id) {
            slot.card_present = true;
        }
        self.event_reported.insert(id, false);
    }

    #[cfg(test)]
    pub(crate) fn admit_remote(&mut self, reading: RemoteReading) {
        if let Some(scan) = self.begin_remote() {
            self.finish_remote(scan, reading).expect("current");
        }
    }

    #[cfg(test)]
    pub(super) fn refresh_remote_slots_with(
        &mut self,
        source: &dyn crate::remote::RemoteTokenSource,
    ) {
        if let Some(scan) = self.begin_remote() {
            let offer = source.offered(core::time::Duration::ZERO);
            self.finish_remote(scan, RemoteReading::Offer(offer))
                .expect("current");
        }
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
    pub(super) fn withdraw_token(&mut self, slot_id: CkSlotId) {
        if let Some(slot) = self.slots.iter_mut().find(|slot| slot.id == slot_id) {
            slot.card_present = false;
        }
        self.token_cache.remove(&slot_id);
        self.remove_local_publication(slot_id);
        if self.slot_kind(slot_id).is_some_and(SlotKind::is_remote) {
            self.retire_remote_operations(slot_id);
            self.logout(slot_id);
        } else {
            // A stable slot ID must never let a session on the old
            // insertion keep the replacement token logged in.
            self.close_all_sessions(slot_id);
        }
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
}
