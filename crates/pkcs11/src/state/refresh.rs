// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Slot discovery, PC/SC refresh, remote offer admission, and token caching.

use refineid_pcsc::{ReaderId, ReaderIdentity, ReaderInfo};

use crate::ck::{CKR_DEVICE_REMOVED, CkRv, CkSlotId};
use crate::remote::{RemoteOffer, RemoteReading};
use crate::slot_kind::SlotKind;
use crate::token::remote_token_objects;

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
    /// The paired phone is admitted as `remote`, read before the
    /// module lock was taken, found it.
    pub(crate) fn refresh_slots(&mut self, remote: RemoteReading) {
        let _ = self.refresh_slots_with(&PcscProber);
        self.admit_remote(remote);
    }

    /// An independent arrival or removal ends the current token even
    /// when this platform cannot report event counts.
    pub(crate) fn retire_local_slot(&mut self, reader: &ReaderId) {
        self.adapter.retire_slot(reader);
        self.local_profiles
            .retain(|(source, _)| self.adapter.is_current(source));
        self.withdraw_token_for_reader(reader);
    }

    fn inventory(&mut self, prober: &impl SlotProber) -> Result<Vec<ReaderInfo>, CkRv> {
        let readers = match prober.enumerate() {
            Ok(readers) => readers,
            Err(error) => {
                // A failed inventory cannot establish continuity. Stop
                // offering local tokens until they can be proved again.
                self.adapter = refineid_pcsc::SmartCardAdapter::default();
                self.withdraw_ended_insertions(&[]);
                self.clear_all_positive_pins();
                return Err(error);
            }
        };
        // Apply physical departures first. The replacement can be busy or
        // unsupported and still ends the old card's login and object lifetime.
        let ended = self.adapter.observe(&readers);
        self.withdraw_ended_insertions(&ended);
        Ok(readers)
    }

    /// [`Self::refresh_slots`] over an injected [`SlotProber`], so
    /// the admission logic (AID probe + cert-proven transition) is
    /// testable without PC/SC hardware.
    pub(super) fn refresh_slots_with(&mut self, prober: &impl SlotProber) -> Result<(), CkRv> {
        let mut probed = false;
        for reader in self.inventory(prober)? {
            let Some(source) = self.adapter.insertion(&reader.id).cloned() else {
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
            let chip = existing
                .and_then(|(id, _)| self.token_cache.get(&id))
                .and_then(crate::token::TokenObjects::chip);
            let observation = prober.probe(&reader.id, profile, chip);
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
                self.cache_token(id, objects);
                if let Some(slot) = self.slots.iter_mut().find(|slot| slot.id == id) {
                    slot.card_present = true;
                }
                self.event_reported.remove(&id);
                continue;
            }
            let mut observed = None;
            let result = prober.build_objects(&reader, &mut observed);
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
            self.cache_token(id, objects);
        }
        // Probing one reader may take long enough for an already admitted
        // card in another to change. Recheck even the cached or busy slots
        // before any result escapes the module lock.
        if probed {
            self.inventory(prober)?;
        }
        Ok(())
    }

    /// A certificate search may be much later than slot discovery. Work on
    /// a private copy and publish only to the same live insertion. Existing
    /// object handles and sessions keep their generation.
    pub(crate) fn resolve_issuers(
        &mut self,
        id: CkSlotId,
        anchors: Vec<refineid_cms::x509::OwnedCert>,
    ) -> Result<(), CkRv> {
        if let Some(token) = self.token_cache.get_mut(&id)
            && token.pending_phone()
        {
            token.resolve_phone(&anchors);
            return Ok(());
        }
        let Some(token) = self
            .token_cache
            .get(&id)
            .filter(|token| token.awaits_issuers())
        else {
            return Ok(());
        };
        let mut candidate = token.clone();
        let reader = self
            .slot_kind(id)
            .and_then(SlotKind::local_reader)
            .ok_or(CKR_DEVICE_REMOVED)?
            .clone();
        let source = self
            .adapter
            .insertion(&reader)
            .cloned()
            .ok_or(CKR_DEVICE_REMOVED)?;
        let profile = self
            .local_profiles
            .iter()
            .find(|(old, _)| old == &source)
            .map(|(_, profile)| *profile)
            .ok_or(CKR_DEVICE_REMOVED)?;
        self.on_current_insertion(&PcscProber, &source, || {
            candidate.read_issuers(&source, profile, anchors)
        })?;
        self.token_cache.insert(id, candidate);
        Ok(())
    }

    pub(super) fn on_current_insertion(
        &mut self,
        prober: &impl SlotProber,
        source: &refineid_pcsc::CardInsertion,
        read: impl FnOnce() -> Result<(), CkRv>,
    ) -> Result<(), CkRv> {
        self.inventory(prober)?;
        if !self.adapter.is_current(source) {
            return Err(CKR_DEVICE_REMOVED);
        }
        let result = read();
        self.inventory(prober)?;
        if !self.adapter.is_current(source) {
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
            .retain(|(source, _)| self.adapter.is_current(source));
        let departures: Vec<_> = self
            .slots
            .iter()
            .filter(|slot| {
                slot.kind.local_reader().is_some_and(|reader| {
                    self.adapter.insertion(reader).is_none()
                        || ended.iter().any(|source| source.reader() == reader)
                })
            })
            .map(|slot| slot.id)
            .collect();
        for id in departures {
            self.withdraw_token(id);
        }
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
    pub(super) fn refresh_remote_slots_with(
        &mut self,
        source: &dyn crate::remote::RemoteTokenSource,
    ) {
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
            .is_some_and(|cached| cached.auth_cert() == certificate.certificate());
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
    pub(super) fn withdraw_token(&mut self, slot_id: CkSlotId) {
        if let Some(slot) = self.slots.iter_mut().find(|slot| slot.id == slot_id) {
            slot.card_present = false;
        }
        self.token_cache.remove(&slot_id);
        if self.slot_kind(slot_id).is_some_and(SlotKind::is_remote) {
            self.exhaust_searches(slot_id);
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
