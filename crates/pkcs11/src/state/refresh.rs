// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Slot discovery, PC/SC refresh, remote offer admission, and token caching.

use refineid_pcsc::{ReaderId, ReaderIdentity};

use crate::ck::{CkRv, CkSlotId};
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
    /// Proof of FINEID has two stages. Answering the PKCS#15 AID
    /// SELECT (`probe_fineid_card`) is the cheap steady-state
    /// check, but it is not sufficient: an unrelated token could
    /// answer that SELECT and still surface as a slot to NSS. A card
    /// TRANSITIONING into presence must additionally yield a
    /// parseable authentication certificate
    /// ([`crate::token::build_token_objects`]) -- the same bar the CLI reader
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
    pub(super) fn refresh_slots_with(&mut self, prober: &impl SlotProber) -> Result<(), CkRv> {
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
    pub(super) fn withdraw_token(&mut self, slot_id: CkSlotId) {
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
