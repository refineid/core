// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Physical slots and the lifetime of an insertion, independent of card protocol.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::{ReaderId, ReaderInfo};

/// A process-local reference to one uninterrupted insertion in one slot.
///
/// Cloning a reference preserves its identity. An empty observation, unplug or
/// changed PC/SC event count ends that identity, even for the same card and
/// reader name. References keep no card data, channel or authorization alive.
#[derive(Clone)]
pub struct CardInsertion(Arc<Arrival>);

struct Arrival {
    retired: AtomicBool,
    reader: ReaderId,
    events: u32,
}

impl CardInsertion {
    /// Is the inventory that supplied this selection still observing it?
    /// Consult this without taking a registry lock inside a card transaction.
    /// The caller must also check live device events and card identity.
    #[must_use]
    pub fn is_observed(&self) -> bool {
        !self.0.retired.load(Ordering::Acquire)
    }

    /// The PC/SC slot in which this insertion was observed.
    #[must_use]
    pub fn reader(&self) -> &ReaderId {
        &self.0.reader
    }

    /// Reject a changed event counter on the selected slot while opening
    /// a transaction. Equal counters alone cannot prove card identity.
    ///
    /// # Errors
    /// Propagates an absent card or unreadable slot.
    pub fn events_unchanged<B: crate::ReaderBackend>(&self, backend: &B) -> Result<bool, B::Error> {
        backend
            .card_events(self.reader())
            .map(|events| events == self.0.events)
    }
}

impl PartialEq for CardInsertion {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for CardInsertion {}

impl core::fmt::Debug for CardInsertion {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("CardInsertion")
    }
}

/// One PC/SC endpoint. The counter alone can repeat across unplugs.
struct SmartCardAdapterSlot {
    events: u32,
    insertion: Option<CardInsertion>,
}

// A continuing insertion moves to the next inventory with Option::take.
// Dropping any other occupied slot retires all outstanding references,
// including on inventory failure or when the registry itself is dropped.
impl Drop for SmartCardAdapterSlot {
    fn drop(&mut self) {
        if let Some(insertion) = &self.insertion {
            insertion.0.retired.store(true, Ordering::Release);
        }
    }
}

/// Tracks all slots in a single PC/SC inventory. Each complete observation
/// retires old insertions before the caller probes any replacement card.
#[derive(Default)]
pub struct SmartCardAdapter {
    slots: BTreeMap<ReaderId, SmartCardAdapterSlot>,
    ambiguous: bool,
}

impl core::fmt::Debug for SmartCardAdapter {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SmartCardAdapter")
            .field("slot_count", &self.slots.len())
            .finish()
    }
}

impl SmartCardAdapter {
    /// Two empty readings with different event counts are evidence
    /// that a card could have come and gone between inventories.
    #[must_use]
    pub fn interrupted_empty_slot(&self, reader: &ReaderInfo) -> bool {
        !reader.card_present
            && self
                .slots
                .get(&reader.id)
                .is_some_and(|slot| slot.insertion.is_none() && slot.events != reader.card_events)
    }

    /// Apply a complete, successful [enumeration](crate::ReaderBackend::enumerate).
    /// Return the insertions that ended. A busy card without physical change
    /// keeps its identity. An enumeration failure is not an empty inventory.
    /// Duplicate slot names cannot identify a source and retire that slot.
    pub fn observe(&mut self, readers: &[ReaderInfo]) -> Vec<CardInsertion> {
        let mut unique = BTreeMap::new();
        for reader in readers {
            unique
                .entry(&reader.id)
                .and_modify(|entry| *entry = None)
                .or_insert(Some(reader));
        }
        self.ambiguous = unique.len() != readers.len();
        let mut next = BTreeMap::new();
        for reader in unique.into_values().flatten() {
            let insertion = reader.card_present.then(|| {
                self.slots
                    .get_mut(&reader.id)
                    .filter(|slot| slot.events == reader.card_events)
                    .and_then(|slot| slot.insertion.take())
                    .unwrap_or_else(|| {
                        CardInsertion(Arc::new(Arrival {
                            retired: AtomicBool::new(false),
                            reader: reader.id.clone(),
                            events: reader.card_events,
                        }))
                    })
            });
            next.insert(
                reader.id.clone(),
                SmartCardAdapterSlot {
                    events: reader.card_events,
                    insertion,
                },
            );
        }
        core::mem::replace(&mut self.slots, next)
            .into_values()
            .filter_map(|slot| slot.insertion.clone())
            .collect()
    }

    /// Whether duplicate identifiers prevented a complete inventory.
    #[must_use]
    pub const fn has_ambiguous_slots(&self) -> bool {
        self.ambiguous
    }

    /// End this slot's insertion on independent evidence of removal or a
    /// fresh arrival, even when the platform reports no event count. The
    /// next observation of an occupied slot starts a new insertion.
    pub fn retire_slot(&mut self, reader: &ReaderId) -> Option<CardInsertion> {
        self.slots.remove(reader)?.insertion.clone()
    }

    /// The current insertion of this slot, if occupied.
    #[must_use]
    pub fn insertion(&self, reader: &ReaderId) -> Option<&CardInsertion> {
        self.slots.get(reader)?.insertion.as_ref()
    }

    /// Whether a selection or read result still belongs to this insertion.
    #[must_use]
    pub fn is_current(&self, source: &CardInsertion) -> bool {
        self.insertion(source.reader()) == Some(source)
    }
}

#[cfg(test)]
mod tests;
