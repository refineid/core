// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Passive reader selection for the desktop. A contact card can also
//! energize a nearby NFC antenna. No identity can be inferred from that.

use super::LocalDocumentReader;
use refineid_atr::{Atr, fineid::FineidCardModel};
use refineid_pcsc::{PcscBackend, PcscError, ReaderInfo};

impl LocalDocumentReader<PcscBackend> {
    /// Slots to show in a desktop picker. Always register the complete
    /// inventory first. Never use this projection to route an operation.
    ///
    /// # Errors
    /// As with [Self::inventory], a failed poll retires all selections.
    pub fn picker_slots(&mut self) -> Result<Vec<ReaderInfo>, PcscError> {
        let observed = self.backend.enumerate_with_atr().inspect_err(|_| {
            self.registry = super::DocumentRegistry::default();
        })?;
        Ok(self.present_slots(observed))
    }

    fn present_slots(&mut self, observed: Vec<(ReaderInfo, Option<Atr>)>) -> Vec<ReaderInfo> {
        let (slots, profiles): (Vec<_>, Vec<_>) = observed.into_iter().unzip();
        self.registry.observe(&slots);
        // An unknown contact profile can be a directory-discovered eID.
        // Suppress only an unrecognized proximity presentation alongside
        // a responding contact slot. Keep other usable NFC cards selectable.
        if !profiles
            .iter()
            .flatten()
            .any(|atr| !atr.has_contactless_envelope())
        {
            return slots;
        }
        slots
            .into_iter()
            .zip(profiles)
            .filter_map(|(slot, atr)| {
                if let Some(atr) = atr
                    && atr.has_contactless_envelope()
                    && FineidCardModel::from_atr(&atr).is_err()
                    && self.registry.insertion(&slot.id).is_none_or(|source| {
                        self.registry.resolve(source).is_none()
                            && !self.registry.has_passport(source)
                    })
                {
                    return None;
                }
                Some(slot)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests;
