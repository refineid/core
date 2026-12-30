// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! A foreground read of the selected Finnish identity card. The registry
//! owns insertion continuity. Core owns PACE, LDS parsing and DG integrity.

use super::{DocumentKind, DocumentRegistry, TravelAccess};
use crate::{ChipSerial, pin::ensure_serial};
use refineid_emrtd::{
    MrzFormat, TravelDocument, TravelSelection, read_local_identity, read_travel_document,
};
use refineid_pace::{Can, SmTransport, read_card_access, run_pace};
use refineid_pcsc::{CardInsertion, PcscBackend, ReaderAccessCap, ReaderBackend as _, ReaderId};
use refineid_pkcs15::Pkcs15Ops as _;
use std::sync::{Arc, Mutex};

/// Eligibility is derived from the registry's document kind.
#[must_use]
pub fn eligible(kind: DocumentKind) -> bool {
    let capabilities = kind.capabilities();
    capabilities.can_authenticate()
        && matches!(capabilities.travel_access(), Some(TravelAccess::NfcWithCan))
}

/// Snapshot token for the selected slot. Checking the counter alone never
/// authorizes publication. The selected serial must also match inside PACE.
#[derive(Clone, PartialEq, Eq)]
pub struct LocalTravel {
    reader: ReaderId,
    events: u32,
}

impl LocalTravel {
    /// Reconstruct the exact displayed slot, without a reader-name search.
    #[must_use]
    pub const fn new(reader: String, events: u32) -> Self {
        Self {
            reader: ReaderId::new(reader),
            events,
        }
    }

    /// Check for removal or replacement without opening the card.
    #[must_use]
    pub fn current(&self) -> bool {
        PcscBackend
            .card_events(&self.reader)
            .is_ok_and(|n| n == self.events)
    }

    fn resolve(&self) -> Result<CardInsertion, Failure> {
        let mut registry = DocumentRegistry::default();
        let slots = PcscBackend.enumerate().map_err(|_| Failure::Changed)?;
        let _ = registry.observe(&slots);
        registry
            .insertion(&self.reader)
            .filter(|_| self.current())
            .cloned()
            .ok_or(Failure::Changed)
    }
}

/// One local insertion. Removal, a different selection or the end of the
/// desktop session revokes even an in-flight read. No PIN, PUK, channel,
/// decrypted APDU or phone disclosure belongs here.
#[derive(Default)]
pub struct LocalTravelCache(Mutex<State>);

#[derive(Default)]
struct State {
    generation: Arc<()>,
    verified: Option<VerifiedTravel>,
}

struct Selection {
    slot: LocalTravel,
    insertion: CardInsertion,
    serial: ChipSerial,
}

// Never clone the credential into an outstanding status poll. Revocation
// must release the CAN even when a reader stops answering.
struct VerifiedTravel {
    source: Selection,
    _can: Can,
    document: Arc<TravelDocument>,
}

impl State {
    fn invalidate(&mut self) {
        self.generation = Arc::default();
        self.verified = None;
    }

    fn accepts(&self, generation: &Arc<()>) -> bool {
        Arc::ptr_eq(generation, &self.generation)
    }
}

impl LocalTravelCache {
    /// End custody on session lock, disconnect, reader loss or shutdown.
    pub fn clear(&self) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .invalidate();
    }

    /// Check only an occupied slot's event counter, never the card.
    /// Returns false once there is nothing left to monitor.
    #[must_use]
    pub fn retain_current(&self) -> bool {
        let Some((generation, slot)) = self.0.lock().ok().and_then(|state| {
            Some((
                state.generation.clone(),
                state.verified.as_ref()?.source.slot.clone(),
            ))
        }) else {
            return false;
        };
        if !slot.current()
            && let Ok(mut state) = self.0.lock()
            && state.accepts(&generation)
        {
            state.invalidate();
        }
        self.0.lock().is_ok_and(|state| state.verified.is_some())
    }

    /// Reopen a checked result, or explicitly unlock the selected card.
    /// Passing no CAN never opens a card or retries a credential.
    ///
    /// # Errors
    /// Returns a cache miss, a stale selection or the first card failure.
    pub fn open(
        &self,
        slot: LocalTravel,
        serial: ChipSerial,
        can: Option<Can>,
        live: impl Fn() -> bool,
    ) -> Result<Arc<TravelDocument>, Failure> {
        let generation = self
            .0
            .lock()
            .map_err(|_| Failure::Changed)?
            .generation
            .clone();
        if serial.as_str().is_empty() || !live() || !slot.current() || !live() {
            return Err(Failure::Changed);
        }
        let Some(can) = can else {
            let state = self.0.lock().map_err(|_| Failure::Changed)?;
            if !state.accepts(&generation) {
                return Err(Failure::Changed);
            }
            let cached = state
                .verified
                .as_ref()
                .filter(|v| v.source.slot == slot && v.source.serial == serial)
                .ok_or(Failure::Required)?;
            return Ok(cached.document.clone());
        };
        let entry = Selection {
            insertion: slot.resolve()?,
            slot,
            serial,
        };
        let current = || {
            live()
                && self.0.lock().is_ok_and(|state| state.accepts(&generation))
                && matches!(entry.insertion.events_unchanged(&PcscBackend), Ok(true))
        };
        let document = Arc::new(entry.read(&can, current, &live)?);
        if !current() {
            return Err(Failure::Changed);
        }
        let mut state = self.0.lock().map_err(|_| Failure::Changed)?;
        if !state.accepts(&generation) {
            return Err(Failure::Changed);
        }
        state.invalidate();
        state.verified = Some(VerifiedTravel {
            source: entry,
            _can: can,
            document: document.clone(),
        });
        Ok(document)
    }
}

impl Selection {
    fn read(
        &self,
        can: &Can,
        current: impl Fn() -> bool,
        live: impl Fn() -> bool,
    ) -> Result<TravelDocument, Failure> {
        if !current() {
            return Err(Failure::Changed);
        }
        let card = PcscBackend
            .open_session(self.insertion.reader(), ReaderAccessCap::PinSequence)
            .map_err(|_| Failure::Changed)?;
        let kind = DocumentKind::from_atr(&card.atr().map_err(|_| Failure::Changed)?);
        if !eligible(kind) {
            return Err(Failure::Changed);
        }
        let extended = card.uses_t1();
        let document = card
            .pin_sequence(|mut tx| {
                if !current() {
                    return Err(Failure::Changed);
                }
                tx.select_mf().map_err(|_| Failure::Access)?;
                let access = read_card_access(&mut tx).map_err(|_| Failure::Access)?;
                if !current() {
                    return Err(Failure::Changed);
                }
                let pace = run_pace(&mut tx, &access, can).map_err(|_| Failure::Pace)?;
                let mut secure = SmTransport::new(tx, pace);
                secure
                    .select_pkcs15_application()
                    .map_err(|_| Failure::Changed)?;
                let serial = secure
                    .read_selected_token_serial()
                    .map_err(|_| Failure::Changed)?
                    .rendered();
                ensure_serial(&self.serial, &serial).map_err(|_| Failure::Changed)?;
                if !current() {
                    return Err(Failure::Changed);
                }
                if extended {
                    return read_local_identity(&mut secure, &live).map_err(|_| Failure::Read);
                }
                let selection = TravelSelection {
                    portrait: true,
                    signature: true,
                };
                read_travel_document(&mut secure, selection, |_| live()).map_err(|_| Failure::Read)
            })
            .map_err(|_| Failure::Read)??;
        if !current() {
            return Err(Failure::Changed);
        }
        let mrz = document.mrz();
        if mrz.format() != MrzFormat::Td1
            || !mrz.document_type().starts_with('I')
            || mrz.display_issuing_country() != Some("FIN")
        {
            return Err(Failure::Read);
        }
        Ok(document)
    }
}

/// No transport diagnostics or holder data cross the error boundary.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Failure {
    /// No checked local result exists for this insertion.
    Required,
    /// The selection is no longer live.
    Changed,
    /// This interface does not expose the access file.
    Access,
    /// The protected channel did not open.
    Pace,
    /// Invalid or incomplete travel files.
    Read,
}

#[cfg(test)]
mod tests;
