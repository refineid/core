// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Post-PAKE Noise handshake, authenticated hello/grant confirmation, and
//! pair-record storage confirmation on [`RappPairingBridge`].

use std::sync::{Arc, Mutex};

use super::{PairingBridgeState, RappPairingBridge};
use crate::bindings::{
    BinaryFrame, DisplayText, POST_PAKE_CONFIRMATION_MS, RappBindingError, RappPairRecord,
    RappPeerHello, display_name_input, parse_profiles, phase_deadline_ms,
};

#[uniffi::export]
#[allow(
    clippy::needless_pass_by_value,
    reason = "uniffi lowers exported arguments as owned values"
)]
impl RappPairingBridge {
    /// Produce the next role-specific Noise handshake frame.
    ///
    /// # Errors
    /// [`RappBindingError`] on an expired offer, the wrong phase, or a
    /// failed handshake.
    pub fn write_handshake_frame(
        &self,
        now_monotonic_ms: u64,
    ) -> Result<Vec<u8>, RappBindingError> {
        let mut state = self.lock()?;
        state.require_live_offer(now_monotonic_ms)?;
        let previous = core::mem::replace(&mut *state, PairingBridgeState::Failed);
        let PairingBridgeState::Handshake {
            mut handshake,
            deadline_ms,
        } = previous
        else {
            *state = previous;
            return Err(RappBindingError::WrongPhase);
        };
        if let Ok(frame) = handshake.write_message() {
            *state = PairingBridgeState::Handshake {
                handshake,
                deadline_ms,
            };
            Ok(frame.into_bytes())
        } else {
            drop(state);
            Err(RappBindingError::ProtocolFailure)
        }
    }

    /// Consume the next role-specific Noise handshake frame.
    ///
    /// # Errors
    /// [`RappBindingError`] on an expired offer, the wrong phase, an
    /// oversized frame, or a failed handshake.
    pub fn read_handshake_frame(
        &self,
        bytes: Vec<u8>,
        now_monotonic_ms: u64,
    ) -> Result<(), RappBindingError> {
        let mut state = self.lock()?;
        state.require_live_offer(now_monotonic_ms)?;
        let previous = core::mem::replace(&mut *state, PairingBridgeState::Failed);
        let PairingBridgeState::Handshake {
            mut handshake,
            deadline_ms,
        } = previous
        else {
            *state = previous;
            return Err(RappBindingError::WrongPhase);
        };
        let Ok(frame) = BinaryFrame::reconstruct(bytes) else {
            return Err(RappBindingError::InvalidInput);
        };
        if matches!(handshake.read_message(&frame), Ok(())) {
            *state = PairingBridgeState::Handshake {
                handshake,
                deadline_ms,
            };
            Ok(())
        } else {
            drop(state);
            Err(RappBindingError::ProtocolFailure)
        }
    }

    /// Whether the role-specific three-message Noise exchange has completed.
    ///
    /// # Errors
    /// [`RappBindingError`] on an expired offer or the wrong phase.
    pub fn handshake_complete(&self, now_monotonic_ms: u64) -> Result<bool, RappBindingError> {
        let mut state = self.lock()?;
        state.require_live_offer(now_monotonic_ms)?;
        let PairingBridgeState::Handshake { handshake, .. } = &*state else {
            return Err(RappBindingError::WrongPhase);
        };
        let complete = handshake.is_complete();
        drop(state);
        Ok(complete)
    }

    /// Enter authenticated confirmation after Noise completes; hello,
    /// confirmation, storage and the peer's storage confirmation must
    /// follow within 10 seconds of `now_monotonic_ms` (§3.3 item 7).
    ///
    /// # Errors
    /// [`RappBindingError`] on an expired offer, the wrong phase, or an
    /// incomplete handshake.
    pub fn enter_confirmation(&self, now_monotonic_ms: u64) -> Result<(), RappBindingError> {
        let mut state = self.lock()?;
        state.require_live_offer(now_monotonic_ms)?;
        let previous = core::mem::replace(&mut *state, PairingBridgeState::Failed);
        let PairingBridgeState::Handshake { handshake, .. } = previous else {
            *state = previous;
            return Err(RappBindingError::WrongPhase);
        };
        match (*handshake).into_confirmation() {
            Ok(confirmation) => {
                *state = PairingBridgeState::Confirmation {
                    confirmation: Box::new(confirmation),
                    deadline_ms: phase_deadline_ms(now_monotonic_ms, POST_PAKE_CONFIRMATION_MS),
                };
                Ok(())
            }
            Err(_) => Err(RappBindingError::ProtocolFailure),
        }
    }

    /// Send this endpoint's display name and platform description with the
    /// exact negotiated-parameter echo (RAPP §4.3 item 3). Both are 1 to
    /// [`rapp_display_name_max_bytes`](crate::bindings::rapp_display_name_max_bytes)
    /// bytes of UTF-8 and not blank; a
    /// sender shortens its device's name at a character boundary to fit.
    ///
    /// # Errors
    /// [`RappBindingError::InvalidInput`] on a blank or over-long name or
    /// platform, and [`RappBindingError`] on the wrong phase or a duplicate
    /// or failed hello.
    pub fn send_hello(
        &self,
        display_name: String,
        platform: String,
        now_monotonic_ms: u64,
    ) -> Result<Vec<u8>, RappBindingError> {
        let display_name = display_name_input(display_name)?;
        let platform =
            DisplayText::reconstruct(platform).map_err(|_| RappBindingError::InvalidInput)?;
        self.with_confirmation(now_monotonic_ms, |confirmation| {
            confirmation
                .send_hello(display_name, platform)
                .map(BinaryFrame::into_bytes)
        })
    }

    /// Verify the peer's authenticated label and exact parameter echo.
    ///
    /// # Errors
    /// [`RappBindingError`] on the wrong phase, an oversized frame, or a
    /// hello that fails verification.
    pub fn receive_hello(
        &self,
        bytes: Vec<u8>,
        now_monotonic_ms: u64,
    ) -> Result<RappPeerHello, RappBindingError> {
        let frame = BinaryFrame::reconstruct(bytes).map_err(|_| RappBindingError::InvalidInput)?;
        self.with_confirmation(now_monotonic_ms, |confirmation| {
            confirmation
                .receive_hello(&frame, now_monotonic_ms)
                .map(|hello| RappPeerHello {
                    display_name: hello.display_name.as_str().to_owned(),
                    platform: hello.platform.as_str().to_owned(),
                    requested_profiles: hello.requested_profiles.as_ref().map(|profiles| {
                        profiles
                            .iter()
                            .map(|profile| profile.as_str().to_owned())
                            .collect()
                    }),
                })
        })
    }

    /// Send the exact locally approved grant set.
    ///
    /// # Errors
    /// [`RappBindingError`] on the wrong phase, an invalid grant set, or a
    /// grant mismatch.
    pub fn send_confirmation(
        &self,
        granted_profiles: Vec<String>,
        now_monotonic_ms: u64,
    ) -> Result<Vec<u8>, RappBindingError> {
        let granted_profiles = parse_profiles(granted_profiles)?;
        self.with_confirmation(now_monotonic_ms, |confirmation| {
            confirmation
                .send_confirmation(granted_profiles)
                .map(BinaryFrame::into_bytes)
        })
    }

    /// Verify and return the peer's exact grant set.
    ///
    /// # Errors
    /// [`RappBindingError`] on the wrong phase, an oversized frame, or a
    /// confirmation that fails verification.
    pub fn receive_confirmation(
        &self,
        bytes: Vec<u8>,
        now_monotonic_ms: u64,
    ) -> Result<Vec<String>, RappBindingError> {
        let frame = BinaryFrame::reconstruct(bytes).map_err(|_| RappBindingError::InvalidInput)?;
        self.with_confirmation(now_monotonic_ms, |confirmation| {
            confirmation
                .receive_confirmation(&frame, now_monotonic_ms)
                .map(|profiles| {
                    profiles
                        .iter()
                        .map(|profile| profile.as_str().to_owned())
                        .collect()
                })
        })
    }

    /// Build the pair record after equal confirmation and keep the pairing
    /// channel open for the storage confirmation (§4.3 item 4). The record
    /// is unconfirmed: the caller persists it with
    /// [`RappPairRecord::persist_device_only`], then calls
    /// [`Self::send_stored`] and feeds the peer's frame to
    /// [`Self::receive_stored`]; once [`Self::activate_pairing`] returns
    /// the record, the caller stores it again with
    /// [`RappPairRecord::replace_device_only`], and only that stored form
    /// opens sessions. No private key bytes are returned to the platform.
    ///
    /// # Errors
    /// [`RappBindingError`] on the wrong phase, the passed deadline, or
    /// incomplete or unequal confirmations.
    pub fn build_pair_record(
        &self,
        created_at_ms: u64,
        now_monotonic_ms: u64,
    ) -> Result<Arc<RappPairRecord>, RappBindingError> {
        let mut state = self.lock()?;
        state.require_live_offer(now_monotonic_ms)?;
        let previous = core::mem::replace(&mut *state, PairingBridgeState::Failed);
        let PairingBridgeState::Confirmation {
            confirmation,
            deadline_ms,
        } = previous
        else {
            *state = previous;
            return Err(RappBindingError::WrongPhase);
        };
        let (record, storage) = (*confirmation)
            .into_storage(created_at_ms)
            .map_err(|_| RappBindingError::ProtocolFailure)?;
        let record = Arc::new(RappPairRecord {
            record: Mutex::new(Some(record)),
            cached_routing_key: Mutex::new(None),
        });
        *state = PairingBridgeState::Storage {
            storage: Box::new(storage),
            record: Arc::clone(&record),
            deadline_ms,
        };
        drop(state);
        Ok(record)
    }

    /// Confirm to the peer that the record is durably stored: the frame to
    /// send once the vault reported the record written (§4.3 item 4).
    ///
    /// # Errors
    /// [`RappBindingError`] on the wrong phase, the passed deadline, or a
    /// second confirmation.
    pub fn send_stored(&self, now_monotonic_ms: u64) -> Result<Vec<u8>, RappBindingError> {
        self.with_storage(now_monotonic_ms, |storage| {
            storage.send_stored().map(BinaryFrame::into_bytes)
        })
    }

    /// Verify the peer's storage confirmation. A confirmation naming another
    /// pairing is an authenticated protocol violation: the ceremony fails,
    /// and the caller revokes the record it stored.
    ///
    /// # Errors
    /// [`RappBindingError`] on the wrong phase, the passed deadline, an
    /// oversized frame, or a confirmation that fails verification.
    pub fn receive_stored(
        &self,
        bytes: Vec<u8>,
        now_monotonic_ms: u64,
    ) -> Result<(), RappBindingError> {
        let frame = BinaryFrame::reconstruct(bytes).map_err(|_| RappBindingError::InvalidInput)?;
        self.with_storage(now_monotonic_ms, |storage| {
            storage.receive_stored(&frame, now_monotonic_ms)
        })
    }

    /// The record in its confirmed form once both storage confirmations
    /// have been exchanged, or `None` while the peer's is still awaited.
    /// Returning the record closes the pairing channel and completes the
    /// ceremony; the caller stores the returned record with
    /// [`RappPairRecord::replace_device_only`], and the pairing is active
    /// from that write on. A `None` past the deadline is
    /// [`RappBindingError::StorageUnconfirmed`].
    ///
    /// # Errors
    /// [`RappBindingError`] outside the storage phase or past the deadline.
    pub fn activate_pairing(
        &self,
        now_monotonic_ms: u64,
    ) -> Result<Option<Arc<RappPairRecord>>, RappBindingError> {
        let mut state = self.lock()?;
        let confirmed = match &*state {
            PairingBridgeState::Storage { storage, .. } => storage.is_confirmed(),
            _ => return Err(RappBindingError::WrongPhase),
        };
        if !confirmed {
            state.require_live_offer(now_monotonic_ms)?;
            return Ok(None);
        }
        let previous = core::mem::replace(&mut *state, PairingBridgeState::Completed);
        drop(state);
        let PairingBridgeState::Storage {
            storage, record, ..
        } = previous
        else {
            return Err(RappBindingError::WrongPhase);
        };
        let active = storage
            .into_active()
            .map_err(|_| RappBindingError::ProtocolFailure)?;
        let mut guard = record
            .record
            .lock()
            .map_err(|_| RappBindingError::LocalStateFailure)?;
        let unconfirmed = guard.take().ok_or(RappBindingError::WrongPhase)?;
        let confirmed = active
            .confirm(unconfirmed)
            .map_err(|_| RappBindingError::ProtocolFailure)?;
        *guard = Some(confirmed);
        drop(guard);
        Ok(Some(record))
    }
}
