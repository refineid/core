// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use core::fmt;

use crate::{BinaryFrame, PairId, PairRecord, PairingStoredMessage, SecureChannel, TypedMessage};

use super::{PairingError, open_typed, seal_typed};

/// The pairing between equal confirmation and activity: each endpoint
/// stores its record and confirms the storage over the still-open channel
/// (section 4.3 item 4).
///
/// Dropping this value closes and destroys the pairing-channel keys. A
/// value dropped before [`Self::into_active`] belongs to a pairing the peer
/// never confirmed; the caller revokes the record it stored (section 4.6).
pub struct PairingStorage {
    pair_id: PairId,
    channel: SecureChannel,
    local_stored_sent: bool,
    peer_stored: bool,
}

impl PairingStorage {
    pub(super) const fn new(pair_id: PairId, channel: SecureChannel) -> Self {
        Self {
            pair_id,
            channel,
            local_stored_sent: false,
            peer_stored: false,
        }
    }

    /// Pair identifier derived from the authenticated transcript.
    #[must_use]
    pub const fn pair_id(&self) -> PairId {
        self.pair_id
    }

    /// Confirm to the peer that the local record is durably stored. Called
    /// once, after the store reported the record written.
    ///
    /// # Errors
    /// [`PairingError::DuplicateMessage`] on a second confirmation, or a
    /// seal failure.
    pub fn send_stored(&mut self) -> Result<BinaryFrame, PairingError> {
        if self.local_stored_sent {
            return Err(PairingError::DuplicateMessage);
        }
        let frame = self.seal_stored(self.pair_id)?;
        self.local_stored_sent = true;
        Ok(frame)
    }

    /// Receive the peer's storage confirmation. A pair identifier other
    /// than the derived one is an authenticated protocol violation.
    ///
    /// # Errors
    /// [`PairingError`] on a duplicate or unexpected message, or
    /// [`PairingError::PairIdMismatch`].
    pub fn receive_stored(&mut self, frame: &BinaryFrame, now_ms: u64) -> Result<(), PairingError> {
        if self.peer_stored {
            return Err(PairingError::DuplicateMessage);
        }
        let TypedMessage::PairingStored(stored) = open_typed(&mut self.channel, frame, now_ms)?
        else {
            return Err(PairingError::UnexpectedMessage);
        };
        if stored.pair_id != self.pair_id {
            return Err(PairingError::PairIdMismatch);
        }
        self.peer_stored = true;
        Ok(())
    }

    /// Whether both the local confirmation was sent and the peer's received.
    #[must_use]
    pub const fn is_confirmed(&self) -> bool {
        self.local_stored_sent && self.peer_stored
    }

    /// Close the pairing channel and prove the pairing active: the only way
    /// to obtain an [`ActivePairing`].
    ///
    /// # Errors
    /// [`PairingError::StorageUnconfirmed`] before both confirmations.
    pub fn into_active(self) -> Result<ActivePairing, PairingError> {
        if !self.is_confirmed() {
            return Err(PairingError::StorageUnconfirmed);
        }
        Ok(ActivePairing {
            pair_id: self.pair_id,
        })
    }

    fn seal_stored(&mut self, pair_id: PairId) -> Result<BinaryFrame, PairingError> {
        seal_typed(
            &mut self.channel,
            &TypedMessage::PairingStored(PairingStoredMessage { pair_id }),
        )
    }

    /// A storage confirmation naming another pairing, for the mismatch test.
    #[cfg(test)]
    pub(super) fn send_stored_as(&mut self, pair_id: PairId) -> Result<BinaryFrame, PairingError> {
        self.seal_stored(pair_id)
    }
}

impl fmt::Debug for PairingStorage {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PairingStorage")
            .field("pair_id", &self.pair_id)
            .field("channel", &"[secure channel]")
            .field("local_stored_sent", &self.local_stored_sent)
            .field("peer_stored", &self.peer_stored)
            .finish()
    }
}

/// Proof that both endpoints stored the pairing and confirmed it to each
/// other (section 4.3 item 4). Only [`PairingStorage::into_active`] makes
/// one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActivePairing {
    pair_id: PairId,
}

impl ActivePairing {
    /// Pair identifier of the active pairing.
    #[must_use]
    pub const fn pair_id(&self) -> PairId {
        self.pair_id
    }

    /// The stored record in its confirmed form, to be stored again in
    /// place of the unconfirmed one: the only way a record becomes
    /// confirmed (section 4.3 item 4).
    ///
    /// # Errors
    /// [`PairingError::PairIdMismatch`] when `record` belongs to another
    /// pairing.
    pub fn confirm(self, record: PairRecord) -> Result<PairRecord, PairingError> {
        if record.pair_id() != self.pair_id {
            return Err(PairingError::PairIdMismatch);
        }
        Ok(record.storage_confirmed())
    }
}
