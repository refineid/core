// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! A personal NFC session belongs to one transaction. A reader response
//! alone never authorizes use of a saved password.

use super::{ContactlessEntry, DocumentRegistry};
use crate::pin::CardPinError;
use refineid_apdu::CardTransport;
use refineid_atr::{Atr, fineid::CitizenNfc};
use refineid_auth::{PinOps as _, PinReferenceScheme, PinStatus};
use refineid_pace::{
    Can, OpenedByCan, SmTransport, classify_contactless_card, read_card_access, run_pace,
};
use refineid_pkcs15::{ChipSerial, Pkcs15Ops as _, TokenSerial};

/// A platform-owned transaction, for example a handle supplied by the
/// Windows Base CSP. The platform confirms that the handle still belongs
/// to the same reader and insertion before disclosing its response.
pub trait NativeDocumentTransaction: CardTransport {
    /// Return no evidence when the transaction is stale or unconfirmed.
    fn current_atr(&self) -> Option<&Atr>;
}

/// A CAN-protected channel and the chip verified inside that channel.
pub struct CitizenChannel<T: CardTransport> {
    channel: SmTransport<T, OpenedByCan>,
    serial: TokenSerial,
}

impl<T: CardTransport> CitizenChannel<T> {
    /// Transfer the channel and its identity together to a platform session.
    #[must_use]
    pub fn into_parts(self) -> (SmTransport<T, OpenedByCan>, ChipSerial) {
        (self.channel, self.serial.rendered())
    }
}

// On the ACR1581 with Gemalto S4-1, the first plain SELECT after
// another protected session returned 6982. A second public SELECT
// succeeded in the same transaction. Never retry a handshake or PIN.
pub(super) fn select_for_discovery<E>(
    mut select: impl FnMut() -> Result<(), refineid_pkcs15::Pkcs15Error<E>>,
) -> Result<(), refineid_pkcs15::Pkcs15Error<E>> {
    match select() {
        Err(refineid_pkcs15::Pkcs15Error::Status(
            refineid_apdu::StatusWord::SecurityNotSatisfied,
        )) => select(),
        result => result,
    }
}

fn revoked() -> CardPinError {
    CardPinError::CardSessionRevoked {
        reason: "a personal FINEID NFC card was not confirmed".into(),
    }
}

impl DocumentRegistry {
    /// Run one public read through the selected citizen card's PACE channel.
    /// The ATR comes from this handle and the channel cannot outlive its transaction.
    ///
    /// # Errors
    /// Fails closed on missing enrollment, a different profile or a lost transaction.
    pub fn read_citizen<R>(
        card: refineid_pcsc::PcscCard,
        lookup: impl FnOnce(CitizenNfc) -> Option<Can>,
        read: impl FnOnce(SmTransport<refineid_pcsc::PcscReadCard<'_>, OpenedByCan>, TokenSerial) -> R,
    ) -> Result<R, CardPinError> {
        use refineid_pcsc::DocumentSession as _;
        let atr = card.atr().map_err(|_| revoked())?;
        let can = CitizenNfc::from_atr(&atr)
            .and_then(lookup)
            .ok_or_else(revoked)?;
        card.read_document(|raw| {
            let opened = Self::citizen_on_transaction(raw, &atr, &can)?;
            Ok(read(opened.channel, opened.serial))
        })
        .map_err(|error| CardPinError::Transport(error.to_string()))?
    }

    /// Open the personal card in the caller's current transaction. The ATR
    /// must come from that handle. Caller owns transaction cleanup. Neither
    /// a failed read nor a different credential profile permits fallback.
    ///
    /// # Errors
    /// Reject ambiguous public evidence before PACE. Require a live protected
    /// serial and citizen numbering before returning the channel.
    pub fn open_citizen<T: NativeDocumentTransaction>(
        card: T,
        can: &Can,
        previous: Option<&ChipSerial>,
    ) -> Result<CitizenChannel<T>, CardPinError> {
        let atr = card.current_atr().ok_or_else(revoked)?.clone();
        let opened = Self::citizen_on_transaction(card, &atr, can)?;
        if previous.is_some_and(|expected| expected != &opened.serial.rendered()) {
            return Err(revoked());
        }
        Ok(opened)
    }

    pub(crate) fn citizen_on_transaction<T: CardTransport>(
        mut card: T,
        atr: &Atr,
        can: &Can,
    ) -> Result<CitizenChannel<T>, CardPinError> {
        CitizenNfc::from_atr(atr).ok_or_else(revoked)?;
        select_for_discovery(|| card.select_mf())
            .map_err(|error| CardPinError::Transport(error.to_string()))?;
        let access = read_card_access(&mut card)
            .map_err(|error| CardPinError::Transport(error.to_string()))?;
        let kind = classify_contactless_card(&mut card, &access)
            .map_err(|error| CardPinError::Transport(error.to_string()))?;
        if Self::contactless_entry(kind, atr.historical_bytes().as_bytes(), PinStatus::NoInfo)
            != ContactlessEntry::CitizenCan
        {
            return Err(revoked());
        }
        let session = run_pace(&mut card, &access, can)
            .map_err(|error| CardPinError::AccessNumberRejected(error.to_string()))?;
        let mut channel = SmTransport::new(card, session);
        channel.select_pkcs15_application().map_err(|_| revoked())?;
        let serial = channel
            .read_selected_token_serial()
            .map_err(|_| revoked())?;
        if channel
            .resolve_pin_reference_scheme()
            .map_err(|_| revoked())?
            != PinReferenceScheme::Citizen
        {
            return Err(revoked());
        }
        Ok(CitizenChannel { channel, serial })
    }
}
