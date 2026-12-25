// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Windows contact discovery on a newly connected, owned PC/SC handle.

use super::{PcscCard, PcscError, ReaderAccessCap, STATUS_NAMES_BUFFER_BYTES};
use pcsc::{Disposition, Protocol, Protocols, ShareMode};
use refineid_apdu::{Aid, CommandApdu, StatusWord, TransportOutcome, iso7816::SelectByAidNoFci};
use refineid_atr::{Atr, fineid::FineidCardModel};
use refineid_pkcs15::PKCS15_AID;

/// Only this exact contact model on a T=1 public read session can be
/// affected by the cold SELECT refusal. No PIN sequence enters this path.
pub(super) struct CosmoRead;

impl CosmoRead {
    pub(super) fn qualify(access: ReaderAccessCap, protocol: Protocol, atr: &[u8]) -> Option<Self> {
        if access != ReaderAccessCap::Read || protocol != Protocol::T1 {
            return None;
        }
        match FineidCardModel::from_exact_atr(&Atr::new(atr).ok()?) {
            Some(FineidCardModel::IdemiaCosmoX) => Some(Self),
            _ => None,
        }
    }

    /// Consuming the first exchange rules out later file reads, repeated
    /// refusals, different applications and every credential command.
    fn recovery(self, command: &CommandApdu, status: StatusWord) -> Option<WarmSelect> {
        if status != StatusWord::WrongParametersP1P2 {
            return None;
        }
        let aid = Aid::from_slice(PKCS15_AID).ok()?;
        let select = SelectByAidNoFci { aid }.into_apdu();
        (command == &select).then_some(WarmSelect(select))
    }
}

/// A fresh, typed SELECT, never an arbitrary caller-supplied command.
struct WarmSelect(CommandApdu);

impl PcscCard {
    pub(crate) fn transmit_first_or_next(
        &mut self,
        command: &CommandApdu,
    ) -> Result<TransportOutcome, PcscError> {
        let first = self.startup.take();
        let outcome = self.transmit_once(command)?;
        if let (Some(startup), TransportOutcome::Response(response)) = (first, &outcome)
            && let Some(WarmSelect(select)) = startup.recovery(command, response.status_word())
        {
            self.warm_start()?;
            return self.transmit_once(&select);
        }
        Ok(outcome)
    }

    fn warm_start(&mut self) -> Result<(), PcscError> {
        // The public SELECT's short transaction has ended. Keep the
        // same handle, sharing and protocol. A reset proves no identity
        // or eligibility; the adapter still checks the insertion.
        self.card
            .reconnect(ShareMode::Shared, Protocols::T1, Disposition::ResetCard)?;
        let mut names = [0_u8; STATUS_NAMES_BUFFER_BYTES];
        let mut atr = [0_u8; pcsc::MAX_ATR_SIZE];
        let status = self.card.status2(&mut names, &mut atr)?;
        if status.protocol2() != Some(self.protocol) || status.atr() != self.atr_bytes() {
            return Err(PcscError::Pcsc(pcsc::Error::RemovedCard));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
