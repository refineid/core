// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Windows public discovery on a newly connected, owned PC/SC handle.

use super::{PcscCard, PcscError, ReaderAccessCap, STATUS_NAMES_BUFFER_BYTES};
use pcsc::{Disposition, Protocol, Protocols, ShareMode};
use refineid_apdu::{Aid, CommandApdu, StatusWord, TransportOutcome, iso7816::SelectByAidNoFci};
use refineid_apdu::{FileId, iso7816::SelectEfNoFci};
use refineid_atr::{Atr, fineid::FineidCardModel};
use refineid_pkcs15::{PKCS15_AID, fs::master_file_selects};

/// The existing PKCS#15 application workaround is contact-model specific.
struct CosmoRead;

impl CosmoRead {
    fn qualify(atr: &Atr) -> Option<Self> {
        (FineidCardModel::from_exact_atr(atr) == Some(FineidCardModel::IdemiaCosmoX))
            .then_some(Self)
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

/// Single-use evidence on an owned Windows T=1 public handle. On an
/// ACR1581 PICC cold insertion both MF commands and EF.CardAccess
/// returned 6B00 even after waiting. A warm reset restored MF context.
/// A contactless ATR can describe the reader rather than the card.
pub(super) struct PublicRead(Phase);

enum Phase {
    Fresh(Option<CosmoRead>),
    MasterByIdRefused,
    BothMasterSelectsRefused,
}

impl PublicRead {
    pub(super) fn qualify(
        access: ReaderAccessCap,
        protocol: Protocol,
        atr: Option<&Atr>,
    ) -> Option<Self> {
        (access == ReaderAccessCap::Read && protocol == Protocol::T1)
            .then(|| Self(Phase::Fresh(atr.and_then(CosmoRead::qualify))))
    }

    pub(super) const fn needs_contact_select(&self) -> bool {
        matches!(self.0, Phase::Fresh(Some(_)))
    }

    /// Taking the state before transmission also disarms recovery on
    /// transport errors, removal, reset and any unrelated command.
    fn advance(
        self,
        command: &CommandApdu,
        status: StatusWord,
        next: &mut Option<Self>,
    ) -> Option<WarmSelect> {
        if status != StatusWord::WrongParametersP1P2 {
            return None;
        }
        match self.0 {
            Phase::Fresh(contact) => {
                let [by_id, _] = master_file_selects().ok()?;
                if command == &by_id {
                    *next = Some(Self(Phase::MasterByIdRefused));
                    return None;
                }
                contact?.recovery(command, status)
            }
            Phase::MasterByIdRefused => {
                let [_, by_name] = master_file_selects().ok()?;
                if command == &by_name {
                    *next = Some(Self(Phase::BothMasterSelectsRefused));
                }
                None
            }
            Phase::BothMasterSelectsRefused => {
                let select = SelectEfNoFci {
                    fid: FileId::CARD_ACCESS,
                }
                .into_apdu();
                (command == &select).then_some(WarmSelect(select))
            }
        }
    }
}

impl PcscCard {
    pub(crate) fn transmit_first_or_next(
        &mut self,
        command: &CommandApdu,
    ) -> Result<TransportOutcome, PcscError> {
        let first = self.startup.take();
        let (outcome, direct) = self.transmit_once(command)?;
        if let (Some(startup), Some(status)) = (first, direct)
            && let Some(WarmSelect(select)) = startup.advance(command, status, &mut self.startup)
        {
            self.warm_start()?;
            return self.transmit_once(&select).map(|(reply, _)| reply);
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
