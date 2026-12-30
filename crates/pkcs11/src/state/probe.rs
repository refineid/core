// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Hardware slot probing and FINEID card presence detection.

use refineid_apdu::{CardTransport, TransportErrorExt as _, TransportErrorKind, TransportOutcome};
use refineid_card_ops::document::{AuthenticationProfile, AuthenticationReadiness};
use refineid_pcsc::{
    PcscBackend, ReaderAccessCap, ReaderBackend as _, ReaderId, ReaderIdentity, ReaderInfo,
};
use refineid_pkcs15::{
    ApplicationLabel, ESTONIAN_EID_APPLICATION_LABEL, Pkcs15Error, Pkcs15Ops as _,
};

use crate::ck::{CKR_DEVICE_ERROR, CkRv};
use crate::token::{TokenObjects, build_token_objects};

/// Probe a card-present reader for the FINEID PKCS#15 application.
///
/// The module owns only FINEID tokens. A card-present reader can host an
/// unrelated token such as a `YubiKey`, which must never appear under the
/// `RefineID` NSS module.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FineidCardObservation {
    Present,
    NeedsCitizenAdmission,
    CitizenPresent,
    Absent,
    TemporarilyUnavailable,
    Ineligible,
}

impl FineidCardObservation {
    pub(super) const fn from_transport_error(kind: TransportErrorKind) -> Self {
        match kind {
            TransportErrorKind::NoCard | TransportErrorKind::ReaderRemoved => Self::Absent,
            TransportErrorKind::Backend
            | TransportErrorKind::TimeoutUnknownState
            | TransportErrorKind::CardReset
            | TransportErrorKind::ProtocolDesync => Self::TemporarilyUnavailable,
        }
    }

    pub(super) const fn preserves_last_known_state(self) -> bool {
        matches!(self, Self::TemporarilyUnavailable)
    }
}

fn probe_fineid_card(
    reader: &ReaderId,
    profile: Option<AuthenticationProfile>,
    chip: Option<&refineid_pkcs15::TokenSerial>,
) -> FineidCardObservation {
    let backend = PcscBackend;
    use refineid_pcsc::DocumentSession as _;
    let result = backend
        .open_session(reader, ReaderAccessCap::Read)
        .and_then(|card| {
            let Ok(atr) = card.atr() else {
                return Ok(FineidCardObservation::Absent);
            };
            if crate::platform::citizen_pad(&atr) {
                // Initial admission still requires a protected leaf read below.
                let Some(check) = profile else {
                    return Ok(FineidCardObservation::NeedsCitizenAdmission);
                };
                return Ok(refineid_card_ops::document::DocumentRegistry::read_citizen(
                    card,
                    crate::platform::access_number,
                    |mut protected, serial| {
                        if chip != Some(&serial) {
                            return FineidCardObservation::Absent;
                        }
                        if check.recheck(&mut protected) == Some(AuthenticationReadiness::Ready) {
                            FineidCardObservation::CitizenPresent
                        } else {
                            FineidCardObservation::Ineligible
                        }
                    },
                )
                .unwrap_or(FineidCardObservation::Absent));
            }
            card.read_document(|mut card| {
                let Some(check) = profile else {
                    return probe_card_transport(&mut card);
                };
                if let Some(expected) = chip
                    && let Err(error) = crate::token::check_chip(&mut card, expected)
                {
                    return if error == crate::ck::CKR_DEVICE_REMOVED {
                        FineidCardObservation::Absent
                    } else {
                        FineidCardObservation::Ineligible
                    };
                }
                match check.recheck(&mut card) {
                    Some(AuthenticationReadiness::Ready) => FineidCardObservation::Present,
                    _ => FineidCardObservation::Ineligible,
                }
            })
        });
    result.unwrap_or_else(|error| FineidCardObservation::from_transport_error(error.kind()))
}

/// Cheap admission probe over any [`CardTransport`]: accepts a card
/// answering SELECT on the standard PKCS#15 AID, or a card whose
/// EF.DIR publishes the Estonian eID application label under another
/// selectable AID. Unrelated tokens (such as a `YubiKey`) answer
/// neither and are reported [`FineidCardObservation::Absent`].
pub(super) fn probe_card_transport<T: CardTransport>(card: &mut T) -> FineidCardObservation {
    match card.select_pkcs15_application() {
        Ok(()) => return FineidCardObservation::Present,
        Err(Pkcs15Error::Transport(error)) => {
            return FineidCardObservation::from_transport_error(error.kind());
        }
        Err(Pkcs15Error::Outcome(TransportOutcome::NoCard | TransportOutcome::ReaderRemoved)) => {
            return FineidCardObservation::Absent;
        }
        Err(
            Pkcs15Error::Status(_)
            | Pkcs15Error::Outcome(_)
            | Pkcs15Error::Aid(_)
            | Pkcs15Error::Command(_)
            | Pkcs15Error::Empty
            | Pkcs15Error::TooLarge
            | Pkcs15Error::InvalidData(_),
        ) => {}
    }
    let Ok(label) = ESTONIAN_EID_APPLICATION_LABEL.parse::<ApplicationLabel>() else {
        return FineidCardObservation::Absent;
    };
    let aid = match card.discover_application_by_label(&label) {
        Ok(aid) => aid,
        Err(Pkcs15Error::Transport(error)) => {
            return FineidCardObservation::from_transport_error(error.kind());
        }
        Err(
            Pkcs15Error::Status(_)
            | Pkcs15Error::Outcome(_)
            | Pkcs15Error::Aid(_)
            | Pkcs15Error::Command(_)
            | Pkcs15Error::Empty
            | Pkcs15Error::TooLarge
            | Pkcs15Error::InvalidData(_),
        ) => return FineidCardObservation::Absent,
    };
    match card.select_application(&aid) {
        Ok(()) => FineidCardObservation::Present,
        Err(Pkcs15Error::Transport(error)) => {
            FineidCardObservation::from_transport_error(error.kind())
        }
        Err(
            Pkcs15Error::Status(_)
            | Pkcs15Error::Outcome(_)
            | Pkcs15Error::Aid(_)
            | Pkcs15Error::Command(_)
            | Pkcs15Error::Empty
            | Pkcs15Error::TooLarge
            | Pkcs15Error::InvalidData(_),
        ) => FineidCardObservation::Absent,
    }
}

/// Seam over the hardware probes [`super::ModuleState::refresh_slots`]
/// drives, so the slot-admission logic (AID probe + cert-proven
/// transition) is testable without a PC/SC stack. Production is
/// [`PcscProber`]; tests script the answers.
pub(super) trait SlotProber {
    /// Enumerate readers with their raw card-present flags.
    fn enumerate(&self) -> Result<Vec<ReaderInfo>, CkRv>;
    /// Discover a new application or recheck an existing insertion's readiness.
    fn probe(
        &self,
        reader: &ReaderId,
        profile: Option<AuthenticationProfile>,
        chip: Option<&refineid_pkcs15::TokenSerial>,
    ) -> FineidCardObservation;
    /// Strong FINEID proof: read and parse the token objects
    /// (EF.TokenInfo + authentication certificate).
    fn build_objects(
        &self,
        scan: &refineid_card_ops::document::LocalScan,
        reader: &ReaderInfo,
        profile: &mut Option<AuthenticationProfile>,
    ) -> Result<(TokenObjects, ReaderIdentity), CkRv>;
}

/// Production [`SlotProber`] over the live PC/SC stack.
pub(super) struct PcscProber;

impl SlotProber for PcscProber {
    fn enumerate(&self) -> Result<Vec<ReaderInfo>, CkRv> {
        PcscBackend
            .enumerate()
            .map_err(|_enum_err| CKR_DEVICE_ERROR)
    }

    fn probe(
        &self,
        reader: &ReaderId,
        profile: Option<AuthenticationProfile>,
        chip: Option<&refineid_pkcs15::TokenSerial>,
    ) -> FineidCardObservation {
        probe_fineid_card(reader, profile, chip)
    }

    fn build_objects(
        &self,
        scan: &refineid_card_ops::document::LocalScan,
        reader: &ReaderInfo,
        profile: &mut Option<AuthenticationProfile>,
    ) -> Result<(TokenObjects, ReaderIdentity), CkRv> {
        let objects = build_token_objects(scan, reader, profile)?;
        // The channel may close after a read while the slot changes. Never
        // attach a delayed result to the next insertion.
        let after = PcscBackend
            .card_events(&reader.id)
            .map_err(|_| CKR_DEVICE_ERROR)?;
        if after != reader.card_events {
            return Err(CKR_DEVICE_ERROR);
        }
        Ok(objects)
    }
}
