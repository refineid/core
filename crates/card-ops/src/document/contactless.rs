// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Credential-free NFC discovery on a single presentation. This is a prompt
//! hint, never a document identity, a publication or permission to run PACE.

use super::DocumentRegistry;
use refineid_atr::fineid::FineidCardModel;
use refineid_auth::{
    FlooredCredential, PinReferenceScheme, PinStatus, check_retry_floor_with_scheme,
};
use refineid_pace::CanCardType;

/// Initial action for a reader with no stored credential. A confirmed
/// profile can offer a blank field, never an automatic submission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ContactlessEntry {
    /// No automatic prompt or document-specific label.
    Manual,
    /// Finnish citizen card with printed CAN.
    CitizenCan,
    /// Finnish passport with printed CAN. Open travel details after verification.
    PassportCan,
    /// Estonian eID, including e-residents. Offer manual identity-card reading.
    IdentityCard,
    /// Organizational PACE using Basic PIN 1, never a stored CAN.
    OrganizationPin1,
}

// Estonian eID 2025 GED24035_015 section 2.3.1, ATS HC1-HC15.
// Contactless service data is D8, while the contact ATR uses B8.
const EST_EID_2025: &[u8] = b"\x80\x31\xD8\x53eID\x64\xB0\x85\x05\x10\x12\x23\x3F";

impl DocumentRegistry {
    /// Refine the public observations from one live NFC tap. Supply the
    /// result of [refineid_pace::classify_contactless_card], only the
    /// NFC-A historical field (empty if absent), and the credential-free
    /// organizational PIN 1 probe or [PinStatus::NoInfo]. History alone
    /// must never switch the password reference. Discard on removal.
    #[must_use]
    pub fn contactless_entry(
        access: Option<CanCardType>,
        history: &[u8],
        pin1: PinStatus,
    ) -> ContactlessEntry {
        use ContactlessEntry::{Manual, OrganizationPin1};
        match access {
            Some(CanCardType::Personal) => personal_entry(history),
            Some(CanCardType::Organisation)
                if has_attempts(pin1)
                    && check_retry_floor_with_scheme(
                        FlooredCredential::Pin1,
                        pin1,
                        PinReferenceScheme::Organizational,
                    )
                    .is_ok()
                    && personal_entry(history) == Manual =>
            {
                OrganizationPin1
            }
            _ => Manual,
        }
    }
}

fn has_attempts(status: PinStatus) -> bool {
    match status {
        PinStatus::Remaining(count) => !count.is_exhausted(),
        _ => false,
    }
}

fn personal_entry(history: &[u8]) -> ContactlessEntry {
    use ContactlessEntry::{CitizenCan, IdentityCard, Manual, PassportCan};
    use FineidCardModel::{FinnishPassport, GemaltoMultiAppV4_2, ThalesMultiAppV5_0};
    if history.is_empty() {
        return Manual;
    }
    let passport = FinnishPassport
        .contactless_atrs()
        .iter()
        .any(|atr| atr.historical_bytes().as_bytes() == history);
    // Citizen profiles share their complete historical field across interfaces.
    let citizen = [ThalesMultiAppV5_0, GemaltoMultiAppV4_2]
        .iter()
        .any(|model| {
            model
                .contact_atrs()
                .iter()
                .any(|atr| atr.historical_bytes().as_bytes() == history)
        });
    match (passport, citizen, history == EST_EID_2025) {
        (true, false, false) => PassportCan,
        (false, true, false) => CitizenCan,
        (false, false, true) => IdentityCard,
        _ => Manual,
    }
}

#[cfg(test)]
mod tests;
