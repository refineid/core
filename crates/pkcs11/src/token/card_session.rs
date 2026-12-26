// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Card session profiles, per-reader card lanes, PIN1 status probes, and live serial helpers.

use alloc::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use refineid_apdu::{Aid, CardTransport};
use refineid_auth::{
    CardPinParameters, FlooredCredential, PasswordLengthRange, PinOps as _, PinReferenceScheme,
    PinSlot, PinStatus, RetryFloorRefusal, check_retry_floor_with_scheme,
};
use refineid_pcsc::{PcscBackend, ReaderAccessCap, ReaderBackend as _, ReaderId};
use refineid_pkcs15::{
    ChipSerial, DocumentNumber, ObjectIdentifier, Pkcs15Ops as _, Pkcs15Path, render_chip_serial,
};

use crate::ck::{CKR_DEVICE_ERROR, CKR_PIN_LOCKED, CkRv};
use crate::pin_cache::PinSafetyCache;
use crate::slot_kind::SlotKind;

/// Card-published ISO/IEC 7816-15 directory parameters for an
/// authentication credential discovered from EF.DIR -> EF.ODF ->
/// EF.CDF + EF.PrKDF + EF.AOD.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DirectoryAuthProfile {
    application_aid: Aid,
    auth_key_reference: refineid_pkcs15::AuthenticationKeyReference,
    document: DocumentNumber,
    auth_cert_path: Pkcs15Path,
    aod_path: Pkcs15Path,
    pin1_auth_id: ObjectIdentifier,
    pin1: CardPinParameters,
    accepted_for_change: bool,
}

impl DirectoryAuthProfile {
    pub(crate) const fn new(
        application_aid: Aid,
        auth_key_reference: refineid_pkcs15::AuthenticationKeyReference,
        document: DocumentNumber,
        auth_cert_path: Pkcs15Path,
        aod_path: Pkcs15Path,
        pin1_auth_id: ObjectIdentifier,
        pin1: CardPinParameters,
    ) -> Self {
        Self {
            application_aid,
            auth_key_reference,
            document,
            auth_cert_path,
            aod_path,
            pin1_auth_id,
            pin1,
            accepted_for_change: false,
        }
    }

    /// Bind directory evidence once, before publishing a token. GED24035_015
    /// sections 8.3 and 8.5 specify the PIN1 block and authentication file.
    /// Custom directory profiles remain usable for login and signing.
    pub(super) fn bind(mut self, token: &super::TokenObjects) -> CardSessionProfile {
        use refineid_auth::{PinBlockEncoding, PinReferenceScheme::Estonian};
        use refineid_card_ops::document::DocumentKind;
        self.accepted_for_change = token.pending_directory()
            && token.kind == DocumentKind::EstonianId2025
            && DocumentKind::from_estonian_directory(&self.auth_cert_path) == token.kind
            && token.key_profile() == crate::sign::KeyProfile::P384
            && self.pin1.scheme() == Estonian
            && self.pin1.reference() == Estonian.reference(PinSlot::Pin1)
            && self.pin1.lengths().min() == crate::state::PIN1_MIN_DIGITS
            && self.pin1.lengths().max() == crate::state::PIN1_MAX_DIGITS
            && matches!(self.pin1.encoding(), PinBlockEncoding::Padded { stored_length, pad }
                if usize::from(stored_length) == refineid_auth::PIN_STORED_LENGTH && pad == Estonian.pad());
        CardSessionProfile::Directory(self)
    }

    pub(super) const fn accepted_for_change(&self) -> bool {
        self.accepted_for_change
    }

    /// Card-published application identifier selected for PIN and signing
    /// commands.
    pub(crate) const fn application_aid(&self) -> &Aid {
        &self.application_aid
    }

    /// Authentication private-key reference from EF.PrKDF for MSE:Set.
    pub(crate) const fn auth_key_reference(&self) -> refineid_pkcs15::AuthenticationKeyReference {
        self.auth_key_reference
    }

    /// EF.AOD path from EF.ODF, re-read live before credential APDUs.
    pub(crate) const fn aod_path(&self) -> &Pkcs15Path {
        &self.aod_path
    }

    /// Authentication-object identifier (`authId`) linking the
    /// authentication private key to its PIN1 record in EF.AOD.
    pub(crate) const fn pin1_auth_id(&self) -> &ObjectIdentifier {
        &self.pin1_auth_id
    }

    /// Exact EF.AOD PIN1 parameters (`pwdReference`, length range,
    /// `storedLength`, `padChar`) discovered from the card.
    pub(crate) const fn pin1(&self) -> CardPinParameters {
        self.pin1
    }
}

/// Live numbering required by a hardware-accepted local profile.
/// Only this module can construct the evidence used by PIN change dispatch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AcceptedFineid(PinReferenceScheme);

/// How a local card session selects its application, resolves PIN1
/// parameters, and addresses its authentication private key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CardSessionProfile {
    /// FINEID citizen or organizational card: standard PKCS#15 AID,
    /// counter-safe scheme probe, and FINEID key reference.
    Fineid,
    /// Known citizen numbering without evidence for default PIN changes.
    FineidCitizen,
    /// Discovery matched one of the tested FINEID profiles.
    Accepted(AcceptedFineid),
    /// ISO/IEC 7816-15 directory-discovered card (such as Estonian eID):
    /// card-published AID, EF.AOD path and PIN1 parameters re-confirmed
    /// live before every credential APDU, and EF.PrKDF key reference.
    Directory(DirectoryAuthProfile),
}

impl CardSessionProfile {
    /// A usable local offer supplies the key and issuance evidence together.
    pub(super) fn from_offer(
        kind: refineid_card_ops::document::DocumentKind,
        token: &super::TokenObjects,
    ) -> Option<Self> {
        use super::objects::TokenLeaf;
        let offer = match &token.leaf {
            TokenLeaf::Local { offer, .. } | TokenLeaf::Eager(offer) => offer,
            TokenLeaf::Directory(_) | TokenLeaf::Resolved(_) | TokenLeaf::Phone(_) => return None,
        };
        Some(Self::classify(
            kind,
            token.key_profile(),
            offer
                .leaf()
                .profile()
                .activation_scheme(PinReferenceScheme::Citizen),
        ))
    }

    #[cfg(test)]
    pub(crate) const fn fineid(
        kind: refineid_card_ops::document::DocumentKind,
        key_profile: crate::sign::KeyProfile,
        citizen_scheme: Option<refineid_auth::ActivationScheme>,
    ) -> Self {
        Self::classify(kind, key_profile, citizen_scheme)
    }

    /// The ATR alone cannot distinguish the two citizen issuance schemes.
    const fn classify(
        kind: refineid_card_ops::document::DocumentKind,
        key_profile: crate::sign::KeyProfile,
        citizen_scheme: Option<refineid_auth::ActivationScheme>,
    ) -> Self {
        use refineid_card_ops::document::DocumentKind;
        match (kind, key_profile, citizen_scheme) {
            (DocumentKind::FinnishOrganizationV50, _, _) => {
                Self::Accepted(AcceptedFineid(PinReferenceScheme::Organizational))
            }
            (
                DocumentKind::FinnishCitizenV31,
                crate::sign::KeyProfile::Rsa,
                Some(refineid_auth::ActivationScheme::ActivationCodeIsPuk),
            )
            | (
                DocumentKind::FinnishCitizenV40,
                crate::sign::KeyProfile::P384,
                Some(refineid_auth::ActivationScheme::PresetActivationPin),
            ) => Self::Accepted(AcceptedFineid(PinReferenceScheme::Citizen)),
            (DocumentKind::FinnishCitizenV31 | DocumentKind::FinnishCitizenV40, _, _) => {
                Self::FineidCitizen
            }
            _ => Self::Fineid,
        }
    }

    /// Expected numbering for identified profiles. Confirm it on the live card before a change.
    pub(crate) const fn pin_scheme(&self) -> Option<PinReferenceScheme> {
        match self {
            Self::Fineid => None,
            Self::Accepted(profile) => Some(profile.0),
            Self::FineidCitizen => Some(PinReferenceScheme::Citizen),
            Self::Directory(profile) => Some(profile.pin1().scheme()),
        }
    }

    /// Card-published PIN1 digit-length bounds when directory discovery
    /// read EF.AOD.
    pub(crate) const fn pin1_length_range(&self) -> Option<PasswordLengthRange> {
        match self {
            Self::Fineid | Self::FineidCitizen | Self::Accepted(_) => None,
            Self::Directory(profile) => Some(profile.pin1().lengths()),
        }
    }
}

/// Re-read the card's live EF.AOD at `profile.aod_path()` inside the
/// current card transaction, validate the PIN1 record identified by
/// `profile.pin1_auth_id()`, confirm that its live parameters match the
/// discovered `profile.pin1()`, and select `profile.application_aid()`.
///
/// Fails closed with [`CKR_DEVICE_ERROR`] before any credential APDU is
/// sent if EF.AOD is unreadable, omits `padChar` when `needs-padding` is
/// set, or disagrees with the cached discovery profile.
pub(super) fn confirm_live_directory_pin1<T: CardTransport>(
    card: &mut T,
    profile: &DirectoryAuthProfile,
) -> Result<CardPinParameters, CkRv> {
    if !profile.aod_path().is_absolute_from_mf() {
        card.select_application(profile.application_aid())
            .map_err(|_select_err| CKR_DEVICE_ERROR)?;
    }
    let aod = card
        .read_authentication_objects_at(profile.aod_path())
        .map_err(|_aod_err| CKR_DEVICE_ERROR)?;
    let pin_obj = aod
        .unique_by_auth_id(profile.pin1_auth_id())
        .ok_or(CKR_DEVICE_ERROR)?;
    if pin_obj.flags().unblocking_password() {
        return Err(CKR_DEVICE_ERROR);
    }
    let live = CardPinParameters::from_aod(profile.pin1().scheme(), pin_obj)
        .map_err(|_param_err| CKR_DEVICE_ERROR)?;
    if live != profile.pin1() {
        return Err(CKR_DEVICE_ERROR);
    }
    card.select_application(profile.application_aid())
        .map_err(|_select_err| CKR_DEVICE_ERROR)?;
    Ok(live)
}

/// Probe the live PIN1 retry state without consuming a retry.
#[cfg(test)]
pub(super) fn card_pin1_status(kind: &SlotKind) -> Result<PinStatus, CkRv> {
    card_pin1_status_with_profile(kind, &CardSessionProfile::Fineid, None).map(|(_, status)| status)
}

/// Probe the live PIN1 retry state under `profile`.
pub(crate) fn card_pin1_status_with_profile(
    kind: &SlotKind,
    profile: &CardSessionProfile,
    cache: Option<&Arc<Mutex<PinSafetyCache>>>,
) -> Result<(Option<PinReferenceScheme>, PinStatus), CkRv> {
    // A remote reader reports its own PIN1 state over an authenticated
    // pairing, and this computer has no card to ask. Reaching this arm
    // requires a host-admitted pairing, not a reader name.
    let Some(reader) = kind.local_reader() else {
        return Ok((None, PinStatus::Verified));
    };
    // Serialize the probe and its invalidation with login, signing and change.
    // A later login must never be destroyed by an earlier probe.
    let clear = |_: &CkRv| {
        if let Some(cache) = cache {
            clear_positive(cache);
        }
    };
    let lane = card_lane(reader).inspect_err(clear)?;
    let _turn = lane
        .lock()
        .map_err(|_| CKR_DEVICE_ERROR)
        .inspect_err(clear)?;
    let result = read_pin1_status(reader, profile);
    if let Some(cache) = cache {
        let mut cache = cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match result {
            Ok((scheme, status)) => cache.observe_pin1(Some(status), scheme),
            Err(_) => cache.clear_positive(),
        }
    }
    result.map(|(scheme, status)| (Some(scheme), status))
}

fn read_pin1_status(
    reader: &ReaderId,
    profile: &CardSessionProfile,
) -> Result<(PinReferenceScheme, PinStatus), CkRv> {
    let backend = PcscBackend;
    let mut card = backend
        .open_session(reader, ReaderAccessCap::Read)
        .map_err(|_open_err| CKR_DEVICE_ERROR)?;
    match profile {
        CardSessionProfile::Fineid
        | CardSessionProfile::FineidCitizen
        | CardSessionProfile::Accepted(_) => {
            card.select_pkcs15_application()
                .map_err(|_select_err| CKR_DEVICE_ERROR)?;
            card.pin1_status_and_scheme()
                .map_err(|_status_err| CKR_DEVICE_ERROR)
        }
        CardSessionProfile::Directory(directory) => {
            let live = confirm_live_directory_pin1(&mut card, directory)?;
            card.pin_status_for_parameters(&live)
                .map(|status| (live.scheme(), status))
                .map_err(|_status_err| CKR_DEVICE_ERROR)
        }
    }
}

/// The card lane of each local reader this process has signed or
/// logged in on, by reader name.
pub(crate) static CARD_LANES: Mutex<BTreeMap<ReaderId, Arc<Mutex<()>>>> =
    Mutex::new(BTreeMap::new());

/// Drop all per-reader card lane locks after `fork(2)`.
pub(crate) fn clear_card_lanes() {
    CARD_LANES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clear();
}

/// The card lane of `reader`: held by one PIN-bearing card operation at
/// a time, from before its PIN1 is checked out or verified until the
/// PIN1 is settled, so a concurrent operation on the same card waits
/// instead of finding the PIN1 out or interleaving its commands.
pub(super) fn card_lane(reader: &ReaderId) -> Result<Arc<Mutex<()>>, CkRv> {
    let mut lanes = CARD_LANES.lock().map_err(|_poisoned| CKR_DEVICE_ERROR)?;
    Ok(Arc::clone(lanes.entry(reader.clone()).or_default()))
}

/// Apply the shared retry floor to the PIN 1 status login and signing
/// read for the cache's sake, so a refusal is reported before the held
/// or typed value is consulted. The VERIFY applies the same rule itself
/// on its own probe; this is the same answer earlier, not a second
/// rule. A PIN 1 at one try left answers as locked, since this
/// module never spends the last attempt (on a three-try Estonian eID
/// card, two wrong entries drop the counter to one and hit this floor on
/// the next login, intentionally surfacing `CKR_PIN_LOCKED` rather than
/// risking lockout); a counter above the profile's limit or unreadable is
/// a device error. At no tries left or blocked the VERIFY goes to the
/// card, whose answer is reported.
pub(super) const fn pin1_verify_guard(
    status: PinStatus,
    scheme: PinReferenceScheme,
) -> Result<(), CkRv> {
    match check_retry_floor_with_scheme(FlooredCredential::Pin1, status, scheme) {
        Ok(()) => Ok(()),
        Err(refusal) => Err(retry_floor_rv(refusal)),
    }
}

/// The return value a retry-floor refusal answers: `CKR_PIN_LOCKED` at
/// one try left, `CKR_DEVICE_ERROR` at a counter the card did
/// not report.
pub(super) const fn retry_floor_rv(refusal: RetryFloorRefusal) -> CkRv {
    match refusal {
        RetryFloorRefusal::TriesBelowFloor { .. } => CKR_PIN_LOCKED,
        RetryFloorRefusal::CounterUnreadable { .. } => CKR_DEVICE_ERROR,
    }
}

/// Read the live card's binding serial for [`PinSafetyCache`].
///
/// Estonian login, signing and change use the validated document number
/// regardless of EF.TokenInfo availability. Re-select the application after
/// the MF-relative read. An unreadable or changed identity stops the operation
/// before a credential can be presented under a second cache key.
pub(super) fn live_token_serial_in_application<T: CardTransport>(
    card: &mut T,
    directory: Option<&DirectoryAuthProfile>,
    scheme: PinReferenceScheme,
) -> Result<ChipSerial, CkRv> {
    if scheme == PinReferenceScheme::Estonian {
        let number = card.read_document_number().map_err(|_| CKR_DEVICE_ERROR)?;
        match directory {
            Some(profile) if profile.document != number => {
                return Err(crate::ck::CKR_DEVICE_REMOVED);
            }
            Some(profile) => card.select_application(profile.application_aid()),
            None => card.select_pkcs15_application(),
        }
        .map_err(|_| CKR_DEVICE_ERROR)?;
        return Ok(ChipSerial::new(number.as_str().to_owned()));
    }
    let info = card.read_token_info().map_err(|_| CKR_DEVICE_ERROR)?;
    info.serial_number_hex()
        .cloned()
        .map(render_chip_serial)
        .filter(|serial| !serial.as_str().is_empty())
        .ok_or(CKR_DEVICE_ERROR)
}

/// Clear any positively cached PIN1 without touching rejection memory.
pub(super) fn clear_positive(pin_cache: &Arc<Mutex<PinSafetyCache>>) {
    pin_cache
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clear_positive();
}
