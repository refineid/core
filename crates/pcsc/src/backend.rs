// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Desktop PC/SC [`ReaderBackend`] implementation, reader identity/escape
//! helpers, and card presence monitoring.

use alloc::ffi::CString;

use pcsc::{Context, Protocols, ReaderState, ShareMode, State};

use crate::card::{PcscCard, PcscError, connect_resilient, establish_context};
use crate::reader::{ReaderAccessCap, ReaderBackend, ReaderId, ReaderInfo};
use crate::{connect, list_readers};

/// Windows `SCARD_CTL_CODE(3500)` (`0031_0000h + 3500 * 4`) for CCID
/// vendor escape commands (ACR1581U Reference Manual s5.1.4).
const CCID_ESCAPE_CONTROL_CODE_WINDOWS: pcsc::ffi::DWORD = 0x0031_36B0;

/// pcsc-lite and Apple PC/SC `SCARD_CTL_CODE(3500)` (`4200_0000h + 3500`)
/// for CCID vendor escape commands.
const CCID_ESCAPE_CONTROL_CODE_PCSC_LITE: pcsc::ffi::DWORD = 0x4200_0DAC;

/// pcsc-lite `IOCTL_SMARTCARD_VENDOR_IFD_EXCHANGE` (`SCARD_CTL_CODE(1)`),
/// whitelisted as the sole escape route by some stacks.
const VENDOR_IFD_EXCHANGE_CONTROL_CODE: pcsc::ffi::DWORD = 0x4200_0001;

/// Receive buffer capacity for a single CCID vendor escape response.
const CCID_ESCAPE_RECV_BUF_BYTES: usize = 300;
/// Receive buffer capacity for `SCARD_ATTR_VENDOR_NAME`.
const VENDOR_NAME_BUFFER_BYTES: usize = 128;
/// Receive buffer capacity for `SCARD_ATTR_VENDOR_IFD_VERSION`.
const IFD_VERSION_BUFFER_BYTES: usize = size_of::<u32>();
/// Extra `ReaderState` slot reserved for the `PnP` pseudo-reader.
const PNP_NOTIFICATION_SLOTS: usize = 1;

/// Send a vendor escape command to the reader itself over a direct-mode
/// (card-less) connection and return the raw response bytes, falling back
/// to a shared card connection on stacks that reject direct-mode control.
///
/// # Errors
/// Context, connect, or `SCardControl` failure.
pub fn reader_escape(reader: &ReaderId, command: &[u8]) -> Result<Vec<u8>, PcscError> {
    let ctx = establish_context()?;
    let cstr = CString::new(reader.as_str())
        .map_err(|_| PcscError::Transport("reader name has interior NUL".to_owned()))?;
    let mut recv = [0_u8; CCID_ESCAPE_RECV_BUF_BYTES];
    let mut exchange = |card: &pcsc::Card| {
        try_escape_codes(|code| card.control(code, command, &mut recv).map(<[u8]>::to_vec))
    };
    if let Ok(card) = ctx.connect(&cstr, ShareMode::Direct, Protocols::UNDEFINED)
        && let Some(reply) = exchange(&card)?
    {
        return Ok(reply);
    }
    if let Some(card) = connect_resilient(&ctx, &cstr)?
        && let Some(reply) = exchange(&card)?
    {
        return Ok(reply);
    }
    Err(PcscError::Transport(
        "reader escape rejected on every control route (SCardControl blocked?)".to_owned(),
    ))
}

// pcsc-lite returns SCARD_E_UNSUPPORTED_FEATURE for an unknown control
// code. Only a rejected control route is safe to retry. A transport
// failure may follow a write that already reached the reader.
pub(super) fn try_escape_codes<T>(
    mut send: impl FnMut(pcsc::ffi::DWORD) -> Result<T, pcsc::Error>,
) -> Result<Option<T>, pcsc::Error> {
    for code in [
        CCID_ESCAPE_CONTROL_CODE_PCSC_LITE,
        CCID_ESCAPE_CONTROL_CODE_WINDOWS,
        VENDOR_IFD_EXCHANGE_CONTROL_CODE,
    ] {
        match send(code) {
            Ok(reply) => return Ok(Some(reply)),
            Err(
                pcsc::Error::InvalidValue
                | pcsc::Error::InvalidParameter
                | pcsc::Error::UnsupportedFeature,
            ) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(None)
}

/// Reader names paired with card-present flags, as sampled by
/// [`presence_signature`]. Two signatures compare equal exactly when the
/// same readers are attached and the same slots hold a card.
pub type PresenceSignature = Vec<(String, bool)>;

/// Sample the current reader / card-presence signature using
/// `SCardGetStatusChange` presence probes only — no card handle is ever
/// opened, so sampling cannot disturb a peer mid-operation.
///
/// # Errors
/// PC/SC service unavailable or platform-level failure.
pub fn presence_signature() -> Result<PresenceSignature, PcscError> {
    Ok(PcscBackend
        .enumerate()?
        .into_iter()
        .map(|info| (info.id.as_str().to_owned(), info.card_present))
        .collect())
}

/// Block until the reader set or card presence differs from `baseline`, or
/// `timeout` elapses. `Ok(true)` means the signature changed; `Ok(false)`
/// means the wait timed out.
///
/// Parks inside `SCardGetStatusChange` (readers plus the `PnP`
/// pseudo-reader) without opening any card handle.
///
/// # Errors
/// PC/SC service unavailable or platform-level failure.
pub fn wait_for_presence_change(
    baseline: &[(String, bool)],
    timeout: core::time::Duration,
) -> Result<bool, PcscError> {
    if presence_signature()? != baseline {
        return Ok(true);
    }
    let ctx = establish_context()?;
    let names = list_readers(&ctx)?;
    let mut states = Vec::with_capacity(names.len().saturating_add(PNP_NOTIFICATION_SLOTS));
    states.push(ReaderState::new(pcsc::PNP_NOTIFICATION(), State::UNAWARE));
    for name in &names {
        let cstr = CString::new(name.as_str())
            .map_err(|_| PcscError::Transport("reader name has interior NUL".to_owned()))?;
        states.push(ReaderState::new(cstr, State::UNAWARE));
    }
    match ctx.get_status_change(core::time::Duration::ZERO, &mut states) {
        Ok(()) | Err(pcsc::Error::Timeout) => {}
        Err(e) => return Err(e.into()),
    }
    for state in &mut states {
        state.sync_current_state();
    }
    match ctx.get_status_change(timeout, &mut states) {
        Ok(()) => Ok(presence_signature()? != baseline),
        Err(pcsc::Error::Timeout) => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// Reader (IFD) hardware version from `SCARD_ATTR_VENDOR_IFD_VERSION`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IfdVersion {
    /// Version major.
    pub major: u8,
    /// Version minor.
    pub minor: u8,
}

/// Reader identity attributes for one physical device.
#[derive(Debug, Clone, Default)]
pub struct ReaderIdentity {
    /// `SCARD_ATTR_VENDOR_NAME`: the reader vendor, trimmed.
    pub vendor_name: Option<String>,
    /// `SCARD_ATTR_VENDOR_IFD_VERSION`, parsed.
    pub ifd_version: Option<IfdVersion>,
}

struct UnvalidatedReaderIdentity<'a> {
    vendor: Option<&'a [u8]>,
    version: Option<&'a [u8]>,
}

impl UnvalidatedReaderIdentity<'_> {
    fn validated(self) -> ReaderIdentity {
        // Accept an unterminated string or trailing NUL padding. Data
        // after a terminator must never become part of a displayed name.
        let vendor_name = self.vendor.and_then(|bytes| {
            let end = bytes
                .iter()
                .position(|byte| *byte == 0)
                .unwrap_or(bytes.len());
            let (text, padding) = bytes.split_at(end);
            let name = str::from_utf8(text).ok()?.trim_matches(' ');
            if name.is_empty()
                || name.chars().any(char::is_control)
                || padding.iter().any(|byte| *byte != 0)
            {
                return None;
            }
            Some(name.to_owned())
        });
        // WinSCard SCardGetAttrib, SCARD_ATTR_VENDOR_IFD_VERSION.
        // One native DWORD, major and minor above the build word.
        let ifd_version = self.version.and_then(|bytes| {
            let word = u32::from_ne_bytes(bytes.try_into().ok()?);
            let [major, minor, ..] = word.to_be_bytes();
            Some(IfdVersion { major, minor })
        });
        ReaderIdentity {
            vendor_name,
            ifd_version,
        }
    }
}

impl PcscCard {
    /// Read attributes from the existing shared session. A second,
    /// direct-mode handle can make Windows report UNAVAILABLE and
    /// advance the event counter even though the same card remains.
    #[must_use]
    pub fn reader_identity(&self) -> ReaderIdentity {
        let card = &self.card;
        let mut vendor_buf = [0_u8; VENDOR_NAME_BUFFER_BYTES];
        let mut version_buf = [0_u8; IFD_VERSION_BUFFER_BYTES];
        UnvalidatedReaderIdentity {
            vendor: card
                .get_attribute(pcsc::Attribute::VendorName, &mut vendor_buf)
                .ok(),
            version: card
                .get_attribute(pcsc::Attribute::VendorIfdVersion, &mut version_buf)
                .ok(),
        }
        .validated()
    }
}

/// One reader's state as `SCardGetStatusChange` reports it now.
pub struct ReaderStatus {
    /// A card is in the reader.
    card_present: bool,
    /// A card is physically in the reader but did not answer reset (`SCARD_STATE_MUTE`).
    card_mute: bool,
    /// Another client has a shared or exclusive connection.
    busy: bool,
    /// The reader's card insertion and removal count
    /// ([`ReaderInfo::card_events`]).
    card_events: u32,
}

// The Windows Hello software credential presents the Microsoft BTFY
// profile even without a physical insertion. Restrict this exception to
// the numbered system reader AND its complete answer to reset.
const HELLO_ATR: &[u8] = &[
    0x3b, 0x8d, 0x01, 0x80, 0xfb, 0xa0, 0x00, 0x00, 0x03, 0x97, 0x42, 0x54, 0x46, 0x59, 0x04, 0x01,
    0xcf,
];

fn numbered_interface(reader: &str, prefix: &str) -> bool {
    reader
        .strip_prefix(prefix)
        .is_some_and(|number| !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit()))
}

// ACS ACR1581U reference manual, reader block diagram: the security access module
// is internal. Its empty socket can report PRESENT | MUTE. Do not
// probe or power-cycle it as a user document, even with an ATR.
fn internal_sam(reader: &str) -> bool {
    numbered_interface(reader, "ACS ACR1581 1S Dual Reader SAM ")
}

fn hello_credential(reader: &str, status: &ReaderStatus, atr: &[u8]) -> bool {
    status.card_present
        && !status.card_mute
        && atr == HELLO_ATR
        && numbered_interface(reader, "Windows Hello for Business ")
}

/// Query the named reader's state once, without waiting for a change.
fn reader_status(ctx: &Context, reader: &str) -> Result<Option<ReaderStatus>, PcscError> {
    let (state, answered) = query_reader(ctx, reader)?;
    ReaderStatus::from_pcsc(&state, answered)
}

fn query_reader(ctx: &Context, reader: &str) -> Result<(ReaderState, bool), PcscError> {
    let cstr = CString::new(reader)
        .map_err(|e| PcscError::Transport(format!("reader name has interior NUL: {e}")))?;
    let mut states = [ReaderState::new(cstr, State::UNAWARE)];
    let answered = match ctx.get_status_change(core::time::Duration::ZERO, &mut states) {
        Ok(()) => true,
        Err(pcsc::Error::Timeout) => false,
        Err(e) => return Err(e.into()),
    };
    let [state] = states;
    Ok((state, answered))
}

fn decode_status(
    answered: bool,
    event: State,
    card_events: u32,
) -> Result<ReaderStatus, PcscError> {
    // An unanswered zero-wait query has no presence or event count. Never
    // interpret that initial state as evidence that the slot is empty.
    if !answered && !event.contains(State::CHANGED) {
        return Err(PcscError::Pcsc(pcsc::Error::Timeout));
    }
    if event.intersects(State::UNAVAILABLE | State::UNKNOWN | State::IGNORE)
        || event.contains(State::PRESENT) == event.contains(State::EMPTY)
    {
        return Err(PcscError::Pcsc(pcsc::Error::ReaderUnavailable));
    }
    let card_present = event.contains(State::PRESENT);
    Ok(ReaderStatus {
        card_present,
        card_mute: card_present && event.contains(State::MUTE),
        busy: event.intersects(State::INUSE | State::EXCLUSIVE),
        card_events,
    })
}

impl ReaderStatus {
    fn same_insertion(&self, observed: &ReaderInfo) -> bool {
        observed.card_present
            && observed.card_mute
            && observed.card_events != 0
            && self.card_present
            && self.card_events == observed.card_events
    }

    fn eligible_for_wake(&self, observed: &ReaderInfo) -> bool {
        self.same_insertion(observed) && self.card_mute && !self.busy
    }

    /// Exclude known internal modules before building a status query or
    /// wait set. Unknown names still require a live status observation.
    #[must_use]
    pub fn is_internal_slot(reader: &str) -> bool {
        cfg!(windows) && internal_sam(reader)
    }

    /// Interpret a single slot from a PC/SC inventory without another query.
    /// Pass whether the status call answered rather than timing out. An
    /// individual changed state is also evidence of an answer.
    ///
    /// On Windows, exclude software credentials and internal security
    /// modules. Empty and mute document slots stay in the inventory.
    ///
    /// # Errors
    /// Returns an error for an unanswered, ignored or ambiguous state.
    pub fn from_pcsc(state: &ReaderState, answered: bool) -> Result<Option<Self>, PcscError> {
        if state.name().to_str().is_ok_and(Self::is_internal_slot) {
            return Ok(None);
        }
        let status = decode_status(answered, state.event_state(), state.event_count())?;
        if cfg!(windows)
            && let Ok(reader) = state.name().to_str()
            && hello_credential(reader, &status, state.atr())
        {
            return Ok(None);
        }
        Ok(Some(status))
    }

    /// The insertion and removal count from this observation, including
    /// zero on readers without a usable counter.
    #[must_use]
    pub const fn card_events(&self) -> u32 {
        self.card_events
    }

    /// A mute card is still present and must count for reader selection.
    #[must_use]
    pub const fn card_present(&self) -> bool {
        self.card_present
    }

    fn occupied_events(&self) -> Result<u32, PcscError> {
        self.card_present
            .then_some(self.card_events)
            .ok_or(PcscError::Pcsc(pcsc::Error::NoSmartcard))
    }
}

/// Default desktop PC/SC reader backend implementation.
#[derive(Debug, Default, Clone, Copy)]
pub struct PcscBackend;

/// No other occupied reader may be involved, even when the caller
/// selected one by name. This is a power-up, not a card selection.
fn sole_mute_insertion(slots: &[ReaderInfo], observed: &ReaderInfo) -> bool {
    let mut occupied = slots.iter().filter(|slot| slot.card_present);
    occupied.next().is_some_and(|slot| {
        slot.id == observed.id && slot.card_mute && slot.card_events == observed.card_events
    }) && occupied.next().is_none()
}

impl PcscBackend {
    /// Observe slots with their public reset profiles in one status query per
    /// slot. No card connection or application selection is made.
    ///
    /// # Errors
    /// Returns the same inventory failures as [ReaderBackend::enumerate].
    pub fn enumerate_with_atr(
        &self,
    ) -> Result<Vec<(ReaderInfo, Option<refineid_atr::Atr>)>, PcscError> {
        Self::observe_slots(|slot, bytes| {
            let atr = if slot.card_present && !slot.card_mute {
                refineid_atr::Atr::new(bytes).ok()
            } else {
                None
            };
            (slot, atr)
        })
    }

    fn observe_slots<T>(
        mut project: impl FnMut(ReaderInfo, &[u8]) -> T,
    ) -> Result<Vec<T>, PcscError> {
        let ctx = establish_context()?;
        let names = list_readers(&ctx)?;
        let mut out = Vec::with_capacity(names.len());
        for name in names {
            let (state, answered) = query_reader(&ctx, &name)?;
            let Some(status) = ReaderStatus::from_pcsc(&state, answered)? else {
                continue;
            };
            out.push(project(
                ReaderInfo {
                    id: ReaderId::new(name),
                    card_present: status.card_present,
                    card_mute: status.card_mute,
                    card_events: status.card_events,
                },
                state.atr(),
            ));
        }
        Ok(out)
    }

    /// Ask PC/SC to power a single, idle, mute insertion for public inspection.
    /// PC/SC Lite can leave an insertion unpowered until SCardConnect.
    /// This performs one shared connect without a transaction, APDU or
    /// protocol retry. Release uses LEAVE_CARD. If both release attempts
    /// fail, the PC/SC binding can reset on drop and we return an error.
    /// A missing event
    /// counter cannot establish continuity. Success never authenticates the
    /// card: discover its identity afresh before doing anything with it.
    ///
    /// # Errors
    /// Returns the PC/SC error on a failed status query, connection or release.
    pub fn wake_mute_for_inspection(&self, observed: &ReaderInfo) -> Result<bool, PcscError> {
        if !observed.card_present
            || !observed.card_mute
            || observed.card_events == 0
            || !sole_mute_insertion(&self.enumerate()?, observed)
        {
            return Ok(false);
        }
        let ctx = establish_context()?;
        let name = observed.id.as_str();
        let Some(before) = reader_status(&ctx, name)? else {
            return Ok(false);
        };
        if !before.eligible_for_wake(observed) {
            return Ok(false);
        }
        let reader = CString::new(name)
            .map_err(|_| PcscError::Transport("reader name has interior NUL".to_owned()))?;
        let card = ctx.connect(&reader, ShareMode::Shared, Protocols::ANY)?;
        crate::card::release_public(card)?;
        Ok(reader_status(&ctx, name)?
            .is_some_and(|after| after.same_insertion(observed) && !after.card_mute))
    }
}

impl ReaderBackend for PcscBackend {
    type Transport = PcscCard;
    type Error = PcscError;

    fn enumerate(&self) -> Result<Vec<ReaderInfo>, Self::Error> {
        Self::observe_slots(|slot, _| slot)
    }

    fn card_events(&self, reader: &ReaderId) -> Result<u32, Self::Error> {
        let ctx = establish_context()?;
        reader_status(&ctx, reader.as_str())?
            .ok_or(PcscError::Pcsc(pcsc::Error::NoSmartcard))?
            .occupied_events()
    }

    fn open_exclusive(
        &self,
        reader: &ReaderId,
        access: ReaderAccessCap,
    ) -> Result<Self::Transport, Self::Error> {
        let ctx = establish_context()?;
        connect(&ctx, reader.as_str(), access)?.ok_or(PcscError::Pcsc(pcsc::Error::NoSmartcard))
    }
}

#[cfg(test)]
mod tests;
