// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Hardware reader backend trait, reader identifiers, and multi-card-safe
//! reader selection.

use refineid_apdu::CardTransport;

/// Stand-in identifier for a PC/SC reader.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReaderId(pub String);

impl ReaderId {
    /// Wrap a platform-reported reader name.
    #[must_use]
    pub const fn new(name: String) -> Self {
        Self(name)
    }

    /// Borrow the underlying reader-name string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Read-only metadata about a connected reader.
#[derive(Debug, Clone)]
pub struct ReaderInfo {
    /// Platform-reported reader name.
    pub id: ReaderId,
    /// Whether a card is currently presented in this reader.
    pub card_present: bool,
    /// Whether the presented card failed to answer power-up/ATR reset
    /// (`SCARD_STATE_MUTE`). Only meaningful when `card_present` is `true`.
    pub card_mute: bool,
    /// How many card insertions and removals the platform has counted
    /// for this reader: the event counter `SCardGetStatusChange` reports
    /// in the upper half of `dwEventState`. A change between two reads
    /// means a card arrived or left in between; a platform that keeps no
    /// count reports zero throughout.
    pub card_events: u32,
}

/// Access permission requested when opening a card on a reader.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReaderAccessCap {
    /// Card-public reads only (eMRTD via PACE, ATR-derived metadata,
    /// cert reads). A credential command is refused on the session.
    Read,
    /// A PIN-bearing command sequence: the session may enter
    /// [`crate::PcscCard::pin_sequence`], one transaction for the whole
    /// sequence, ended with a card reset.
    PinSequence,
}

/// Hardware reader backend trait.
pub trait ReaderBackend {
    /// Transport type returned when opening a card session.
    type Transport: CardTransport;
    /// Error type for reader backend operations.
    type Error: core::fmt::Debug + core::fmt::Display;

    /// Enumerate all visible readers and their card-present status.
    fn enumerate(&self) -> Result<Vec<ReaderInfo>, Self::Error>;

    /// The current insertion and removal count of an occupied reader,
    /// as [`ReaderInfo::card_events`] reports it. Equal counts cannot
    /// rule out a swap on platforms without event counters.
    ///
    /// # Errors
    /// The reader has no card or its state cannot be confirmed.
    fn card_events(&self, reader: &ReaderId) -> Result<u32, Self::Error>;

    /// Open a session on the named reader for `access`. The PC/SC
    /// backend connects in shared mode; `access` decides whether
    /// the session may run a PIN sequence.
    fn open_exclusive(
        &self,
        reader: &ReaderId,
        access: ReaderAccessCap,
    ) -> Result<Self::Transport, Self::Error>;

    /// Open a session on the named reader. Defaults to `open_exclusive`.
    fn open_session(
        &self,
        reader: &ReaderId,
        access: ReaderAccessCap,
    ) -> Result<Self::Transport, Self::Error> {
        self.open_exclusive(reader, access)
    }
}

/// Errors surfaced by `pick_single_reader` when the count of
/// card-present readers can't be reduced to exactly one
/// unambiguously.
///
/// The rule the picker enforces is the project's universal
/// multi-card-safety policy: when more than one card is
/// inserted across the connected readers, the caller MUST
/// disambiguate via `--reader SUBSTR`. The picker never guesses;
/// guessing could fire a card-state-changing APDU (PIN verify,
/// signature, PUK rotation) against the wrong physical card.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum ReaderPickError {
    /// `backend.enumerate()` returned no readers at all.
    NoReaders,
    /// One or more readers connected, none with a card inserted.
    NoCardPresent,
    /// More than one card-present reader, and the caller didn't
    /// supply a `--reader` filter. `available` lists every
    /// card-present reader name so the caller can surface an
    /// actionable error message.
    MultipleReadersNoFilter {
        /// Connected card-present reader names. Tier 0
        /// `Vec<String>`; presentational.
        available: Vec<String>,
    },
    /// `filter` was supplied but matched no card-present reader.
    NoMatchingReader {
        /// The filter string the operator supplied. Tier 0
        /// `String`; presentational.
        filter: String,
        /// Connected card-present reader names presented back
        /// so the operator can correct the filter.
        available: Vec<String>,
    },
    /// `filter` was supplied and matched more than one
    /// card-present reader. The caller has to narrow it.
    AmbiguousFilter {
        /// The filter string the operator supplied.
        filter: String,
        /// Card-present reader names that matched the filter.
        matched: Vec<String>,
    },
    /// Cards are inserted, but none of them respond as FINEID
    /// when probed (no SELECT PKCS#15 success). Surfaced only
    /// by `pkcs15::pick_fineid_reader`, which probes
    /// every card-present reader to skip non-FINEID tokens like
    /// YubiKey-in-CCID-mode.
    NoFineidCard {
        /// Card-present reader names that didn't respond as
        /// FINEID. Helps the operator see which readers had
        /// non-FINEID tokens.
        available: Vec<String>,
    },
    /// A public transaction failed, so selection cannot exclude this reader.
    ReadFailed {
        /// Reader whose inspection could not be completed.
        reader: ReaderId,
    },
    /// Every card-present reader reported `SCARD_STATE_MUTE` (the card
    /// is physically seated but failed to answer power-up/ATR reset, e.g.
    /// wrong orientation, dirty pads, or unresponsive chip).
    CardMute {
        /// Reader names holding a mute card.
        available: Vec<String>,
    },
}

impl core::fmt::Display for ReaderPickError {
    #[expect(
        clippy::use_debug,
        reason = "operator-supplied --reader filter strings are rendered with Debug-quoting so whitespace-only / empty / control-character inputs surface visibly in diagnostics; `{filter}` would silently drop those distinctions"
    )]
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NoReaders => write!(f, "no PC/SC readers connected"),
            Self::NoCardPresent => write!(f, "no card present in any reader"),
            Self::MultipleReadersNoFilter { available } => write!(
                f,
                "{} cards present; pass --reader SUBSTR to pick one: [{}]",
                available.len(),
                available.join(", ")
            ),
            Self::NoMatchingReader { filter, available } => write!(
                f,
                "no card-present reader matched --reader {filter:?}; \
                 connected card-present readers: [{}]",
                available.join(", ")
            ),
            Self::AmbiguousFilter { filter, matched } => write!(
                f,
                "--reader {filter:?} matched more than one card-present reader: \
                 [{}] -- narrow the substring",
                matched.join(", ")
            ),
            Self::NoFineidCard { available } => write!(
                f,
                "no FINEID-format card responded to probe; readers had cards \
                 but none accepted SELECT PKCS#15: [{}]",
                available.join(", ")
            ),
            Self::ReadFailed { reader } => {
                write!(f, "card inspection failed on {}", reader.as_str())
            }
            Self::CardMute { available } => write!(
                f,
                "card is physically present but did not answer reset (MUTE) \
                 -- check card orientation or contacts: [{}]",
                available.join(", ")
            ),
        }
    }
}

impl core::error::Error for ReaderPickError {}

/// Operator-supplied reader-name substring filter, typed at the
/// trust boundary.
///
/// Used by the `--reader SUBSTR` CLI option and by the
/// programmatic picker entry points to narrow which card-present
/// reader the operation targets. The constructor is the single
/// place an arbitrary string crosses into "matches an actual
/// reader name" semantics.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ReaderFilter(String);

impl ReaderFilter {
    /// Wrap an owned filter string. No structural validation:
    /// the substring will be matched against
    /// `ReaderInfo::id.as_str().contains(filter)`, so an empty
    /// string matches every reader (which is rarely useful, but
    /// not an error -- callers usually skip the filter
    /// altogether for that case).
    #[must_use]
    pub fn new<S: AsRef<str>>(s: S) -> Self {
        Self(s.as_ref().to_owned())
    }

    /// Borrow the underlying filter string for matching.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl core::fmt::Display for ReaderFilter {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Pick exactly one card-present reader, enforcing the project's
/// universal multi-card-safety rule.
pub fn pick_single_reader<B: ReaderBackend>(
    backend: &B,
    filter: Option<ReaderFilter>,
) -> Result<ReaderId, ReaderPickError>
where
    B::Error: core::fmt::Display,
{
    let readers = backend
        .enumerate()
        .map_err(|_backend_err| ReaderPickError::NoReaders)?;
    pick_observed_reader(readers, filter)
}

/// Apply the single-card rule to the same snapshot used for insertion tracking.
///
/// # Errors
/// Reject absent, unresponsive or ambiguous candidates.
pub fn pick_observed_reader(
    readers: Vec<ReaderInfo>,
    filter: Option<ReaderFilter>,
) -> Result<ReaderId, ReaderPickError> {
    if readers.is_empty() {
        return Err(ReaderPickError::NoReaders);
    }
    let present: Vec<ReaderInfo> = readers.into_iter().filter(|r| r.card_present).collect();
    if present.is_empty() {
        return Err(ReaderPickError::NoCardPresent);
    }
    let responsive: Vec<ReaderInfo> = present.iter().filter(|r| !r.card_mute).cloned().collect();
    if responsive.is_empty() {
        return Err(ReaderPickError::CardMute {
            available: present
                .into_iter()
                .map(|r| r.id.as_str().to_owned())
                .collect(),
        });
    }

    filter.map_or_else(
        || match responsive.as_slice() {
            [single] => Ok(single.id.clone()),
            many => Err(ReaderPickError::MultipleReadersNoFilter {
                available: many.iter().map(|r| r.id.as_str().to_owned()).collect(),
            }),
        },
        |f| {
            let needle = f.as_str();
            let matched: Vec<&ReaderInfo> = responsive
                .iter()
                .filter(|r| r.id.as_str().contains(needle))
                .collect();
            match matched.as_slice() {
                [] => Err(ReaderPickError::NoMatchingReader {
                    filter: needle.to_owned(),
                    available: responsive
                        .iter()
                        .map(|r| r.id.as_str().to_owned())
                        .collect(),
                }),
                [single] => Ok(single.id.clone()),
                many => Err(ReaderPickError::AmbiguousFilter {
                    filter: needle.to_owned(),
                    matched: many.iter().map(|r| r.id.as_str().to_owned()).collect(),
                }),
            }
        },
    )
}

/// Extension trait that hosts the multi-card-safety picker on
/// every [`ReaderBackend`].
pub trait ReaderBackendOps: ReaderBackend
where
    Self::Error: core::fmt::Display,
{
    /// See [`pick_single_reader`].
    ///
    /// # Errors
    /// As for [`pick_single_reader`].
    fn pick_single_reader(&self, filter: Option<ReaderFilter>) -> Result<ReaderId, ReaderPickError>
    where
        Self: Sized,
    {
        pick_single_reader(self, filter)
    }
}

impl<B: ReaderBackend + ?Sized> ReaderBackendOps for B where B::Error: core::fmt::Display {}
