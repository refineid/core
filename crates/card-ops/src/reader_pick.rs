// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! FINEID, Estonian eID, and contactless (PACE-first) reader selection over
//! [`refineid_pcsc`].

use core::fmt;

use refineid_cms::identity::SubjectIdentity;
use refineid_cms::x509::{Certificate, OwnedCert};
use refineid_pace::read_card_access;
use refineid_pcsc::{
    CardInsertion, ReaderAccessCap, ReaderBackend, ReaderFilter, ReaderId, ReaderInfo,
    ReaderPickError, SmartCardAdapter,
};
use refineid_pkcs15::{
    CertSlot as CoreCertSlot, Pkcs15Ops as _, PrintedSerial, derive_printed_serial,
    render_chip_serial,
};

/// Cardholder subject identity paired with the card's printed serial number.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CredentialIdentity {
    /// Subject attributes extracted from the authentication certificate.
    pub subject: SubjectIdentity,
    /// Printed card serial derived from `EF.TokenInfo`, when available.
    pub printed_serial: Option<PrintedSerial>,
}

impl CredentialIdentity {
    /// Constructs an empty identity.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Constructs an identity from certificate subject attributes.
    #[must_use]
    pub const fn from_subject(subject: SubjectIdentity) -> Self {
        Self {
            subject,
            printed_serial: None,
        }
    }

    /// Attaches the card's printed serial and returns `self`.
    #[must_use]
    pub fn with_printed_serial(mut self, serial: PrintedSerial) -> Self {
        self.printed_serial = Some(serial);
        self
    }

    /// Best available serial for human-facing render paths.
    #[must_use]
    pub fn best_serial(&self) -> Option<&str> {
        self.printed_serial.as_deref()
    }

    /// Surname and given names, space-separated.
    #[must_use]
    pub fn person_string(&self) -> String {
        self.subject.person_string()
    }

    /// Holder line for window display: person name followed by organization
    /// when present.
    #[must_use]
    pub fn holder_line(&self) -> String {
        self.subject.holder_line()
    }
}

impl fmt::Display for CredentialIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let subject = self.subject.to_string();
        match (subject.is_empty(), self.best_serial()) {
            (false, Some(serial)) if !serial.is_empty() => write!(f, "{subject} {serial}"),
            (false, _) => f.write_str(&subject),
            (true, Some(serial)) => f.write_str(serial),
            (true, None) => Ok(()),
        }
    }
}

/// Output of [`pick_fineid_reader`]: a matched reader plus the best-effort
/// identity of the card currently inserted in it.
#[derive(Debug, Clone)]
pub struct FineidReaderPick {
    /// PC/SC reader id of the matched reader.
    pub reader_id: ReaderId,
    /// Credential identity captured at pick time.
    pub identity: CredentialIdentity,
}

/// Extracts a [`CredentialIdentity`] from a parsed X.509 certificate's subject.
#[must_use]
pub fn identity_from_certificate(certificate: &Certificate<'_>) -> CredentialIdentity {
    CredentialIdentity::from_subject(certificate.subject.subject_identity())
}

/// Distinguishes mute/unseated cards from responsive non-FINEID tokens when
/// no card-present reader yielded a candidate.
fn no_candidate_error(present: &[ReaderInfo], all_names: Vec<String>) -> ReaderPickError {
    if !present.is_empty() && present.iter().all(|info| info.card_mute) {
        ReaderPickError::CardMute {
            available: all_names,
        }
    } else {
        ReaderPickError::NoFineidCard {
            available: all_names,
        }
    }
}

/// Picks exactly one FINEID or Estonian eID contact reader, enforcing
/// multi-card safety.
///
/// Probes every card-present reader with `SELECT PKCS#15` + `EF.TokenInfo` so
/// non-PKCS#15 tokens (such as CCID security keys) are skipped before
/// ambiguity checks.
///
/// # Errors
/// Returns [`ReaderPickError`] when no readers, no cards, no FINEID/EstEID
/// cards, or ambiguous / unmatched readers are found.
pub fn pick_fineid_reader<B: ReaderBackend>(
    backend: &B,
    filter: Option<&ReaderFilter>,
) -> Result<FineidReaderPick, ReaderPickError>
where
    B::Error: fmt::Display,
{
    pick_fineid_insertion(backend, filter).map(|(picked, _)| picked)
}

pub(crate) fn pick_fineid_insertion<B: ReaderBackend>(
    backend: &B,
    filter: Option<&ReaderFilter>,
) -> Result<(FineidReaderPick, CardInsertion), ReaderPickError>
where
    B::Error: fmt::Display,
{
    let readers = backend
        .enumerate()
        .map_err(|_backend_err| ReaderPickError::NoReaders)?;
    if readers.is_empty() {
        return Err(ReaderPickError::NoReaders);
    }
    let mut adapter = SmartCardAdapter::default();
    adapter.observe(&readers);
    let present: Vec<ReaderInfo> = readers.into_iter().filter(|r| r.card_present).collect();
    if present.is_empty() {
        return Err(ReaderPickError::NoCardPresent);
    }

    let mut all_names: Vec<String> = Vec::with_capacity(present.len());
    let mut probed: Vec<(ReaderInfo, CredentialIdentity)> = Vec::with_capacity(present.len());
    for info in &present {
        all_names.push(info.id.as_str().to_owned());
        if info.card_mute {
            continue;
        }
        if let Some(identity) = probe_fineid_identity(backend, &info.id) {
            probed.push((info.clone(), identity));
        }
    }

    if probed.is_empty() {
        return Err(no_candidate_error(&present, all_names));
    }

    let matched: Vec<&(ReaderInfo, CredentialIdentity)> = filter.map_or_else(
        || probed.iter().collect(),
        |f| {
            let needle = f.as_str();
            probed
                .iter()
                .filter(|(r, _)| r.id.as_str().contains(needle))
                .collect()
        },
    );

    let winner = match (filter, matched.as_slice()) {
        (_, [single]) => *single,
        (Some(f), []) => {
            return Err(ReaderPickError::NoMatchingReader {
                filter: f.as_str().to_owned(),
                available: probed
                    .iter()
                    .map(|(r, _)| r.id.as_str().to_owned())
                    .collect(),
            });
        }
        (Some(f), many) => {
            return Err(ReaderPickError::AmbiguousFilter {
                filter: f.as_str().to_owned(),
                matched: many.iter().map(|(r, _)| r.id.as_str().to_owned()).collect(),
            });
        }
        (None, many) => {
            return Err(ReaderPickError::MultipleReadersNoFilter {
                available: many.iter().map(|(r, _)| r.id.as_str().to_owned()).collect(),
            });
        }
    };

    let insertion = adapter
        .insertion(&winner.0.id)
        .cloned()
        .ok_or(ReaderPickError::NoCardPresent)?;
    Ok((
        FineidReaderPick {
            reader_id: winner.0.id.clone(),
            identity: winner.1.clone(),
        },
        insertion,
    ))
}

/// Enumerates every card-present contact reader carrying a FINEID or Estonian
/// eID PKCS#15 application, paired with its best-effort [`CredentialIdentity`].
///
/// Non-PKCS#15 tokens (such as CCID security keys) are skipped. When `filter`
/// is given, only matching reader names are returned.
///
/// # Errors
/// Returns [`ReaderPickError`] when no readers, no cards, no FINEID/EstEID
/// cards, or no readers matching `filter` are found.
pub fn enumerate_fineid_readers<B: ReaderBackend>(
    backend: &B,
    filter: Option<&ReaderFilter>,
) -> Result<Vec<FineidReaderPick>, ReaderPickError>
where
    B::Error: fmt::Display,
{
    let readers = backend
        .enumerate()
        .map_err(|_backend_err| ReaderPickError::NoReaders)?;
    if readers.is_empty() {
        return Err(ReaderPickError::NoReaders);
    }
    let present: Vec<ReaderInfo> = readers.into_iter().filter(|r| r.card_present).collect();
    if present.is_empty() {
        return Err(ReaderPickError::NoCardPresent);
    }

    let mut all_names: Vec<String> = Vec::with_capacity(present.len());
    let mut probed: Vec<FineidReaderPick> = Vec::with_capacity(present.len());
    for info in &present {
        all_names.push(info.id.as_str().to_owned());
        if info.card_mute {
            continue;
        }
        if let Some(identity) = probe_fineid_identity(backend, &info.id) {
            probed.push(FineidReaderPick {
                reader_id: info.id.clone(),
                identity,
            });
        }
    }
    if probed.is_empty() {
        return Err(no_candidate_error(&present, all_names));
    }

    let Some(f) = filter else {
        return Ok(probed);
    };
    let needle = f.as_str();
    let matched: Vec<FineidReaderPick> = probed
        .iter()
        .filter(|pick| pick.reader_id.as_str().contains(needle))
        .cloned()
        .collect();
    if matched.is_empty() {
        return Err(ReaderPickError::NoMatchingReader {
            filter: needle.to_owned(),
            available: probed
                .into_iter()
                .map(|pick| pick.reader_id.as_str().to_owned())
                .collect(),
        });
    }
    Ok(matched)
}

/// Enumerates every card-present contactless reader serving `EF.CardAccess`
/// pre-PACE.
///
/// # Errors
/// Returns [`ReaderPickError`] when no readers, no cards, no `EF.CardAccess`
/// cards, or no readers matching `filter` are found.
pub fn enumerate_contactless_readers<B: ReaderBackend>(
    backend: &B,
    filter: Option<&ReaderFilter>,
) -> Result<Vec<ReaderId>, ReaderPickError>
where
    B::Error: fmt::Display,
{
    let readers = backend
        .enumerate()
        .map_err(|_backend_err| ReaderPickError::NoReaders)?;
    if readers.is_empty() {
        return Err(ReaderPickError::NoReaders);
    }
    let present: Vec<ReaderInfo> = readers.into_iter().filter(|r| r.card_present).collect();
    if present.is_empty() {
        return Err(ReaderPickError::NoCardPresent);
    }

    let mut all_names: Vec<String> = Vec::with_capacity(present.len());
    let mut candidates: Vec<ReaderId> = Vec::with_capacity(present.len());
    for info in &present {
        all_names.push(info.id.as_str().to_owned());
        if info.card_mute {
            continue;
        }
        if probe_card_access(backend, info) {
            candidates.push(info.id.clone());
        }
    }
    if candidates.is_empty() {
        return Err(no_candidate_error(&present, all_names));
    }

    let Some(f) = filter else {
        return Ok(candidates);
    };
    let needle = f.as_str();
    let matched: Vec<ReaderId> = candidates
        .iter()
        .filter(|id| id.as_str().contains(needle))
        .cloned()
        .collect();
    if matched.is_empty() {
        return Err(ReaderPickError::NoMatchingReader {
            filter: needle.to_owned(),
            available: candidates
                .into_iter()
                .map(|id| id.as_str().to_owned())
                .collect(),
        });
    }
    Ok(matched)
}

/// Read the authentication slot through the same contact profile selection
/// for reader discovery and the local document registry.
pub(crate) fn authentication_certificate(
    transport: &mut impl refineid_apdu::CardTransport,
) -> Option<OwnedCert> {
    match transport.read_certificate(CoreCertSlot::Authentication) {
        Ok(certificate) => OwnedCert::from_der(certificate.as_bytes()).ok(),
        Err(_) => directory_authentication_certificate(transport).map(|(_, cert)| cert),
    }
}

pub(crate) fn directory_authentication_certificate(
    transport: &mut impl refineid_apdu::CardTransport,
) -> Option<(crate::document::DocumentKind, OwnedCert)> {
    let profile = transport.discover_estonian_authentication_profile().ok()?;
    let kind = crate::document::DocumentKind::from_estonian_directory(profile.auth_cert_path());
    if kind == crate::document::DocumentKind::Unrecognized {
        return None;
    }
    let certificate = transport
        .read_certificate_at(profile.auth_cert_path())
        .ok()?;
    Some((kind, OwnedCert::from_der(certificate.as_bytes()).ok()?))
}

/// Probes one reader by opening a read session, reading `EF.TokenInfo`, and
/// reading the authentication certificate on a best-effort basis.
fn probe_fineid_identity<B: ReaderBackend>(
    backend: &B,
    reader_id: &ReaderId,
) -> Option<CredentialIdentity>
where
    B::Error: fmt::Display,
{
    let mut transport = backend
        .open_exclusive(reader_id, ReaderAccessCap::Read)
        .ok()?;
    let token = transport.read_token_info().ok()?;
    let serial_hex = token.serial_number_hex()?.clone();
    let chip_serial = render_chip_serial(serial_hex);
    let printed_serial = derive_printed_serial(&chip_serial);

    let mut identity = authentication_certificate(&mut transport)
        .map(|certificate| identity_from_certificate(&certificate.view()))
        .unwrap_or_default();
    if let Some(serial) = printed_serial {
        identity = identity.with_printed_serial(serial);
    }
    Some(identity)
}

/// Probes a single reader for a contactless card serving `EF.CardAccess`
/// pre-PACE.
fn probe_card_access<B: ReaderBackend>(backend: &B, info: &ReaderInfo) -> bool
where
    B::Error: fmt::Display,
{
    let Ok(mut transport) = backend.open_exclusive(&info.id, ReaderAccessCap::Read) else {
        return false;
    };
    let _master_file = transport.select_mf();
    read_card_access(&mut transport).is_ok()
        && backend.card_events(&info.id).ok() == Some(info.card_events)
}

/// Picks exactly one contactless (PACE-capable) reader serving
/// `EF.CardAccess`.
///
/// # Errors
/// Returns [`ReaderPickError`] when no readers, no cards, no `EF.CardAccess`
/// cards, or ambiguous / unmatched readers are found.
pub fn pick_contactless_reader<B: ReaderBackend>(
    backend: &B,
    filter: Option<&ReaderFilter>,
) -> Result<ReaderId, ReaderPickError>
where
    B::Error: fmt::Display,
{
    pick_contactless_insertion(backend, filter).map(|source| source.reader().clone())
}

pub(crate) fn pick_contactless_insertion<B: ReaderBackend>(
    backend: &B,
    filter: Option<&ReaderFilter>,
) -> Result<CardInsertion, ReaderPickError>
where
    B::Error: fmt::Display,
{
    let readers = backend
        .enumerate()
        .map_err(|_backend_err| ReaderPickError::NoReaders)?;
    if readers.is_empty() {
        return Err(ReaderPickError::NoReaders);
    }
    let mut adapter = SmartCardAdapter::default();
    adapter.observe(&readers);
    let present: Vec<ReaderInfo> = readers.into_iter().filter(|r| r.card_present).collect();
    if present.is_empty() {
        return Err(ReaderPickError::NoCardPresent);
    }

    let mut all_names: Vec<String> = Vec::with_capacity(present.len());
    let mut candidates: Vec<&ReaderInfo> = Vec::with_capacity(present.len());
    for info in &present {
        all_names.push(info.id.as_str().to_owned());
        if info.card_mute {
            continue;
        }
        if probe_card_access(backend, info) {
            candidates.push(info);
        }
    }
    if candidates.is_empty() {
        return Err(no_candidate_error(&present, all_names));
    }

    let matched: Vec<&ReaderInfo> = filter.map_or_else(
        || candidates.clone(),
        |f| {
            let needle = f.as_str();
            candidates
                .iter()
                .copied()
                .filter(|r| r.id.as_str().contains(needle))
                .collect()
        },
    );

    match (filter, matched.as_slice()) {
        (_, [single]) => adapter
            .insertion(&single.id)
            .cloned()
            .ok_or(ReaderPickError::NoCardPresent),
        (Some(f), []) => Err(ReaderPickError::NoMatchingReader {
            filter: f.as_str().to_owned(),
            available: candidates
                .iter()
                .map(|r| r.id.as_str().to_owned())
                .collect(),
        }),
        (Some(f), many) => Err(ReaderPickError::AmbiguousFilter {
            filter: f.as_str().to_owned(),
            matched: many.iter().map(|r| r.id.as_str().to_owned()).collect(),
        }),
        (None, many) => Err(ReaderPickError::MultipleReadersNoFilter {
            available: many.iter().map(|r| r.id.as_str().to_owned()).collect(),
        }),
    }
}

#[cfg(test)]
mod tests;
