// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! FINEID, Estonian eID, and contactless (PACE-first) reader selection over
//! [`refineid_pcsc`].

use crate::document::DocumentRegistry;
use core::fmt;

use refineid_cms::x509::{DateTime, OwnedCert};
use refineid_pace::read_card_access;
use refineid_pcsc::{
    CardInsertion, DocumentSession, ReaderAccessCap, ReaderBackend, ReaderFilter, ReaderId,
    ReaderInfo, ReaderPickError,
};
use refineid_pkcs15::{
    CertSlot as CoreCertSlot, ChipSerial, Pkcs15Ops as _, TokenSerial, derive_printed_serial,
};

mod identity;
pub use identity::{CredentialIdentity, FineidReaderPick, identity_from_certificate};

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
pub fn pick_fineid_reader<B: ReaderBackend<Transport: DocumentSession>>(
    backend: &B,
    filter: Option<&ReaderFilter>,
) -> Result<FineidReaderPick, ReaderPickError>
where
    B::Error: fmt::Display,
{
    DocumentRegistry::default()
        .pick_fineid_insertion(backend, filter, |tx, serial| {
            ContactIdentity::read(tx, &serial)
        })
        .map(|(insertion, card)| card.pick(insertion.reader().clone()))
}

impl DocumentRegistry {
    /// Select a local signing operation before opening a PIN channel. The
    /// signing reader discovers its role-specific certificate on that channel.
    ///
    /// # Errors
    /// Reject ambiguous, absent and unresponsive readers before any prompt.
    pub fn local_signing<B: ReaderBackend>(
        &mut self,
        backend: &B,
        filter: Option<ReaderFilter>,
    ) -> Result<CardInsertion, ReaderPickError> {
        let readers = self.local_inventory(backend)?;
        let reader = refineid_pcsc::pick_observed_reader(readers, filter)?;
        self.insertion(&reader)
            .cloned()
            .ok_or(ReaderPickError::NoCardPresent)
    }

    fn local_inventory<B: ReaderBackend>(
        &mut self,
        backend: &B,
    ) -> Result<Vec<ReaderInfo>, ReaderPickError> {
        let readers = backend.enumerate().map_err(|_| {
            *self = Self::default();
            ReaderPickError::NoReaders
        })?;
        self.observe(&readers);
        if readers.is_empty() {
            return Err(ReaderPickError::NoReaders);
        }
        Ok(readers)
    }

    pub(crate) fn pick_fineid_insertion<B: ReaderBackend<Transport: DocumentSession>, R>(
        &mut self,
        backend: &B,
        filter: Option<&ReaderFilter>,
        read: impl Fn(&mut <B::Transport as DocumentSession>::Channel<'_>, TokenSerial) -> R,
    ) -> Result<(CardInsertion, R), ReaderPickError> {
        let mut candidates = self.contacts(backend, filter, read)?;
        if candidates.len() > 1 {
            let names = candidates.into_iter().map(|(reader, _)| reader.0).collect();
            return Err(match filter {
                Some(f) => ReaderPickError::AmbiguousFilter {
                    filter: f.as_str().to_owned(),
                    matched: names,
                },
                None => ReaderPickError::MultipleReadersNoFilter { available: names },
            });
        }
        let (reader, card) = candidates.pop().ok_or(ReaderPickError::NoCardPresent)?;
        let insertion = self
            .insertion(&reader)
            .cloned()
            .ok_or(ReaderPickError::NoCardPresent)?;
        Ok((insertion, card))
    }

    fn contacts<B: ReaderBackend<Transport: DocumentSession>, R>(
        &mut self,
        backend: &B,
        filter: Option<&ReaderFilter>,
        read: impl Fn(&mut <B::Transport as DocumentSession>::Channel<'_>, TokenSerial) -> R,
    ) -> Result<Vec<(ReaderId, R)>, ReaderPickError> {
        let mut present: Vec<_> = self
            .local_inventory(backend)?
            .into_iter()
            .filter(|r| r.card_present)
            .collect();
        if present.is_empty() {
            return Err(ReaderPickError::NoCardPresent);
        }
        if let Some(filter) = filter {
            if !present
                .iter()
                .any(|info| info.id.as_str().contains(filter.as_str()))
            {
                return Err(ReaderPickError::NoMatchingReader {
                    filter: filter.as_str().to_owned(),
                    available: present.into_iter().map(|info| info.id.0).collect(),
                });
            }
            present.retain(|info| info.id.as_str().contains(filter.as_str()));
        }
        let mut found = Vec::new();
        for info in &present {
            if info.card_mute {
                continue;
            }
            let failed = || ReaderPickError::ReadFailed {
                reader: info.id.clone(),
            };
            let card = backend
                .open_session(&info.id, ReaderAccessCap::Read)
                .map_err(|_| failed())?;
            // Only a definitive probe result can exclude a candidate.
            let candidate = card
                .read_document(|mut tx| {
                    use refineid_pkcs15::Pkcs15Error;
                    match tx.read_token_info() {
                        Ok(info) => Ok(info.into_serial().map(|serial| read(&mut tx, serial))),
                        Err(Pkcs15Error::Status(_)) => Ok(None),
                        Err(_) => Err(failed()),
                    }
                })
                .map_err(|_| failed())??;
            if let Some(value) = candidate {
                found.push((info.id.clone(), value));
            }
        }
        if found.is_empty() {
            let names = present.iter().map(|r| r.id.as_str().to_owned()).collect();
            return Err(no_candidate_error(&present, names));
        }
        Ok(found)
    }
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
pub fn enumerate_fineid_readers<B: ReaderBackend<Transport: DocumentSession>>(
    backend: &B,
    filter: Option<&ReaderFilter>,
) -> Result<Vec<FineidReaderPick>, ReaderPickError> {
    Ok(DocumentRegistry::default()
        .contacts(backend, filter, |tx, serial| {
            ContactIdentity::read(tx, &serial)
        })?
        .into_iter()
        .map(|(id, card)| card.pick(id))
        .collect())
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

/// Only a primary authentication certificate supplies the citizen issuance date.
pub(crate) struct ContactIdentity {
    pub(crate) serial: ChipSerial,
    pub(crate) identity: CredentialIdentity,
    pub(crate) primary_start: Option<DateTime>,
}

impl ContactIdentity {
    pub(crate) fn confirmed(
        tx: &mut impl refineid_apdu::CardTransport,
        selected: &TokenSerial,
    ) -> Result<Self, crate::pin::CardPinError> {
        crate::pin::re_verify_session(tx, selected)?;
        Ok(Self::read(tx, selected))
    }

    fn read(tx: &mut impl refineid_apdu::CardTransport, token: &TokenSerial) -> Self {
        let serial = token.rendered();
        let (cert, primary_start) = match tx.read_certificate(CoreCertSlot::Authentication) {
            Ok(der) => {
                let cert = OwnedCert::from_der(der.as_bytes()).ok();
                let start = cert.as_ref().map(|cert| cert.view().not_before);
                (cert, start)
            }
            Err(_) => (
                directory_authentication_certificate(tx).map(|(_, cert)| cert),
                None,
            ),
        };
        let mut identity = cert
            .as_ref()
            .map(|cert| identity_from_certificate(&cert.view()))
            .unwrap_or_default();
        identity.printed_serial = derive_printed_serial(&serial);
        Self {
            serial,
            identity,
            primary_start,
        }
    }

    fn pick(self, reader_id: ReaderId) -> FineidReaderPick {
        FineidReaderPick {
            reader_id,
            identity: self.identity,
        }
    }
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
    DocumentRegistry::default()
        .pick_contactless_insertion(backend, filter)
        .map(|source| source.reader().clone())
}

impl DocumentRegistry {
    pub(crate) fn pick_contactless_insertion<B: ReaderBackend>(
        &mut self,
        backend: &B,
        filter: Option<&ReaderFilter>,
    ) -> Result<CardInsertion, ReaderPickError>
    where
        B::Error: fmt::Display,
    {
        let readers = self.local_inventory(backend)?;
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
            (_, [single]) => self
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
}

#[cfg(test)]
mod tests;
