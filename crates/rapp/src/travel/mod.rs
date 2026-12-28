// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Consented travel disclosure. Wire bounds and selection come from RAPP §9.4.

mod transfer;
pub use transfer::TravelChunk;
pub(crate) use transfer::{Incoming, Outgoing};

use crate::{
    CardOperationError as Error, CardPresence, CardStatusMessage, CertificateFingerprint,
    DisplayText, ProgressEvent, WireValue,
};
use core::fmt;
use std::collections::BTreeMap;

type Body = BTreeMap<String, WireValue>;
const INVALID: Error = Error::InvalidField("travel");
/// RAPP §9.4 encoded image limit.
const IMAGE_BYTES: usize = 1_048_576;
/// RAPP §9.4 total distinct bytes counted in a read.
const READ_BYTES: u64 = 16_777_216;
/// RAPP §9.4 DG1 text bounds in UTF-8 bytes.
const NAME_BYTES: usize = 128;
const NUMBER_BYTES: usize = 32;

/// One disclosure selection, optionally bound to a live authentication leaf.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TravelRequest {
    fields: u8,
    fingerprint: Option<CertificateFingerprint>,
}

impl TravelRequest {
    /// RAPP §9.4 DG2 portrait.
    pub const PORTRAIT: u8 = 1;
    /// RAPP §9.4 optional DG7 image.
    pub const SIGNATURE: u8 = 2;
    /// RAPP §9.4 DG1 name.
    pub const HOLDER_NAME: u8 = 4;
    /// RAPP §9.4 DG1 document number.
    pub const DOCUMENT_NUMBER: u8 = 8;
    const ALL: u8 = Self::PORTRAIT | Self::SIGNATURE | Self::HOLDER_NAME | Self::DOCUMENT_NUMBER;

    /// Select only the fields the holder will see. No leaf means standalone scan.
    ///
    /// # Errors
    /// Rejects empty or unknown selections and the absent-card sentinel.
    pub fn reconstruct(
        fields: u8,
        fingerprint: Option<CertificateFingerprint>,
    ) -> Result<Self, Error> {
        if fields == 0
            || fields & !Self::ALL != 0
            || fingerprint.is_some_and(|id| id.as_bytes().iter().all(|&b| b == 0))
        {
            return Err(INVALID);
        }
        Ok(Self {
            fields,
            fingerprint,
        })
    }

    /// The exact selection for the consent screen.
    #[must_use]
    pub const fn fields(self) -> u8 {
        self.fields
    }

    /// Authentication leaf the custodian must link to the same live card.
    #[must_use]
    pub const fn fingerprint(self) -> Option<CertificateFingerprint> {
        self.fingerprint
    }

    /// Whether the current authenticated report permits this scan.
    #[must_use]
    pub fn available(self, status: Option<CardStatusMessage>) -> bool {
        self.unavailable(status).is_none()
    }

    pub(crate) fn unavailable(
        self,
        status: Option<CardStatusMessage>,
    ) -> Option<crate::ProxyFailure> {
        let Some(report) = status.filter(|s| s.travel) else {
            return Some(crate::ProxyFailure::RequestInvalidOrUnsupported);
        };
        self.fingerprint.filter(|expected| {
            !matches!(report.card, CardPresence::Present(actual, _) if actual == *expected)
        }).map(|_| crate::ProxyFailure::CardError)
    }

    pub(crate) fn payload(self) -> Body {
        let mut body = Body::from([("fields".into(), WireValue::Unsigned(self.fields.into()))]);
        if let Some(id) = self.fingerprint {
            body.insert(
                "certificate_fingerprint".into(),
                WireValue::Bytes(id.as_bytes().to_vec()),
            );
        }
        body
    }

    pub(crate) fn parse(payload: &mut Body) -> Result<Self, Error> {
        let fields = u8::try_from(number(payload, "fields")?).map_err(|_| INVALID)?;
        let fingerprint = match payload.remove("certificate_fingerprint") {
            Some(WireValue::Bytes(bytes)) => {
                Some(CertificateFingerprint::reconstruct(&bytes).map_err(|_| INVALID)?)
            }
            None => None,
            _ => return Err(INVALID),
        };
        Self::reconstruct(fields, fingerprint)
    }

    const fn wants(self, field: u8) -> bool {
        self.fields & field != 0
    }
}

fn number(body: &mut Body, name: &'static str) -> Result<u64, Error> {
    match body.remove(name) {
        Some(WireValue::Unsigned(value)) => Ok(value),
        _ => Err(Error::InvalidField(name)),
    }
}

/// Distinct chip bytes accepted against a fixed total, excluding framing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TravelProgress {
    accepted: u64,
    total: u64,
}

impl TravelProgress {
    /// Validate one count pair (§9.4).
    ///
    /// # Errors
    /// Rejects out-of-range counts.
    pub const fn reconstruct(accepted: u64, total: u64) -> Result<Self, Error> {
        if total == 0 || total > READ_BYTES || accepted > total {
            return Err(INVALID);
        }
        Ok(Self { accepted, total })
    }

    /// Distinct bytes read.
    #[must_use]
    pub const fn accepted(self) -> u64 {
        self.accepted
    }
    /// Total bytes of the fixed file set.
    #[must_use]
    pub const fn total(self) -> u64 {
        self.total
    }

    pub(crate) fn parse(body: &mut Body) -> Result<Self, Error> {
        Self::reconstruct(number(body, "accepted")?, number(body, "total")?)
    }
}

/// Shared ordering checks on the sending and receiving sides.
#[derive(Default, Debug)]
pub(crate) struct ReadState {
    pub(crate) shown: bool,
    progress: Option<TravelProgress>,
}

impl ReadState {
    pub(crate) fn report(&mut self, event: ProgressEvent) -> Result<(), Error> {
        match event {
            ProgressEvent::ConsentShown if !self.shown => self.shown = true,
            ProgressEvent::Queued | ProgressEvent::WaitingForUnlock if !self.shown => (),
            ProgressEvent::WaitingForCard | ProgressEvent::CardWaitEnded
                if self.shown && self.progress.is_none() => {}
            ProgressEvent::TravelRead(next)
                if self.shown
                    && self.progress.is_none_or(|last| {
                        last.total == next.total && last.accepted < next.accepted
                    }) =>
            {
                self.progress = Some(next)
            }
            _ => return Err(INVALID),
        }
        Ok(())
    }

    pub(crate) fn finished(&self) -> bool {
        self.progress.is_some_and(|p| p.accepted == p.total)
    }
}

/// Adapter input after matching the disclosed groups and DG1 against EF.SOD.
/// This reports the custodian's checks only. Decode with a bounded image
/// decoder before presenting or exporting any field (§9.4).
#[derive(Clone, Eq, PartialEq)]
#[cfg_attr(feature = "bindings", derive(uniffi::Record))]
pub struct RappTravelDocument {
    /// DG2 image when requested.
    pub portrait: Option<Vec<u8>>,
    /// DG7 displayed signature when requested and available.
    pub signature: Option<Vec<u8>>,
    /// DG1 name when requested.
    pub holder_name: Option<String>,
    /// DG1 document number when requested.
    pub document_number: Option<String>,
}

impl fmt::Debug for RappTravelDocument {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RappTravelDocument([redacted])")
    }
}

/// The complete, wire-validated disclosure. No partial image is accessible.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TravelDocument(RappTravelDocument);

/// RAPP §9.4 encoding discriminants, before bounded platform decoding.
const JPEG: &[u8] = b"\xff\xd8\xff";
const JP2: &[u8] = b"\0\0\0\x0cjP  \r\n\x87\n";
const J2K: &[u8] = b"\xff\x4f\xff\x51";

impl TravelDocument {
    /// Complete fields. Verification means only custodian-reported SOD hash matches.
    #[must_use]
    pub const fn fields(&self) -> &RappTravelDocument {
        &self.0
    }

    pub(crate) fn checked(
        request: TravelRequest,
        document: RappTravelDocument,
    ) -> Result<Self, Error> {
        let doc = Self(document);
        for bytes in [&doc.0.portrait, &doc.0.signature].into_iter().flatten() {
            if bytes.len() > IMAGE_BYTES
                || ![JPEG, JP2, J2K]
                    .iter()
                    .any(|prefix| bytes.starts_with(prefix))
            {
                return Err(INVALID);
            }
        }
        validate_manifest(request, doc.manifest())?;
        Ok(doc)
    }

    pub(crate) fn manifest(&self) -> Body {
        let mut body = Body::from([("verification".into(), WireValue::Text("sod_hashes".into()))]);
        for (field, image) in [
            ("portrait", &self.0.portrait),
            ("signature", &self.0.signature),
        ] {
            if let Some(image) = image {
                body.insert(field.into(), WireValue::Unsigned(image.len() as u64));
            }
        }
        for (field, value) in [
            ("holder_name", &self.0.holder_name),
            ("document_number", &self.0.document_number),
        ] {
            if let Some(value) = value {
                body.insert(field.into(), WireValue::Text(value.clone()));
            }
        }
        body
    }
}

impl Drop for TravelDocument {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.0.portrait.zeroize();
        self.0.signature.zeroize();
        self.0.holder_name.zeroize();
        self.0.document_number.zeroize();
    }
}

pub(crate) fn validate_manifest(request: TravelRequest, mut body: Body) -> Result<(), Error> {
    if body.remove("verification") != Some(WireValue::Text("sod_hashes".into())) {
        return Err(INVALID);
    }
    for (field, bit) in [
        ("portrait", TravelRequest::PORTRAIT),
        ("signature", TravelRequest::SIGNATURE),
    ] {
        if request.wants(bit) && (bit == TravelRequest::PORTRAIT || body.contains_key(field)) {
            let size = number(&mut body, field)?;
            if size == 0 || size > IMAGE_BYTES as u64 {
                return Err(INVALID);
            }
        }
    }
    for (field, bit, limit) in [
        ("holder_name", TravelRequest::HOLDER_NAME, NAME_BYTES),
        (
            "document_number",
            TravelRequest::DOCUMENT_NUMBER,
            NUMBER_BYTES,
        ),
    ] {
        if request.wants(bit) {
            let Some(WireValue::Text(value)) = body.remove(field) else {
                return Err(INVALID);
            };
            if value.len() > limit || DisplayText::reconstruct(value).is_err() {
                return Err(INVALID);
            }
        }
    }
    if !body.is_empty() {
        return Err(INVALID);
    }
    Ok(())
}
