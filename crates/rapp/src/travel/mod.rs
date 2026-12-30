// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Consented travel disclosure. Wire bounds and selection come from RAPP §9.4.

mod text;
mod transfer;
pub use transfer::TravelChunk;
pub(crate) use transfer::{Incoming, Outgoing};

use crate::{
    CardOperationError as Error, CardPresence, CardStatusMessage, CertificateFingerprint,
    ProgressEvent, WireValue,
};
use core::fmt;
use std::collections::BTreeMap;

type Body = BTreeMap<String, WireValue>;
const INVALID: Error = Error::InvalidField("travel");
/// RAPP §9.4 encoded image limit.
const IMAGE_BYTES: usize = 1_048_576;
/// RAPP §9.4 total distinct bytes counted in a read.
const READ_BYTES: u64 = 16_777_216;
/// One disclosure selection, optionally bound to a live authentication leaf.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TravelRequest {
    fields: u16,
    fingerprint: Option<CertificateFingerprint>,
}

impl TravelRequest {
    /// RAPP §9.4 DG2 portrait.
    pub const PORTRAIT: u16 = 1;
    /// RAPP §9.4 optional DG7 image.
    pub const SIGNATURE: u16 = 2;
    /// Surname from DG1.
    pub const SURNAME: u16 = 4;
    /// Given names, when available from DG1.
    pub const GIVEN_NAMES: u16 = 8;
    /// Date of birth in YYYY-MM-DD form from DG1.
    pub const DATE_OF_BIRTH: u16 = 16;
    /// Sex marker M, F or X from DG1.
    pub const SEX: u16 = 32;
    /// Personal number, when available from DG1.
    pub const PERSONAL_NUMBER: u16 = 64;
    /// Three-letter nationality code from DG1.
    pub const NATIONALITY: u16 = 128;
    /// Three-letter issuing country code from DG1.
    pub const ISSUING_COUNTRY: u16 = 256;
    /// Document format TD1 or TD3 from DG1.
    pub const DOCUMENT_TYPE: u16 = 512;
    /// Document number from DG1.
    pub const DOCUMENT_NUMBER: u16 = 1024;
    /// Date of expiry in YYYY-MM-DD form from DG1.
    pub const DATE_OF_EXPIRY: u16 = 2048;
    /// All twelve defined selection bits (§9.4).
    pub const ALL: u16 = 4095;
    /// Full text details, including DG7 availability without either image (§9.4).
    pub const DETAILS: u16 = Self::ALL & !(Self::PORTRAIT | Self::SIGNATURE);

    /// Select only the fields the holder will see. No leaf means standalone scan.
    ///
    /// # Errors
    /// Rejects empty or unknown selections and the absent-card sentinel.
    pub fn reconstruct(
        fields: u16,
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
    pub const fn fields(self) -> u16 {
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

    /// Rejection for this exact choice, shared by requesters and custodians (§9.4).
    #[must_use]
    pub fn unavailable(self, status: Option<CardStatusMessage>) -> Option<crate::ProxyFailure> {
        use crate::ProxyFailure::{CardError, RequestInvalidOrUnsupported};
        let Some(report) = status else {
            return Some(RequestInvalidOrUnsupported);
        };
        match self.fingerprint {
            None => (!report.travel).then_some(RequestInvalidOrUnsupported),
            Some(expected) => match report.card {
                CardPresence::Present(actual, _, _) if actual == expected => report
                    .card
                    .travel_card()
                    .is_none()
                    .then_some(RequestInvalidOrUnsupported),
                CardPresence::Present(..) | CardPresence::Absent => Some(CardError),
            },
        }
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
        let fields = u16::try_from(number(payload, "fields")?).map_err(|_| INVALID)?;
        let fingerprint = match payload.remove("certificate_fingerprint") {
            Some(WireValue::Bytes(bytes)) => {
                Some(CertificateFingerprint::reconstruct(&bytes).map_err(|_| INVALID)?)
            }
            None => None,
            _ => return Err(INVALID),
        };
        Self::reconstruct(fields, fingerprint)
    }

    const fn wants(self, field: u16) -> bool {
        self.fields & field != 0
    }

    fn check_signature_availability(self, value: Option<bool>) -> Result<(), Error> {
        if value.is_some() != (self.fields == Self::DETAILS) {
            return Err(INVALID);
        }
        Ok(())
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

#[derive(Default, Debug)]
enum Consent {
    #[default]
    Requested,
    Waiting,
    Shown,
}

/// Shared ordering checks on the sending and receiving sides.
#[derive(Default, Debug)]
pub(crate) struct ReadState {
    consent: Consent,
    progress: Option<TravelProgress>,
}

impl ReadState {
    pub(crate) const fn admitted(&self) -> bool {
        !matches!(self.consent, Consent::Requested)
    }

    pub(crate) const fn shown(&self) -> bool {
        matches!(self.consent, Consent::Shown)
    }

    pub(crate) fn report(&mut self, event: ProgressEvent) -> Result<(), Error> {
        match event {
            ProgressEvent::ConsentShown if !self.shown() => self.consent = Consent::Shown,
            ProgressEvent::Queued | ProgressEvent::WaitingForUnlock if !self.shown() => {
                self.consent = Consent::Waiting
            }
            ProgressEvent::WaitingForCard | ProgressEvent::CardWaitEnded
                if self.shown() && self.progress.is_none() => {}
            ProgressEvent::TravelRead(next)
                if self.shown()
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
#[derive(Clone, Default, Eq, PartialEq)]
#[cfg_attr(feature = "bindings", derive(uniffi::Record))]
pub struct RappTravelDocument {
    /// DG2 image when requested.
    pub portrait: Option<Vec<u8>>,
    /// DG7 displayed signature when requested and available.
    pub signature: Option<Vec<u8>>,
    /// Surname.
    pub surname: Option<String>,
    /// Given names, when available.
    pub given_names: Option<String>,
    /// Date of birth in YYYY-MM-DD form.
    pub date_of_birth: Option<String>,
    /// Sex marker M, F or X.
    pub sex: Option<String>,
    /// An issuer-validated personal number, when available. Adapters must
    /// never forward a raw DG1 optional field or infer an ambiguous identifier.
    pub personal_number: Option<String>,
    /// Three-letter nationality code.
    pub nationality: Option<String>,
    /// Three-letter issuing country code.
    pub issuing_country: Option<String>,
    /// Document format TD1 or TD3.
    pub document_type: Option<String>,
    /// Document number.
    pub document_number: Option<String>,
    /// Date of expiry in YYYY-MM-DD form.
    pub date_of_expiry: Option<String>,
    /// For [`TravelRequest::DETAILS`] only, whether the EF.SOD used to
    /// check DG1 lists DG7. A listed image can still be unread.
    pub signature_available: Option<bool>,
}

impl fmt::Debug for RappTravelDocument {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RappTravelDocument([redacted])")
    }
}

/// The complete, wire-validated disclosure. No partial image is accessible.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TravelDocument(Box<RappTravelDocument>);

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
        let doc = Self(Box::new(document));
        request.check_signature_availability(doc.0.signature_available)?;
        for bytes in [&doc.0.portrait, &doc.0.signature].into_iter().flatten() {
            if bytes.len() > IMAGE_BYTES
                || ![JPEG, JP2, J2K]
                    .iter()
                    .any(|prefix| bytes.starts_with(prefix))
            {
                return Err(INVALID);
            }
        }
        check_image(
            request,
            TravelRequest::PORTRAIT,
            doc.0.portrait.as_ref().map(|b| b.len() as u64),
        )?;
        check_image(
            request,
            TravelRequest::SIGNATURE,
            doc.0.signature.as_ref().map(|b| b.len() as u64),
        )?;
        for (_, bit, value) in doc.text_fields() {
            text::check(request, bit, value)?;
        }
        Ok(doc)
    }

    fn text_fields(&self) -> impl Iterator<Item = (&'static str, u16, Option<&str>)> {
        TEXT_FIELDS
            .iter()
            .copied()
            .map(|(field, bit, get)| (field, bit, get(&self.0)))
    }

    pub(crate) fn manifest(&self) -> Body {
        let mut body = Body::from([("verification".into(), WireValue::Text("sod_hashes".into()))]);
        if let Some(available) = self.0.signature_available {
            body.insert("signature_available".into(), WireValue::Bool(available));
        }
        for (field, image) in [
            ("portrait", &self.0.portrait),
            ("signature", &self.0.signature),
        ] {
            if let Some(image) = image {
                body.insert(field.into(), WireValue::Unsigned(image.len() as u64));
            }
        }
        for (field, _, value) in self.text_fields() {
            if let Some(value) = value {
                body.insert(field.into(), WireValue::Text(value.to_owned()));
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
        self.0.surname.zeroize();
        self.0.given_names.zeroize();
        self.0.date_of_birth.zeroize();
        self.0.sex.zeroize();
        self.0.personal_number.zeroize();
        self.0.nationality.zeroize();
        self.0.issuing_country.zeroize();
        self.0.document_type.zeroize();
        self.0.document_number.zeroize();
        self.0.date_of_expiry.zeroize();
        self.0.signature_available.zeroize();
    }
}

type TextField = (&'static str, u16, fn(&RappTravelDocument) -> Option<&str>);
const TEXT_FIELDS: &[TextField] = &[
    ("surname", TravelRequest::SURNAME, |d| d.surname.as_deref()),
    ("given_names", TravelRequest::GIVEN_NAMES, |d| {
        d.given_names.as_deref()
    }),
    ("date_of_birth", TravelRequest::DATE_OF_BIRTH, |d| {
        d.date_of_birth.as_deref()
    }),
    ("sex", TravelRequest::SEX, |d| d.sex.as_deref()),
    ("personal_number", TravelRequest::PERSONAL_NUMBER, |d| {
        d.personal_number.as_deref()
    }),
    ("nationality", TravelRequest::NATIONALITY, |d| {
        d.nationality.as_deref()
    }),
    ("issuing_country", TravelRequest::ISSUING_COUNTRY, |d| {
        d.issuing_country.as_deref()
    }),
    ("document_type", TravelRequest::DOCUMENT_TYPE, |d| {
        d.document_type.as_deref()
    }),
    ("document_number", TravelRequest::DOCUMENT_NUMBER, |d| {
        d.document_number.as_deref()
    }),
    ("date_of_expiry", TravelRequest::DATE_OF_EXPIRY, |d| {
        d.date_of_expiry.as_deref()
    }),
];

fn check_image(request: TravelRequest, bit: u16, size: Option<u64>) -> Result<(), Error> {
    match size {
        None if !request.wants(bit) || bit == TravelRequest::SIGNATURE => Ok(()),
        Some(n) if request.wants(bit) && n > 0 && n <= IMAGE_BYTES as u64 => Ok(()),
        _ => Err(INVALID),
    }
}

/// Check the borrowed response and return the validated inventory flag
/// without making another plaintext manifest.
pub(crate) fn validate_manifest(
    request: TravelRequest,
    body: &Body,
) -> Result<Option<bool>, Error> {
    if !matches!(body.get("verification"),Some(WireValue::Text(label)) if label=="sod_hashes") {
        return Err(INVALID);
    }
    let available = match body.get("signature_available") {
        Some(WireValue::Bool(value)) => Some(*value),
        None => None,
        _ => return Err(INVALID),
    };
    request.check_signature_availability(available)?;
    let mut count = 1 + usize::from(available.is_some());
    for (field, bit) in [
        ("portrait", TravelRequest::PORTRAIT),
        ("signature", TravelRequest::SIGNATURE),
    ] {
        let size = match body.get(field) {
            Some(WireValue::Unsigned(n)) => Some(*n),
            None => None,
            _ => return Err(INVALID),
        };
        check_image(request, bit, size)?;
        count += usize::from(size.is_some());
    }
    for &(field, bit, _) in TEXT_FIELDS {
        let value = match body.get(field) {
            Some(WireValue::Text(value)) => Some(value.as_str()),
            None => None,
            _ => return Err(INVALID),
        };
        text::check(request, bit, value)?;
        count += usize::from(value.is_some());
    }
    if count != body.len() {
        return Err(INVALID);
    }
    Ok(available)
}
