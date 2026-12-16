// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! The default name of a signed document.
//!
//! `<stem>-signed-<UTC time>.<extension>`, beside the (first) input,
//! with the RFC 3339 time's colons as dashes. The stem keeps its own
//! spaces; the suffix adds none, so the name passes through a shell
//! unquoted when the input did.
//!
//! The time is the signature's best-signature-time (ETSI EN 319 102-1
//! clause 5.5), the earliest generation time of its validated signature
//! timestamps, and the signer's clock when it carries none.

use std::path::{Path, PathBuf};

use crate::document::Format;
use crate::timestamp::VerifiedTimestampToken;
use refineid_cms::x509::DateTime;

/// The word between a signed document's stem and its signing time.
const SIGNED_LABEL: &str = "signed";
/// The stem of a container that covers several files.
const PORTFOLIO_STEM: &str = "portfolio";
/// The separator in an RFC 3339 time that file systems refuse.
const TIME_SEPARATOR: char = ':';
/// What [`TIME_SEPARATOR`] becomes in a file name.
const FILE_NAME_TIME_SEPARATOR: &str = "-";
/// What joins the stem, the label and the time.
const NAME_SEPARATOR: &str = "-";

/// Where the signed form of `inputs` goes.
///
/// The stem is the single input's file stem, or `portfolio` for a set.
/// `PAdES` keeps the input's extension as written; every other format
/// takes [`Format::extension`]. The file lands in the directory of the
/// first input.
#[must_use]
pub fn signed_document_path(inputs: &[PathBuf], format: Format, signed_at: DateTime) -> PathBuf {
    let (stem, extension) = stem_and_extension(inputs, format);
    let time = signed_at
        .to_string()
        .replace(TIME_SEPARATOR, FILE_NAME_TIME_SEPARATOR);
    let name = format!("{stem}{NAME_SEPARATOR}{SIGNED_LABEL}{NAME_SEPARATOR}{time}.{extension}");
    inputs
        .first()
        .and_then(|first| first.parent())
        .map_or_else(|| PathBuf::from(&name), |dir| dir.join(&name))
}

/// The stem and the extension of the signed form of `inputs`, as
/// [`signed_document_path`] names them.
fn stem_and_extension(inputs: &[PathBuf], format: Format) -> (String, String) {
    let single = match inputs {
        [only] => Some(only.as_path()),
        _ => None,
    };
    let stem = single
        .and_then(Path::file_stem)
        .map_or_else(|| PORTFOLIO_STEM.into(), |stem| stem.to_string_lossy());
    let extension = match (format, single.and_then(Path::extension)) {
        (Format::Pades, Some(own)) => own.to_string_lossy(),
        _ => format.extension().into(),
    };
    (stem.into_owned(), extension.into_owned())
}

/// The earliest authenticated `genTime` among a signature's verified
/// signature timestamps: its best-signature-time (ETSI EN 319 102-1
/// clause 5.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BestSignatureTime(DateTime);

impl BestSignatureTime {
    /// The earliest generation time among `tokens`, the timestamps over
    /// the signature value; `None` when there are none. An archive or
    /// document timestamp covers more than the signature and is not
    /// one of them.
    #[must_use]
    pub fn of_signature_timestamps(tokens: &[VerifiedTimestampToken]) -> Option<Self> {
        tokens
            .iter()
            .map(VerifiedTimestampToken::generated_at)
            .min()
            .map(Self)
    }

    /// The instant.
    #[must_use]
    pub const fn instant(self) -> DateTime {
        self.0
    }
}

/// The default name of a document not yet signed: its inputs, its
/// format and the clock reading that stands in when the signature
/// carries no timestamp.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingSignedName {
    inputs: Vec<PathBuf>,
    format: Format,
    clock: DateTime,
}

impl PendingSignedName {
    /// The name of `inputs` signed as `format`, falling back to `clock`.
    #[must_use]
    pub const fn new(inputs: Vec<PathBuf>, format: Format, clock: DateTime) -> Self {
        Self {
            inputs,
            format,
            clock,
        }
    }

    /// The path, named by `best` when the signature has one and by the
    /// clock otherwise.
    #[must_use]
    pub fn path(&self, best: Option<BestSignatureTime>) -> PathBuf {
        let at = best.map_or(self.clock, BestSignatureTime::instant);
        signed_document_path(&self.inputs, self.format, at)
    }

    /// The file name without its time: `<stem>-signed.<extension>`.
    /// The time is the best-signature-time, which exists only once the
    /// signature is timestamped, so a name shown before signing names
    /// the document by the rest.
    #[must_use]
    pub fn file_name_without_time(&self) -> String {
        let (stem, extension) = stem_and_extension(&self.inputs, self.format);
        format!("{stem}{NAME_SEPARATOR}{SIGNED_LABEL}.{extension}")
    }
}

#[cfg(test)]
mod tests;
