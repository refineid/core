// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use crate::pades::PdfError;
use crate::xades::XadesError;

/// Which signature format to produce.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// `CAdES` with the document inside the structure. One file in,
    /// one `.p7m` out, self-contained.
    Cades,
    /// `CAdES` with the document left outside. One file in, one `.p7s`
    /// out, which is meaningless without the original alongside.
    CadesDetached,
    /// `PAdES`: the signature goes inside the PDF, which stays a PDF
    /// and stays readable in anything.
    Pades,
    /// `ASiC-E` carrying a detached `CAdES` over a manifest.
    AsicECades,
    /// `ASiC-E` carrying an `XAdES`. Also what a `.bdoc` is; only the
    /// file extension differs.
    AsicEXades,
}

impl Format {
    /// Whether the format signs exactly one file.
    ///
    /// The `ASiC` containers carry a set; the rest sign a document.
    /// This is not a limitation to route around -- signing three files
    /// as `PAdES` is three signatures, which is a different assertion
    /// from one signature over three files.
    #[must_use]
    pub const fn is_single_file(self) -> bool {
        match self {
            Self::Cades | Self::CadesDetached | Self::Pades => true,
            Self::AsicECades | Self::AsicEXades => false,
        }
    }

    /// The conventional extension for the output.
    #[must_use]
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Cades => "p7m",
            Self::CadesDetached => "p7s",
            Self::Pades => "pdf",
            // `.bdoc` is the same bytes under another name; the caller
            // names the file, so this offers the European spelling.
            Self::AsicECades | Self::AsicEXades => "asice",
        }
    }
}

/// What can go wrong before or after the card is asked to sign.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DocumentError {
    /// Nothing to sign.
    NoInput,
    /// More than one file was offered to a format that signs one.
    SingleFileOnly {
        /// The format that refused.
        format: Format,
        /// How many files were offered.
        offered: usize,
    },
    /// The PDF could not be prepared or the signature did not fit.
    Pdf(PdfError),
    /// The `XAdES` could not be built.
    Xades(XadesError),
    /// [`super::DocumentPlan::finish_archived`] was asked of `PAdES`, which
    /// archives with a document timestamp over the finished file.
    ArchiveUnsupported,
    /// The archive timestamp token is not a `ContentInfo` holding a
    /// `SignedData` with one `SignerInfo` in DER, so its
    /// `ats-hash-index-v3` cannot be added.
    ArchiveTokenUnreadable,
    /// A data object cannot be carried under the name it was given.
    ///
    /// A container reserves `mimetype` and everything under
    /// `META-INF/` for its own structure, and a name used twice leaves
    /// a reader to pick. Absolute paths, parent-directory components,
    /// backslashes and control characters have no single portable
    /// archive meaning. Any of those can displace a manifest or a
    /// signature after extraction.
    UnusableObjectName,
    /// The archive outgrew the 32-bit fields a ZIP can describe.
    ContainerTooLarge,
    /// An ECDSA signature that is not an even number of octets, so it
    /// cannot be split into two coordinates.
    MalformedEcdsaSignature {
        /// Length the card returned.
        length: usize,
    },
}

impl core::fmt::Display for DocumentError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NoInput => f.write_str("no input files"),
            Self::SingleFileOnly { format, offered } => write!(
                f,
                "{format:?} signs one file, but {offered} were given -- use asice to cover a set"
            ),
            Self::Pdf(error) => write!(f, "PDF: {error}"),
            Self::Xades(error) => write!(f, "XAdES: {error}"),
            Self::ArchiveUnsupported => {
                f.write_str("a PDF is archived with a document timestamp, not this way")
            }
            Self::ArchiveTokenUnreadable => {
                f.write_str("the archive timestamp token is not a DER SignedData with one signer")
            }
            Self::UnusableObjectName => f.write_str(
                "a file name is reserved, repeated, absolute, escaping, or not portable in a ZIP container",
            ),
            Self::ContainerTooLarge => {
                f.write_str("the container outgrew what a 32-bit ZIP can describe")
            }
            Self::MalformedEcdsaSignature { length } => {
                write!(f, "ECDSA signature of {length} octets is not a coordinate pair")
            }
        }
    }
}

impl core::error::Error for DocumentError {}

impl From<PdfError> for DocumentError {
    fn from(error: PdfError) -> Self {
        Self::Pdf(error)
    }
}

impl From<XadesError> for DocumentError {
    fn from(error: XadesError) -> Self {
        Self::Xades(error)
    }
}
