// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Card identifiers, certificate slot layout, error type, and APDU exchange.

use core::fmt;

use refineid_apdu::{
    Aid, AidError, CardTransport, CommandApdu, CommandDataError, FileId, ResponseApdu, StatusWord,
    TransportOutcome,
};

/// The PKCS#15 application identifier the FINEID card publishes per
/// FINEID S4-2 section 3.1. It is the registered application provider
/// identifier -- the opaque five-byte RID `A0 00 00 00 63` that ISO
/// 7816-5 assigns to PKCS#15 -- followed by the ASCII application name
/// `PKCS-15`, written below as character literals.
pub const PKCS15_AID: &[u8] = &[
    0xA0, 0x00, 0x00, 0x00, 0x63, b'P', b'K', b'C', b'S', b'-', b'1', b'5',
];

// Compile-time guard: an accidental edit taking the AID outside the ISO
// 7816-5 length range fails the build instead of a runtime path.
const _PKCS15_AID_LENGTH_GUARD: () =
    assert!(PKCS15_AID.len() >= Aid::MIN_LENGTH && PKCS15_AID.len() <= Aid::MAX_LENGTH);

/// The DF.ESIGN application identifier, ASCII `E.SIGN`, published by
/// FINEID S4-2 v4.0 section 4.6.21 for the organizational card's
/// qualified-signature directory.
pub const ESIGN_AID: &[u8] = b"E.SIGN";

// Compile-time guard: keep the published directory name inside the
// ISO 7816-5 AID length range accepted by the typed SELECT builder.
const _ESIGN_AID_LENGTH_GUARD: () =
    assert!(ESIGN_AID.len() >= Aid::MIN_LENGTH && ESIGN_AID.len() <= Aid::MAX_LENGTH);

/// EF.4331, the authentication certificate, per FINEID S4-2 section 3.
pub const EF_AUTH_CERT_FID: FileId = FileId::from_u16(0x4331);
/// EF.4332, the qualified-signature certificate.
pub const EF_SIGN_CERT_FID: FileId = FileId::from_u16(0x4332);
/// EF.4333, the second authentication slot on dual-algorithm cards.
pub const EF_AUTH_CERT_ALT_FID: FileId = FileId::from_u16(0x4333);
/// DF.DD, the Estonian personal-data directory on the 2025 platform.
pub const DF_ESTONIAN_PERSONAL_DATA_FID: FileId = FileId::from_u16(0xDFDD);
/// DF.AWP (`ADF1`), the EstEID 2025 authentication certificate directory
/// (`GED24035_015` section 8.5).
pub const DF_ESTONIAN_AWP_FID: FileId = FileId::from_u16(0xADF1);
/// DF.QSCD (`ADF2`), the EstEID 2025 qualified-signature certificate
/// directory (`GED24035_015` section 8.5).
pub const DF_ESTONIAN_QSCD_FID: FileId = FileId::from_u16(0xADF2);
/// EF.3411 under `ADF1`, the EstEID 2025 authentication certificate
/// (`GED24035_015` section 8.5).
pub const EF_ESTONIAN_2025_AUTH_CERT_FID: FileId = FileId::from_u16(0x3411);
/// EF.3421 under `ADF2`, the EstEID 2025 qualified-signature certificate
/// (`GED24035_015` section 8.5).
pub const EF_ESTONIAN_2025_SIGN_CERT_FID: FileId = FileId::from_u16(0x3421);
/// EF.5007 under DF.DD, PD7 Document number on the 2025 platform: the
/// number the card body prints, as plain ASCII with no TLV wrapper
/// (GED24035, section 6.1). Readable without a PIN.
pub const EF_ESTONIAN_DOCUMENT_NUMBER_FID: FileId = FileId::from_u16(0x5007);
/// EF.D003, the document-number file on the earlier platforms: a DER
/// TLV directly under the MF (ID1 Developer Guide 2019, section 6.1).
pub const EF_ESTONIAN_DOCUMENT_NUMBER_LEGACY_FID: FileId = FileId::from_u16(0xD003);
/// EF.4334, the on-card root CA certificate; lives directly under the
/// MF.
pub const EF_ROOT_CA_FID: FileId = FileId::from_u16(0x4334);
/// EF.4335, the second qualified-signature slot.
pub const EF_SIGN_CERT_ALT_FID: FileId = FileId::from_u16(0x4335);
/// EF.4336, the on-card issuing intermediate CA certificate; lives
/// directly under the MF.
pub const EF_ISSUING_CA_ECC_FID: FileId = FileId::from_u16(0x4336);
/// PKCS#15 EF.TokenInfo: card label, manufacturer, and serial.
pub const EF_TOKEN_INFO_FID: FileId = FileId::from_u16(0x5032);
/// DF.ESIGN's file identifier, the citizen-card signature-directory
/// fallback when the card does not publish the organizational
/// [`ESIGN_AID`] name.
pub const DF_ESIGN_FID: FileId = FileId::from_u16(0x5016);

/// Hard cap on one object read. FINEID certificates are under two
/// kibibytes; a sixteen-kibibyte ceiling leaves room for variants while
/// bounding a runaway read.
pub const MAX_OBJECT_BYTES: usize = 0x4000;

/// Where a slot lives in the card's file tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SlotPath {
    /// Direct child of the PKCS#15 application DF.
    UnderPkcs15App,
    /// Lives under the signature directory beneath the MF.
    UnderEsignDirectory,
    /// Lives directly under the MF.
    UnderMf,
}

/// One slot in the FINEID certificate directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertSlot {
    /// Authentication certificate (EF.4331): TLS client
    /// authentication and related use.
    Authentication,
    /// Qualified-signature certificate (EF.4332).
    Signature,
    /// Second authentication slot (EF.4333); the algorithm is not fixed
    /// by the slot, so consumers parse the DER to see what is there.
    AuthenticationAlt,
    /// On-card copy of the issuing root CA (EF.4334); algorithm varies
    /// by card generation.
    RootCa,
    /// Second qualified-signature slot (EF.4335).
    SignatureAlt,
    /// On-card issuing intermediate CA (EF.4336); the certificate that
    /// chains the authentication leaf toward the root, published so a
    /// TLS client can send the full chain (FINEID S2 section 5.1,
    /// S4-1 v4.2 section 8.1.16).
    IssuingCaEcc,
}

impl CertSlot {
    /// Number of slots [`CertSlot::all`] probes.
    pub const PROBED_SLOTS: usize = 5;

    /// This slot's two-byte file identifier.
    #[must_use]
    pub const fn fid(self) -> FileId {
        match self {
            Self::Authentication => EF_AUTH_CERT_FID,
            Self::Signature => EF_SIGN_CERT_FID,
            Self::AuthenticationAlt => EF_AUTH_CERT_ALT_FID,
            Self::RootCa => EF_ROOT_CA_FID,
            Self::SignatureAlt => EF_SIGN_CERT_ALT_FID,
            Self::IssuingCaEcc => EF_ISSUING_CA_ECC_FID,
        }
    }

    /// Human-readable label for report output and error messages.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Authentication => "authentication (EF.4331)",
            Self::Signature => "qualified signature (EF.4332)",
            Self::AuthenticationAlt => "authentication, alt slot (EF.4333)",
            Self::RootCa => "on-card issuing root CA (EF.4334)",
            Self::SignatureAlt => "qualified signature, alt slot (EF.4335)",
            Self::IssuingCaEcc => "issuing intermediate CA (EF.4336)",
        }
    }

    /// Directory location of this slot's EF, per FINEID S4-1 section 8.1
    /// and FINEID S4-2 v4.0 section 4.6:
    /// the authentication certificate sits directly under the PKCS#15
    /// application, the signature and alternate slots under the
    /// signature directory, and the CA copies under the MF.
    pub(super) const fn path(self) -> SlotPath {
        match self {
            Self::Authentication => SlotPath::UnderPkcs15App,
            Self::Signature | Self::AuthenticationAlt | Self::SignatureAlt => {
                SlotPath::UnderEsignDirectory
            }
            Self::RootCa | Self::IssuingCaEcc => SlotPath::UnderMf,
        }
    }

    /// `true` when reaching this slot walks out to the MF.
    ///
    /// This matters over a PACE secure channel: selecting the MF tears
    /// the channel down on FINEID cards, observed on production
    /// hardware, so the next wrapped command fails with a
    /// secure-messaging status and the session is lost. Contactless
    /// callers skip these slots; only
    /// [`CertSlot::Authentication`] stays inside the PKCS#15
    /// application.
    #[must_use]
    pub const fn requires_mf_traversal(self) -> bool {
        !matches!(self.path(), SlotPath::UnderPkcs15App)
    }

    /// The certificate slots a FINEID card may publish, in directory
    /// order. Callers probe each; an absent slot answers SELECT with
    /// [`StatusWord::FileNotFound`], which is "not provisioned", not an
    /// error.
    #[must_use]
    pub const fn all() -> [Self; Self::PROBED_SLOTS] {
        [
            Self::Authentication,
            Self::Signature,
            Self::AuthenticationAlt,
            Self::RootCa,
            Self::SignatureAlt,
        ]
    }
}

/// Error returned from PKCS#15 reads.
#[derive(Debug)]
pub enum Pkcs15Error<E> {
    /// Adapter-level transport failure.
    Transport(E),
    /// Transport-level state transition instead of a response.
    Outcome(TransportOutcome),
    /// Card returned a non-success status word.
    Status(StatusWord),
    /// An AID constant fell outside the ISO 7816-5 length range; kept
    /// as a typed path even though the compile-time guards on
    /// [`PKCS15_AID`] and [`ESIGN_AID`] make it unreachable.
    Aid(AidError),
    /// A typed command rejected its data field; unreachable for the
    /// two-byte file identifiers issued here, kept fail-closed.
    Command(CommandDataError),
    /// A read returned no bytes.
    Empty,
    /// The object exceeds [`MAX_OBJECT_BYTES`].
    TooLarge,
    /// A read-and-parse step received bytes the parser could not decode;
    /// the label names the element that failed.
    InvalidData(&'static str),
}

impl<E: fmt::Display> fmt::Display for Pkcs15Error<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(e) => write!(f, "PKCS#15 transport: {e}"),
            Self::Outcome(outcome) => write!(f, "PKCS#15 transport state: {outcome}"),
            Self::Status(sw) => write!(f, "PKCS#15: card returned {sw}"),
            Self::Aid(e) => write!(f, "PKCS#15: AID constant rejected: {e}"),
            Self::Command(e) => write!(f, "PKCS#15: command rejected its data: {e}"),
            Self::Empty => f.write_str("PKCS#15: read returned no bytes"),
            Self::TooLarge => {
                write!(f, "PKCS#15: object exceeds {MAX_OBJECT_BYTES} bytes")
            }
            Self::InvalidData(what) => write!(f, "PKCS#15: malformed {what}"),
        }
    }
}

impl<E: fmt::Debug + fmt::Display + 'static> core::error::Error for Pkcs15Error<E> {}

/// Transmit one replay-safe command and demand a real response.
pub(super) fn exchange<T: CardTransport + ?Sized>(
    transport: &mut T,
    command: &CommandApdu,
) -> Result<ResponseApdu, Pkcs15Error<T::Error>> {
    transport
        .transmit(command)
        .map_err(Pkcs15Error::Transport)?
        .into_response()
        .map_err(Pkcs15Error::Outcome)
}
