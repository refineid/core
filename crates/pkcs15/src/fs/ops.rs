// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Public [`Pkcs15Ops`] trait layered over every [`CardTransport`].

use refineid_apdu::iso7816::AbsolutePath;
use refineid_apdu::{Aid, CardTransport, FileId};
use refineid_x509::UnvalidatedCertificate;

use crate::aod::AuthenticationObjects;
use crate::directory::{
    ApplicationDirectory, ApplicationLabel, CertificateDirectory, DerCertificate,
    DiscoveredAuthenticationProfile, DiscoveredQualifiedSignatureProfile, FileContent,
    ObjectDirectory, Pkcs15Path, PrivateKeyDirectory,
};

use super::types::{CertSlot, Pkcs15Error};
use super::{discovery, objects, read, select};

/// PKCS#15 file-system operations, layered as default methods on every
/// [`CardTransport`].
pub trait Pkcs15Ops: CardTransport {
    /// Select EF.TokenInfo in the current eID application and read the
    /// complete FINEID serial field. The caller owns application selection
    /// and the live secure channel. No credential probes or file retries.
    ///
    /// # Errors
    ///
    /// Refuses selection failure, a refused read or an incomplete, missing
    /// or malformed serial. A bound request must stop on any error.
    fn read_selected_token_serial(&mut self) -> Result<crate::TokenSerial, Pkcs15Error<Self::Error>>
    where
        Self: Sized,
    {
        select::select_child_ef(self, super::EF_TOKEN_INFO_FID)?;
        read::token_serial(self)
    }

    /// SELECT any application by AID, with no response data.
    ///
    /// # Errors
    ///
    /// Transport failures or a non-success status word.
    fn select_application(&mut self, aid: &Aid) -> Result<(), Pkcs15Error<Self::Error>>
    where
        Self: Sized,
    {
        select::select_application(self, aid)
    }

    /// SELECT the standard PKCS#15 application by [`super::PKCS15_AID`], with
    /// no response data.
    ///
    /// # Errors
    ///
    /// Transport failures or a non-success status word.
    fn select_pkcs15_application(&mut self) -> Result<(), Pkcs15Error<Self::Error>>
    where
        Self: Sized,
    {
        select::select_pkcs15_application(self)
    }

    /// SELECT an EF by file identifier, with no response data. Tries
    /// the EF-under-current-DF shape first, then the any-file shape;
    /// card generations disagree on which they accept.
    ///
    /// # Errors
    ///
    /// Transport failures, or the last non-success status word when
    /// every variant is rejected.
    fn select_ef(&mut self, fid: FileId) -> Result<(), Pkcs15Error<Self::Error>>
    where
        Self: Sized,
    {
        select::select_ef(self, fid)
    }

    /// SELECT the MF. Tries the by-identifier shape, then the by-name
    /// shape some variants require after a deep DF selection.
    ///
    /// # Errors
    ///
    /// Transport failures, or the last non-success status word when
    /// every variant is rejected.
    fn select_mf(&mut self) -> Result<(), Pkcs15Error<Self::Error>>
    where
        Self: Sized,
    {
        select::select_mf(self)
    }

    /// SELECT a child DF under the current DF. Tries the child-DF
    /// shape, then the any-file shape.
    ///
    /// # Errors
    ///
    /// Transport failures, or the last non-success status word when
    /// every variant is rejected.
    fn select_child_df(&mut self, fid: FileId) -> Result<(), Pkcs15Error<Self::Error>>
    where
        Self: Sized,
    {
        select::select_child_df(self, fid)
    }

    /// SELECT a file by its full path, one two-byte file identifier per
    /// step from the MF, in a single command. The returned FCP is read
    /// and discarded.
    ///
    /// # Errors
    ///
    /// Transport failures, or a non-success status word.
    fn select_path(&mut self, path: &AbsolutePath) -> Result<(), Pkcs15Error<Self::Error>>
    where
        Self: Sized,
    {
        select::select_path(self, path)
    }

    /// SELECT the signature directory beneath the MF (organizational
    /// [`super::ESIGN_AID`] name first, citizen-card [`super::DF_ESIGN_FID`]
    /// fallback).
    ///
    /// # Errors
    ///
    /// Transport failures, or the last non-success status word when
    /// the named and file-identifier variants are all rejected.
    fn select_esign_directory(&mut self) -> Result<(), Pkcs15Error<Self::Error>>
    where
        Self: Sized,
    {
        select::select_esign_directory(self)
    }

    /// READ BINARY the currently selected EF in chunks until the end
    /// marker, a short read, or the cap.
    ///
    /// # Errors
    ///
    /// Transport failures, a non-success status word other than the
    /// end-of-file marker, an empty result, or a read past the cap.
    fn read_binary_to_end(
        &mut self,
        expected_size: Option<usize>,
    ) -> Result<Vec<u8>, Pkcs15Error<Self::Error>>
    where
        Self: Sized,
    {
        read::read_binary_to_end(self, expected_size)
    }

    /// Read exactly one DER object from the currently selected EF.
    ///
    /// # Errors
    ///
    /// Transport failures, an unexpected status word, malformed or
    /// truncated DER, an empty response, or a declared object above the
    /// cap.
    fn read_binary_der_object(
        &mut self,
        what: &'static str,
    ) -> Result<Vec<u8>, Pkcs15Error<Self::Error>>
    where
        Self: Sized,
    {
        read::read_binary_der_object(self, what, |_| {})
    }

    /// Read one certificate slot, routing through the SELECT chain its
    /// directory position requires.
    ///
    /// # Errors
    ///
    /// Any underlying SELECT or read failure. An absent slot surfaces
    /// as [`refineid_apdu::StatusWord::FileNotFound`], which callers treat as "not
    /// provisioned".
    fn read_certificate(
        &mut self,
        slot: CertSlot,
    ) -> Result<UnvalidatedCertificate, Pkcs15Error<Self::Error>>
    where
        Self: Sized,
    {
        objects::read_certificate_with_progress(self, slot, |_| {})
    }

    /// SELECT a file addressed by a parsed [`Pkcs15Path`].
    ///
    /// # Errors
    ///
    /// Transport failures, security-channel refusals, an MF-only path,
    /// or the card's status word when every SELECT shape fails.
    fn select_pkcs15_path(&mut self, path: &Pkcs15Path) -> Result<(), Pkcs15Error<Self::Error>>
    where
        Self: Sized,
    {
        select::select_pkcs15_path(self, path)
    }

    /// READ BINARY the currently selected EF until the card confirms
    /// end of file or [`super::MAX_OBJECT_BYTES`] is reached.
    ///
    /// End of file is [`crate::directory::FileEnd::Confirmed`] only when the card itself
    /// reports it (`6282` EndOfFile, `6B00` WrongParametersP1P2 with
    /// an empty body, or an empty `9000` response). A short `9000`
    /// chunk continues reading so cards that cap a single response
    /// below the chunk size are never silently truncated.
    ///
    /// # Errors
    ///
    /// Transport failures, transport state transitions, or unexpected
    /// card status words.
    fn read_binary_confirmed(&mut self) -> Result<FileContent, Pkcs15Error<Self::Error>>
    where
        Self: Sized,
    {
        read::read_binary_confirmed(self)
    }

    /// Select and read a file named by `path`, applying any PKCS#15
    /// `(index, length)` byte slice carried by the path.
    ///
    /// # Errors
    ///
    /// Selection or read failures, or an out-of-bounds / incomplete
    /// path slice.
    fn read_pkcs15_path(
        &mut self,
        path: &Pkcs15Path,
    ) -> Result<FileContent, Pkcs15Error<Self::Error>>
    where
        Self: Sized,
    {
        objects::read_pkcs15_path(self, path)
    }

    /// Read and validate EF.DIR (`3F00/2F00`).
    ///
    /// # Errors
    ///
    /// Selection or read failures, or an incomplete / malformed EF.DIR.
    fn read_application_directory(
        &mut self,
    ) -> Result<ApplicationDirectory, Pkcs15Error<Self::Error>>
    where
        Self: Sized,
    {
        objects::read_application_directory(self)
    }

    /// Read and validate EF.ODF (`5031`) under `aid`.
    ///
    /// # Errors
    ///
    /// Selection or read failures, or an incomplete / malformed EF.ODF.
    fn read_object_directory(
        &mut self,
        aid: &Aid,
    ) -> Result<ObjectDirectory, Pkcs15Error<Self::Error>>
    where
        Self: Sized,
    {
        objects::read_object_directory(self, aid)
    }

    /// Read and validate an EF.CDF file at `path`.
    ///
    /// # Errors
    ///
    /// Selection or read failures, or an incomplete / malformed EF.CDF.
    fn read_certificate_directory_at(
        &mut self,
        path: &Pkcs15Path,
    ) -> Result<CertificateDirectory, Pkcs15Error<Self::Error>>
    where
        Self: Sized,
    {
        objects::read_certificate_directory_at(self, path)
    }

    /// Read and validate an EF.PrKDF file at `path`.
    ///
    /// # Errors
    ///
    /// Selection or read failures, or an incomplete / malformed
    /// EF.PrKDF.
    fn read_private_key_directory_at(
        &mut self,
        path: &Pkcs15Path,
    ) -> Result<PrivateKeyDirectory, Pkcs15Error<Self::Error>>
    where
        Self: Sized,
    {
        objects::read_private_key_directory_at(self, path)
    }

    /// Read and validate an EF.AOD file at `path`.
    ///
    /// # Errors
    ///
    /// Selection or read failures, or an incomplete / malformed EF.AOD.
    fn read_authentication_objects_at(
        &mut self,
        path: &Pkcs15Path,
    ) -> Result<AuthenticationObjects, Pkcs15Error<Self::Error>>
    where
        Self: Sized,
    {
        objects::read_authentication_objects_at(self, path)
    }

    /// Read and validate a complete single-SEQUENCE DER certificate at
    /// `path`.
    ///
    /// # Errors
    ///
    /// Selection or read failures, an incomplete read, or octets that
    /// are not exactly one minimal DER SEQUENCE.
    fn read_certificate_at(
        &mut self,
        path: &Pkcs15Path,
    ) -> Result<DerCertificate, Pkcs15Error<Self::Error>>
    where
        Self: Sized,
    {
        objects::read_certificate_at(self, path)
    }

    /// Look up the single AID published in EF.DIR under `label`.
    ///
    /// # Errors
    ///
    /// [`Pkcs15Error::Status`] with [`refineid_apdu::StatusWord::FileNotFound`] when
    /// EF.DIR or `label` is absent; [`Pkcs15Error::InvalidData`] when
    /// EF.DIR is incomplete, malformed, or publishes `label` more than
    /// once; or transport failures.
    fn discover_application_by_label(
        &mut self,
        label: &ApplicationLabel,
    ) -> Result<Aid, Pkcs15Error<Self::Error>>
    where
        Self: Sized,
    {
        discovery::discover_application_by_label(self, label)
    }

    /// Discover the authentication certificate path, key reference,
    /// EF.AOD path, PIN1 object, and optional PUK object for any
    /// ISO/IEC 7816-15 application identified by `aid`.
    ///
    /// Leaves `aid` selected on success.
    ///
    /// # Errors
    ///
    /// Selection, read, or validation failures across EF.ODF, EF.CDF,
    /// EF.PrKDF, or EF.AOD, or an absent / ambiguous authentication
    /// credential or PIN object.
    fn discover_authentication_profile(
        &mut self,
        aid: &Aid,
    ) -> Result<DiscoveredAuthenticationProfile, Pkcs15Error<Self::Error>>
    where
        Self: Sized,
    {
        discovery::discover_authentication_profile(self, aid)
    }

    /// Discover the Estonian eID authentication profile via EF.DIR
    /// (`"Estonian eID"`) followed by full ISO/IEC 7816-15 EF.ODF /
    /// EF.CDF / EF.PrKDF / EF.AOD resolution.
    ///
    /// # Errors
    ///
    /// [`Pkcs15Error::Status`] with [`refineid_apdu::StatusWord::FileNotFound`] when
    /// EF.DIR or the `"Estonian eID"` application is absent; otherwise
    /// as [`Self::discover_authentication_profile`].
    fn discover_estonian_authentication_profile(
        &mut self,
    ) -> Result<DiscoveredAuthenticationProfile, Pkcs15Error<Self::Error>>
    where
        Self: Sized,
    {
        discovery::discover_estonian_authentication_profile(self)
    }

    /// Discover the qualified-signature certificate path, key reference,
    /// EF.AOD path, PIN 2 object, and optional PUK object for any
    /// ISO/IEC 7816-15 application identified by `aid`.
    ///
    /// Leaves `aid` selected on success.
    ///
    /// # Errors
    ///
    /// Selection, read, or validation failures across EF.ODF, EF.CDF,
    /// EF.PrKDF, or EF.AOD, or an absent / ambiguous qualified-signature
    /// credential or PIN 2 object.
    fn discover_qualified_signature_profile(
        &mut self,
        aid: &Aid,
    ) -> Result<DiscoveredQualifiedSignatureProfile, Pkcs15Error<Self::Error>>
    where
        Self: Sized,
    {
        discovery::discover_qualified_signature_profile(self, aid)
    }

    /// Discover the Estonian eID qualified-signature profile via EF.DIR
    /// (`"Estonian eID"`) followed by full ISO/IEC 7816-15 EF.ODF /
    /// EF.CDF / EF.PrKDF / EF.AOD resolution.
    ///
    /// # Errors
    ///
    /// [`Pkcs15Error::Status`] with [`refineid_apdu::StatusWord::FileNotFound`] when
    /// EF.DIR or the `"Estonian eID"` application is absent; otherwise
    /// as [`Self::discover_qualified_signature_profile`].
    fn discover_estonian_qualified_signature_profile(
        &mut self,
    ) -> Result<DiscoveredQualifiedSignatureProfile, Pkcs15Error<Self::Error>>
    where
        Self: Sized,
    {
        discovery::discover_estonian_qualified_signature_profile(self)
    }

    /// Read and parse EF.AOD, the card's authentication objects, under
    /// the PKCS#15 application.
    ///
    /// # Errors
    ///
    /// SELECT or read failures, or a directory that does not decode.
    fn read_authentication_objects(
        &mut self,
    ) -> Result<AuthenticationObjects, Pkcs15Error<Self::Error>>
    where
        Self: Sized,
    {
        objects::read_authentication_objects(self)
    }

    /// Read and parse EF.TokenInfo under `aid`.
    ///
    /// # Errors
    ///
    /// SELECT or read failures, or a token-info file whose outer
    /// structure does not decode.
    fn read_token_info_in_application(
        &mut self,
        aid: &Aid,
    ) -> Result<crate::TokenInfo, Pkcs15Error<Self::Error>>
    where
        Self: Sized,
    {
        objects::read_token_info_in_application(self, aid)
    }

    /// Read and parse EF.TokenInfo under the standard [`super::PKCS15_AID`].
    ///
    /// # Errors
    ///
    /// SELECT or read failures, or a token-info file whose outer
    /// structure does not decode.
    fn read_token_info(&mut self) -> Result<crate::TokenInfo, Pkcs15Error<Self::Error>>
    where
        Self: Sized,
    {
        objects::read_token_info(self)
    }

    /// Read the Estonian document number the card body prints. The
    /// 2025 platform keeps it as plain ASCII in EF.5007 under DF.DD;
    /// the earlier platforms keep a DER TLV in EF.D003 under the MF.
    /// Neither file needs a PIN.
    ///
    /// Both paths traverse out of the PKCS#15 application from the MF
    /// (absolute-path SELECT to DF.DD/EF.5007, or `select_mf` for
    /// EF.D003). Do not call this over a PACE secure channel where MF
    /// traversal tears down the channel, and re-select the PKCS#15
    /// application before issuing application-relative commands
    /// afterwards.
    ///
    /// # Errors
    ///
    /// SELECT or read failures, or a file whose bytes are not a
    /// document number. A card without either file answers SELECT with
    /// [`refineid_apdu::StatusWord::FileNotFound`].
    fn read_document_number(&mut self) -> Result<crate::DocumentNumber, Pkcs15Error<Self::Error>>
    where
        Self: Sized,
    {
        objects::read_document_number(self)
    }
}

impl<T: CardTransport + ?Sized> Pkcs15Ops for T {}
