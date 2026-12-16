// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Document signing through the paired phone's card.
//!
//! The requester -- the computer's app -- drives RAPP itself and
//! implements [`RemoteSigner`] over it: [`RemoteSigner::signature_certificate`]
//! is `read_certificate` with kind `signature`, and
//! [`RemoteSigner::sign`] is one `sign_document` for a batch of one --
//! a single document, or a package carrying the names of the files it
//! holds -- or one `batch_sign_documents` for several single documents
//! (RAPP v26.11.8 section 9.3). The phone shows the document names, and
//! under a package's name every file it holds, asks for PIN 2 once on
//! its own screen, and its card signs each digest; no PIN reaches this
//! computer, and no document byte reaches the phone.
//!
//! [`sign_on_phone`] does everything else, sharing the local card
//! path's finish: it plans every document around the phone's
//! certificate, sends every digest in one call, verifies every
//! returned signature against that certificate before finishing any
//! document, and then finishes each with the same timestamp, long-term
//! material and output steps as a signature made in this computer's
//! reader.
//!
//! What the requester passes on the wire is read off the batch:
//! [`PhoneSigningBatch::key_profile`] and [`PhoneSigningBatch::algorithm`]
//! map name for name onto RAPP's `key_profile` and `algorithm`
//! (`rsa_2048`, `rsa_3072` or `ecdsa_p384`; `rsa_pkcs1_sha256` or
//! `ecdsa_sha384`), and each [`PhoneDocument::digest`] is sent as is.

use core::fmt;
use core::ops::RangeInclusive;
use std::path::PathBuf;

use refineid_cms::x509::{
    EcCurve, MessageSignatureAlgorithm, OwnedCert, PublicKeyAlgorithm, extract_key_usage,
};
use refineid_remote::{
    DigestHash, RemoteKeyProfile, RemoteSignatureAlgorithm, SignatureRequest, SignatureScheme,
};

use crate::cades::SignatureAlgorithm;
use crate::digest::Sha256;
use crate::document::{self, DocumentPlan};
use crate::service::{
    DocumentRequest, LocalVerifyOutcome, SignErrorKind, SignOutput, SignReport, SignSlot,
    SigningDevice, document_signer, ensure_visible_signature_format, finish_document,
    load_data_objects, verify_against_certificate,
};

/// The UTF-8 byte length of one name the phone shows: RAPP v26.11.8
/// section 9.3, `document_name` and each entry of `document_names` and
/// of `contained_files`, `tstr .size (1..256)`.
const DOCUMENT_NAME_BYTES: RangeInclusive<usize> = 1..=MAX_DOCUMENT_NAME_BYTES;
/// The upper bound of [`DOCUMENT_NAME_BYTES`].
const MAX_DOCUMENT_NAME_BYTES: usize = 256;
/// Modulus width of the RAPP key profile `rsa_2048` (section 9.2).
const RSA_2048_MODULUS_BITS: usize = 2048;
/// Modulus width of the RAPP key profile `rsa_3072` (section 9.2).
const RSA_3072_MODULUS_BITS: usize = 3072;

/// The certificate DER the paired phone returned for its card's
/// qualified-signature key, not yet checked.
///
/// Transit: it is consumed by [`sign_on_phone`], which parses it and
/// refuses anything but a qualified-signature certificate.
pub struct UnvalidatedPhoneCertificate(Vec<u8>);

impl UnvalidatedPhoneCertificate {
    /// The `certificate` of the phone's `read_certificate` result.
    #[must_use]
    pub const fn from_der(der: Vec<u8>) -> Self {
        Self(der)
    }
}

impl fmt::Debug for UnvalidatedPhoneCertificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnvalidatedPhoneCertificate")
            .field("len", &self.0.len())
            .finish()
    }
}

/// One signature the paired phone returned, not yet checked.
///
/// Transit: [`sign_on_phone`] verifies it against the phone's
/// certificate over the signed octets of the document at its position
/// before anything is finished.
pub struct UnvalidatedPhoneSignature(Vec<u8>);

impl UnvalidatedPhoneSignature {
    /// One entry of the phone's `signature` or `signatures` result, in
    /// the RAPP section 9.2 wire format.
    #[must_use]
    pub const fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
}

impl fmt::Debug for UnvalidatedPhoneSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnvalidatedPhoneSignature")
            .field("len", &self.0.len())
            .finish()
    }
}

/// Why the paired phone produced no certificate or no signatures.
///
/// The requester maps its own protocol's outcomes onto this closed
/// set: RAPP v26.11.8 section 10.3 names the `operation.result` errors,
/// and a session or link that ends before the result arrives is
/// [`Self::Unreachable`] (section 9.3: an interrupted batch delivers no
/// signature).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhoneRefusal {
    /// The holder declined on the phone (`user_cancelled`).
    Declined,
    /// The operation's deadline passed (`operation_expired`), or no
    /// answer arrived within the requester's own deadline.
    Expired,
    /// The phone's card did not answer: no card within the wait, the
    /// field lost, a transmission fault (`card_error`).
    CardUnavailable,
    /// The phone ended the request at the retry floor (`retry_floor`):
    /// two or one PIN 2 tries left or an unreadable counter, with no
    /// verification sent, or no tries left or a blocked PIN 2.
    RetryFloor,
    /// The pairing is not granted document signing (`unauthorized`).
    NotGranted,
    /// The phone refused the key profile, algorithm or a parameter
    /// value (`unsupported_parameter`).
    Unsupported,
    /// The phone could not carry the operation out for a reason of its
    /// own (`operation_failed`).
    PhoneFailed,
    /// No session to the phone could be opened or kept until the
    /// result arrived.
    Unreachable,
}

impl fmt::Display for PhoneRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Declined => "the signing was declined on the phone",
            Self::Expired => "the phone did not answer in time",
            Self::CardUnavailable => "the phone's card did not answer",
            Self::RetryFloor => {
                "the card's remaining Signature PIN 2 tries are reserved for the card issuer's software"
            }
            Self::NotGranted => "the pairing is not granted document signing",
            Self::Unsupported => "the phone refused the request's parameters",
            Self::PhoneFailed => "the phone could not carry out the signing",
            Self::Unreachable => "the phone could not be reached",
        })
    }
}

/// Why the certificate the paired phone returned was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PhoneCertificateError {
    /// The bytes are not a certificate.
    Unparseable(String),
    /// The certificate's key usage does not assert nonRepudiation, so
    /// it does not certify the card's qualified-signature key (FINEID
    /// S2: the signature certificate's key usage is nonRepudiation;
    /// RFC 5280 section 4.2.1.3).
    NotQualifiedSignature,
    /// The certificate's key has no RAPP key profile a document
    /// signature can be made with: RSA of 2048 or 3072 bits, or ECDSA
    /// on P-384.
    UnsupportedKey,
}

impl fmt::Display for PhoneCertificateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unparseable(detail) => write!(f, "not a certificate: {detail}"),
            Self::NotQualifiedSignature => {
                f.write_str("not the card's qualified-signature certificate")
            }
            Self::UnsupportedKey => f.write_str("its key cannot make a document signature"),
        }
    }
}

impl core::error::Error for PhoneCertificateError {}

/// The name the phone shows the holder for one document, RAPP's
/// `document_name`: a single document's file name, or a package's own
/// name, the file name of the container the signing writes. Its UTF-8
/// length is within RAPP v26.11.8 section 9.3's bound.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocumentName(String);

impl DocumentName {
    /// The name from a file name, refused outside the bound.
    fn of_file(name: &str) -> Result<Self, SignErrorKind> {
        if DOCUMENT_NAME_BYTES.contains(&name.len()) {
            Ok(Self(name.to_owned()))
        } else {
            Err(SignErrorKind::DocumentNameLength)
        }
    }

    /// The name, as the phone shows it.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The files a package holds, as the phone shows them under the
/// package's name and as RAPP's `contained_files` carries them (section
/// 9.3): the names of the container's data objects, as the container
/// holds them, in container order. Each is within the section 9.3 name
/// bound, and a package holds at least one. That they are usable entry
/// names -- unique, none under `META-INF/` in any letter case -- is the
/// container plan's predicate (`document::plan`), checked before this
/// is built from the plan's objects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainedFiles(Vec<String>);

impl ContainedFiles {
    /// The entry names of a planned container, refused when there are
    /// none or one is outside the bound.
    fn of_plan_objects(names: Vec<String>) -> Result<Self, SignErrorKind> {
        if names.is_empty() {
            Err(SignErrorKind::Document(document::DocumentError::NoInput))
        } else if names
            .iter()
            .all(|name| DOCUMENT_NAME_BYTES.contains(&name.len()))
        {
            Ok(Self(names))
        } else {
            Err(SignErrorKind::DocumentNameLength)
        }
    }

    /// The entries, in container order.
    #[must_use]
    pub fn names(&self) -> &[String] {
        &self.0
    }
}

/// One document the phone is asked to sign: the name it shows, the files
/// it lists under that name for a package, and the digest its card
/// signs.
#[derive(Debug, Clone)]
pub struct PhoneDocument {
    /// The name shown to the holder.
    name: DocumentName,
    /// The files a package holds; `None` for a single document.
    contained_files: Option<ContainedFiles>,
    /// The digest and scheme; the batch carries the certificate's key profile.
    request: SignatureRequest,
}

impl PhoneDocument {
    /// The name the phone shows the holder for this document.
    #[must_use]
    pub const fn name(&self) -> &DocumentName {
        &self.name
    }

    /// The files the phone lists under the name when this document is a
    /// package, sent as RAPP's `contained_files`; `None` for a single
    /// document, which sends none.
    #[must_use]
    pub const fn contained_files(&self) -> Option<&ContainedFiles> {
        self.contained_files.as_ref()
    }

    /// The digest the card signs: exactly what the document's format
    /// signs, hashed as [`PhoneSigningBatch::algorithm`] names, sent as
    /// RAPP's `digest` (or one entry of `digests`) unchanged. The card
    /// applies the scheme: the DigestInfo and PKCS#1 padding for RSA, the
    /// ECDSA computation for an elliptic-curve key.
    #[must_use]
    pub fn digest(&self) -> &[u8] {
        self.request.digest()
    }
}

/// Every document of one signing, in signing order, under one key
/// profile and one algorithm read off the phone's certificate. The
/// phone answers with one signature per document, in the same order.
/// Never empty; a package is the only document of its batch.
#[derive(Debug, Clone)]
pub struct PhoneSigningBatch {
    /// The certificate key's RAPP profile.
    key_profile: RemoteKeyProfile,
    /// The RAPP algorithm the documents' formats name.
    algorithm: RemoteSignatureAlgorithm,
    /// The documents, in signing order.
    documents: Vec<PhoneDocument>,
}

impl PhoneSigningBatch {
    /// RAPP's `key_profile`: the profile of the phone certificate's key.
    #[must_use]
    pub const fn key_profile(&self) -> RemoteKeyProfile {
        self.key_profile
    }

    /// RAPP's `algorithm`: the signature algorithm every document's
    /// format names for that key.
    #[must_use]
    pub const fn algorithm(&self) -> RemoteSignatureAlgorithm {
        self.algorithm
    }

    /// The documents, in signing order; one or more.
    #[must_use]
    pub fn documents(&self) -> &[PhoneDocument] {
        &self.documents
    }
}

/// The paired phone, as the document signing flow drives it.
///
/// Implemented by the requester over its own RAPP transport; this crate
/// holds no transport. Each method is one RAPP operation and is called
/// at most once per [`sign_on_phone`].
pub trait RemoteSigner {
    /// The certificate of the phone's card's qualified-signature key:
    /// `read_certificate` with kind `signature` (RAPP v26.11.8
    /// section 9.3).
    ///
    /// # Errors
    /// The phone's refusal.
    fn signature_certificate(&mut self) -> Result<UnvalidatedPhoneCertificate, PhoneRefusal>;

    /// Ask the phone to sign every document of `batch` under one
    /// consent and one PIN 2 entry on the phone: `sign_document` for a
    /// batch of one, with the package's `contained_files` when that
    /// document has them, `batch_sign_documents` for several single
    /// documents, carrying the batch's names, key profile, algorithm and
    /// digests in order. Returns the phone's signatures in the order it
    /// gave them.
    ///
    /// # Errors
    /// The phone's refusal; no signature of a refused batch is used.
    fn sign(
        &mut self,
        batch: &PhoneSigningBatch,
    ) -> Result<Vec<UnvalidatedPhoneSignature>, PhoneRefusal>;
}

/// One document to sign through the phone: the file, where the signed
/// document goes, and how it is signed.
#[derive(Debug)]
pub struct PhoneSignOptions {
    /// The file to sign; the first file of a container.
    pub input: PathBuf,
    /// Where the signed document is written.
    pub output: SignOutput,
    /// The format and level. The phone's card is bound by the
    /// certificate the phone returns, which the batch is built on.
    pub document: DocumentRequest,
}

/// The outcome of one document once the phone's signatures verified.
pub type PhoneDocumentOutcome = Result<SignReport, SignErrorKind>;

/// The paired phone's certificate, checked: a qualified-signature
/// certificate whose key has a RAPP key profile.
struct PhoneSignatureCertificate {
    /// The certificate.
    cert: OwnedCert,
    /// Its key's RAPP profile.
    key_profile: RemoteKeyProfile,
}

impl PhoneSignatureCertificate {
    /// Parse and check the phone's answer.
    fn from_phone(unvalidated: UnvalidatedPhoneCertificate) -> Result<Self, SignErrorKind> {
        let cert = OwnedCert::from_der(&unvalidated.0).map_err(|e| {
            SignErrorKind::PhoneCertificate(PhoneCertificateError::Unparseable(e.to_string()))
        })?;
        let view = cert.view();
        let non_repudiation = view
            .extensions
            .and_then(extract_key_usage)
            .is_some_and(|usage| usage.non_repudiation);
        if !non_repudiation {
            return Err(SignErrorKind::PhoneCertificate(
                PhoneCertificateError::NotQualifiedSignature,
            ));
        }
        let key_profile = match view.spki.algorithm() {
            PublicKeyAlgorithm::Rsa {
                modulus_bits: RSA_2048_MODULUS_BITS,
            } => RemoteKeyProfile::Rsa2048,
            PublicKeyAlgorithm::Rsa {
                modulus_bits: RSA_3072_MODULUS_BITS,
            } => RemoteKeyProfile::Rsa3072,
            PublicKeyAlgorithm::Ec(EcCurve::Secp384r1) => RemoteKeyProfile::EcdsaP384,
            PublicKeyAlgorithm::Rsa { .. }
            | PublicKeyAlgorithm::Ec(_)
            | PublicKeyAlgorithm::Other => {
                return Err(SignErrorKind::PhoneCertificate(
                    PhoneCertificateError::UnsupportedKey,
                ));
            }
        };
        Ok(Self { cert, key_profile })
    }
}

/// The signature scheme the card computes for a format's signature
/// algorithm, and the verifier that checks the card's answer in the
/// RAPP section 9.2 wire format.
const fn phone_scheme(
    algorithm: SignatureAlgorithm,
) -> (SignatureScheme, MessageSignatureAlgorithm) {
    match algorithm {
        SignatureAlgorithm::RsaPkcs1Sha256 => (
            SignatureScheme::RsaPkcs1(DigestHash::Sha256),
            MessageSignatureAlgorithm::RsaPkcs1Sha256,
        ),
        SignatureAlgorithm::RsaPkcs1Sha384 => (
            SignatureScheme::RsaPkcs1(DigestHash::Sha384),
            MessageSignatureAlgorithm::RsaPkcs1Sha384,
        ),
        SignatureAlgorithm::EcdsaSha256 => (
            SignatureScheme::EcdsaHashed(DigestHash::Sha256),
            MessageSignatureAlgorithm::EcdsaSha256Raw,
        ),
        SignatureAlgorithm::EcdsaSha384 => (
            SignatureScheme::EcdsaHashed(DigestHash::Sha384),
            MessageSignatureAlgorithm::EcdsaSha384Raw,
        ),
    }
}

/// One document planned around the phone's certificate, before the
/// phone signs.
struct PreparedDocument {
    /// The options it was asked with.
    options: PhoneSignOptions,
    /// Length of the input file.
    input_len: u64,
    /// SHA-256 of the input file.
    input_sha256: Sha256,
    /// The half-built document the signature completes.
    plan: DocumentPlan,
    /// What the phone is asked to sign for it.
    phone_document: PhoneDocument,
    /// The verifier for the phone's answer.
    verifier: MessageSignatureAlgorithm,
}

/// Sign one or several documents with the paired phone's card.
///
/// Steps:
///
///   1. Check every document's request, as the local path does before
///      it opens a reader, and that a package is the only document: a
///      package is signed with its own `sign_document`, never in a
///      batch.
///   2. Read the phone's certificate ([`RemoteSigner::signature_certificate`])
///      and refuse it unless it is a qualified-signature certificate
///      with a key a document signature can be made with.
///   3. Plan every document around that certificate and take the
///      digest of exactly what its format signs.
///   4. Send every digest in one [`RemoteSigner::sign`]: one consent and
///      one PIN 2 entry on the phone.
///   5. Refuse the whole answer unless it has one signature per
///      document and each verifies against the certificate's key over
///      its own document's signed octets, in order; nothing is written
///      then.
///   6. Finish each document on the local path's finish -- timestamps,
///      long-term material, output -- and report each.
///
/// # Errors
/// The outer error means no document was written: a request refused,
/// a phone refusal, a certificate refused, or an answer that does not
/// verify. Once every signature has verified, each document finishes on
/// its own, and its outcome is the inner result at its position: a
/// timestamp authority that refuses one document leaves the others
/// written.
pub fn sign_on_phone(
    signer: &mut dyn RemoteSigner,
    documents: Vec<PhoneSignOptions>,
) -> Result<Vec<PhoneDocumentOutcome>, SignErrorKind> {
    if documents.is_empty() {
        return Err(SignErrorKind::NoDocuments);
    }
    for options in &documents {
        options.document.validate_signing_policy()?;
        ensure_visible_signature_format(&options.document)?;
    }
    if documents.len() > 1
        && documents
            .iter()
            .any(|options| !options.document.format.is_single_file())
    {
        return Err(SignErrorKind::PackageInBatch);
    }
    let certificate = PhoneSignatureCertificate::from_phone(
        signer
            .signature_certificate()
            .map_err(SignErrorKind::Phone)?,
    )?;
    for options in &documents {
        options
            .document
            .check_signer_path(certificate.cert.as_der())?;
    }
    let prepared = documents
        .into_iter()
        .map(|options| prepare_document(options, &certificate))
        .collect::<Result<Vec<_>, _>>()?;
    let batch = batch_of(&certificate, &prepared)?;
    let returned = signer.sign(&batch).map_err(SignErrorKind::Phone)?;
    let signatures = verify_returned(&certificate, &prepared, returned)?;
    Ok(prepared
        .into_iter()
        .zip(signatures)
        .map(|(document, signature)| finish_phone_document(document, &certificate, &signature))
        .collect())
}

/// Read one document and plan it around the phone's certificate.
fn prepare_document(
    options: PhoneSignOptions,
    certificate: &PhoneSignatureCertificate,
) -> Result<PreparedDocument, SignErrorKind> {
    let input_bytes = std::fs::read(&options.input).map_err(|source| SignErrorKind::InputRead {
        path: options.input.clone(),
        source,
    })?;
    let input_len: u64 = u64::try_from(input_bytes.len()).unwrap_or(u64::MAX);
    let input_sha256 = Sha256::of(&input_bytes);
    let view = certificate.cert.view();
    let parameters = document_signer(
        &view,
        view.spki.algorithm(),
        SignSlot::Qualified,
        options.document.signing_time,
    )?;
    let objects = load_data_objects(&options.input, &options.document, &input_bytes)?;
    let plan = document::plan(
        options.document.format,
        objects,
        &parameters,
        &options.document.metadata,
    )
    .map_err(SignErrorKind::Document)?;
    let (name, contained_files) = phone_names(&plan, &options)?;
    let (scheme, verifier) = phone_scheme(parameters.signature_algorithm);
    if !scheme.supports_key_profile(certificate.key_profile) {
        return Err(SignErrorKind::PhoneCertificate(
            PhoneCertificateError::UnsupportedKey,
        ));
    }
    let digest = parameters.digest_algorithm.digest(plan.to_be_signed());
    let request = SignatureRequest::new(scheme, digest).map_err(|_incompatible| {
        SignErrorKind::PhoneCertificate(PhoneCertificateError::UnsupportedKey)
    })?;
    Ok(PreparedDocument {
        options,
        input_len,
        input_sha256,
        plan,
        phone_document: PhoneDocument {
            name,
            contained_files,
            request,
        },
        verifier,
    })
}

/// The name the phone shows for a planned document and, for a package,
/// the files it lists under it: the plan's admitted data objects, in
/// the order the signed document holds them.
fn phone_names(
    plan: &DocumentPlan,
    options: &PhoneSignOptions,
) -> Result<(DocumentName, Option<ContainedFiles>), SignErrorKind> {
    let objects = plan.data_object_names();
    if options.document.format.is_single_file() {
        // The plan admitted exactly one object for a single-file format.
        let only = objects
            .first()
            .ok_or(SignErrorKind::Document(document::DocumentError::NoInput))?;
        Ok((DocumentName::of_file(only)?, None))
    } else {
        Ok((
            DocumentName::of_file(&package_name(&options.output))?,
            Some(ContainedFiles::of_plan_objects(
                objects.into_iter().map(str::to_owned).collect(),
            )?),
        ))
    }
}

/// A package's own name: the file name of the container the signing
/// writes. A path given by the caller is the name as written; the
/// default signed name carries the best-signature-time, which exists
/// only once the signature is timestamped, so the phone is shown that
/// name without its time. Empty when the output path names no file,
/// which the name bound refuses.
fn package_name(output: &SignOutput) -> String {
    match output {
        SignOutput::At(path) => path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default(),
        SignOutput::SignedName(pending) => pending.file_name_without_time(),
    }
}

/// The batch the phone is asked to sign: every prepared document, in
/// order, under the certificate's key profile and the one algorithm the
/// documents share.
fn batch_of(
    certificate: &PhoneSignatureCertificate,
    prepared: &[PreparedDocument],
) -> Result<PhoneSigningBatch, SignErrorKind> {
    // The algorithm is a function of the certificate's key alone
    // (`document_signer`), so every document of the batch names the
    // first one's.
    let Some(first) = prepared.first() else {
        return Err(SignErrorKind::NoDocuments);
    };
    let algorithm = first
        .phone_document
        .request
        .scheme()
        .named_algorithm()
        .ok_or(SignErrorKind::PhoneCertificate(
            PhoneCertificateError::UnsupportedKey,
        ))?;
    Ok(PhoneSigningBatch {
        key_profile: certificate.key_profile,
        algorithm,
        documents: prepared
            .iter()
            .map(|document| document.phone_document.clone())
            .collect(),
    })
}

/// The phone's signatures, each verified against the certificate's key
/// over the signed octets of the document at its position.
fn verify_returned(
    certificate: &PhoneSignatureCertificate,
    prepared: &[PreparedDocument],
    returned: Vec<UnvalidatedPhoneSignature>,
) -> Result<Vec<Vec<u8>>, SignErrorKind> {
    if returned.len() != prepared.len() {
        return Err(SignErrorKind::PhoneSignatureCount {
            expected: prepared.len(),
            got: returned.len(),
        });
    }
    let view = certificate.cert.view();
    prepared
        .iter()
        .zip(returned)
        .map(|(document, UnvalidatedPhoneSignature(signature))| {
            verify_against_certificate(
                &view,
                document.verifier,
                document.plan.to_be_signed(),
                &signature,
            )
            .map(|()| signature)
            .map_err(|detail| SignErrorKind::PhoneSignatureInvalid {
                document: document.phone_document.name.clone(),
                detail,
            })
        })
        .collect()
}

/// Finish one document on the shared finish and report it.
fn finish_phone_document(
    document: PreparedDocument,
    certificate: &PhoneSignatureCertificate,
    signature: &[u8],
) -> PhoneDocumentOutcome {
    let PreparedDocument {
        options,
        input_len,
        input_sha256,
        plan,
        ..
    } = document;
    let assembled = finish_document(
        &options.document,
        plan,
        &certificate.cert,
        SignSlot::Qualified,
        signature,
    )?;
    let signature_path = options.output.write(
        assembled.best_signature_time,
        assembled.below_requested.as_ref(),
        &assembled.bytes,
    )?;
    Ok(SignReport {
        device: SigningDevice::PairedPhone,
        slot: SignSlot::Qualified,
        input_len,
        input_sha256,
        signature_path,
        cert_path: None,
        signature_len: signature.len(),
        timestamps: assembled.timestamps,
        best_signature_time: assembled.best_signature_time,
        output_len: assembled.bytes.len(),
        cert_subject_cn: certificate.cert.view().subject.common_name(),
        pin_retries_after: None,
        local_verify: LocalVerifyOutcome::Ok,
        below_requested_level: assembled.below_requested,
        timestamp_warnings: assembled.timestamp_warnings,
    })
}

#[cfg(test)]
mod tests;
