// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Signing flow for documents signed through the paired phone's card.

use refineid_cms::x509::{
    EcCurve, MessageSignatureAlgorithm, OwnedCert, PublicKeyAlgorithm, SignedMessage,
    UnvalidatedSignature, extract_key_usage,
};
use refineid_digest::{Sha2Digest, Sha384};
use refineid_remote::{DocumentReader, RemoteKeyProfile, SignatureRequest};

use crate::cades::SignatureAlgorithm;
use crate::digest::Sha256;
use crate::document::{self, DocumentPlan};
use crate::service::{
    LocalVerifyOutcome, SignErrorKind, SignOutput, SignReport, SignSlot, SigningDevice,
    VerifiedSignature, document_signer, ensure_visible_signature_format, finish_document,
    load_data_objects,
};

use super::types::{
    ContainedFiles, DocumentName, PhoneCertificateError, PhoneDocument, PhoneDocumentOutcome,
    PhoneSignOptions, PhoneSigningBatch, RemoteSigner, UnvalidatedPhoneCertificate,
    UnvalidatedPhoneSignature,
};

/// Modulus width of the RAPP key profile `rsa_2048` (section 9.2).
const RSA_2048_MODULUS_BITS: usize = 2048;
/// Modulus width of the RAPP key profile `rsa_3072` (section 9.2).
const RSA_3072_MODULUS_BITS: usize = 3072;

/// The paired phone's certificate, checked: a qualified-signature
/// certificate whose key has a RAPP key profile.
pub(super) struct PhoneSignatureCertificate {
    /// The certificate.
    cert: OwnedCert,
    /// Its key's RAPP profile.
    key_profile: RemoteKeyProfile,
}

impl PhoneSignatureCertificate {
    /// Parse and check the phone's answer.
    pub(super) fn from_phone(
        unvalidated: UnvalidatedPhoneCertificate,
    ) -> Result<Self, SignErrorKind> {
        let cert = unvalidated.0.map_err(|e| {
            SignErrorKind::PhoneCertificate(PhoneCertificateError::Unparseable(e.to_string()))
        })?;
        let view = cert.view();
        let non_repudiation = view
            .extensions_der()
            .as_deref()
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

/// Build the typed [`SignatureRequest`] for `to_be_signed` under a format's
/// signature algorithm, together with the verifier that checks the card's
/// answer in the RAPP section 9.2 wire format.
fn phone_request_and_verifier(
    algorithm: SignatureAlgorithm,
    to_be_signed: SignedMessage<'_>,
) -> Result<(SignatureRequest, MessageSignatureAlgorithm), SignErrorKind> {
    let signed_bytes = to_be_signed.as_bytes();
    let (request, verifier) = match algorithm {
        SignatureAlgorithm::RsaPkcs1Sha256 => (
            SignatureRequest::rsa_pkcs1_sha256(Sha256::of(signed_bytes)),
            MessageSignatureAlgorithm::RsaPkcs1Sha256,
        ),
        SignatureAlgorithm::RsaPkcs1Sha384 => (
            SignatureRequest::rsa_pkcs1_sha384(Sha384::of(signed_bytes)),
            MessageSignatureAlgorithm::RsaPkcs1Sha384,
        ),
        SignatureAlgorithm::EcdsaSha256 => (
            SignatureRequest::ecdsa_hashed(Sha2Digest::Sha256(Sha256::of(signed_bytes))),
            MessageSignatureAlgorithm::EcdsaSha256Raw,
        ),
        SignatureAlgorithm::EcdsaSha384 => (
            SignatureRequest::ecdsa_hashed(Sha2Digest::Sha384(Sha384::of(signed_bytes))),
            MessageSignatureAlgorithm::EcdsaSha384Raw,
        ),
    };
    let request = request.map_err(|_degenerate| SignErrorKind::InvalidSigningInput)?;
    Ok((request, verifier))
}

/// One document planned around the phone's certificate, before the
/// phone signs.
pub(super) struct PreparedDocument {
    /// The options it was asked with.
    options: PhoneSignOptions,
    /// Length of the input file.
    input_len: u64,
    /// SHA-256 of the input file.
    input_sha256: Sha256,
    /// The half-built document the signature completes.
    pub(super) plan: DocumentPlan,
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
    let documents = SigningDocuments::admit(documents)?;
    PhoneSigningReader { signer }.bind(documents).run()
}

/// Retain the first item separately so batch construction needs no empty case.
struct SigningDocuments<T> {
    first: T,
    rest: Vec<T>,
}

impl<T> SigningDocuments<T> {
    fn iter(&self) -> impl Iterator<Item = &T> {
        core::iter::once(&self.first).chain(&self.rest)
    }
}

impl SigningDocuments<PhoneSignOptions> {
    fn admit(documents: Vec<PhoneSignOptions>) -> Result<Self, SignErrorKind> {
        let mut entries = documents.into_iter();
        let first = entries.next().ok_or(SignErrorKind::NoDocuments)?;
        let documents = Self {
            first,
            rest: entries.collect(),
        };
        for options in documents.iter() {
            options.document.validate_signing_policy()?;
            ensure_visible_signature_format(&options.document)?;
        }
        if !documents.rest.is_empty()
            && documents
                .iter()
                .any(|options| !options.document.format.is_single_file())
        {
            return Err(SignErrorKind::PackageInBatch);
        }
        Ok(documents)
    }
}

struct PhoneSigningReader<'a> {
    signer: &'a mut dyn RemoteSigner,
}

impl DocumentReader for PhoneSigningReader<'_> {
    type Request = SigningDocuments<PhoneSignOptions>;
    type Output = Vec<PhoneDocumentOutcome>;
    type Error = SignErrorKind;

    fn execute(&mut self, documents: Self::Request) -> Result<Self::Output, Self::Error> {
        let signer = &mut *self.signer;
        let certificate = PhoneSignatureCertificate::from_phone(
            signer
                .signature_certificate()
                .map_err(SignErrorKind::Phone)?,
        )?;
        for options in documents.iter() {
            options.document.check_signer_path(&certificate.cert)?;
        }
        let prepared = SigningDocuments {
            first: prepare_document(documents.first, &certificate)?,
            rest: documents
                .rest
                .into_iter()
                .map(|options| prepare_document(options, &certificate))
                .collect::<Result<Vec<_>, _>>()?,
        };
        let batch = batch_of(&certificate, &prepared)?;
        let returned = signer.sign(&batch).map_err(SignErrorKind::Phone)?;
        let verified = verify_returned(&certificate, prepared, returned)?;
        Ok(verified.into_iter().map(finish_phone_document).collect())
    }
}

/// Read one document and plan it around the phone's certificate.
pub(super) fn prepare_document(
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
    debug_assert_eq!(
        parameters.signature_algorithm.digest_algorithm(),
        parameters.digest_algorithm
    );
    let (request, verifier) =
        phone_request_and_verifier(parameters.signature_algorithm, plan.to_be_signed())?;
    if !request
        .scheme()
        .supports_key_profile(certificate.key_profile)
    {
        return Err(SignErrorKind::PhoneCertificate(
            PhoneCertificateError::UnsupportedKey,
        ));
    }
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
    prepared: &SigningDocuments<PreparedDocument>,
) -> Result<PhoneSigningBatch, SignErrorKind> {
    // The algorithm is a function of the certificate's key alone
    // (`document_signer`), so every document of the batch names the
    // first one's.
    let algorithm = prepared
        .first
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
    prepared: SigningDocuments<PreparedDocument>,
    returned: Vec<UnvalidatedPhoneSignature>,
) -> Result<Vec<VerifiedDocument>, SignErrorKind> {
    let expected = 1 + prepared.rest.len();
    if returned.len() != expected {
        return Err(SignErrorKind::PhoneSignatureCount {
            expected,
            got: returned.len(),
        });
    }
    core::iter::once(prepared.first)
        .chain(prepared.rest)
        .zip(returned)
        .map(|(document, UnvalidatedPhoneSignature(signature))| {
            let signature = VerifiedSignature::verify(
                &certificate.cert,
                document.verifier,
                document.plan.to_be_signed(),
                UnvalidatedSignature::new(&signature),
            )
            .map_err(|detail| SignErrorKind::PhoneSignatureInvalid {
                document: document.phone_document.name.clone(),
                detail,
            })?;
            Ok(VerifiedDocument {
                document,
                signature,
            })
        })
        .collect()
}

/// Each answer remains paired with the plan it verified. Collect every
/// verified answer before allowing the first output write.
struct VerifiedDocument {
    document: PreparedDocument,
    signature: VerifiedSignature,
}

fn finish_phone_document(
    VerifiedDocument {
        document,
        signature,
    }: VerifiedDocument,
) -> PhoneDocumentOutcome {
    let PreparedDocument {
        options,
        input_len,
        input_sha256,
        plan,
        ..
    } = document;
    let assembled = finish_document(&options.document, plan, &signature, SignSlot::Qualified)?;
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
        signature_len: signature.as_bytes().len(),
        timestamps: assembled.timestamps,
        best_signature_time: assembled.best_signature_time,
        output_len: assembled.bytes.len(),
        cert_subject_cn: signature.certificate().view().subject.common_name(),
        pin_retries_after: None,
        local_verify: LocalVerifyOutcome::Ok,
        below_requested_level: assembled.below_requested,
        timestamp_warnings: assembled.timestamp_warnings,
    })
}
