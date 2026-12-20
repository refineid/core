// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Synthetic PKI world and document builders for verification tests.

use super::fixtures::{
    ANSWERED, DIRECT_SIGNER, DIRECT_SIGNER_SERIAL, ENDS, INTERMEDIATE, INTERMEDIATE_SERIAL, ISSUED,
    ISSUED_SIGNER, ISSUED_SIGNER_SERIAL, NOTE, NOTE_NAME, NOTE_TYPE, PDF_NAME, PDF_TYPE, ROGUE_TSA,
    ROGUE_TSA_ROOT, ROGUE_TSA_SERIAL, ROOT, ROOT_SERIAL, RSA_SIGNER, RSA_SIGNER_SERIAL,
    SIGNING_TIME, STAMPED, STRANGER, STRANGER_SERIAL, Signer, Stamp, TSA, TSA_ROOT,
    TSA_ROOT_SERIAL, TSA_SERIAL, anchor, verify_under,
};
use crate::asic::DataObject;
use crate::cades::{DigestAlgorithm, SignatureAlgorithm, SignerParameters};
use crate::document::{Format, plan};
use crate::pades::{DEFAULT_SIGNATURE_CAPACITY, SignatureMetadata, prepare};
use crate::testkit::{
    CertificateSpec, CmsParts, KEY_USAGE_NON_REPUDIATION, KEY_USAGE_NON_REPUDIATION_UNUSED,
    OcspSpec, ResponderName, TestCurve, TestKey, attribute, attribute_set, ca_extensions,
    certificate, cms, content_attributes, day, key_usage, minimal_pdf, ocsp_response,
    signing_certificate_v2, timestamp_token, timestamping_extensions,
};
use crate::validation::ValidationMaterial;
use crate::verification::{AnchorRole, DocumentFailure, DocumentReport, TrustAnchors};
use refineid_cms::oid::known;
use refineid_cms::x509::{DateTime, OwnedCert};

/// Keys and certificates of one test world.
pub(super) struct World {
    /// Root key.
    pub(super) root_key: TestKey,
    /// Root.
    pub(super) root: Vec<u8>,
    /// Intermediate key.
    pub(super) intermediate_key: TestKey,
    /// Intermediate, issued by the root.
    pub(super) intermediate: Vec<u8>,
    /// Key of the P-256 signers.
    pub(super) signer_key: TestKey,
    /// The RSA signer's key.
    pub(super) rsa_key: TestKey,
    /// Signer issued by the root.
    pub(super) direct_signer: Vec<u8>,
    /// Signer issued by the intermediate.
    pub(super) issued_signer: Vec<u8>,
    /// RSA signer issued by the root.
    pub(super) rsa_signer: Vec<u8>,
    /// Time-stamping root key.
    pub(super) tsa_root_key: TestKey,
    /// Time-stamping root.
    pub(super) tsa_root: Vec<u8>,
    /// TSA key.
    pub(super) tsa_key: TestKey,
    /// TSA, issued by the time-stamping root.
    pub(super) tsa: Vec<u8>,
    /// The self-made TSA, issued by a root nobody trusts.
    pub(super) rogue_tsa: Vec<u8>,
    /// A self-signed root nobody trusts.
    pub(super) stranger: Vec<u8>,
}

/// The extensions of a document signer: a critical Key Usage asserting
/// `nonRepudiation`, as a qualified signing certificate carries.
/// The OCSP responders and CRL distribution point the signers name.
pub(super) const OCSP_FIRST: &str = "http://ocsp-one.example/";
pub(super) const OCSP_SECOND: &str = "http://ocsp-two.example/";
pub(super) const CRL_POINT: &str = "http://crl.example/root.crl";

pub(super) fn signer_extensions() -> Vec<Vec<u8>> {
    vec![
        key_usage(KEY_USAGE_NON_REPUDIATION_UNUSED, KEY_USAGE_NON_REPUDIATION),
        crate::testkit::ocsp_access(&[OCSP_FIRST, OCSP_SECOND]),
        crate::testkit::crl_distribution_points(&[CRL_POINT]),
    ]
}

/// A certificate valid from [`ISSUED`] to [`ENDS`].
pub(super) fn spec<'a>(
    serial: u8,
    subject: &'a str,
    issuer: &'a str,
    extensions: Vec<Vec<u8>>,
) -> CertificateSpec<'a> {
    CertificateSpec {
        serial,
        subject,
        issuer,
        not_before: day(ISSUED),
        not_after: day(ENDS),
        extensions,
    }
}

impl World {
    /// The world's keys and certificates.
    pub(super) fn new() -> Self {
        let root_key = TestKey::derive(TestCurve::P384, b"root");
        let intermediate_key = TestKey::derive(TestCurve::P384, b"intermediate");
        let signer_key = TestKey::derive(TestCurve::P256, b"signer");
        let rsa_key = TestKey::rsa_2048();
        let tsa_root_key = TestKey::derive(TestCurve::P384, b"time-stamping root");
        let tsa_key = TestKey::derive(TestCurve::P256, b"tsa");
        let rogue_root_key = TestKey::derive(TestCurve::P256, b"self-made root");
        let stranger_key = TestKey::derive(TestCurve::P256, b"stranger");
        Self {
            root: certificate(
                &spec(ROOT_SERIAL, ROOT, ROOT, ca_extensions()),
                &root_key,
                &root_key,
            ),
            intermediate: certificate(
                &spec(INTERMEDIATE_SERIAL, INTERMEDIATE, ROOT, ca_extensions()),
                &intermediate_key,
                &root_key,
            ),
            direct_signer: certificate(
                &spec(
                    DIRECT_SIGNER_SERIAL,
                    DIRECT_SIGNER,
                    ROOT,
                    signer_extensions(),
                ),
                &signer_key,
                &root_key,
            ),
            issued_signer: certificate(
                &spec(
                    ISSUED_SIGNER_SERIAL,
                    ISSUED_SIGNER,
                    INTERMEDIATE,
                    signer_extensions(),
                ),
                &signer_key,
                &intermediate_key,
            ),
            rsa_signer: certificate(
                &spec(RSA_SIGNER_SERIAL, RSA_SIGNER, ROOT, signer_extensions()),
                &rsa_key,
                &root_key,
            ),
            tsa_root: certificate(
                &spec(TSA_ROOT_SERIAL, TSA_ROOT, TSA_ROOT, ca_extensions()),
                &tsa_root_key,
                &tsa_root_key,
            ),
            tsa: certificate(
                &spec(TSA_SERIAL, TSA, TSA_ROOT, timestamping_extensions()),
                &tsa_key,
                &tsa_root_key,
            ),
            rogue_tsa: certificate(
                &spec(
                    ROGUE_TSA_SERIAL,
                    ROGUE_TSA,
                    ROGUE_TSA_ROOT,
                    timestamping_extensions(),
                ),
                &tsa_key,
                &rogue_root_key,
            ),
            stranger: certificate(
                &spec(STRANGER_SERIAL, STRANGER, STRANGER, ca_extensions()),
                &stranger_key,
                &stranger_key,
            ),
            root_key,
            intermediate_key,
            signer_key,
            rsa_key,
            tsa_root_key,
            tsa_key,
        }
    }

    /// The anchors every test trusts: the root for certificate issuing
    /// and the time-stamping root for time-stamping.
    pub(super) fn anchors(&self) -> TrustAnchors {
        TrustAnchors::new(vec![
            anchor(&self.root, AnchorRole::CertificateIssuing),
            anchor(&self.tsa_root, AnchorRole::TimeStamping),
        ])
    }

    /// The key and certificate of `signer`.
    pub(super) fn signer(&self, signer: Signer) -> (&TestKey, &[u8]) {
        match signer {
            Signer::Direct => (&self.signer_key, &self.direct_signer),
            Signer::Issued => (&self.signer_key, &self.issued_signer),
            Signer::Rsa => (&self.rsa_key, &self.rsa_signer),
        }
    }

    /// A token from the authority `stamp` names over `imprint`.
    pub(super) fn token(&self, stamp: Stamp, imprint: &[u8]) -> Option<Vec<u8>> {
        let tsa = match stamp {
            Stamp::None => return None,
            Stamp::Anchored => &self.tsa,
            Stamp::SelfMade => &self.rogue_tsa,
        };
        Some(timestamp_token(
            tsa,
            &self.tsa_key,
            DigestAlgorithm::Sha256,
            imprint,
            day(STAMPED),
        ))
    }

    /// Sign `objects` as `format` through the signing router, with the
    /// timestamp `stamp` names, embedding `material`.
    pub(super) fn sign(
        &self,
        format: Format,
        objects: Vec<DataObject>,
        signer: Signer,
        stamp: Stamp,
        material: &ValidationMaterial,
    ) -> Vec<u8> {
        let (key, der) = self.signer(signer);
        let owned = OwnedCert::from_der(der).expect("signer parses");
        let certificate = owned.view();
        let parameters = SignerParameters {
            certificate: &certificate,
            digest_algorithm: DigestAlgorithm::Sha256,
            signature_algorithm: match signer {
                Signer::Direct | Signer::Issued => SignatureAlgorithm::EcdsaSha256,
                Signer::Rsa => SignatureAlgorithm::RsaPkcs1Sha256,
            },
            signing_time: Some(SIGNING_TIME),
        };
        let planned =
            plan(format, objects, &parameters, &SignatureMetadata::default()).expect("plans");
        let signature = key.sign_raw(planned.to_be_signed().as_bytes());
        let imprint = planned
            .timestamp_digest(&parameters, &signature, DigestAlgorithm::Sha256)
            .expect("timestamp digest");
        let timestamps: Vec<Vec<u8>> = self.token(stamp, &imprint).into_iter().collect();
        planned
            .finish(&parameters, &signature, &timestamps, material)
            .expect("finishes")
    }

    /// `pdf` signed by `signer`.
    pub(super) fn sign_pdf(
        &self,
        pdf: Vec<u8>,
        signer: Signer,
        stamp: Stamp,
        material: &ValidationMaterial,
    ) -> Vec<u8> {
        self.sign(
            Format::Pades,
            vec![DataObject {
                name: PDF_NAME.to_owned(),
                mime_type: PDF_TYPE.to_owned(),
                content: pdf,
            }],
            signer,
            stamp,
            material,
        )
    }

    /// The minimal PDF signed by `signer`.
    pub(super) fn pdf(
        &self,
        signer: Signer,
        stamp: Stamp,
        material: &ValidationMaterial,
    ) -> Vec<u8> {
        self.sign_pdf(minimal_pdf(), signer, stamp, material)
    }

    /// A signed container or CMS over the note.
    pub(super) fn note(&self, format: Format) -> Vec<u8> {
        self.sign(
            format,
            vec![DataObject {
                name: NOTE_NAME.to_owned(),
                mime_type: NOTE_TYPE.to_owned(),
                content: NOTE.to_vec(),
            }],
            Signer::Direct,
            Stamp::None,
            &ValidationMaterial::default(),
        )
    }

    /// An OCSP answer from `issuer` about `serial`, revoked at
    /// `revoked` when set, produced on `produced`.
    pub(super) fn ocsp(
        &self,
        issuer: &[u8],
        issuer_name: &str,
        issuer_key: &TestKey,
        serial: u8,
        revoked: Option<DateTime>,
        produced: u8,
    ) -> Vec<u8> {
        let issuer = OwnedCert::from_der(issuer).expect("issuer parses");
        ocsp_response(&OcspSpec {
            responder_key: issuer_key,
            responder: ResponderName::ByName(issuer_name),
            issuer: &issuer,
            serial,
            revoked,
            produced_at: day(produced),
            this_update: day(produced),
            next_update: Some(day(ENDS)),
            embedded: Vec::new(),
            cert_id: crate::testkit::CertIdAlgorithm::Sha1,
            revocation_reason: None,
            response_extensions: Vec::new(),
        })
    }

    /// The issued signer's chain and OCSP answers about the signer and
    /// the intermediate, produced after the timestamps; the signer is
    /// revoked on `revoked` when set, and its answer produced no
    /// earlier than the revocation it reports.
    pub(super) fn lt_material(&self, revoked: Option<u8>) -> ValidationMaterial {
        ValidationMaterial {
            certificates: vec![self.intermediate.clone()],
            ocsp_responses: vec![
                self.ocsp(
                    &self.intermediate,
                    INTERMEDIATE,
                    &self.intermediate_key,
                    ISSUED_SIGNER_SERIAL,
                    revoked.map(day),
                    revoked.map_or(ANSWERED, |revoked| revoked.max(ANSWERED)),
                ),
                self.ocsp(
                    &self.root,
                    ROOT,
                    &self.root_key,
                    INTERMEDIATE_SERIAL,
                    None,
                    ANSWERED,
                ),
            ],
            crls: Vec::new(),
        }
    }

    /// An answer from the root that the direct signer is revoked on
    /// `revoked`, produced the day after.
    pub(super) fn direct_revoked_on(&self, revoked: u8) -> ValidationMaterial {
        ValidationMaterial {
            certificates: Vec::new(),
            ocsp_responses: vec![self.ocsp(
                &self.root,
                ROOT,
                &self.root_key,
                DIRECT_SIGNER_SERIAL,
                Some(day(revoked)),
                revoked.saturating_add(1),
            )],
            crls: Vec::new(),
        }
    }

    /// A PDF signature assembled from the testkit by `signer`: an
    /// `ETSI.CAdES.detached` CMS binding the signer with
    /// `signing-certificate-v2`, after `form` adjusts its parts and
    /// `extra` adds signed attributes.
    pub(super) fn foreign_pdf(
        &self,
        signer: Signer,
        extra: &[Vec<u8>],
        form: impl FnOnce(&mut CmsParts<'_>),
    ) -> Vec<u8> {
        let (key, der) = self.signer(signer);
        let placeholder = prepare(
            &minimal_pdf(),
            &SignatureMetadata::default(),
            DEFAULT_SIGNATURE_CAPACITY,
        )
        .expect("prepares");
        let content = placeholder.signed_octets();
        let mut attributes = content_attributes(known::DATA, key.hash(), &content);
        attributes.push(signing_certificate_v2(der));
        attributes.extend_from_slice(extra);
        let mut parts = CmsParts::detached(key, der, &content);
        parts.signed_attributes = Some(attribute_set(&attributes));
        form(&mut parts);
        placeholder.finish(&cms(&parts)).expect("the CMS fits")
    }

    /// A foreign PDF signature by the direct signer carrying a
    /// signature timestamp over `imprint_of` the signature value, under
    /// the imprint algorithm `algorithm`.
    pub(super) fn foreign_timestamped_pdf(
        &self,
        algorithm: DigestAlgorithm,
        imprint_of: impl FnOnce(&[u8]) -> Vec<u8>,
    ) -> Vec<u8> {
        self.foreign_pdf(Signer::Direct, &[], |parts| {
            let signed = parts.signed_attributes.clone().expect("signed attributes");
            let signature = parts.key.sign(&signed);
            let token = timestamp_token(
                &self.tsa,
                &self.tsa_key,
                algorithm,
                &imprint_of(&signature),
                day(STAMPED),
            );
            parts.unsigned_attributes = vec![attribute(known::SIGNATURE_TIME_STAMP_TOKEN, &token)];
            parts.signature = Some(signature);
        })
    }

    /// Verify `bytes` at [`NOW`] under the world's anchors.
    pub(super) fn verify(&self, bytes: Vec<u8>) -> Result<DocumentReport, DocumentFailure> {
        verify_under(bytes, &self.anchors())
    }
}
