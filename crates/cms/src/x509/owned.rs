// Copyright Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Owned certificates have no retained input buffer or self-references.

use super::{
    Certificate, DateTime, Name, PublicKeyAlgorithm, SerialNumber, SignatureOctets, SpkiDer,
    X509Error,
};
use crate::oid::Oid;
use ::spki::der::{Decode as _, Encode};
use std::{fmt, sync::Arc};
use x509_cert::Certificate as Fields;

#[derive(Clone, Copy, Debug)]
pub(super) enum Source<'a> {
    Input {
        whole: &'a [u8],
        tbs: &'a [u8],
        extensions: Option<&'a [u8]>,
    },
    Fields(&'a Fields),
}

impl<'a> Source<'a> {
    pub(super) fn extension(self, oid: Oid<'_>) -> Option<&'a [u8]> {
        match self {
            Self::Input { extensions, .. } => super::extensions::find_extension(extensions?, oid),
            Self::Fields(cert) => {
                let mut matches = cert
                    .tbs_certificate()
                    .extensions()?
                    .iter()
                    .filter(|ext| ext.extn_id.as_bytes() == oid.as_bytes());
                let first = matches.next()?;
                if matches.next().is_some() {
                    return None;
                }
                Some(first.extn_value.as_bytes())
            }
        }
    }
}

/// Only used for immutable structures proven encodable at admission.
pub(super) fn encode(value: &impl Encode) -> Vec<u8> {
    #[expect(
        clippy::expect_used,
        reason = "immutable fields passed the DER round trip at construction"
    )]
    value.to_der().expect("admitted DER fields are encodable")
}

/// A losslessly decoded X.509 certificate with a classified public key.
/// Clones share immutable fields. Debug output excludes holder information.
#[derive(Clone, PartialEq, Eq)]
pub struct OwnedCert(Arc<ValidatedCertificate>);

struct ValidatedCertificate {
    fields: Fields,
    authority: Authority,
    algorithm: PublicKeyAlgorithm,
    not_before: DateTime,
    not_after: DateTime,
}

/// A CA declaration is useful for discovery. A path additionally requires
/// a supported extension profile and key usage permitting certification.
enum Authority {
    NotDeclared,
    DeclaredOnly,
    Issuer(super::BasicConstraints),
}

impl Authority {
    fn classify(extensions: &[u8]) -> Self {
        match super::path_extension_profile(extensions) {
            Ok(ext)
                if ext.basic_constraints.ca
                    && ext.key_usage.is_none_or(|ku| ku.key_usage.key_cert_sign) =>
            {
                Self::Issuer(ext.basic_constraints)
            }
            Ok(ext) if ext.basic_constraints.ca => Self::DeclaredOnly,
            Err(_) if super::extract_basic_constraints(extensions).ca => Self::DeclaredOnly,
            _ => Self::NotDeclared,
        }
    }
}

impl PartialEq for ValidatedCertificate {
    fn eq(&self, other: &Self) -> bool {
        self.fields == other.fields
    }
}

impl Eq for ValidatedCertificate {}

impl fmt::Debug for OwnedCert {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("OwnedCert").finish_non_exhaustive()
    }
}

impl OwnedCert {
    /// Decode the schema and enforce Core's stricter profile at the input boundary.
    ///
    /// # Errors
    /// Reject malformed or lossy inputs. Reconstructing the signed TBS must
    /// preserve every octet, including algorithm parameters and sign padding.
    pub fn from_der(der: &[u8]) -> Result<Self, X509Error> {
        let profile = Certificate::from_der(der)?;
        let fields =
            Fields::from_der(der).map_err(|_| X509Error::UnexpectedStructure("X.509 schema"))?;
        if fields.to_der().as_deref().ok() != Some(der) {
            return Err(X509Error::UnexpectedStructure("lossy certificate encoding"));
        }
        let authority = profile
            .extensions_der()
            .as_deref()
            .map_or(Authority::NotDeclared, Authority::classify);
        Ok(Self(Arc::new(ValidatedCertificate {
            authority,
            fields,
            algorithm: profile.spki.algorithm(),
            not_before: profile.not_before,
            not_after: profile.not_after,
        })))
    }

    /// Parsed CA constraints when the extension profile permits certificate signing.
    /// This does not establish trust or verify a child signature.
    #[must_use]
    pub fn issuer_constraints(&self) -> Option<super::BasicConstraints> {
        match self.0.authority {
            Authority::Issuer(constraints) => Some(constraints),
            Authority::NotDeclared | Authority::DeclaredOnly => None,
        }
    }

    /// Whether Basic Constraints declares a CA. Discovery only. Use
    /// `issuer_constraints` and signature verification for path building.
    #[must_use]
    pub fn declares_ca(&self) -> bool {
        !matches!(self.0.authority, Authority::NotDeclared)
    }

    /// Borrow the typed fields directly, without parsing or encoding.
    #[must_use]
    pub fn view(&self) -> Certificate<'_> {
        let cert = &self.0.fields;
        let tbs = cert.tbs_certificate();
        Certificate {
            source: Source::Fields(cert),
            serial_der: SerialNumber {
                octets: tbs.serial_number().as_bytes(),
            },
            issuer: Name::from_fields(tbs.issuer()),
            subject: Name::from_fields(tbs.subject()),
            not_before: self.0.not_before,
            not_after: self.0.not_after,
            spki: SpkiDer::from_fields(tbs.subject_public_key_info(), self.0.algorithm),
            signature_alg_oid: Oid::from_decoded(&cert.signature_algorithm().oid),
            signature_bits: SignatureOctets {
                octets: cert.signature().raw_bytes(),
            },
        }
    }

    /// Reconstruct DER at the output boundary.
    #[must_use]
    pub fn to_der(&self) -> Vec<u8> {
        encode(&self.0.fields)
    }

    /// Consume the certificate, exporting DER.
    #[must_use]
    pub fn into_der(self) -> Vec<u8> {
        self.to_der()
    }
}
