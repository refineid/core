// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Minimal detached CMS SignedData for the SCS `cms-pades` form.
//!
//! The caller supplies the document digest; the card signs the DER SET
//! of signed attributes (content-type, message-digest, signing-time,
//! and signing-certificate-v2 per v1.3 sec.4.4 and the ETSI PAdES
//! profile), and the finished SignedData carries the certificate chain
//! and the signature with the content itself detached -- the PAdES
//! shape a signing service embeds into the document (DVV SCS
//! specification v1.3 sec.2.6.2).

use refineid_cms::oid::known;
use refineid_cms::x509::OwnedCert;
use refineid_digest::{Digest, HashAlg, Sha256, Sha384, Sha512};

use crate::der;
use crate::error::TransactionError;
use crate::purpose::KeyAlgorithm;

/// SignedData and SignerInfo version.
const CMS_VERSION: u8 = 1;

/// Minimal detached CMS SignedData under construction.
///
/// The parsed leaf supplies both issuer and serial. The same typed
/// values produce the DER SET for signing and assembly.
pub struct DetachedCms {
    leaf: OwnedCert,
    issuers: Vec<OwnedCert>,
    digest: Digest,
    key_algorithm: KeyAlgorithm,
    signed_time: spki::der::asn1::UtcTime,
    certificate_digest: Digest,
}

impl DetachedCms {
    pub(crate) const fn leaf(&self) -> &OwnedCert {
        &self.leaf
    }

    pub(crate) const fn consent_digest(&self) -> Digest {
        self.digest
    }

    /// The DER SET of signed attributes: the exact bytes the card
    /// signs.
    pub fn signed_attributes(&self) -> Result<Vec<u8>, TransactionError> {
        let signed_time =
            crate::time::encode_utc_time(self.signed_time).map_err(|_| attributes_failure())?;
        let attributes = der::set(&[
            &attribute(
                known::CONTENT_TYPE.as_bytes(),
                &der::oid(known::DATA.as_bytes()).map_err(|()| attributes_failure())?,
            )
            .map_err(|()| attributes_failure())?,
            &attribute(
                known::MESSAGE_DIGEST.as_bytes(),
                &der::octet_string(self.digest.as_bytes()).map_err(|()| attributes_failure())?,
            )
            .map_err(|()| attributes_failure())?,
            &attribute(
                known::SIGNING_TIME.as_bytes(),
                &der::tagged(crate::time::UTC_TIME_TAG, &signed_time)
                    .map_err(|()| attributes_failure())?,
            )
            .map_err(|()| attributes_failure())?,
            &attribute(
                known::SIGNING_CERTIFICATE_V2.as_bytes(),
                &signing_certificate_v2(self.certificate_digest)
                    .map_err(|()| attributes_failure())?,
            )
            .map_err(|()| attributes_failure())?,
        ])
        .map_err(|()| attributes_failure())?;
        Ok(attributes)
    }

    /// Assemble the finished SignedData around the card's signature
    /// over [`signed_attributes`](Self::signed_attributes).
    pub(crate) fn signed_data(
        self,
        reader: &crate::reader::ScsReader<'_>,
    ) -> Result<Vec<u8>, TransactionError> {
        use refineid_remote::DocumentReader as _;
        let verified = reader
            .bind(crate::reader::Operation::Cms { plan: &self })
            .run()
            .map_err(TransactionError::wrapping)?;
        self.encode_signed_data(verified.as_bytes())
    }

    fn encode_signed_data(self, signature: &[u8]) -> Result<Vec<u8>, TransactionError> {
        let fail = || TransactionError::internal_error("assemble CMS SignedData");
        let signature = if self.key_algorithm == KeyAlgorithm::Ecdsa {
            crate::codec::ecdsa_signature_der(signature).map_err(|()| fail())?
        } else {
            signature.to_vec()
        };
        let leaf = self.leaf.view();
        let hash = self.digest.alg();
        let digest_oid = match hash {
            HashAlg::Sha1 => known::SHA1.as_bytes(),
            HashAlg::Sha256 => known::SHA256.as_bytes(),
            HashAlg::Sha384 => known::SHA384.as_bytes(),
            HashAlg::Sha512 => known::SHA512.as_bytes(),
        };
        let signer_identifier = der::sequence(&[
            &leaf.issuer.to_der(),
            &der::tagged(der::TAG_INTEGER, leaf.serial_der.as_bytes()).map_err(|()| fail())?,
        ])
        .map_err(|()| fail())?;
        let signer_info = der::sequence(&[
            &der::integer(CMS_VERSION).map_err(|()| fail())?,
            &signer_identifier,
            &der::sequence(&[&der::oid(digest_oid).map_err(|()| fail())?]).map_err(|()| fail())?,
            &der::retag(der::TAG_CONTEXT_ZERO, &self.signed_attributes()?).map_err(|()| fail())?,
            &signature_algorithm(hash, self.key_algorithm)?,
            &der::octet_string(&signature).map_err(|()| fail())?,
        ])
        .map_err(|()| fail())?;
        let mut chain = self.leaf.to_der();
        for issuer in &self.issuers {
            chain.extend_from_slice(&issuer.to_der());
        }
        let content = der::sequence(&[
            &der::integer(CMS_VERSION).map_err(|()| fail())?,
            &der::set(&[
                &der::sequence(&[&der::oid(digest_oid).map_err(|()| fail())?])
                    .map_err(|()| fail())?,
            ])
            .map_err(|()| fail())?,
            &der::sequence(&[&der::oid(known::DATA.as_bytes()).map_err(|()| fail())?])
                .map_err(|()| fail())?,
            &der::tagged(der::TAG_CONTEXT_ZERO, &chain).map_err(|()| fail())?,
            &der::set(&[&signer_info]).map_err(|()| fail())?,
        ])
        .map_err(|()| fail())?;
        der::sequence(&[
            &der::oid(known::SIGNED_DATA.as_bytes()).map_err(|()| fail())?,
            &der::tagged(der::TAG_CONTEXT_ZERO, &content).map_err(|()| fail())?,
        ])
        .map_err(|()| fail())
    }
}

/// Check a caller-supplied digest against the negotiated hash once.
pub(crate) fn decode_digest(hash: HashAlg, input: &[u8]) -> Result<Digest, TransactionError> {
    let bad_width = |_| {
        TransactionError::bad_request(format!(
            "{} digest must be {} bytes, got {}",
            crate::hash::scs_name(hash),
            hash.digest_len(),
            input.len()
        ))
    };
    match hash {
        HashAlg::Sha1 => Err(TransactionError::not_implemented(
            "unsupported hash algorithm SHA1",
        )),
        HashAlg::Sha256 => Ok(Digest::Sha256(Sha256::from_bytes(
            input.try_into().map_err(bad_width)?,
        ))),
        HashAlg::Sha384 => Ok(Digest::Sha384(Sha384::from_bytes(
            input.try_into().map_err(bad_width)?,
        ))),
        HashAlg::Sha512 => Ok(Digest::Sha512(Sha512::from_bytes(
            input.try_into().map_err(bad_width)?,
        ))),
    }
}

/// Prepare a detached signature from one checked or locally computed digest.
pub(crate) fn prepare_typed(
    digest: Digest,
    reader: &crate::reader::ScsReader<'_>,
    signed_at_unix: i64,
) -> Result<DetachedCms, TransactionError> {
    prepare_parts(
        digest,
        reader.leaf(),
        reader.issuers(),
        reader.algorithm(),
        signed_at_unix,
    )
}

fn prepare_parts(
    digest: Digest,
    leaf: &OwnedCert,
    issuers: &[OwnedCert],
    key_algorithm: KeyAlgorithm,
    signed_at_unix: i64,
) -> Result<DetachedCms, TransactionError> {
    let hash = digest.alg();
    if hash == HashAlg::Sha1 {
        return Err(TransactionError::not_implemented(
            "unsupported hash algorithm SHA1",
        ));
    }
    if !spki::der::asn1::UintRef::new(leaf.view().serial_der.as_bytes())
        .is_ok_and(|serial| !serial.as_bytes().is_empty() && serial.as_bytes() != [0])
    {
        return Err(TransactionError::bad_request(
            "invalid signing certificate serial",
        ));
    }
    let seconds = u64::try_from(signed_at_unix).map_err(|_| attributes_failure())?;
    let signed_time =
        spki::der::asn1::UtcTime::from_unix_duration(core::time::Duration::from_secs(seconds))
            .map_err(|_| attributes_failure())?;
    Ok(DetachedCms {
        leaf: leaf.clone(),
        issuers: issuers.to_vec(),
        digest,
        key_algorithm,
        signed_time,
        certificate_digest: hash.digest(&leaf.to_der()),
    })
}

/// The attribute assembly failed.
fn attributes_failure() -> TransactionError {
    TransactionError::internal_error("assemble CMS attributes")
}

/// One `Attribute ::= SEQUENCE { attrType OID, attrValues SET OF }`.
fn attribute(oid: &[u8], value_der: &[u8]) -> Result<Vec<u8>, ()> {
    let oid = der::oid(oid)?;
    let values = der::set(&[value_der])?;
    der::sequence(&[&oid, &values])
}

/// `SigningCertificateV2` (RFC 5035 sec.3), binding the signature to
/// the exact leaf that made it.
///
/// `issuerSerial` is omitted: it is OPTIONAL, and the certificate
/// hash already pins the leaf uniquely. The hash-algorithm default
/// (SHA-256) is omitted when it is the value, per DER.
fn signing_certificate_v2(cert_hash: Digest) -> Result<Vec<u8>, ()> {
    let hash = cert_hash.alg();
    let mut cert_id = Vec::new();
    if hash != HashAlg::Sha256 {
        let oid = match hash {
            HashAlg::Sha1 => known::SHA1.as_bytes(),
            HashAlg::Sha256 => known::SHA256.as_bytes(),
            HashAlg::Sha384 => known::SHA384.as_bytes(),
            HashAlg::Sha512 => known::SHA512.as_bytes(),
        };
        cert_id.extend_from_slice(&der::sequence(&[&der::oid(oid)?])?);
    }
    cert_id.extend_from_slice(&der::octet_string(cert_hash.as_bytes())?);
    let cert_id = der::sequence(&[cert_id.as_slice()])?;
    der::sequence(&[&der::sequence(&[&cert_id])?])
}

/// The `SignerInfo.signatureAlgorithm` for `hash` under `key`: PKCS#1
/// `rsaEncryption` for RSA, `ecdsa-with-SHA*` without parameters for
/// ECDSA (v1.3 sec.4.4, RFC 5758 sec.3.2).
fn signature_algorithm(
    hash: HashAlg,
    key_algorithm: KeyAlgorithm,
) -> Result<Vec<u8>, TransactionError> {
    if key_algorithm == KeyAlgorithm::Rsa {
        let oid = der::oid(known::RSA_ENCRYPTION.as_bytes())
            .map_err(|()| TransactionError::internal_error("assemble CMS attributes"))?;
        let null = der::null()
            .map_err(|()| TransactionError::internal_error("assemble CMS attributes"))?;
        return der::sequence(&[&oid, &null])
            .map_err(|()| TransactionError::internal_error("assemble CMS attributes"));
    }
    let oid = match hash {
        HashAlg::Sha256 => known::ECDSA_WITH_SHA256.as_bytes(),
        HashAlg::Sha384 => known::ECDSA_WITH_SHA384.as_bytes(),
        HashAlg::Sha512 => known::ECDSA_WITH_SHA512.as_bytes(),
        HashAlg::Sha1 => {
            return Err(TransactionError::internal_error(
                "refused hash algorithm reached signing",
            ));
        }
    };
    der::sequence(&[
        &der::oid(oid).map_err(|()| TransactionError::internal_error("assemble CMS attributes"))?
    ])
    .map_err(|()| TransactionError::internal_error("assemble CMS attributes"))
}

#[cfg(test)]
mod tests;
