// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! XAdES and ASiC-E LTA archive timestamp verification tests.

use super::archive_helpers::{
    ARCHIVED, ArchiveAuthority, EXPIRED, NAMESPACE_XADES_141, archive_answer, archive_kinds,
    container_archived_by, judged_on_expiry, verify_expired,
};
use super::fixtures::{
    Kind, NOTE, SIGNING_TIME, STAMPED, Signer, UNCONFIRMED_REVOCATION, kinds, only,
};
use super::world::World;
use super::xades_helpers::{canonical_by_id, note_objects, xades_container_of};
use crate::cades::{DigestAlgorithm, SignatureAlgorithm, SignerParameters};
use crate::document::{Format, plan};
use crate::pades::SignatureMetadata;
use crate::testkit::{day, timestamp_token};
use crate::timestamp::TimestampError;
use crate::validation::ValidationMaterial;
use crate::verification::xml::{Canonicalization, Comments, XmlDocument};
use crate::verification::{ArchiveForm, DocumentFile, Verdict, exactly, verify};
use refineid_cms::x509::OwnedCert;

/// How an `XAdES` archive fixture departs from a sound one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum XadesArchiveFault {
    /// None.
    Sound,
    /// The validation data is changed after the archive timestamp.
    Tampered,
    /// The issued signer signs, its intermediate in `CertificateValues`
    /// before the archive timestamp.
    IntermediateBefore,
    /// The issued signer signs, its intermediate in `CertificateValues`
    /// after the archive timestamp.
    IntermediateAfter,
    /// The issued signer signs; the archive token comes from the chained
    /// TSA, and a `TimeStampValidationData` after it carries the
    /// archive issuing CA and the signer's intermediate.
    AuthorityDataAfter,
    /// As [`Self::AuthorityDataAfter`] without that validation data.
    AuthorityDataMissing,
}

/// The writer's `XAdES` signature over the note by the direct signer
/// with a signature timestamp from the world's TSA at [`STAMPED`], a
/// `TimeStampValidationData` carrying the time-stamping root, and an
/// `ArchiveTimeStamp` from `archive` whose input is computed as `ETSI
/// EN 319 132-1` clause 5.5.2.3 lists it; when `tamper` is set, the
/// validation data is changed after the archive timestamp is made.
fn archived_xades(world: &World, archive: &ArchiveAuthority, fault: XadesArchiveFault) -> Vec<u8> {
    use crate::xades::{CANONICALIZATION_EXCLUSIVE, NAMESPACE_DSIG, NAMESPACE_XADES};
    let issued = matches!(
        fault,
        XadesArchiveFault::IntermediateBefore
            | XadesArchiveFault::IntermediateAfter
            | XadesArchiveFault::AuthorityDataAfter
            | XadesArchiveFault::AuthorityDataMissing
    );
    let chained = matches!(
        fault,
        XadesArchiveFault::AuthorityDataAfter | XadesArchiveFault::AuthorityDataMissing
    );
    let owned = OwnedCert::from_der(if issued {
        &world.issued_signer
    } else {
        &world.direct_signer
    })
    .expect("signer parses");
    let certificate = owned.view();
    let parameters = SignerParameters {
        certificate: &certificate,
        digest_algorithm: DigestAlgorithm::Sha256,
        signature_algorithm: SignatureAlgorithm::EcdsaSha256,
        signing_time: Some(SIGNING_TIME),
    };
    let plan = crate::xades::plan(&note_objects(), &parameters).expect("plans");
    let value = world.signer_key.sign_raw(plan.signed_info());
    let stamp = timestamp_token(
        &world.tsa,
        &world.tsa_key,
        DigestAlgorithm::Sha256,
        &crate::xades::SignaturePlan::timestamp_digest(&value, DigestAlgorithm::Sha256),
        day(STAMPED),
    );
    let document = String::from_utf8(plan.finish(&value, &[stamp], &ValidationMaterial::default()))
        .expect("utf-8");
    let close = "</xades:UnsignedSignatureProperties>";
    let validation_data = format!(
        "<xades141:TimeStampValidationData xmlns:xades141=\"{NAMESPACE_XADES_141}\">\
         <xades:CertificateValues><xades:EncapsulatedX509Certificate>{}\
         </xades:EncapsulatedX509Certificate></xades:CertificateValues>\
         </xades141:TimeStampValidationData>",
        crate::base64::encode(&world.tsa_root)
    );
    let intermediate = format!(
        "<xades:CertificateValues><xades:EncapsulatedX509Certificate>{}\
         </xades:EncapsulatedX509Certificate></xades:CertificateValues>",
        crate::base64::encode(&world.intermediate)
    );
    let before = if fault == XadesArchiveFault::IntermediateBefore {
        intermediate.as_str()
    } else {
        ""
    };
    let document = document.replace(close, &format!("{validation_data}{before}{close}"));

    let method = Canonicalization::exclusive(Comments::Omitted);
    let parsed = XmlDocument::parse(document.as_bytes().to_vec()).expect("parses");
    let signature = parsed
        .root()
        .child(NAMESPACE_DSIG, "Signature")
        .expect("signature");
    let signed_info = signature
        .child(NAMESPACE_DSIG, "SignedInfo")
        .expect("SignedInfo");
    let mut input = Vec::new();
    for reference in signed_info.children_named(NAMESPACE_DSIG, "Reference") {
        match reference
            .attribute("URI")
            .and_then(|uri| uri.strip_prefix('#'))
        {
            Some(id) => input.extend_from_slice(&canonical_by_id(&document, id, &method)),
            None => input.extend_from_slice(NOTE),
        }
    }
    input.extend_from_slice(&signed_info.canonicalize(&method));
    for name in ["SignatureValue", "KeyInfo"] {
        input.extend_from_slice(
            &signature
                .child(NAMESPACE_DSIG, name)
                .expect("element")
                .canonicalize(&method),
        );
    }
    let unsigned = signature
        .descendants()
        .find(|element| element.is(NAMESPACE_XADES, "UnsignedSignatureProperties"))
        .expect("unsigned properties");
    for property in unsigned.children() {
        input.extend_from_slice(&property.canonicalize(&method));
    }
    for object in signature.children_named(NAMESPACE_DSIG, "Object") {
        if object
            .child(NAMESPACE_XADES, "QualifyingProperties")
            .is_none()
        {
            input.extend_from_slice(&object.canonicalize(&method));
        }
    }
    let archive_xml = format!(
        "<xades141:ArchiveTimeStamp xmlns:xades141=\"{NAMESPACE_XADES_141}\">\
         <ds:CanonicalizationMethod Algorithm=\"{CANONICALIZATION_EXCLUSIVE}\"/>\
         <xades:EncapsulatedTimeStamp>{}</xades:EncapsulatedTimeStamp>\
         </xades141:ArchiveTimeStamp>",
        crate::base64::encode(&if chained {
            archive.token_from(&archive.chained_tsa, &input)
        } else {
            archive.token(&input)
        })
    );
    let mut archived = document.replace(close, &format!("{archive_xml}{close}"));
    if fault == XadesArchiveFault::IntermediateAfter {
        archived = archived.replace(close, &format!("{intermediate}{close}"));
    }
    if fault == XadesArchiveFault::AuthorityDataAfter {
        let authority_data = format!(
            "<xades141:TimeStampValidationData xmlns:xades141=\"{NAMESPACE_XADES_141}\">\
             <xades:CertificateValues><xades:EncapsulatedX509Certificate>{}\
             </xades:EncapsulatedX509Certificate><xades:EncapsulatedX509Certificate>{}\
             </xades:EncapsulatedX509Certificate></xades:CertificateValues>\
             </xades141:TimeStampValidationData>",
            crate::base64::encode(&archive.ca),
            crate::base64::encode(&world.intermediate)
        );
        archived = archived.replace(close, &format!("{authority_data}{close}"));
    }
    if fault == XadesArchiveFault::Tampered {
        archived = archived.replacen(
            &crate::base64::encode(&world.tsa_root),
            &crate::base64::encode(&world.root),
            1,
        );
    }
    xades_container_of(&archived)
}

#[test]
fn an_lta_xades_container_whose_signature_timestamp_authority_expired_stands_on_its_archive_timestamp()
 {
    let world = World::new();
    let archive = ArchiveAuthority::new();
    let report = verify_expired(
        archived_xades(&world, &archive, XadesArchiveFault::Sound),
        &archive.anchors(&world),
    );
    let signature = only(&report);
    assert_eq!(kinds(signature.timestamps()), [Kind::Claimed(day(STAMPED))]);
    assert_eq!(
        archive_kinds(signature),
        [(ArchiveForm::Xades, Kind::Anchored(day(ARCHIVED)))]
    );
    assert_eq!(signature.proof_of_existence(), Some(day(ARCHIVED)));
    assert_eq!(signature.validation_time(), day(ARCHIVED));
    assert_eq!(report.verdict(), UNCONFIRMED_REVOCATION);
}

#[test]
fn changed_xades_validation_data_makes_the_archive_timestamp_invalid() {
    let world = World::new();
    let archive = ArchiveAuthority::new();
    let report = verify_expired(
        archived_xades(&world, &archive, XadesArchiveFault::Tampered),
        &archive.anchors(&world),
    );
    let signature = only(&report);
    assert_eq!(
        archive_kinds(signature),
        [(
            ArchiveForm::Xades,
            Kind::Invalid(TimestampError::ImprintMismatch)
        )]
    );
    assert!(!report.is_valid());
}
#[test]
fn xades_material_after_the_archive_timestamp_is_not_used_at_the_archive_time() {
    let world = World::new();
    let archive = ArchiveAuthority::new();
    let (kinds, chain, verdict) = judged_on_expiry(
        &world,
        &archive,
        archived_xades(&world, &archive, XadesArchiveFault::IntermediateBefore),
    );
    assert_eq!(kinds, [(ArchiveForm::Xades, Kind::Anchored(day(ARCHIVED)))]);
    assert!(chain);
    assert_eq!(verdict, UNCONFIRMED_REVOCATION);
    let (kinds, chain, verdict) = judged_on_expiry(
        &world,
        &archive,
        archived_xades(&world, &archive, XadesArchiveFault::IntermediateAfter),
    );
    assert_eq!(kinds, [(ArchiveForm::Xades, Kind::Anchored(day(ARCHIVED)))]);
    assert!(!chain, "the intermediate follows the archive timestamp");
    assert!(verdict != Verdict::Valid);
}
/// Every format but `PAdES` signed at LTA verifies with its archive
/// timestamp anchored, and stands on it once the signature timestamp's
/// authority is no longer trusted: for `ASiC-E` (`ETSI EN 319 162-1`
/// V1.1.1 clause 4.4.5) an `xadesv141:ArchiveTimeStamp` for `XAdES`
/// (`ETSI EN 319 132-1` V1.3.1 clause 5.5.2.3) and an
/// `ASiCArchiveManifest` for `CAdES` (annex A.7); for a CMS signature,
/// attached or detached, an `archive-time-stamp-v3` (`ETSI EN 319
/// 122-1` V1.3.1 clause 5.5.3).
#[test]
fn every_format_signed_at_lta_stands_on_its_archive_timestamp() {
    let world = World::new();
    let archive = ArchiveAuthority::new();
    for (format, form) in [
        (Format::AsicEXades, ArchiveForm::Xades),
        (Format::AsicECades, ArchiveForm::AsicArchiveManifest),
        (Format::Cades, ArchiveForm::CadesV3),
        (Format::CadesDetached, ArchiveForm::CadesV3),
    ] {
        let signed = container_archived_by(&world, format, |digest| {
            Ok(archive_answer(&archive, digest))
        })
        .expect("archived");
        let file = if format == Format::CadesDetached {
            DocumentFile::detached_cms(signed, NOTE.to_vec())
        } else {
            DocumentFile::from_file(std::io::Cursor::new(signed))
        }
        .expect("a known shape");
        let report = verify(&file, &archive.anchors(&world), day(EXPIRED)).expect("report");
        let signature = only(&report);
        assert!(signature.document_intact(), "{format:?}");
        assert!(
            signature.level().archive_validity().is_some(),
            "{format:?}: {:?}",
            signature.level()
        );
        assert!(signature.cryptographic_signature_valid(), "{format:?}");
        assert_eq!(
            kinds(signature.timestamps()),
            [Kind::Claimed(day(STAMPED))],
            "{format:?}"
        );
        assert_eq!(
            archive_kinds(signature),
            [(form, Kind::Anchored(day(ARCHIVED)))],
            "{format:?}"
        );
        assert_eq!(
            signature.proof_of_existence(),
            Some(day(ARCHIVED)),
            "{format:?}"
        );
        assert!(signature.chain_anchored(), "{format:?}");
    }
}

/// The `XAdES` archive timestamp is the last unsigned signature
/// property, after the evidence it covers, in the 1.4.1 namespace
/// (`ETSI EN 319 132-1` V1.3.1 clause 6.3 table 2).
#[test]
fn the_xades_archive_timestamp_follows_the_evidence_it_covers() {
    let world = World::new();
    let archive = ArchiveAuthority::new();
    let container = container_archived_by(&world, Format::AsicEXades, |digest| {
        Ok(archive_answer(&archive, digest))
    })
    .expect("archived");
    let read = crate::verification::asic::AsicContainer::parse(
        crate::verification::asic::AsicSource::new(std::io::Cursor::new(container.to_vec()))
            .expect("source"),
    )
    .expect("reads");
    let [file] = exactly(read.xades_signature_files(), "one signature file");
    let document = core::str::from_utf8(file.content()).expect("utf-8");
    let open = format!("<xadesv141:ArchiveTimeStamp xmlns:xadesv141=\"{NAMESPACE_XADES_141}\"");
    assert_eq!(document.matches(&open).count(), 1, "{document}");
    let at = document.find(&open).expect("present");
    for earlier in [
        "</xades:SignatureTimeStamp>",
        "</xades:CertificateValues>",
        "</xades:RevocationValues>",
    ] {
        assert!(
            document.find(earlier).is_some_and(|end| end < at),
            "{earlier}"
        );
    }
    assert!(
        document[at..].starts_with(&open)
            && document[at..]
                .split_once("</xadesv141:ArchiveTimeStamp>\n")
                .is_some_and(|(_, rest)| rest.starts_with("</xades:UnsignedSignatureProperties>")),
        "nothing follows the archive timestamp"
    );
}

/// An archive manifest whose digest is not its entry's leaves its token
/// proving nothing, though the token imprints the manifest it sits by.
#[test]
fn an_archive_manifest_whose_digest_does_not_hold_is_invalid() {
    let world = World::new();
    let archive = ArchiveAuthority::new();
    let (key, der) = world.signer(Signer::Issued);
    let owned = OwnedCert::from_der(der).expect("signer parses");
    let certificate = owned.view();
    let parameters = SignerParameters {
        certificate: &certificate,
        digest_algorithm: DigestAlgorithm::Sha256,
        signature_algorithm: SignatureAlgorithm::EcdsaSha256,
        signing_time: Some(SIGNING_TIME),
    };
    let planned = plan(
        Format::AsicECades,
        note_objects(),
        &parameters,
        &SignatureMetadata::default(),
    )
    .expect("plans");
    let signature = key.sign_raw(planned.to_be_signed().as_bytes());
    let material = world.lt_material(None);
    let mut manifest = planned
        .archive_input(&parameters, &signature, &[], &material)
        .expect("a container archives");
    let value = "<ds:DigestValue>";
    let at = String::from_utf8_lossy(&manifest)
        .find(value)
        .expect("a digest")
        + value.len();
    manifest[at] = if manifest[at] == b'A' { b'B' } else { b'A' };
    let token = archive.token(&manifest);
    let container = planned
        .finish_archived(&parameters, &signature, &[], &material, &manifest, &token)
        .expect("finishes");
    let report = verify_expired(container, &archive.anchors(&world));
    assert_eq!(
        archive_kinds(only(&report)),
        [(
            ArchiveForm::AsicArchiveManifest,
            Kind::Invalid(TimestampError::Malformed(
                "an archive manifest digest does not match its entry"
            ))
        )]
    );
}

/// A release build that cannot have the archive timestamp assembles
/// nothing: the refusal is the result, and there are no bytes to save.
#[test]
fn a_signature_whose_archive_timestamp_is_refused_is_not_assembled() {
    let world = World::new();
    for format in [
        Format::AsicEXades,
        Format::AsicECades,
        Format::Cades,
        Format::CadesDetached,
    ] {
        let refused = container_archived_by(&world, format, |_digest| {
            Err(crate::service::SignErrorKind::Timestamp(
                "every authority declined".to_owned(),
            ))
        });
        assert!(
            matches!(refused, Err(crate::service::SignErrorKind::Timestamp(_))),
            "{format:?}"
        );
    }
}

#[test]
fn validation_data_after_an_archive_timestamp_serves_that_timestamp_alone() {
    let world = World::new();
    let archive = ArchiveAuthority::new();
    let (kinds, chain, verdict) = judged_on_expiry(
        &world,
        &archive,
        archived_xades(&world, &archive, XadesArchiveFault::AuthorityDataAfter),
    );
    assert_eq!(kinds, [(ArchiveForm::Xades, Kind::Anchored(day(ARCHIVED)))]);
    assert!(
        !chain,
        "the signer's intermediate in that validation data is not used for the signer"
    );
    assert!(verdict != Verdict::Valid);

    let (kinds, _chain, verdict) = judged_on_expiry(
        &world,
        &archive,
        archived_xades(&world, &archive, XadesArchiveFault::AuthorityDataMissing),
    );
    assert_eq!(kinds, [(ArchiveForm::Xades, Kind::Claimed(day(ARCHIVED)))]);
    assert!(verdict != Verdict::Valid);
}
