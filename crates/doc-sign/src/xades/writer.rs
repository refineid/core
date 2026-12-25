// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Canonical XML element writers for `XAdES` signed and unsigned properties.

use core::fmt::Write as _;

use crate::asic::DataObject;
use crate::base64;
use crate::cades::{SignerParameters, SigningTime};
use crate::validation::ValidationMaterial;

use super::constants::{
    ARCHIVE_TIMESTAMP_ID, CANONICALIZATION_EXCLUSIVE, NAMESPACE_DSIG, NAMESPACE_XADES,
    NAMESPACE_XADES_141, SIGNATURE_ID, SIGNED_PROPERTIES_ID, TYPE_SIGNED_PROPERTIES,
    digest_method_uri, signature_method_uri,
};
use super::encoding::{escape_attribute, escape_text, percent_encode_path};

/// The unsigned signature properties before any archive timestamp, in
/// schema order, each in exclusive canonical form.
///
/// One `SignatureTimeStamp` per token, then `CertificateValues`, then
/// `RevocationValues` with CRLs before OCSP responses (`XAdES`
/// `RevocationValuesType`). Each element is the apex of a subset an
/// archive timestamp canonicalises on its own (`ETSI EN 319 132-1`
/// V1.3.1 clause 5.5.2.3 step 5), so it declares the prefixes it
/// visibly uses, and a descendant declares one no ancestor in the
/// subset uses (`Exclusive XML Canonicalization 1.0` sec.3).
pub(super) fn unsigned_signature_properties(
    timestamps: &[Vec<u8>],
    material: &ValidationMaterial,
) -> Vec<String> {
    let mut properties = Vec::new();
    for (index, token) in timestamps.iter().enumerate() {
        let mut property = String::new();
        let _ignored = writeln!(
            property,
            r#"<xades:SignatureTimeStamp xmlns:xades="{NAMESPACE_XADES}" Id="{SIGNATURE_ID}-TS-{index}">"#
        );
        // Which canonicalisation the verifier must apply before
        // digesting `ds:SignatureValue`. It has to name the one
        // actually used, or the verifier hashes different bytes.
        let _ignored = writeln!(
            property,
            r#"<ds:CanonicalizationMethod xmlns:ds="{NAMESPACE_DSIG}" Algorithm="{CANONICALIZATION_EXCLUSIVE}"></ds:CanonicalizationMethod>"#
        );
        let _ignored = writeln!(
            property,
            "<xades:EncapsulatedTimeStamp>{}</xades:EncapsulatedTimeStamp>",
            base64::encode(token)
        );
        property.push_str("</xades:SignatureTimeStamp>");
        properties.push(property);
    }
    // The evidence a verifier would otherwise have to fetch.
    if !material.certificates.is_empty() {
        let mut property = String::new();
        let _ignored = writeln!(
            property,
            r#"<xades:CertificateValues xmlns:xades="{NAMESPACE_XADES}">"#
        );
        for certificate in &material.certificates {
            let _ignored = writeln!(
                property,
                "<xades:EncapsulatedX509Certificate>{}</xades:EncapsulatedX509Certificate>",
                base64::encode(certificate)
            );
        }
        property.push_str("</xades:CertificateValues>");
        properties.push(property);
    }
    if material.revocation_count() > 0 {
        let mut property = String::new();
        let _ignored = writeln!(
            property,
            r#"<xades:RevocationValues xmlns:xades="{NAMESPACE_XADES}">"#
        );
        if !material.crls.is_empty() {
            property.push_str("<xades:CRLValues>\n");
            for crl in &material.crls {
                let _ignored = writeln!(
                    property,
                    "<xades:EncapsulatedCRLValue>{}</xades:EncapsulatedCRLValue>",
                    base64::encode(crl)
                );
            }
            property.push_str("</xades:CRLValues>\n");
        }
        if !material.ocsp_responses.is_empty() {
            property.push_str("<xades:OCSPValues>\n");
            for response in &material.ocsp_responses {
                let _ignored = writeln!(
                    property,
                    "<xades:EncapsulatedOCSPValue>{}</xades:EncapsulatedOCSPValue>",
                    base64::encode(response)
                );
            }
            property.push_str("</xades:OCSPValues>\n");
        }
        property.push_str("</xades:RevocationValues>");
        properties.push(property);
    }
    properties
}

/// The `xadesv141:ArchiveTimeStamp` holding `token` (`ETSI EN 319
/// 132-1` V1.3.1 clause 5.5.2.1; table 2 of clause 6.3 requires the
/// 1.4.1 namespace at B-LTA and forbids the 1.3.2 one).
///
/// Written in canonical form like the properties before it, so that a
/// later archive timestamp can cover it as written. It names exclusive
/// canonicalisation, the one [`super::SignaturePlan::archive_input`] follows,
/// and carries no `Include`: everything it covers shares its parent.
pub(super) fn archive_timestamp_element(token: &[u8]) -> String {
    format!(
        "<xadesv141:ArchiveTimeStamp xmlns:xadesv141=\"{NAMESPACE_XADES_141}\" Id=\"{ARCHIVE_TIMESTAMP_ID}\">\n\
<ds:CanonicalizationMethod xmlns:ds=\"{NAMESPACE_DSIG}\" Algorithm=\"{CANONICALIZATION_EXCLUSIVE}\"></ds:CanonicalizationMethod>\n\
<xades:EncapsulatedTimeStamp xmlns:xades=\"{NAMESPACE_XADES}\">{}</xades:EncapsulatedTimeStamp>\n\
</xadesv141:ArchiveTimeStamp>",
        base64::encode(token)
    )
}

/// `ds:Reference` identifier for the data object at `index`.
fn reference_id(index: usize) -> String {
    format!("{SIGNATURE_ID}-REF-{index}")
}

/// Write `ds:SignedInfo` in canonical form.
///
/// # Canonical form
///
/// `xmlns:ds` is declared here even though the enclosing `ds:Signature`
/// already declares it. Under exclusive canonicalisation this element is
/// digested as a subset of its own, with no ancestors in scope, so the
/// declaration it visibly uses has to appear on it. Removing the
/// apparent redundancy breaks every verifier.
///
/// Attributes are written in canonical order: `Id`, then `Type`, then
/// `URI`. That is alphabetical, which is what the rule reduces to when
/// no attribute is namespace-qualified.
pub(super) fn write_signed_info(
    objects: &[DataObject],
    parameters: &SignerParameters<'_>,
    properties_digest: &[u8],
) -> String {
    let digest_method = digest_method_uri(parameters.digest_algorithm);
    let signature_method = signature_method_uri(parameters.signature_algorithm);

    let mut out = String::new();
    let _ignored = writeln!(out, r#"<ds:SignedInfo xmlns:ds="{NAMESPACE_DSIG}">"#);
    let _ignored = writeln!(
        out,
        r#"<ds:CanonicalizationMethod Algorithm="{CANONICALIZATION_EXCLUSIVE}"></ds:CanonicalizationMethod>"#
    );
    let _ignored = writeln!(
        out,
        r#"<ds:SignatureMethod Algorithm="{signature_method}"></ds:SignatureMethod>"#
    );

    // One reference per file. The URI is the entry name, resolved
    // against the container root rather than against the directory the
    // signature sits in -- `EN 319 162-1 sec.A.4`. So a file at the top
    // of the archive is named plainly here, even though this document
    // lives under `META-INF/`.
    for (index, object) in objects.iter().enumerate() {
        let id = reference_id(index);
        let uri = escape_attribute(&percent_encode_path(&object.name));
        let digest = base64::encode(&parameters.digest_algorithm.digest(&object.content));
        let _ignored = writeln!(out, r#"<ds:Reference Id="{id}" URI="{uri}">"#);
        let _ignored = writeln!(
            out,
            r#"<ds:DigestMethod Algorithm="{digest_method}"></ds:DigestMethod>"#
        );
        let _ignored = writeln!(out, "<ds:DigestValue>{digest}</ds:DigestValue>");
        out.push_str("</ds:Reference>\n");
    }

    // The reference that makes this XAdES rather than bare XML-DSig: it
    // pulls the signed properties -- signing time, signing certificate
    // -- under the same signature as the files.
    //
    // The transform is not decoration. A same-document reference yields
    // a node set, and XML-DSig canonicalises a node set with *inclusive*
    // C14N when no transform says otherwise. Inclusive would drag in the
    // ancestors' namespace declarations, and the digest would not match
    // the octets written below. Naming exclusive canonicalisation here
    // is what makes the subtree digestible on its own.
    let properties_digest_base64 = base64::encode(properties_digest);
    let _ignored = writeln!(
        out,
        r##"<ds:Reference Id="{SIGNATURE_ID}-REF-SP" Type="{TYPE_SIGNED_PROPERTIES}" URI="#{SIGNED_PROPERTIES_ID}">"##
    );
    out.push_str("<ds:Transforms>\n");
    let _ignored = writeln!(
        out,
        r#"<ds:Transform Algorithm="{CANONICALIZATION_EXCLUSIVE}"></ds:Transform>"#
    );
    out.push_str("</ds:Transforms>\n");
    let _ignored = writeln!(
        out,
        r#"<ds:DigestMethod Algorithm="{digest_method}"></ds:DigestMethod>"#
    );
    let _ignored = writeln!(
        out,
        "<ds:DigestValue>{properties_digest_base64}</ds:DigestValue>"
    );
    out.push_str("</ds:Reference>\n");

    out.push_str("</ds:SignedInfo>");
    out
}

/// Write `xades:SignedProperties` in canonical form.
///
/// # Canonical form
///
/// Two prefixes appear, and they are declared at different depths for
/// the same reason. `xades` is used by this element, so exclusive
/// canonicalisation renders it here. `ds` is used only by the two digest
/// elements inside `CertDigest`, and their ancestors do not use it, so
/// the declaration is rendered on each of those two elements
/// individually -- not on a common parent, which would never have been
/// asked to declare it.
pub(super) fn write_signed_properties(
    objects: &[DataObject],
    parameters: &SignerParameters<'_>,
    signing_time: SigningTime,
) -> String {
    let digest_method = digest_method_uri(parameters.digest_algorithm);
    let certificate_digest = base64::encode(
        &parameters
            .digest_algorithm
            .digest(&parameters.certificate.to_der()),
    );

    let mut out = String::new();
    let _ignored = writeln!(
        out,
        r#"<xades:SignedProperties xmlns:xades="{NAMESPACE_XADES}" Id="{SIGNED_PROPERTIES_ID}">"#
    );
    out.push_str("<xades:SignedSignatureProperties>\n");
    let _ignored = writeln!(
        out,
        "<xades:SigningTime>{}</xades:SigningTime>",
        xml_date_time(signing_time)
    );

    // The XML spelling of the CAdES signing-certificate-v2 attribute,
    // and mandatory for the same reason: without it a signature can be
    // replayed against another certificate carrying the same key.
    //
    // `IssuerSerialV2` is optional and omitted, matching
    // `crate::cades`: the digest already pins the certificate
    // uniquely, and a second, weaker identifier only creates a way for
    // the two to disagree.
    out.push_str("<xades:SigningCertificateV2>\n<xades:Cert>\n<xades:CertDigest>\n");
    let _ignored = writeln!(
        out,
        r#"<ds:DigestMethod xmlns:ds="{NAMESPACE_DSIG}" Algorithm="{digest_method}"></ds:DigestMethod>"#
    );
    let _ignored = writeln!(
        out,
        r#"<ds:DigestValue xmlns:ds="{NAMESPACE_DSIG}">{certificate_digest}</ds:DigestValue>"#
    );
    out.push_str("</xades:CertDigest>\n</xades:Cert>\n</xades:SigningCertificateV2>\n");
    out.push_str("</xades:SignedSignatureProperties>\n");

    // Each file's media type, signed rather than left to the container
    // to assert. `BDOC 2.1 sec.6.3` requires one entry per reference.
    out.push_str("<xades:SignedDataObjectProperties>\n");
    for (index, object) in objects.iter().enumerate() {
        let id = reference_id(index);
        let _ignored = writeln!(out, r##"<xades:DataObjectFormat ObjectReference="#{id}">"##);
        let _ignored = writeln!(
            out,
            "<xades:MimeType>{}</xades:MimeType>",
            escape_text(&object.mime_type)
        );
        out.push_str("</xades:DataObjectFormat>\n");
    }
    out.push_str("</xades:SignedDataObjectProperties>\n");

    out.push_str("</xades:SignedProperties>");
    out
}

/// `xsd:dateTime` in UTC, which is what `SigningTime` is typed as.
fn xml_date_time(time: SigningTime) -> String {
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        time.year, time.month, time.day, time.hour, time.minute, time.second
    )
}
