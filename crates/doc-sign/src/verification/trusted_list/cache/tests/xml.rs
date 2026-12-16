// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Synthetic ETSI TS 119 612 XML list builders and enveloped XAdES signing.

use sha2::{Digest as _, Sha256};

use super::super::DateTime;
use super::fixture::{
    CA, EU, GRANTED, ISSUED, LOTL_OPERATOR, NATIONAL_LOCATION, NATIONAL_OPERATOR, PROVIDER,
    TERRITORY,
};
use crate::base64;
use crate::testkit::{TestKey, day};
use crate::verification::xml::{Canonicalization, Comments, XmlDocument};

pub(super) const TSL_TYPE_LOTL: &str =
    "http://uri.etsi.org/TrstSvc/TrustedList/TSLType/EUlistofthelists";
pub(super) const TSL_TYPE_NATIONAL: &str =
    "http://uri.etsi.org/TrstSvc/TrustedList/TSLType/EUgeneric";
const SERVICE_TYPE_CA_QC: &str = "http://uri.etsi.org/TrstSvc/Svctype/CA/QC";
const STATUS_GRANTED: &str = "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted";
pub(super) const MIME_XML: &str = "application/vnd.etsi.tsl+xml";
const NAMESPACE_TSL: &str = "http://uri.etsi.org/02231/v2#";
const NAMESPACE_TSL_ADDITIONAL: &str = "http://uri.etsi.org/02231/v2/additionaltypes#";
const NAMESPACE_DSIG: &str = "http://www.w3.org/2000/09/xmldsig#";
/// The `XAdES` 1.3.2 namespace (ETSI EN 319 132-1 annex A).
const NAMESPACE_XADES: &str = "http://uri.etsi.org/01903/v1.3.2#";
/// SHA-256 (XML Encryption 1.1 sec.5.7.2).
const DIGEST_METHOD_SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
/// ECDSA with SHA-256 (RFC 6931 sec.2.3.6).
const SIGNATURE_METHOD_ECDSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";
/// Exclusive canonicalisation without comments (Exclusive XML
/// Canonicalization 1.0 sec.5).
const CANONICALIZATION_EXCLUSIVE: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
/// The type of a reference to signed properties (ETSI EN 319 132-1
/// sec.4.3.1).
const TYPE_SIGNED_PROPERTIES: &str = "http://uri.etsi.org/01903#SignedProperties";
/// The enveloped-signature transform (XML Signature 1.1 sec.6.6.4).
const TRANSFORM_ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
/// The `Id` of the signed properties.
const PROPERTIES_ID: &str = "xades-props";
/// The `Id` of the signature.
const SIGNATURE_ID: &str = "sig";
/// The list's closing tag, before which its signature goes.
const LIST_CLOSE: &str = "</TrustServiceStatusList>";

/// `time` as an `xsd:dateTime` in UTC.
fn stamp(time: DateTime) -> String {
    time.to_string()
}

/// A `ServiceDigitalIdentity` over one certificate.
pub(super) fn identity(certificate: &[u8]) -> String {
    format!(
        "<ServiceDigitalIdentity><DigitalId><X509Certificate>{}</X509Certificate></DigitalId></ServiceDigitalIdentity>",
        base64::encode(certificate)
    )
}

/// The scheme information of a list.
#[allow(clippy::too_many_arguments)]
pub(super) fn scheme_information_at(
    sequence: u64,
    list_type: &str,
    territory: &str,
    operator: &str,
    scheme_uris: &str,
    pointers: &str,
    issued_day: u8,
    next_update_day: u8,
) -> String {
    format!(
        "<SchemeInformation><TSLVersionIdentifier>6</TSLVersionIdentifier><TSLSequenceNumber>{sequence}</TSLSequenceNumber><TSLType>{list_type}</TSLType><SchemeOperatorName><Name xml:lang=\"en\">{operator}</Name></SchemeOperatorName><SchemeTerritory>{territory}</SchemeTerritory>{scheme_uris}{pointers}<ListIssueDateTime>{}</ListIssueDateTime><NextUpdate><dateTime>{}</dateTime></NextUpdate></SchemeInformation>",
        stamp(day(issued_day)),
        stamp(day(next_update_day))
    )
}

/// The document element around `body`.
pub(super) fn document(body: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><TrustServiceStatusList xmlns=\"{NAMESPACE_TSL}\" xmlns:ns3=\"{NAMESPACE_TSL_ADDITIONAL}\" Id=\"list\">{body}{LIST_CLOSE}"
    )
}

/// An unsigned list of the lists pointing at the national list signed
/// by `national`, plus any extra pointers or `SchemeInformationURI`.
pub(super) fn lotl_xml_at(
    national: &[u8],
    sequence: u64,
    issued_day: u8,
    next_update_day: u8,
    scheme_uris: &str,
    extra_pointers: &str,
) -> String {
    let pointer = format!(
        "<PointersToOtherTSL><OtherTSLPointer><ServiceDigitalIdentities>{}</ServiceDigitalIdentities><TSLLocation>{NATIONAL_LOCATION}</TSLLocation><AdditionalInformation><OtherInformation><TSLType>{TSL_TYPE_NATIONAL}</TSLType></OtherInformation><OtherInformation><SchemeTerritory>{TERRITORY}</SchemeTerritory></OtherInformation><OtherInformation><ns3:MimeType>{MIME_XML}</ns3:MimeType></OtherInformation></AdditionalInformation></OtherTSLPointer>{extra_pointers}</PointersToOtherTSL>",
        identity(national)
    );
    document(&scheme_information_at(
        sequence,
        TSL_TYPE_LOTL,
        EU,
        LOTL_OPERATOR,
        scheme_uris,
        &pointer,
        issued_day,
        next_update_day,
    ))
}

/// An unsigned national list carrying one qualified certificate
/// service over `ca`, granted since [`GRANTED`].
pub(super) fn national_xml_at(
    ca: &[u8],
    territory: &str,
    sequence: u64,
    issued_day: u8,
    next_update_day: u8,
) -> String {
    let scheme = scheme_information_at(
        sequence,
        TSL_TYPE_NATIONAL,
        territory,
        NATIONAL_OPERATOR,
        "",
        "",
        issued_day,
        next_update_day,
    );
    document(&format!(
        "{scheme}<TrustServiceProviderList><TrustServiceProvider><TSPInformation><TSPName><Name xml:lang=\"en\">{PROVIDER}</Name></TSPName></TSPInformation><TSPServices><TSPService><ServiceInformation><ServiceTypeIdentifier>{SERVICE_TYPE_CA_QC}</ServiceTypeIdentifier><ServiceName><Name xml:lang=\"en\">{CA}</Name></ServiceName>{}<ServiceStatus>{STATUS_GRANTED}</ServiceStatus><StatusStartingTime>{}</StatusStartingTime></ServiceInformation></TSPService></TSPServices></TrustServiceProvider></TrustServiceProviderList>",
        identity(ca),
        stamp(day(GRANTED))
    ))
}

/// Exclusive canonicalisation without comments.
fn exclusive() -> Canonicalization {
    Canonicalization::exclusive(Comments::Omitted)
}

/// The exclusive canonical form of the element with `id` in `xml`, or
/// of its root.
fn canonical(xml: &str, id: Option<&str>) -> Vec<u8> {
    let document = XmlDocument::parse(xml.as_bytes().to_vec()).expect("fixture XML parses");
    let element = match id {
        Some(id) => document
            .elements()
            .find(|element| element.attribute("Id") == Some(id))
            .expect("the element exists"),
        None => document.root(),
    };
    element.canonicalize(&exclusive())
}

/// The SHA-256 of `octets`, base64.
fn digest(octets: &[u8]) -> String {
    base64::encode(&Sha256::digest(octets))
}

/// Sign `unsigned`, a complete list without a signature, with `key`
/// under `certificate`, as TS 119 612 annex B.1 says: an enveloped
/// reference to the list under the enveloped-signature transform and
/// exclusive canonicalisation, and a reference to the signed
/// properties.
pub(super) fn sign_list(unsigned: &str, key: &TestKey, certificate: &[u8]) -> Vec<u8> {
    let list_digest = digest(&canonical(unsigned, None));
    let properties = format!(
        "<xades:SignedProperties Id=\"{PROPERTIES_ID}\"><xades:SignedSignatureProperties><xades:SigningTime>{}</xades:SigningTime><xades:SigningCertificateV2><xades:Cert><xades:CertDigest><ds:DigestMethod Algorithm=\"{DIGEST_METHOD_SHA256}\"/><ds:DigestValue>{}</ds:DigestValue></xades:CertDigest></xades:Cert></xades:SigningCertificateV2></xades:SignedSignatureProperties></xades:SignedProperties>",
        stamp(day(ISSUED)),
        digest(certificate)
    );
    let object = format!(
        "<ds:Object><xades:QualifyingProperties xmlns:xades=\"{NAMESPACE_XADES}\" Target=\"#{SIGNATURE_ID}\">{properties}</xades:QualifyingProperties></ds:Object>"
    );
    let properties_digest = digest(&canonical(
        &format!("<ds:Signature xmlns:ds=\"{NAMESPACE_DSIG}\">{object}</ds:Signature>"),
        Some(PROPERTIES_ID),
    ));
    let signed_info = format!(
        "<ds:SignedInfo><ds:CanonicalizationMethod Algorithm=\"{CANONICALIZATION_EXCLUSIVE}\"/><ds:SignatureMethod Algorithm=\"{SIGNATURE_METHOD_ECDSA_SHA256}\"/><ds:Reference URI=\"\"><ds:Transforms><ds:Transform Algorithm=\"{TRANSFORM_ENVELOPED}\"/><ds:Transform Algorithm=\"{CANONICALIZATION_EXCLUSIVE}\"/></ds:Transforms><ds:DigestMethod Algorithm=\"{DIGEST_METHOD_SHA256}\"/><ds:DigestValue>{list_digest}</ds:DigestValue></ds:Reference><ds:Reference Type=\"{TYPE_SIGNED_PROPERTIES}\" URI=\"#{PROPERTIES_ID}\"><ds:Transforms><ds:Transform Algorithm=\"{CANONICALIZATION_EXCLUSIVE}\"/></ds:Transforms><ds:DigestMethod Algorithm=\"{DIGEST_METHOD_SHA256}\"/><ds:DigestValue>{properties_digest}</ds:DigestValue></ds:Reference></ds:SignedInfo>"
    );
    let wrapped = canonical(
        &format!("<ds:Signature xmlns:ds=\"{NAMESPACE_DSIG}\">{signed_info}</ds:Signature>"),
        None,
    );
    let wrapped = XmlDocument::parse(wrapped).expect("canonical form parses");
    let signed_info_canonical = wrapped
        .root()
        .children()
        .next()
        .expect("SignedInfo")
        .canonicalize(&exclusive());
    let value = base64::encode(&key.sign_raw(&signed_info_canonical));
    let signature = format!(
        "<ds:Signature xmlns:ds=\"{NAMESPACE_DSIG}\" Id=\"{SIGNATURE_ID}\">{signed_info}<ds:SignatureValue>{value}</ds:SignatureValue><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>{object}</ds:Signature>",
        base64::encode(certificate)
    );
    let close = unsigned.rfind(LIST_CLOSE).expect("the list closes");
    let mut signed = unsigned.to_owned();
    signed.insert_str(close, &signature);
    signed.into_bytes()
}
