// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Synthetic XML list construction and XAdES-B-B enveloped signing helpers.

use super::fixture::{
    EU, ISSUED, LOTL_OPERATOR, NATIONAL_LOCATION, NATIONAL_OPERATOR, NATIONAL_PDF_LOCATION,
    NEXT_UPDATE, PROVIDER, TERRITORY, UNFETCHABLE_LOCATION, UNFETCHABLE_TERRITORY,
    UNSERVED_LOCATION, UNSERVED_TERRITORY,
};
use super::{
    LOTL_LOCATION, STATUS_PREFIX, ServiceStatus, TRANSFORM_ENVELOPED_SIGNATURE,
    TSL_TYPE_EU_GENERIC, TSL_TYPE_EU_LIST_OF_THE_LISTS,
};
use crate::base64;
use crate::testkit::{TestKey, day};
use crate::verification::xml::{Canonicalization, Comments, XmlDocument};
use crate::xades::{
    CANONICALIZATION_EXCLUSIVE, DIGEST_METHOD_SHA256, NAMESPACE_DSIG, NAMESPACE_XADES,
    TYPE_SIGNED_PROPERTIES,
};
use refineid_cms::x509::DateTime;
use refineid_digest::Sha256;

/// The media type of a machine-processable list.
const MIME_XML: &str = "application/vnd.etsi.tsl+xml";
/// The media type of the human-readable list.
const MIME_PDF: &str = "application/pdf";
/// The `Id` of the signed properties.
const PROPERTIES_ID: &str = "xades-props";
/// The `Id` of the signature.
const SIGNATURE_ID: &str = "sig";

/// `time` as an `xsd:dateTime` in UTC.
pub(super) fn stamp(time: DateTime) -> String {
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        time.year(),
        time.month(),
        time.day(),
        time.hour(),
        time.minutes(),
        time.seconds()
    )
}

pub(super) fn status_uri(status: ServiceStatus) -> String {
    let name = match status {
        ServiceStatus::Granted => Some("granted"),
        ServiceStatus::Withdrawn => Some("withdrawn"),
        ServiceStatus::UnderSupervision => Some("undersupervision"),
        ServiceStatus::Accredited => Some("accredited"),
        _ => None,
    }
    .expect("the fixtures use four statuses");
    format!("{STATUS_PREFIX}{name}")
}

/// A `ServiceDigitalIdentity` over one certificate.
pub(super) fn identity(certificate: &[u8]) -> String {
    format!(
        "<ServiceDigitalIdentity><DigitalId><X509Certificate>{}</X509Certificate></DigitalId></ServiceDigitalIdentity>",
        base64::encode(certificate)
    )
}

/// One `TSPService`.
pub(super) fn service(
    service_type: &str,
    name: &str,
    certificate: &[u8],
    current: (ServiceStatus, u8),
    history: &[(ServiceStatus, u8)],
) -> String {
    let instances: String = history
        .iter()
        .map(|(status, since)| {
            format!(
                "<ServiceHistoryInstance><ServiceTypeIdentifier>{service_type}</ServiceTypeIdentifier><ServiceName><Name xml:lang=\"en\">{name}</Name></ServiceName><ServiceDigitalIdentity><DigitalId><X509SubjectName>CN={name}</X509SubjectName></DigitalId></ServiceDigitalIdentity><ServiceStatus>{}</ServiceStatus><StatusStartingTime>{}</StatusStartingTime></ServiceHistoryInstance>",
                status_uri(*status),
                stamp(day(*since))
            )
        })
        .collect();
    let history = if instances.is_empty() {
        String::new()
    } else {
        format!("<ServiceHistory>{instances}</ServiceHistory>")
    };
    format!(
        "<TSPService><ServiceInformation><ServiceTypeIdentifier>{service_type}</ServiceTypeIdentifier><ServiceName><Name xml:lang=\"fi\">Palvelu</Name><Name xml:lang=\"en\">{name}</Name></ServiceName>{}<ServiceStatus>{}</ServiceStatus><StatusStartingTime>{}</StatusStartingTime></ServiceInformation>{history}</TSPService>",
        identity(certificate),
        status_uri(current.0),
        stamp(day(current.1))
    )
}

/// The scheme information every list shares, in the shape the
/// Commission's list has.
fn scheme_information(
    list_type: &str,
    territory: &str,
    operator: &str,
    next_update: Option<u8>,
    pointers: &str,
) -> String {
    let next_update = match next_update {
        Some(due) => format!("<dateTime>{}</dateTime>", stamp(day(due))),
        None => String::new(),
    };
    format!(
        r#"
    <SchemeInformation>
        <TSLVersionIdentifier>6</TSLVersionIdentifier>
        <TSLSequenceNumber>1</TSLSequenceNumber>
        <TSLType>{list_type}</TSLType>
        <SchemeOperatorName>
            <Name xml:lang="fi">Toimija</Name>
            <Name xml:lang="en">{operator}</Name>
        </SchemeOperatorName>
        <SchemeOperatorAddress>
            <PostalAddresses>
                <PostalAddress xml:lang="en">
                    <StreetAddress>Example Street 1</StreetAddress>
                    <Locality>Example</Locality>
                    <PostalCode>00000</PostalCode>
                    <CountryName>{territory}</CountryName>
                </PostalAddress>
            </PostalAddresses>
            <ElectronicAddress>
                <URI xml:lang="en">mailto:scheme@trusted-list.example</URI>
            </ElectronicAddress>
        </SchemeOperatorAddress>
        <SchemeName>
            <Name xml:lang="en">{territory}:Synthetic trusted list</Name>
        </SchemeName>
        <SchemeInformationURI>
            <URI xml:lang="en">https://trusted-list.example/</URI>
        </SchemeInformationURI>
        <StatusDeterminationApproach>http://uri.etsi.org/TrstSvc/TrustedList/StatusDetn/EUappropriate</StatusDeterminationApproach>
        <SchemeTypeCommunityRules>
            <URI xml:lang="en">http://uri.etsi.org/TrstSvc/TrustedList/schemerules/EUcommon</URI>
        </SchemeTypeCommunityRules>
        <SchemeTerritory>{territory}</SchemeTerritory>
        <PolicyOrLegalNotice>
            <TSLLegalNotice xml:lang="en">Synthetic notice.</TSLLegalNotice>
        </PolicyOrLegalNotice>
        <HistoricalInformationPeriod>65535</HistoricalInformationPeriod>
        {pointers}
        <ListIssueDateTime>{}</ListIssueDateTime>
        <NextUpdate>{next_update}</NextUpdate>
        <DistributionPoints>
            <URI>https://trusted-list.example/{territory}.xml</URI>
        </DistributionPoints>
    </SchemeInformation>"#,
        stamp(day(ISSUED))
    )
}

/// One `OtherTSLPointer`, in the shape the Commission's list has.
fn pointer(location: &str, territory: &str, list_type: &str, mime: &str, signer: &[u8]) -> String {
    format!(
        r#"
            <OtherTSLPointer>
                <ServiceDigitalIdentities>
                    {}
                </ServiceDigitalIdentities>
                <TSLLocation>{location}</TSLLocation>
                <AdditionalInformation>
                    <OtherInformation>
                        <TSLType>{list_type}</TSLType>
                    </OtherInformation>
                    <OtherInformation>
                        <SchemeTerritory>{territory}</SchemeTerritory>
                    </OtherInformation>
                    <OtherInformation>
                        <ns3:MimeType>{mime}</ns3:MimeType>
                    </OtherInformation>
                    <OtherInformation>
                        <SchemeOperatorName>
                            <Name xml:lang="en">Operator of {territory}</Name>
                        </SchemeOperatorName>
                    </OtherInformation>
                </AdditionalInformation>
            </OtherTSLPointer>"#,
        identity(signer)
    )
}

/// The document element, with the namespace declarations the
/// Commission's list carries, around `body`.
fn document(body: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="no"?><TrustServiceStatusList xmlns="http://uri.etsi.org/02231/v2#" xmlns:ns2="{NAMESPACE_DSIG}" xmlns:ns3="http://uri.etsi.org/02231/v2/additionaltypes#" xmlns:ns4="{NAMESPACE_XADES}" xmlns:ns5="http://uri.etsi.org/TrstSvc/SvcInfoExt/eSigDir-1999-93-EC-TrustedList/#" xmlns:ns6="http://uri.etsi.org/01903/v1.4.1#" Id="ID0001" TSLTag="http://uri.etsi.org/19612/TSLTag">{body}
</TrustServiceStatusList>"#
    )
}

/// An unsigned list of the lists pointing at itself, at the national
/// list signed by `national`, at its PDF form, at a list nobody serves
/// and at one with an unfetchable location.
pub(super) fn lotl_xml(national: &[u8], next_update: Option<u8>) -> String {
    let pointers = format!(
        "<PointersToOtherTSL>{}{}{}{}{}</PointersToOtherTSL>",
        pointer(
            LOTL_LOCATION,
            EU,
            TSL_TYPE_EU_LIST_OF_THE_LISTS,
            MIME_XML,
            national
        ),
        pointer(
            NATIONAL_PDF_LOCATION,
            TERRITORY,
            TSL_TYPE_EU_GENERIC,
            MIME_PDF,
            national
        ),
        pointer(
            NATIONAL_LOCATION,
            TERRITORY,
            TSL_TYPE_EU_GENERIC,
            MIME_XML,
            national
        ),
        pointer(
            UNSERVED_LOCATION,
            UNSERVED_TERRITORY,
            TSL_TYPE_EU_GENERIC,
            MIME_XML,
            national
        ),
        pointer(
            UNFETCHABLE_LOCATION,
            UNFETCHABLE_TERRITORY,
            TSL_TYPE_EU_GENERIC,
            MIME_XML,
            national
        ),
    );
    document(&scheme_information(
        TSL_TYPE_EU_LIST_OF_THE_LISTS,
        EU,
        LOTL_OPERATOR,
        next_update,
        &pointers,
    ))
}

/// An unsigned national list carrying `services`.
pub(super) fn national_xml(services: &str) -> String {
    let scheme = scheme_information(
        TSL_TYPE_EU_GENERIC,
        TERRITORY,
        NATIONAL_OPERATOR,
        Some(NEXT_UPDATE),
        "",
    );
    document(&format!(
        "{scheme}<TrustServiceProviderList><TrustServiceProvider><TSPInformation><TSPName><Name xml:lang=\"en\">{PROVIDER}</Name></TSPName></TSPInformation><TSPServices>{services}</TSPServices></TrustServiceProvider></TrustServiceProviderList>"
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
    base64::encode(Sha256::of(octets).as_bytes())
}

/// Sign `unsigned`, a complete list without a signature, with `key`
/// under `certificate`, as TS 119 612 annex B.1 says: an enveloped
/// reference to the list under the enveloped-signature transform and
/// exclusive canonicalisation, and a reference to the signed
/// properties.
pub(super) fn sign_list(
    unsigned: &str,
    key: &TestKey,
    certificate: &[u8],
    method: &str,
) -> Vec<u8> {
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
        "<ds:SignedInfo><ds:CanonicalizationMethod Algorithm=\"{CANONICALIZATION_EXCLUSIVE}\"/><ds:SignatureMethod Algorithm=\"{method}\"/><ds:Reference Id=\"ref-enveloped-signature\" URI=\"\"><ds:Transforms><ds:Transform Algorithm=\"{TRANSFORM_ENVELOPED_SIGNATURE}\"/><ds:Transform Algorithm=\"{CANONICALIZATION_EXCLUSIVE}\"/></ds:Transforms><ds:DigestMethod Algorithm=\"{DIGEST_METHOD_SHA256}\"/><ds:DigestValue>{list_digest}</ds:DigestValue></ds:Reference><ds:Reference Type=\"{TYPE_SIGNED_PROPERTIES}\" URI=\"#{PROPERTIES_ID}\"><ds:Transforms><ds:Transform Algorithm=\"{CANONICALIZATION_EXCLUSIVE}\"/></ds:Transforms><ds:DigestMethod Algorithm=\"{DIGEST_METHOD_SHA256}\"/><ds:DigestValue>{properties_digest}</ds:DigestValue></ds:Reference></ds:SignedInfo>",
    );
    let signed_info_canonical = canonical(
        &format!("<ds:Signature xmlns:ds=\"{NAMESPACE_DSIG}\">{signed_info}</ds:Signature>"),
        None,
    );
    let document = XmlDocument::parse(signed_info_canonical).expect("canonical form parses");
    let signed_info_canonical = document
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
    let close = unsigned
        .rfind("</TrustServiceStatusList>")
        .expect("the list closes");
    let mut signed = unsigned.to_owned();
    signed.insert_str(close, &signature);
    signed.into_bytes()
}
