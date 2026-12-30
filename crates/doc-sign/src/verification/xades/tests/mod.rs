// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

pub(super) use super::{
    CANONICALIZATION_EXCLUSIVE, CANONICALIZATION_EXCLUSIVE_COMMENTS, NAMESPACE_DSIG,
    NAMESPACE_XADES, NAMESPACE_XADES_141, XadesJudgement, XadesReadError, XadesSignature,
    XadesUnsupported, XadesVerdict, signatures,
};

pub(super) use crate::asic::{DataObject, NAMESPACE_ASIC, xades_container};

pub(super) use crate::base64;

pub(super) use crate::cades::{DigestAlgorithm, SignatureAlgorithm, SignerParameters, SigningTime};

pub(super) use crate::validation::ValidationMaterial;

pub(super) use crate::verification::asic::AsicContainer;

pub(super) use crate::verification::exactly;

pub(super) use crate::verification::xml::{Canonicalization, Comments, XmlDocument, XmlError};

pub(super) use crate::xades::{SIGNATURE_METHOD_RSA_SHA256, SignaturePlan, plan};

pub(super) use refineid_cms::testkit::{self as kit, TestCurve, TestKey};

pub(super) use refineid_cms::x509::OwnedCert;

mod part_1;

mod part_2;

/// A certificate to name as the signer. Only its bytes matter here:
/// they are parsed and digested, and nothing is signed with it.
fn certificate_der() -> Vec<u8> {
    std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/test-vectors/fineid-intermediate-01-citizen-g4e.der"
    ))
    .expect("read fineid intermediate test vector")
}

/// Stands in for the signature value; it verifies under no key.
const UNSIGNED_VALUE: &[u8] = b"not a signature value";

/// A synthetic claimed signing time.
const SIGNING_TIME: SigningTime = SigningTime {
    year: 2001,
    month: 2,
    day: 3,
    hour: 4,
    minute: 5,
    second: 6,
};

/// The first synthetic timestamp token.
const FIRST_TOKEN: &[u8] = b"first timestamp token";

/// The second synthetic timestamp token.
const SECOND_TOKEN: &[u8] = b"second timestamp token";

/// Canonical XML 2.0 (W3C xml-c14n2 sec.1), a canonicalisation this
/// reader does not compute.
const CANONICALIZATION_20: &str = "http://www.w3.org/2010/xml-c14n2";

/// The enveloped-signature transform (XML Signature 1.1
/// sec.6.6.4), which this reader does not model.
const TRANSFORM_ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";

/// Where the wrapped-value fixture breaks its base64 line.
const WRAP_COLUMN: usize = 8;

/// RSA with SHA-1 (RFC 3075), which this reader does not accept.
const SIGNATURE_METHOD_RSA_SHA1: &str = "http://www.w3.org/2000/09/xmldsig#rsa-sha1";

/// The SHA-1 digest identifier, which this reader does not accept.
const DIGEST_METHOD_SHA1: &str = "http://www.w3.org/2000/09/xmldsig#sha1";

fn objects() -> Vec<DataObject> {
    vec![
        DataObject {
            name: "dossier.pdf".to_owned(),
            mime_type: "application/pdf".to_owned(),
            content: b"a declaration of a means of cryptology".to_vec(),
        },
        DataObject {
            name: "annex one.txt".to_owned(),
            mime_type: "text/plain".to_owned(),
            content: b"annex, completed".to_vec(),
        },
    ]
}

/// The writer's plan over [`objects`], naming [`certificate_der`].
fn signature_plan() -> SignaturePlan {
    let cert_der = certificate_der();
    let certificate = crate::test_support::parse_certificate_for_test(&cert_der);
    let parameters = SignerParameters {
        certificate: &certificate,
        digest_algorithm: DigestAlgorithm::Sha256,
        signature_algorithm: SignatureAlgorithm::RsaPkcs1Sha256,
        signing_time: Some(SIGNING_TIME),
    };
    plan(&objects(), &parameters).expect("plan")
}

/// The writer's signature file, carrying `timestamps` and
/// `material`.
fn document_with(timestamps: &[Vec<u8>], material: &ValidationMaterial) -> String {
    String::from_utf8(signature_plan().finish(UNSIGNED_VALUE, timestamps, material)).expect("utf-8")
}

/// The writer's signature file with no unsigned properties.
fn document() -> String {
    document_with(&[], &ValidationMaterial::default())
}

/// `signature_xml` in a container archive holding `objects`.
fn container_archive(objects: &[DataObject], signature_xml: &str) -> Vec<u8> {
    xades_container(objects, signature_xml.as_bytes()).expect("fits")
}

/// The one signature in `archive`, and its container.
fn read(archive: &[u8]) -> (AsicContainer, XadesSignature) {
    let container = AsicContainer::parse(
        crate::verification::asic::AsicSource::new(std::io::Cursor::new(archive.to_vec()))
            .expect("source"),
    )
    .expect("container reads");
    let mut read = signatures(&container).expect("signature file reads");
    let signature = read
        .pop()
        .expect("one signature")
        .expect("the signature reads");
    assert!(read.is_empty(), "exactly one signature");
    (container, signature)
}

/// The judgement on `signature_xml` over `objects`.
fn judged(objects: &[DataObject], signature_xml: &str) -> XadesJudgement {
    let archive = container_archive(objects, signature_xml);
    let (container, signature) = read(&archive);
    supported(signature.verify(&container))
}

/// The judgement a supported signature's verdict carries.
fn supported(verdict: XadesVerdict) -> XadesJudgement {
    match verdict {
        XadesVerdict::Judged(judgement) => Some(judgement),
        XadesVerdict::Unsupported(_) => None,
    }
    .expect("the signature is supported")
}

/// The element of `document` from `open` through `close`.
fn element<'a>(document: &'a str, open: &str, close: &str) -> &'a str {
    let start = document.find(open).expect("element");
    let end = document.find(close).expect("end tag") + close.len();
    &document[start..end]
}

/// The base64 SHA-256 of `octets`, as the writer spells a digest.
fn digest(octets: &[u8]) -> String {
    base64::encode(&DigestAlgorithm::Sha256.digest(octets))
}

/// Rewrite `document`'s `SignedProperties` with `properties` and its
/// `SignedInfo` with `signed_info`, recomputing the properties
/// digest over the canonical form of the edited properties, so only
/// the edits differ from a document the writer produced. Nothing is
/// re-signed.
fn redigest(
    document: &str,
    properties: impl Fn(&str) -> String,
    signed_info: impl Fn(&str) -> String,
) -> String {
    let old_properties = element(
        document,
        "<xades:SignedProperties",
        "</xades:SignedProperties>",
    );
    let old_signed_info = element(document, "<ds:SignedInfo", "</ds:SignedInfo>");
    let new_properties = properties(old_properties);
    let canonical_properties = XmlDocument::parse(new_properties.clone().into_bytes())
        .expect("properties parse")
        .root()
        .canonicalize(&Canonicalization::exclusive(Comments::Omitted));
    let new_signed_info = signed_info(&old_signed_info.replace(
        &digest(old_properties.as_bytes()),
        &digest(&canonical_properties),
    ));
    document
        .replace(old_properties, &new_properties)
        .replace(old_signed_info, &new_signed_info)
}

/// Respell canonical `SignedInfo` text without changing its
/// canonical form.
fn respell(canonical: &str) -> String {
    let declaration = format!(" xmlns:ds=\"{NAMESPACE_DSIG}\"");
    let mut text = canonical.replacen(&declaration, "", 1);
    for element in [
        "CanonicalizationMethod",
        "SignatureMethod",
        "DigestMethod",
        "Transform",
    ] {
        text = text.replace(&format!("></ds:{element}>"), " />");
    }
    text = text.replace(
        "<ds:Reference Id=\"SIG-1-REF-0\" URI=\"dossier.pdf\">",
        "<ds:Reference\n  URI='dossier.pdf'\tId = 'SIG-1-REF-0' >",
    );
    text.replace("<ds:SignedInfo>", "<ds:SignedInfo >")
}

/// A synthetic signing time, inside every kit certificate's validity.
const KIT_SIGNING_TIME: SigningTime = SigningTime {
    year: 2026,
    month: 6,
    day: KIT_SIGNED_DAY,
    hour: KIT_HOUR,
    minute: 0,
    second: 0,
};

/// The day kit certificates start.
const KIT_FIRST_DAY: u8 = 1;

/// The day kit signatures and timestamps are made.
const KIT_SIGNED_DAY: u8 = 10;

/// The day kit certificates end.
const KIT_LAST_DAY: u8 = 28;

/// The hour of every kit instant.
const KIT_HOUR: u8 = 12;

/// Serial of the kit signer.
const KIT_SIGNER_SERIAL: u8 = 1;

/// Serial of the kit TSA.
const KIT_TSA_SERIAL: u8 = 2;

/// The salt of the kit RSA-PSS signature.
// codeql[rust/hard-coded-cryptographic-value]: Deterministic unit-test RSA-PSS salt fixture.
const KIT_PSS_SALT: &[u8; kit::PSS_SALT_LEN] = b"synthetic RSA-PSS salt, 32 bytes";

/// A self-issued kit certificate named `common_name` for `key`.
fn kit_certificate(key: &TestKey, common_name: &str, extensions: Vec<Vec<u8>>) -> Vec<u8> {
    kit::certificate(
        &kit::CertificateSpec {
            serial: KIT_SIGNER_SERIAL,
            subject: common_name,
            issuer: common_name,
            not_before: kit::day(KIT_FIRST_DAY),
            not_after: kit::day(KIT_LAST_DAY),
            extensions,
        },
        key,
        key,
    )
}

/// The writer's signature file over [`objects`], really signed by
/// `key` under `certificate`, with `timestamps` over its value.
fn signed_document(
    key: &TestKey,
    certificate: &[u8],
    timestamps: impl FnOnce(&[u8]) -> Vec<Vec<u8>>,
) -> String {
    let owned = OwnedCert::from_der(certificate).expect("kit certificate parses");
    let view = owned.view();
    let parameters = SignerParameters {
        certificate: &view,
        digest_algorithm: DigestAlgorithm::Sha256,
        signature_algorithm: crate::testkit::cades_algorithm(key),
        signing_time: Some(KIT_SIGNING_TIME),
    };
    let plan = plan(&objects(), &parameters).expect("plan");
    let value = key.sign_raw(plan.signed_info());
    let tokens = timestamps(&value);
    String::from_utf8(plan.finish(&value, &tokens, &ValidationMaterial::default())).expect("utf-8")
}

/// `document` with its `SignatureValue` replaced by `sign` over the
/// canonical `SignedInfo` the document now carries.
fn resign(document: &str, sign: impl FnOnce(&[u8]) -> Vec<u8>) -> String {
    let parsed = XmlDocument::parse(document.as_bytes().to_vec()).expect("parses");
    let signed_info = parsed
        .elements()
        .find(|element| element.is(NAMESPACE_DSIG, "SignedInfo"))
        .expect("SignedInfo")
        .canonicalize(&Canonicalization::exclusive(Comments::Omitted));
    let value = element(document, "<ds:SignatureValue", "</ds:SignatureValue>");
    let open_end = value.find('>').expect("start tag ends") + 1;
    let text = &value[open_end..value.len() - "</ds:SignatureValue>".len()];
    document.replace(text, &base64::encode(&sign(&signed_info)))
}

/// `document` with one octet of its signature value changed.
fn flipped(document: &str) -> String {
    let value = element(document, "<ds:SignatureValue", "</ds:SignatureValue>");
    let open_end = value.find('>').expect("start tag ends") + 1;
    let text = &value[open_end..value.len() - "</ds:SignatureValue>".len()];
    let mut octets = base64::decode_wrapped(text).expect("base64");
    let last = octets.last_mut().expect("a signature value");
    *last = last.wrapping_add(1);
    document.replace(text, &base64::encode(&octets))
}

/// A P-256 kit key and its certificate.
fn ecdsa_signer() -> (TestKey, Vec<u8>) {
    let key = TestKey::derive(TestCurve::P256, b"xades signer");
    let certificate = kit_certificate(&key, "XAdES ECDSA Signer", Vec::new());
    (key, certificate)
}

/// The RFC 9500 RSA key and its certificate.
fn rsa_signer() -> (TestKey, Vec<u8>) {
    let key = TestKey::rsa_2048();
    let certificate = kit_certificate(&key, "XAdES RSA Signer", Vec::new());
    (key, certificate)
}
