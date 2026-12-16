// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! XAdES and counter-signature builders and helpers for verification tests.

use super::fixtures::{
    NOTE, NOTE_NAME, NOTE_TYPE, OUTER_AND_COUNTER_ROWS, SIGNING_TIME, UNCONFIRMED_REVOCATION,
    judged,
};
use super::world::World;
use crate::asic::DataObject;
use crate::cades::{DigestAlgorithm, SignatureAlgorithm, SignerParameters};
use crate::testkit::TestKey;
use crate::validation::ValidationMaterial;
use crate::verification::xml::{Algorithm, Canonicalization, Comments, XmlDocument};
use crate::verification::{DocumentReport, SignatureReport, SignatureRow, exactly};
use refineid_cms::x509::OwnedCert;

/// The note as the one data object of a container.
pub(super) fn note_objects() -> Vec<DataObject> {
    vec![DataObject {
        name: NOTE_NAME.to_owned(),
        mime_type: NOTE_TYPE.to_owned(),
        content: NOTE.to_vec(),
    }]
}

/// The ASiC-E container holding the note and `signature_xml`.
pub(super) fn xades_container_of(signature_xml: &str) -> Vec<u8> {
    crate::asic::xades_container(&note_objects(), signature_xml.as_bytes()).expect("fits")
}

/// The text of `document` from the first `open` through the next
/// `close`.
pub(super) fn between<'a>(document: &'a str, open: &str, close: &str) -> &'a str {
    let start = document.find(open).expect("element");
    let end = document
        .get(start..)
        .and_then(|rest| rest.find(close))
        .expect("end tag")
        + start
        + close.len();
    document.get(start..end).expect("in range")
}

/// The character data of the first `ds:SignatureValue` of `document`.
pub(super) fn signature_value_text(document: &str) -> &str {
    let element = between(document, "<ds:SignatureValue", "</ds:SignatureValue>");
    let open_end = element.find('>').expect("start tag ends") + 1;
    element
        .get(open_end..element.len() - "</ds:SignatureValue>".len())
        .expect("in range")
}

/// The element of `document` whose `Id` is `id`, under `method`.
pub(super) fn canonical_by_id(document: &str, id: &str, method: &Canonicalization) -> Vec<u8> {
    XmlDocument::parse(document.as_bytes().to_vec())
        .expect("parses")
        .elements()
        .find(|element| element.attribute("Id") == Some(id))
        .expect("element with the Id")
        .canonicalize(method)
}

/// The base64 SHA-256 of `octets`, as a `ds:DigestValue` spells it.
pub(super) fn digest_text(octets: &[u8]) -> String {
    crate::base64::encode(&DigestAlgorithm::Sha256.digest(octets))
}

/// `document` with the `ds:SignatureValue` of its signature `id`
/// replaced by `key`'s signature over that signature's `ds:SignedInfo`
/// under `method`.
pub(super) fn resigned(
    document: &str,
    id: &str,
    method: &Canonicalization,
    key: &TestKey,
) -> String {
    let parsed = XmlDocument::parse(document.as_bytes().to_vec()).expect("parses");
    let signature = parsed
        .elements()
        .find(|element| element.attribute("Id") == Some(id))
        .expect("the signature");
    let signed_info = signature
        .child(crate::xades::NAMESPACE_DSIG, "SignedInfo")
        .expect("SignedInfo")
        .canonicalize(method);
    let value_id = format!("{id}-SIGVAL");
    let value = parsed
        .elements()
        .find(|element| element.attribute("Id") == Some(value_id.as_str()))
        .expect("the SignatureValue")
        .text();
    document.replacen(
        &value,
        &crate::base64::encode(&key.sign_raw(&signed_info)),
        1,
    )
}

/// The identifier of the writer's one signature.
pub(super) const OUTER_ID: &str = "SIG-1";
/// The identifier of the writer's `SignedProperties`.
pub(super) const OUTER_PROPERTIES_ID: &str = "SIG-1-SIGNEDPROPS";
/// The identifier of the writer's `SignatureValue`.
pub(super) const OUTER_VALUE_ID: &str = "SIG-1-SIGVAL";
/// The identifier of the counter-signature.
pub(super) const COUNTER_ID: &str = "CS-1";
/// Stands where the counter-signature's properties digest goes.
pub(super) const PROPERTIES_DIGEST_PLACEHOLDER: &str = "properties-digest-placeholder";

impl World {
    /// The writer's `XAdES` signature file over the note, signed by the
    /// direct signer.
    pub(super) fn xades_note(&self) -> String {
        self.xades_note_with(&ValidationMaterial::default())
    }

    /// As [`Self::xades_note`], carrying `material` in the unsigned
    /// properties.
    pub(super) fn xades_note_with(&self, material: &ValidationMaterial) -> String {
        let owned = OwnedCert::from_der(&self.direct_signer).expect("signer parses");
        let certificate = owned.view();
        let parameters = SignerParameters {
            certificate: &certificate,
            digest_algorithm: DigestAlgorithm::Sha256,
            signature_algorithm: SignatureAlgorithm::EcdsaSha256,
            signing_time: Some(SIGNING_TIME),
        };
        let plan = crate::xades::plan(&note_objects(), &parameters).expect("plans");
        let value = self.signer_key.sign_raw(plan.signed_info());
        String::from_utf8(plan.finish(&value, &[], material)).expect("utf-8")
    }

    /// The writer's signature file with `SignedInfo` and the
    /// `SignedProperties` reference under the canonicalisation `uri`
    /// names, as another producer writes them: the properties digest
    /// recomputed and the signature value re-signed under `algorithm`.
    pub(super) fn recanonicalised(&self, uri: &str, algorithm: Algorithm) -> String {
        let document = self.xades_note();
        let method = Canonicalization {
            algorithm,
            comments: Comments::Omitted,
        };
        let exclusive = Canonicalization::exclusive(Comments::Omitted);
        let renamed = document.replace(
            &format!("Algorithm=\"{}\"", crate::xades::CANONICALIZATION_EXCLUSIVE),
            &format!("Algorithm=\"{uri}\""),
        );
        assert!(renamed != document);
        let redigested = renamed.replacen(
            &digest_text(&canonical_by_id(&document, OUTER_PROPERTIES_ID, &exclusive)),
            &digest_text(&canonical_by_id(&renamed, OUTER_PROPERTIES_ID, &method)),
            1,
        );
        resigned(&redigested, OUTER_ID, &method, &self.signer_key)
    }

    /// `document` with a counter-signature by the RSA signer whose
    /// `CountersignedSignature` reference digests `countersigned`,
    /// carrying a `SigningCertificateV2` when `bound`, placed in the
    /// outer signature's unsigned properties.
    pub(super) fn counter_signed(
        &self,
        document: &str,
        countersigned: &[u8],
        bound: bool,
    ) -> String {
        let spec = CounterSpec {
            bound,
            ..CounterSpec::over(countersigned.to_vec())
        };
        let placed = place_in_outer(document, &self.counter_signature_xml(&spec));
        self.sign_counter(&placed, &spec)
    }

    /// The `xades:CounterSignature` element `spec` describes, with its
    /// properties digest and value still to be filled in by
    /// [`Self::sign_counter`] once it is placed.
    pub(super) fn counter_signature_xml(&self, spec: &CounterSpec<'_>) -> String {
        use crate::xades::{
            DIGEST_METHOD_SHA256, NAMESPACE_DSIG, SIGNATURE_METHOD_RSA_SHA256,
            TYPE_SIGNED_PROPERTIES,
        };
        let id = spec.id;
        let uri = spec.canonicalization_uri;
        let binding = if spec.bound {
            format!(
                "<xades:SigningCertificateV2><xades:Cert><xades:CertDigest>\
                 <ds:DigestMethod Algorithm=\"{DIGEST_METHOD_SHA256}\"/>\
                 <ds:DigestValue>{}</ds:DigestValue>\
                 </xades:CertDigest></xades:Cert></xades:SigningCertificateV2>",
                digest_text(&self.rsa_signer)
            )
        } else {
            String::new()
        };
        let key_info = if spec.key_info {
            format!(
                "<ds:KeyInfo><ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate>\
                 </ds:X509Data></ds:KeyInfo>\n",
                crate::base64::encode(&self.rsa_signer)
            )
        } else {
            String::new()
        };
        let transform = format!(
            "<ds:Transforms><ds:Transform Algorithm=\"{uri}\"/></ds:Transforms>\
             <ds:DigestMethod Algorithm=\"{DIGEST_METHOD_SHA256}\"/>"
        );
        let typed = if spec.typed {
            format!(
                " Type=\"{}\"",
                crate::verification::xades::TYPE_COUNTERSIGNED_SIGNATURE
            )
        } else {
            String::new()
        };
        format!(
            "<xades:CounterSignature>\
             <ds:Signature xmlns:ds=\"{NAMESPACE_DSIG}\" Id=\"{id}\">\n\
             <ds:SignedInfo>\n\
             <ds:CanonicalizationMethod Algorithm=\"{uri}\"/>\n\
             <ds:SignatureMethod Algorithm=\"{SIGNATURE_METHOD_RSA_SHA256}\"/>\n\
             <ds:Reference{typed} URI=\"#{target}\">{transform}\
             <ds:DigestValue>{countersigned_digest}</ds:DigestValue></ds:Reference>\n\
             <ds:Reference Type=\"{TYPE_SIGNED_PROPERTIES}\" URI=\"#{id}-SIGNEDPROPS\">{transform}\
             <ds:DigestValue>{PROPERTIES_DIGEST_PLACEHOLDER}-{id}</ds:DigestValue></ds:Reference>\n\
             </ds:SignedInfo>\n\
             <ds:SignatureValue Id=\"{id}-SIGVAL\">unsigned</ds:SignatureValue>\n\
             {key_info}\
             <ds:Object><xades:QualifyingProperties Target=\"#{id}\">\
             <xades:SignedProperties Id=\"{id}-SIGNEDPROPS\">\
             <xades:SignedSignatureProperties>\
             <xades:SigningTime>2026-04-08T12:00:00Z</xades:SigningTime>{binding}\
             </xades:SignedSignatureProperties></xades:SignedProperties>\
             </xades:QualifyingProperties></ds:Object>\n\
             </ds:Signature>\
             </xades:CounterSignature>",
            target = spec.target_value_id,
            countersigned_digest = digest_text(&spec.over),
        )
    }

    /// `document`, holding the counter-signature `spec` describes, with
    /// that counter-signature's properties digested and its value signed
    /// by the RSA signer.
    pub(super) fn sign_counter(&self, document: &str, spec: &CounterSpec<'_>) -> String {
        let properties_id = format!("{}-SIGNEDPROPS", spec.id);
        let digested = document.replacen(
            &format!("{PROPERTIES_DIGEST_PLACEHOLDER}-{}", spec.id),
            &digest_text(&canonical_by_id(document, &properties_id, &spec.method)),
            1,
        );
        resigned(&digested, spec.id, &spec.method, &self.rsa_key)
    }
}

/// How a test counter-signature is written.
pub(super) struct CounterSpec<'a> {
    /// Its `Id`, and the stem of its parts' identifiers.
    pub(super) id: &'a str,
    /// The `Id` its counter-signing reference names.
    pub(super) target_value_id: &'a str,
    /// The octets that reference's digest is computed over.
    pub(super) over: Vec<u8>,
    /// Whether it carries `SigningCertificateV2`.
    pub(super) bound: bool,
    /// Whether the reference carries the `CountersignedSignature` type.
    pub(super) typed: bool,
    /// Whether it carries its certificate in `ds:KeyInfo`.
    pub(super) key_info: bool,
    /// The canonicalisation its `SignedInfo` and transforms name.
    pub(super) canonicalization_uri: &'a str,
    /// That canonicalisation.
    pub(super) method: Canonicalization,
}

impl CounterSpec<'_> {
    /// An exclusive, bound, typed counter-signature over the writer's
    /// signature value, digesting `over`.
    pub(super) fn over(over: Vec<u8>) -> Self {
        CounterSpec {
            id: COUNTER_ID,
            target_value_id: OUTER_VALUE_ID,
            over,
            bound: true,
            typed: true,
            key_info: true,
            canonicalization_uri: crate::xades::CANONICALIZATION_EXCLUSIVE,
            method: Canonicalization::exclusive(Comments::Omitted),
        }
    }
}

/// `document` with the counter-signature `counter` added to the
/// writer's outer signature's unsigned properties, after any already
/// there.
pub(super) fn place_in_outer(document: &str, counter: &str) -> String {
    match document.rfind("</xades:UnsignedSignatureProperties>") {
        Some(at) => {
            let mut placed = document.to_owned();
            placed.insert_str(at, counter);
            placed
        }
        None => document.replacen(
            "</xades:QualifyingProperties>",
            &format!(
                "<xades:UnsignedProperties><xades:UnsignedSignatureProperties>{counter}\
                 </xades:UnsignedSignatureProperties></xades:UnsignedProperties>\n\
                 </xades:QualifyingProperties>"
            ),
            1,
        ),
    }
}

/// `document` with the counter-signature `counter` placed inside the
/// counter-signature `id`, which has no unsigned properties yet.
pub(super) fn place_in_counter(document: &str, id: &str, counter: &str) -> String {
    let marker = format!("Target=\"#{id}\">");
    let start = document.find(&marker).expect("the counter-signature");
    let close = "</xades:QualifyingProperties>";
    let at = start
        + document
            .get(start..)
            .and_then(|rest| rest.find(close))
            .expect("its properties close");
    let mut placed = document.to_owned();
    placed.insert_str(
        at,
        &format!(
            "<xades:UnsignedProperties><xades:UnsignedSignatureProperties>{counter}\
             </xades:UnsignedSignatureProperties></xades:UnsignedProperties>"
        ),
    );
    placed
}

/// The two rows of `report`: a signature and its counter-signature.
pub(super) fn xades_rows(report: &DocumentReport) -> [&SignatureRow; OUTER_AND_COUNTER_ROWS] {
    let [outer, counter] = exactly(report.rows(), "a signature and its counter-signature");
    [outer, counter]
}
/// The writer's signature value under `method`, as the counter-signing
/// reference digests it.
pub(super) fn outer_value(document: &str, method: &Canonicalization) -> Vec<u8> {
    canonical_by_id(document, OUTER_VALUE_ID, method)
}

/// The judged counter-signature row of `report`, after checking it
/// names the first row.
pub(super) fn counter_report(report: &DocumentReport) -> &SignatureReport {
    let [outer, counter] = xades_rows(report);
    assert_eq!(outer.verdict(), UNCONFIRMED_REVOCATION);
    assert_eq!(counter.counter_signs(), Some(0));
    judged(counter)
}
