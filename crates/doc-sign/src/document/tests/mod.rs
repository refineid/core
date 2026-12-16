// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

pub(super) use crate::validation::ValidationMaterial;

pub(super) use super::{
    DataObject, DocumentError, Format, SignatureMetadata, SignerParameters, plan,
};

pub(super) use crate::cades::{DigestAlgorithm, SignatureAlgorithm, SigningTime};

pub(super) use refineid_cms::x509::Certificate;

mod part_1;

mod part_2;

const CERTIFICATE_DER: &[u8] =
    include_bytes!("../../../test-vectors/fineid-intermediate-01-citizen-g4e.der");

/// The smallest thing `pades::prepare` accepts, so the format can
/// be exercised without a fixture file.
fn minimal_pdf() -> Vec<u8> {
    let bodies = [
        "<< /Type /Catalog /Pages 2 0 R >>",
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        "<< /Type /Page /Parent 2 0 R >>",
    ];
    let mut pdf = Vec::from("%PDF-1.4\n");
    let mut offsets = Vec::new();
    for (index, body) in bodies.iter().enumerate() {
        offsets.push(pdf.len());
        pdf.extend_from_slice(format!("{} 0 obj\n{body}\nendobj\n", index + 1).as_bytes());
    }
    let xref_at = pdf.len();
    pdf.extend_from_slice(format!("xref\n0 {}\n", bodies.len() + 1).as_bytes());
    pdf.extend_from_slice(b"0000000000 65535 f \n");
    for offset in offsets {
        pdf.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
    }
    pdf.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_at}\n%%EOF\n",
            bodies.len() + 1
        )
        .as_bytes(),
    );
    pdf
}

fn signer<'a>(certificate: &'a Certificate<'a>) -> SignerParameters<'a> {
    SignerParameters {
        certificate,
        digest_algorithm: DigestAlgorithm::Sha256,
        signature_algorithm: SignatureAlgorithm::RsaPkcs1Sha256,
        signing_time: Some(SigningTime {
            year: 2026,
            month: 8,
            day: 3,
            hour: 12,
            minute: 34,
            second: 56,
        }),
    }
}

fn objects(count: usize) -> Vec<DataObject> {
    (0..count)
        .map(|index| DataObject {
            name: format!("file{index}.txt"),
            mime_type: "text/plain".to_owned(),
            content: format!("contents {index}").into_bytes(),
        })
        .collect()
}
