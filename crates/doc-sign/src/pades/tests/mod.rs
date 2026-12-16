// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

pub(super) use crate::asic::DataObject;

pub(super) use crate::cades::{DigestAlgorithm, SignatureAlgorithm, SignerParameters};

pub(super) use crate::document::{Format, plan as plan_document};

pub(super) use crate::validation::ValidationMaterial;

pub(super) use std::collections::HashMap;

pub(super) use super::index::{
    MAX_PDF_VALUE_DEPTH, MAX_XREF_ENTRIES, XrefEntry, XrefLocation, parse_xref_section,
};

pub(super) use super::{
    AnnotsTarget, DEFAULT_SIGNATURE_CAPACITY, FieldListTarget, MAX_FIELD_NAME_BYTES, PdfDictionary,
    PdfError, PdfIndex, SignatureMetadata, StampLanguage, VisibleSignature,
    append_validation_store, complete_object_reference, dictionary_reference, existing_field_names,
    last_object_header, object_body, plan_annotation, plan_field_list, prepare,
    prepare_document_timestamp, validation_references,
};

mod part_1;

mod part_2;

mod part_3;

const XREF_TYPE_COMPRESSED: u8 = 2;
const OBJ_STM_OBJECT_NUMBER: u16 = 4;
const XREF_ROW_BYTES: usize = 5;
const ZLIB_COMPRESSION_LEVEL: u8 = 6;
const PNG_FILTER_UP: u8 = 2;
const FRAGMENT_SCAN_OBJECT_LIMIT: u32 = 32;

fn certificate_der() -> Vec<u8> {
    std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/test-vectors/fineid-intermediate-01-citizen-g4e.der"
    ))
    .expect("read fineid intermediate test vector")
}

/// A minimal but structurally complete PDF: catalog, page tree, one
/// page, a classic cross-reference table and a trailer.
///
/// Built here rather than committed so the offsets are computed
/// from the bytes, which is the only way a fixture PDF stays valid
/// when somebody edits it.
pub(super) fn minimal_pdf() -> Vec<u8> {
    let bodies = [
        "<< /Type /Catalog /Pages 2 0 R >>",
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>",
    ];
    let mut pdf = Vec::from("%PDF-1.7\n");
    let mut offsets = Vec::new();
    for (index, body) in bodies.iter().enumerate() {
        offsets.push(pdf.len());
        pdf.extend_from_slice(format!("{} 0 obj\n{body}\nendobj\n", index + 1).as_bytes());
    }
    let xref_at = pdf.len();
    pdf.extend_from_slice(format!("xref\n0 {}\n", bodies.len() + 1).as_bytes());
    pdf.extend_from_slice(b"0000000000 65535 f \n");
    for offset in &offsets {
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

/// Like [`minimal_pdf`], with a second page after the first.
fn two_page_pdf() -> Vec<u8> {
    let bodies = [
        "<< /Type /Catalog /Pages 2 0 R >>",
        "<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>",
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>",
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>",
    ];
    let mut pdf = Vec::from("%PDF-1.7\n");
    let mut offsets = Vec::new();
    for (index, body) in bodies.iter().enumerate() {
        offsets.push(pdf.len());
        pdf.extend_from_slice(format!("{} 0 obj\n{body}\nendobj\n", index + 1).as_bytes());
    }
    let xref_at = pdf.len();
    pdf.extend_from_slice(format!("xref\n0 {}\n", bodies.len() + 1).as_bytes());
    pdf.extend_from_slice(b"0000000000 65535 f \n");
    for offset in &offsets {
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

/// Like [`minimal_pdf`], closed by a cross-reference stream with
/// the catalog, page tree and page inside an object stream -- the
/// shape PDF 1.5 writers emit (ISO 32000-1 sec.7.5.7, sec.7.5.8).
/// With `encoded`, the entry rows go behind the PNG Up predictor
/// and `FlateDecode`.
fn stream_pdf(encoded: bool) -> Vec<u8> {
    let bodies = [
        "<< /Type /Catalog /Pages 2 0 R >>",
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>",
    ];
    let mut header = String::new();
    let mut contents = String::new();
    for (index, body) in bodies.iter().enumerate() {
        header.push_str(&format!("{} {} ", index + 1, contents.len()));
        contents.push_str(body);
        contents.push('\n');
    }
    let payload = format!("{header}{contents}");
    let mut pdf = Vec::from("%PDF-1.7\n");
    let container_at = pdf.len();
    pdf.extend_from_slice(
        format!(
            "4 0 obj\n<< /Type /ObjStm /N {} /First {} /Length {} \
             >>\nstream\n{payload}\nendstream\nendobj\n",
            bodies.len(),
            header.len(),
            payload.len()
        )
        .as_bytes(),
    );
    let xref_at = pdf.len();
    // One row per object: type, two offset bytes, two more bytes.
    let mut rows: Vec<u8> = vec![0; XREF_ROW_BYTES];
    for position in 0..bodies.len() {
        rows.push(XREF_TYPE_COMPRESSED);
        rows.extend_from_slice(&OBJ_STM_OBJECT_NUMBER.to_be_bytes());
        rows.extend_from_slice(
            &u16::try_from(position)
                .expect("small fixture")
                .to_be_bytes(),
        );
    }
    for offset in [container_at, xref_at] {
        rows.push(1);
        rows.extend_from_slice(&u16::try_from(offset).expect("small fixture").to_be_bytes());
        rows.extend_from_slice(&0_u16.to_be_bytes());
    }
    let parameters = if encoded {
        rows = miniz_oxide::deflate::compress_to_vec_zlib(
            &up_predicted(&rows, XREF_ROW_BYTES),
            ZLIB_COMPRESSION_LEVEL,
        );
        " /Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns 5 >>"
    } else {
        ""
    };
    pdf.extend_from_slice(
        format!(
            "5 0 obj\n<< /Type /XRef /Size 6 /Root 1 0 R /W [1 2 2]{parameters} \
             /Length {} >>\nstream\n",
            rows.len()
        )
        .as_bytes(),
    );
    pdf.extend_from_slice(&rows);
    pdf.extend_from_slice(format!("\nendstream\nendobj\nstartxref\n{xref_at}\n%%EOF\n").as_bytes());
    pdf
}

/// The rows as PNG Up rows, each relative to the one above.
fn up_predicted(rows: &[u8], columns: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut above = vec![0_u8; columns];
    for row in rows.chunks_exact(columns) {
        out.push(PNG_FILTER_UP);
        for (column, byte) in row.iter().enumerate() {
            out.push(byte.wrapping_sub(above[column]));
        }
        above = row.to_vec();
    }
    out
}

/// A classic table of one subsection, `entries` in-use rows.
fn classic_table(start: usize, count: usize, entries: usize) -> Vec<u8> {
    classic_table_sized(&[(start, count, entries)], 1)
}

/// A classic table of the subsections `(start, count, rows)` under a
/// trailer declaring `size`.
fn classic_table_sized(subsections: &[(usize, usize, usize)], size: usize) -> Vec<u8> {
    let mut table = String::from("xref\n");
    for (start, count, rows) in subsections {
        table.push_str(&format!("{start} {count}\n"));
        for _ in 0..*rows {
            table.push_str("0000000000 00000 n \n");
        }
    }
    table.push_str(&format!("trailer\n<< /Size {size} >>\n"));
    table.into_bytes()
}

fn fragment_index(pdf: &[u8]) -> PdfIndex<'_> {
    let mut objects = HashMap::new();
    for number in 1..FRAGMENT_SCAN_OBJECT_LIMIT {
        let header = format!("{number} 0 obj");
        if let Some(offset) = last_object_header(pdf, header.as_bytes()) {
            objects.insert(
                number,
                XrefEntry {
                    number,
                    generation: 0,
                    location: XrefLocation::Direct { offset },
                },
            );
        }
    }
    PdfIndex::from_entries(pdf, objects)
}

/// The stream objects named by one top-level DSS category.
fn validation_object_bodies(pdf: &[u8], category: &[u8]) -> Vec<Vec<u8>> {
    let index = PdfIndex::parse(pdf).expect("PDF indexes");
    let catalog_reference =
        dictionary_reference(index.trailer(), b"/Root").expect("catalog reference");
    let catalog = index
        .object_body_reference(catalog_reference)
        .expect("catalog object");
    let catalog_dictionary = PdfDictionary::parse(&catalog).expect("catalog dictionary");
    let dss_entry = catalog_dictionary
        .entry(b"DSS")
        .expect("DSS key is unambiguous")
        .expect("DSS is present");
    let dss_reference = complete_object_reference(&catalog[dss_entry.value.clone()])
        .expect("DSS reference parses")
        .expect("DSS is indirect");
    let store = index
        .object_body_reference(dss_reference)
        .expect("DSS object");
    let store_dictionary = PdfDictionary::parse(&store).expect("DSS dictionary");
    let category_entry = store_dictionary
        .entry(category)
        .expect("category key is unambiguous")
        .expect("category is present");
    validation_references(&index, &store[category_entry.value.clone()])
        .expect("category references parse")
        .into_iter()
        .map(|reference| {
            index
                .object_body_reference(reference)
                .expect("validation object")
        })
        .collect()
}

fn pdf_with_stream_mentioning_fake_catalog() -> Vec<u8> {
    let fake_catalog = b"1 0 obj\n<< /Type /Catalog /Pages 5 0 R >>\nendobj";
    let stream = [b"BT\n(".as_slice(), fake_catalog, b") Tj\nET\n".as_slice()].concat();
    let bodies = [
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Contents 4 0 R >>".to_vec(),
        [
            format!("<< /Length {} >>\nstream\n", stream.len()).as_bytes(),
            stream.as_slice(),
            b"endstream",
        ]
        .concat(),
        b"<< /Type /Pages /Kids [6 0 R 7 0 R] /Count 2 >>".to_vec(),
        b"<< /Type /Page /Parent 5 0 R /MediaBox [0 0 200 200] >>".to_vec(),
        b"<< /Type /Page /Parent 5 0 R /MediaBox [0 0 200 200] >>".to_vec(),
    ];

    let mut pdf = Vec::from("%PDF-1.7\n");
    let mut offsets = Vec::new();
    for (index, body) in bodies.iter().enumerate() {
        offsets.push(pdf.len());
        pdf.extend_from_slice(format!("{} 0 obj\n", index + 1).as_bytes());
        pdf.extend_from_slice(body);
        pdf.extend_from_slice(b"\nendobj\n");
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

fn pdf_with_direct_dss() -> Vec<u8> {
    let bodies = [
        "<< /Type /Catalog /Pages 2 0 R /DSS << /Certs [8 0 R] >> >>",
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>",
    ];
    let mut pdf = Vec::from("%PDF-1.7\n");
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
        format!("trailer\n<< /Size 9 /Root 1 0 R >>\nstartxref\n{xref_at}\n%%EOF\n").as_bytes(),
    );
    pdf
}

/// A valid one-page PDF with one unsigned top-level signature field.
fn pdf_with_existing_field(name: &str) -> Vec<u8> {
    let bodies = [
        "<< /Type /Catalog /Pages 2 0 R \
         /AcroForm << /Fields [4 0 R] /SigFlags 3 >> >>"
            .to_owned(),
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_owned(),
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] \
         /Annots [4 0 R] >>"
            .to_owned(),
        format!(
            "<< /Type /Annot /Subtype /Widget /FT /Sig /T ({name}) \
             /Rect [0 0 0 0] /F 132 >>"
        ),
    ];
    let mut pdf = Vec::from("%PDF-1.7\n");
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

/// A complete PDF whose catalog and validation store exercise the
/// syntax that byte searches cannot distinguish from real keys.
fn pdf_with_indirect_dss_store(store: Vec<u8>) -> Vec<u8> {
    let bodies = [
        b"<< /Type /Catalog /Pages 2 0 R /Note (quoted /DSS 99 0 R) \
          /Metadata << /DSS 98 0 R >> /D#53S 4 0 R >>"
            .to_vec(),
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>".to_vec(),
        store,
        b"[6 0 R 6 0 R]".to_vec(),
        b"<< /Length 8 >>\nstream\nCERT-OLD\nendstream".to_vec(),
        b"<< /Length 8 >>\nstream\nOCSP-OLD\nendstream".to_vec(),
        b"<< /Length 7 >>\nstream\nCRL-OLD\nendstream".to_vec(),
        b"<< /OLD 6 0 R >>".to_vec(),
        b"<< /Value (kept) >>".to_vec(),
    ];
    let mut pdf = Vec::from("%PDF-1.7\n");
    let mut offsets = Vec::new();
    for (index, body) in bodies.iter().enumerate() {
        offsets.push(pdf.len());
        pdf.extend_from_slice(format!("{} 0 obj\n", index + 1).as_bytes());
        pdf.extend_from_slice(body);
        pdf.extend_from_slice(b"\nendobj\n");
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

/// The one target a field-list plan holds.
fn only_target(planned: Result<Vec<FieldListTarget>, PdfError>) -> FieldListTarget {
    let mut targets = planned.expect("plans");
    assert_eq!(targets.len(), 1, "one object to reissue");
    targets.pop().expect("a target")
}
