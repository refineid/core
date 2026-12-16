// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    ENTRY_FIELDS, INDEX_PAIR, MAX_FIELD_WIDTH, MAX_INDEX_PAIRS, MAX_PREDICTOR_COLUMNS,
    MAX_XREF_ENTRIES, PNG_NONE, PdfError, TYPE_DIRECT, XrefLocation, entry_from_row,
    parse_stream_section, png_unfiltered,
};

/// zlib compression level for test payloads; any level decodes.
const LEVEL: u8 = 6;

/// Field widths of the test rows: type, two offset bytes, two
/// generation bytes.
const WIDTHS: &str = "/W [1 2 2]";

/// Bytes in one row under [`WIDTHS`].
const ROW: usize = 5;

/// Half-divisor used to form mid-range allocation ceilings.
const HALF_DIVISOR: usize = 2;

/// Field widths matching [`WIDTHS`].
const SAMPLE_WIDTHS: [usize; ENTRY_FIELDS] = [1, 2, 2];

/// Sample declared entry count for payload-shortfall tests.
const SAMPLE_DECLARED_ENTRIES: usize = 4;

/// Two-entry count for paired index tests.
const TWO_ENTRIES: usize = 2;

/// One cross-reference stream object at offset zero.
fn section(keys: &str, payload: &[u8]) -> Vec<u8> {
    let mut pdf = format!(
        "1 0 obj\n<< /Type /XRef {keys} /Length {} >>\nstream\n",
        payload.len()
    )
    .into_bytes();
    pdf.extend_from_slice(payload);
    pdf.extend_from_slice(b"\nendstream\nendobj\n");
    pdf
}

/// An empty payload, `FlateDecode` compressed.
fn empty_flate() -> Vec<u8> {
    miniz_oxide::deflate::compress_to_vec_zlib(&[], LEVEL)
}

/// `rows` free rows of [`ROW`] bytes.
fn free_rows(rows: usize) -> Vec<u8> {
    vec![0; rows.saturating_mul(ROW)]
}

fn parsed(keys: &str, payload: &[u8]) -> Result<usize, PdfError> {
    parse_stream_section(&section(keys, payload), 0).map(|section| section.entries.len())
}

#[test]
fn oversized_columns_is_refused() {
    let keys = format!(
        "/Size 1 {WIDTHS} /Filter /FlateDecode \
         /DecodeParms << /Predictor 12 /Columns {} >>",
        MAX_PREDICTOR_COLUMNS + 1
    );
    assert_eq!(
        parsed(&keys, &empty_flate()),
        Err(PdfError::UnsupportedCrossReferenceStream)
    );
}

#[test]
fn columns_beyond_any_allocation_are_refused() {
    for columns in [
        usize::MAX,
        usize::MAX / HALF_DIVISOR,
        isize::MAX.unsigned_abs(),
    ] {
        let keys = format!(
            "/Size 1 {WIDTHS} /Filter /FlateDecode \
             /DecodeParms << /Predictor 12 /Columns {columns} >>"
        );
        assert_eq!(
            parsed(&keys, &empty_flate()),
            Err(PdfError::UnsupportedCrossReferenceStream)
        );
    }
}

#[test]
fn widest_accepted_columns_still_decode() {
    let keys = format!(
        "/Size 0 {WIDTHS} /Filter /FlateDecode \
         /DecodeParms << /Predictor 12 /Columns {MAX_PREDICTOR_COLUMNS} >>"
    );
    assert_eq!(parsed(&keys, &empty_flate()), Ok(0));
    // One unfiltered row of the widest accepted shape decodes whole.
    let mut row = vec![PNG_NONE];
    row.extend((0..MAX_PREDICTOR_COLUMNS).map(|column| column.to_le_bytes()[0]));
    assert_eq!(
        png_unfiltered(&row, MAX_PREDICTOR_COLUMNS).as_deref(),
        Ok(&row[1..])
    );
}

#[test]
fn malformed_columns_are_refused() {
    for columns in ["-1", "1.5", "/One", "1 0 R"] {
        let keys = format!(
            "/Size 1 {WIDTHS} /Filter /FlateDecode \
             /DecodeParms << /Predictor 12 /Columns {columns} >>"
        );
        assert_eq!(
            parsed(&keys, &empty_flate()),
            Err(PdfError::UnsupportedCrossReferenceStream),
            "{columns}"
        );
    }
}

#[test]
fn absent_columns_default_to_one() {
    // One one-byte row behind its filter byte decodes only when the
    // row is one column wide.
    let rows = miniz_oxide::deflate::compress_to_vec_zlib(&[PNG_NONE, u8::MIN], LEVEL);
    let keys = "/Size 1 /W [0 0 1] /Filter /FlateDecode /DecodeParms << /Predictor 12 >>";
    assert_eq!(parsed(keys, &rows), Ok(1));
}

#[test]
fn an_index_over_the_pair_ceiling_is_refused() {
    let numbers = MAX_INDEX_PAIRS.saturating_mul(INDEX_PAIR);
    let over = vec!["0"; numbers + INDEX_PAIR].join(" ");
    let keys = format!("/Size 1 /Index [{over}] {WIDTHS}");
    assert_eq!(parsed(&keys, &free_rows(1)), Err(PdfError::MissingTrailer));
    // At the ceiling the pairs are read; empty pairs declare nothing.
    let mut at = vec!["0"; numbers - INDEX_PAIR];
    at.extend(["0", "1"]);
    let keys = format!("/Size 1 /Index [{}] {WIDTHS}", at.join(" "));
    assert_eq!(parsed(&keys, &free_rows(1)), Ok(1));
}

#[test]
fn a_row_shorter_than_its_widths_is_refused_not_indexed() {
    let widths = SAMPLE_WIDTHS;
    let full: usize = widths.iter().sum();
    assert_eq!(widths.len(), ENTRY_FIELDS);
    for short in 0..full {
        assert_eq!(
            entry_from_row(0, &vec![0; short], &widths).map(|entry| entry.number),
            Err(PdfError::MissingTrailer),
            "{short} bytes"
        );
    }
    assert!(entry_from_row(0, &vec![0; full], &widths).is_ok());
}

#[test]
fn zero_columns_is_refused() {
    let keys = format!(
        "/Size 1 {WIDTHS} /Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns 0 >>"
    );
    assert_eq!(
        parsed(&keys, &empty_flate()),
        Err(PdfError::UnsupportedCrossReferenceStream)
    );
    assert_eq!(png_unfiltered(&[], 0), Err(PdfError::MissingTrailer));
}

#[test]
fn oversized_size_is_refused() {
    let keys = format!("/Size {} {WIDTHS}", MAX_XREF_ENTRIES + 1);
    assert_eq!(parsed(&keys, &free_rows(1)), Err(PdfError::MissingTrailer));
}

#[test]
fn size_at_the_ceiling_is_read_against_its_index() {
    let keys = format!("/Size {MAX_XREF_ENTRIES} /Index [0 1] {WIDTHS}");
    assert_eq!(parsed(&keys, &free_rows(1)), Ok(1));
}

#[test]
fn index_pairs_exceeding_payload_are_refused() {
    let declared = SAMPLE_DECLARED_ENTRIES;
    let keys = format!("/Size {declared} /Index [0 {declared}] {WIDTHS}");
    assert_eq!(
        parsed(&keys, &free_rows(declared - 1)),
        Err(PdfError::MissingTrailer)
    );
    // A payload shorter than one row refuses every declaration.
    let short = vec![0; ROW - 1];
    assert_eq!(parsed(&keys, &short), Err(PdfError::MissingTrailer));
    assert_eq!(
        parsed(&keys, &free_rows(declared)),
        Ok(declared),
        "an exact payload is read"
    );
}

#[test]
fn index_pairs_together_are_bounded() {
    // Each pair lies below the ceiling; together they declare more
    // entries than it.
    let keys = format!("/Size 1 /Index [0 1 0 {MAX_XREF_ENTRIES}] {WIDTHS}");
    assert_eq!(parsed(&keys, &free_rows(1)), Err(PdfError::MissingTrailer));
    let keys = format!("/Size 1 /Index [0 1 0 1] {WIDTHS}");
    assert_eq!(parsed(&keys, &free_rows(TWO_ENTRIES)), Ok(TWO_ENTRIES));
}

#[test]
fn malformed_index_and_widths_are_refused() {
    let keys = format!("/Size 1 /Index [0 1 2] {WIDTHS}");
    assert_eq!(parsed(&keys, &free_rows(1)), Err(PdfError::MissingTrailer));
    for widths in ["/W [1 4]", "/W [1 2 2 1]", "/W []"] {
        let keys = format!("/Size 1 {widths}");
        assert_eq!(parsed(&keys, &free_rows(1)), Err(PdfError::MissingTrailer));
    }
}

#[test]
fn index_count_sums_that_overflow_are_refused() {
    let keys = format!(
        "/Size 1 /Index [0 {} 0 {}] {WIDTHS}",
        usize::MAX,
        usize::MAX
    );
    assert_eq!(parsed(&keys, &free_rows(1)), Err(PdfError::MissingTrailer));
    let keys = format!("/Size 1 /Index [{} 1] {WIDTHS}", usize::MAX);
    assert_eq!(parsed(&keys, &free_rows(1)), Err(PdfError::MissingTrailer));
}

#[test]
fn index_past_the_object_ceiling_is_refused() {
    let keys = format!("/Size 1 /Index [{MAX_XREF_ENTRIES} 1] {WIDTHS}");
    assert_eq!(parsed(&keys, &free_rows(1)), Err(PdfError::MissingTrailer));
    let keys = format!(
        "/Size {MAX_XREF_ENTRIES} /Index [{} 1] {WIDTHS}",
        MAX_XREF_ENTRIES - 1
    );
    assert_eq!(parsed(&keys, &free_rows(1)), Ok(1));
}

#[test]
fn index_past_the_declared_size_is_refused() {
    let declared = TWO_ENTRIES;
    for index in ["[0 3]", "[1 2]", "[0 1 2 1]"] {
        let keys = format!("/Size {declared} /Index {index} {WIDTHS}");
        assert_eq!(
            parsed(&keys, &free_rows(declared + 1)),
            Err(PdfError::MissingTrailer),
            "{index}"
        );
    }
    let keys = format!("/Size {declared} /Index [0 1 1 1] {WIDTHS}");
    assert_eq!(parsed(&keys, &free_rows(declared)), Ok(declared));
    let keys = format!("/Size 1 /Index [{} 1] {WIDTHS}", usize::MAX);
    assert_eq!(parsed(&keys, &free_rows(1)), Err(PdfError::MissingTrailer));
}

#[test]
fn zero_widths_make_no_entries_from_no_bytes() {
    let declared = SAMPLE_DECLARED_ENTRIES;
    let keys = format!("/Size {declared} /W [0 0 0]");
    assert_eq!(parsed(&keys, &[]), Err(PdfError::MissingTrailer));
}

#[test]
fn a_malformed_index_or_widths_array_is_refused_not_defaulted() {
    for index in [
        "0 1", "[0 -1]", "[0 1.5]", "[0 /One]", "[[0 1]]", "5 0 R", "<< >>",
    ] {
        let keys = format!("/Size 1 /Index {index} {WIDTHS}");
        assert_eq!(
            parsed(&keys, &free_rows(1)),
            Err(PdfError::MissingTrailer),
            "/Index {index}"
        );
    }
    for widths in ["1 2 2", "[1 -2 2]", "[1 2 /Two]", "5 0 R"] {
        let keys = format!("/Size 1 /W {widths}");
        assert_eq!(
            parsed(&keys, &free_rows(1)),
            Err(PdfError::MissingTrailer),
            "/W {widths}"
        );
    }
    assert_eq!(
        parsed("/Size 1", &free_rows(1)),
        Err(PdfError::MissingTrailer),
        "an absent /W"
    );
    let keys = format!("/Size 1 {WIDTHS}");
    assert_eq!(parsed(&keys, &free_rows(1)), Ok(1), "an absent /Index");
}

#[test]
fn widths_wider_than_an_offset_are_refused() {
    for widths in [
        format!("/W [1 {} 2]", MAX_FIELD_WIDTH + 1),
        format!("/W [{} {} 1]", usize::MAX, usize::MAX),
    ] {
        let keys = format!("/Size 1 {widths}");
        assert_eq!(parsed(&keys, &free_rows(1)), Err(PdfError::MissingTrailer));
    }
}

#[test]
fn a_sixty_four_bit_offset_field_is_read_on_every_target() {
    let offset: u64 = 1 << u8::BITS;
    let mut row = vec![u8::try_from(TYPE_DIRECT).expect("a type code is one byte")];
    row.extend(offset.to_be_bytes());
    row.extend(u16::MIN.to_be_bytes());
    let keys = format!("/Size 1 /W [1 {MAX_FIELD_WIDTH} 2]");
    let section = parse_stream_section(&section(&keys, &row), 0).expect("the row is read");
    assert!(matches!(
        section.entries.as_slice(),
        [entry] if entry.location == XrefLocation::Direct {
            offset: usize::try_from(offset).expect("the offset fits every target"),
        }
    ));
}

/// Every combination of boundary values in the counts the file
/// chooses: each parse returns, none panics or allocates without
/// bound, and only the plausible combinations are read.
#[test]
fn crafted_counts_never_abort() {
    let boundaries: Vec<String> = [
        0,
        1,
        ROW,
        MAX_PREDICTOR_COLUMNS,
        MAX_PREDICTOR_COLUMNS + 1,
        MAX_XREF_ENTRIES - 1,
        MAX_XREF_ENTRIES,
        MAX_XREF_ENTRIES + 1,
        isize::MAX.unsigned_abs(),
        usize::MAX,
    ]
    .iter()
    .map(ToString::to_string)
    .chain([format!("{}0", usize::MAX), String::from("-1")])
    .collect();
    let payloads = [Vec::new(), empty_flate(), free_rows(1)];
    for size in &boundaries {
        for count in &boundaries {
            for columns in &boundaries {
                for payload in &payloads {
                    let filter = if payload.is_empty() || payload.len() == ROW {
                        String::new()
                    } else {
                        format!(
                            " /Filter /FlateDecode \
                             /DecodeParms << /Predictor 12 /Columns {columns} >>"
                        )
                    };
                    let keys = format!("/Size {size} /Index [0 {count}] {WIDTHS}{filter}");
                    if let Ok(entries) = parsed(&keys, payload) {
                        assert!(entries <= payload.len() / ROW, "entries fit the payload");
                    }
                }
            }
        }
    }
}

/// Names compare decoded (ISO 32000-1 sec.7.3.5): `#58` is `X` and
/// `#44` is `D`.
#[test]
fn escaped_names_are_read_as_what_they_spell() {
    let keys = format!("/Size 1 {WIDTHS} /Filter /Flate#44ecode");
    let escaped = section(&keys, &empty_flate());
    let plain: &[u8] = b"/Type /XRef";
    let at = escaped
        .windows(plain.len())
        .position(|window| window == plain)
        .expect("the type entry");
    let mut respelled = escaped[..at].to_vec();
    respelled.extend_from_slice(b"/Type /#58Ref");
    respelled.extend_from_slice(&escaped[at + plain.len()..]);
    assert_eq!(
        parse_stream_section(&respelled, 0).map(|section| section.entries.len()),
        parsed(
            &format!("/Size 1 {WIDTHS} /Filter /FlateDecode"),
            &empty_flate()
        )
    );
}
