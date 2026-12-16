// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{MAX_XREF_ENTRIES, MAX_XREF_ENTRIES_READ, PdfError, entries_read};

#[test]
fn the_chain_reads_no_more_entries_than_its_total() {
    let full_sections = MAX_XREF_ENTRIES_READ / MAX_XREF_ENTRIES;
    let mut read = 0;
    for _ in 0..full_sections {
        read = entries_read(read, MAX_XREF_ENTRIES).expect("within the total");
    }
    assert_eq!(read, MAX_XREF_ENTRIES_READ);
    assert!(matches!(
        entries_read(read, 1),
        Err(PdfError::MissingTrailer)
    ));
    assert!(matches!(
        entries_read(usize::MAX, 1),
        Err(PdfError::MissingTrailer)
    ));
}
