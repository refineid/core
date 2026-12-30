// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{BYTE_RANGE_DIGITS, BYTE_RANGE_ENTRIES, PdfError, write_byte_range};

#[test]
fn oversized_offset_cannot_shift_the_contents_hole() {
    let mut fields = [b' '; (BYTE_RANGE_DIGITS + 1) * BYTE_RANGE_ENTRIES];
    if usize::MAX.to_string().len() > BYTE_RANGE_DIGITS {
        assert!(matches!(
            write_byte_range(&mut fields, 0, [usize::MAX; BYTE_RANGE_ENTRIES]),
            Err(PdfError::Corrupt)
        ));
    }
    assert!(write_byte_range(&mut fields, 1, [0; BYTE_RANGE_ENTRIES]).is_err());
}
