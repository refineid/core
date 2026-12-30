// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    AsicReadError, EXTRA_ZIP64, FIRST_NAME, FLAG_DATA_DESCRIPTOR, MAX_ENTRIES, SECOND_DATA,
    SIGNATURE_DATA_DESCRIPTOR, TEXT, container, content_of, malformed, parse, raw, single,
};

/// A ZIP64 extra field carrying `values` in APPNOTE 4.5.3 order.
fn zip64_extra(values: &[u64]) -> Vec<u8> {
    let mut data = Vec::new();
    for value in values {
        data.extend_from_slice(&value.to_le_bytes());
    }
    raw::extra_field(EXTRA_ZIP64, &data)
}

#[test]
fn a_defensive_zip64_container_reads_back() {
    // ZIP64 end record and locator over a small archive, classic
    // fields truthful: what other producers emit defensively.
    let mut archive = container();
    archive.add(FIRST_NAME, TEXT);
    let bytes = archive.finish_declaring(raw::Ending {
        zip64_end: true,
        ..raw::Ending::default()
    });
    let parsed = parse(&bytes).expect("defensive ZIP64 reads");
    assert_eq!(content_of(&parsed, &parsed.data_files()[0]), TEXT);

    // The same with classic markers deferring to the ZIP64
    // record.
    let mut archive = container();
    archive.add(FIRST_NAME, TEXT);
    let bytes = archive.finish_declaring(raw::Ending {
        zip64_end: true,
        classic_markers: true,
        ..raw::Ending::default()
    });
    assert!(parse(&bytes).is_ok());

    // Entry sizes through ZIP64 extra fields in both headers,
    // classic size fields holding the marker.
    let size = u64::try_from(TEXT.len()).expect("fixture fits");
    let mut declared = raw::Declared::truthful(FIRST_NAME, TEXT);
    declared.compressed = u32::MAX;
    declared.uncompressed = u32::MAX;
    declared.extra = zip64_extra(&[size, size]);
    let bytes = single(TEXT, &declared);
    let parsed = parse(&bytes).expect("ZIP64 entry reads");
    assert_eq!(content_of(&parsed, &parsed.data_files()[0]), TEXT);

    // A ZIP64 data descriptor carries 64-bit sizes.
    let mut streamed = raw::Declared::truthful(FIRST_NAME, TEXT);
    streamed.flags = FLAG_DATA_DESCRIPTOR;
    streamed.compressed = u32::MAX;
    streamed.uncompressed = u32::MAX;
    streamed.extra = zip64_extra(&[size, size]);
    let mut archive = container();
    let offset = archive.add_unlisted_declaring(TEXT, &streamed);
    let mut descriptor = SIGNATURE_DATA_DESCRIPTOR.to_le_bytes().to_vec();
    descriptor.extend_from_slice(&streamed.crc.to_le_bytes());
    descriptor.extend_from_slice(&size.to_le_bytes());
    descriptor.extend_from_slice(&size.to_le_bytes());
    archive.append(&descriptor);
    archive.add_record(&streamed, offset);
    assert!(parse(&archive.finish()).is_ok());
}

#[test]
fn zip64_disagreements_are_refused() {
    // A locator naming no ZIP64 end record.
    let mut archive = container();
    archive.add(FIRST_NAME, TEXT);
    assert_eq!(
        malformed(&archive.finish_declaring(raw::Ending {
            zip64_locator: true,
            ..raw::Ending::default()
        })),
        "ZIP64 locator does not name a ZIP64 end record"
    );

    // The ZIP64 record lies about the count: the central
    // directory then holds fewer records than declared.
    /// Records the lying ZIP64 end record declares: one more than
    /// the mimetype and the one data file.
    const LYING_COUNT: u64 = 3;
    let mut archive = container();
    archive.add(FIRST_NAME, TEXT);
    assert!(matches!(
        parse(&archive.finish_declaring(raw::Ending {
            zip64_end: true,
            zip64_count: Some(LYING_COUNT),
            ..raw::Ending::default()
        })),
        Err(AsicReadError::Malformed(_))
    ));

    // The ZIP64 record lies about where the directory sits.
    let mut archive = container();
    archive.add(FIRST_NAME, TEXT);
    assert_eq!(
        malformed(&archive.finish_declaring(raw::Ending {
            zip64_end: true,
            classic_markers: true,
            zip64_central_offset: Some(0),
            ..raw::Ending::default()
        })),
        "central directory does not end at the end record"
    );

    // Classic markers with no ZIP64 record behind them.
    let mut archive = container();
    archive.add(FIRST_NAME, TEXT);
    assert_eq!(
        malformed(&archive.finish_declaring(raw::Ending {
            classic_markers: true,
            ..raw::Ending::default()
        })),
        "ZIP64 locator missing"
    );

    // A size marker with no extra field to resolve it.
    let mut marker = raw::Declared::truthful(FIRST_NAME, TEXT);
    marker.uncompressed = u32::MAX;
    assert_eq!(
        malformed(&single(TEXT, &marker)),
        "ZIP64 extra field missing"
    );

    // An empty extra cannot supply the two mandatory local sizes.
    let mut extra = raw::Declared::truthful(FIRST_NAME, TEXT);
    extra.extra = raw::extra_field(EXTRA_ZIP64, b"");
    assert!(matches!(
        parse(&single(TEXT, &extra)),
        Err(AsicReadError::Malformed(_))
    ));

    // Extra values contradicting the classic fields.
    let size = u64::try_from(TEXT.len()).expect("fixture fits");
    let mut lying = raw::Declared::truthful(FIRST_NAME, TEXT);
    lying.extra = zip64_extra(&[size + 1, size]);
    assert_eq!(
        malformed(&single(TEXT, &lying)),
        "ZIP64 extra field disagrees with its header"
    );

    // Central ZIP64 sizes the local header does not share.
    let mut central = raw::Declared::truthful(FIRST_NAME, TEXT);
    central.compressed = u32::MAX;
    central.uncompressed = u32::MAX;
    central.extra = zip64_extra(&[size + 1, size + 1]);
    let local = raw::Declared::truthful(FIRST_NAME, TEXT);
    let mut archive = container();
    archive.add_declaring(TEXT, &local, &central);
    assert_eq!(
        malformed(&archive.finish()),
        "central directory and local header disagree"
    );

    // A hidden local entry still breaks exact tiling when the
    // ending is ZIP64.
    let mut archive = container();
    archive.add(FIRST_NAME, TEXT);
    archive.add_unlisted(b"hidden.txt", SECOND_DATA);
    assert_eq!(
        malformed(&archive.finish_declaring(raw::Ending {
            zip64_end: true,
            ..raw::Ending::default()
        })),
        "local entries do not tile the archive exactly"
    );

    // Duplicate names are refused in a ZIP64 container too.
    let mut archive = container();
    archive.add(FIRST_NAME, TEXT);
    archive.add(FIRST_NAME, TEXT);
    assert_eq!(
        malformed(&archive.finish_declaring(raw::Ending {
            zip64_end: true,
            ..raw::Ending::default()
        })),
        "duplicate entry name"
    );
}

#[test]
fn a_zip64_count_past_the_entry_bound_is_too_large() {
    let mut archive = container();
    archive.add(FIRST_NAME, TEXT);
    let declared = MAX_ENTRIES + 1;
    assert_eq!(
        parse(&archive.finish_declaring(raw::Ending {
            zip64_end: true,
            classic_markers: true,
            zip64_count: Some(declared),
            ..raw::Ending::default()
        }))
        .err(),
        Some(AsicReadError::TooLarge {
            what: "entries",
            declared: MAX_ENTRIES + 1,
            limit: MAX_ENTRIES,
        })
    );
}

#[test]
fn central_offset_alone_does_not_widen_a_local_descriptor() {
    let mut entry = raw::Declared::truthful(FIRST_NAME, TEXT);
    entry.flags = FLAG_DATA_DESCRIPTOR;
    let mut archive = container();
    let offset = archive.add_unlisted_declaring(TEXT, &entry);
    archive.append(&entry.crc.to_le_bytes());
    archive.append(&entry.compressed.to_le_bytes());
    archive.append(&entry.uncompressed.to_le_bytes());
    entry.extra = zip64_extra(&[u64::from(offset)]);
    archive.add_record(&entry, u32::MAX);
    assert!(parse(&archive.finish()).is_ok());
}

#[test]
fn local_zip64_sizes_select_a_wide_descriptor_even_with_a_classic_directory() {
    let mut entry = raw::Declared::truthful(FIRST_NAME, TEXT);
    entry.flags = FLAG_DATA_DESCRIPTOR;
    let mut local = entry.clone();
    local.compressed = u32::MAX;
    local.uncompressed = u32::MAX;
    local.extra = zip64_extra(&[0, 0]);
    let mut archive = container();
    let offset = archive.add_unlisted_declaring(TEXT, &local);
    archive.append(&entry.crc.to_le_bytes());
    archive.append(&u64::from(entry.compressed).to_le_bytes());
    archive.append(&u64::from(entry.uncompressed).to_le_bytes());
    archive.add_record(&entry, offset);
    assert!(parse(&archive.finish()).is_ok());
}

#[test]
fn zip64_size_preserves_all_bits_on_every_host() {
    let mut central = raw::Declared::truthful(FIRST_NAME, TEXT);
    central.uncompressed = u32::MAX;
    central.extra = zip64_extra(&[u64::MAX]);
    assert_eq!(
        parse(&single(TEXT, &central)).err(),
        Some(AsicReadError::TooLarge {
            what: "entry bytes",
            declared: u64::MAX,
            limit: super::MAX_ENTRY_BYTES,
        })
    );
}

#[test]
fn trailing_deflate_and_false_stored_lengths_never_reach_a_verdict() {
    for name in [FIRST_NAME, super::XADES_NAME] {
        let (mut declared, mut compressed) = raw::deflated(name, TEXT);
        compressed.push(b'X');
        declared.compressed += 1;
        assert_eq!(
            malformed(&single(&compressed, &declared)),
            "deflated data does not inflate to its size"
        );
        let mut stored = raw::Declared::truthful(name, TEXT);
        stored.uncompressed -= 1;
        assert_eq!(
            malformed(&single(TEXT, &stored)),
            "stored entry sizes disagree"
        );
    }
}

#[test]
fn accepts_both_count_limits_together() {
    let mut archive = container();
    for index in 0..super::MAX_DATA_FILES {
        archive.add(format!("item{index}").as_bytes(), TEXT);
    }
    // The mimetype is also a member.
    for index in 1..MAX_ENTRIES - super::MAX_DATA_FILES {
        archive.add(format!("META-INF/signatures{index}.xml").as_bytes(), TEXT);
    }
    assert!(parse(&archive.finish()).is_ok());
}

#[test]
fn accepts_the_metadata_limit_and_rejects_the_next_byte() {
    let capacity =
        usize::try_from(super::MAX_METADATA_BYTES).expect("fits") - super::MIMETYPE_ASICE.len();
    let mut data = vec![b'x'; capacity];
    for at_limit in [true, false] {
        let mut archive = container();
        archive.add(FIRST_NAME, TEXT);
        let (header, bytes) = raw::deflated(super::XADES_NAME, &data);
        archive.add_declaring(&bytes, &header, &header);
        let result = parse(&archive.finish());
        if at_limit {
            assert!(result.is_ok());
            data.push(b'y');
        } else {
            assert_eq!(
                result.err(),
                Some(AsicReadError::TooLarge {
                    what: "metadata bytes",
                    declared: super::MAX_METADATA_BYTES + 1,
                    limit: super::MAX_METADATA_BYTES,
                })
            );
        }
    }
}

#[test]
fn checked_replay_rejects_changes_to_the_source() {
    use std::io::{Cursor, Read, Seek, SeekFrom};
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    struct Source {
        file: Cursor<Vec<u8>>,
        changed: Arc<AtomicBool>,
        unreadable: Arc<AtomicBool>,
    }
    impl Seek for Source {
        fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
            self.file.seek(pos)
        }
    }
    impl Read for Source {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            assert!(buf.len() <= super::super::source::CHUNK);
            if self.unreadable.load(Ordering::Relaxed) {
                return Err(std::io::Error::other("source no longer readable"));
            }
            let n = self.file.read(buf)?;
            if self.changed.load(Ordering::Relaxed) {
                buf[..n].fill(b'!');
            }
            Ok(n)
        }
    }
    const LARGE_MEMBER: usize = 256 << 10;
    let mut archive = container();
    archive.add(FIRST_NAME, &vec![b'x'; LARGE_MEMBER]);
    let changed = Arc::new(AtomicBool::new(false));
    let unreadable = Arc::new(AtomicBool::new(false));
    let input = Source {
        unreadable: unreadable.clone(),
        file: Cursor::new(archive.finish()),
        changed: changed.clone(),
    };
    let source = super::super::AsicSource::new(input).expect("source");
    let parsed = super::AsicContainer::parse(source).expect("reads");
    let entry = &parsed.data_files()[0];
    let mut replay = parsed.replay();
    replay.feed(entry, &mut |_| {}).expect("unchanged");
    changed.store(true, Ordering::Relaxed);
    assert!(matches!(
        replay.feed(entry, &mut |_| {}),
        Err(AsicReadError::Malformed(_))
    ));
    unreadable.store(true, Ordering::Relaxed);
    assert_eq!(replay.feed(entry, &mut |_| {}), Err(AsicReadError::Read));

    // The limit applies across all signatures, before touching the source.
    let mut full = parsed.replay();
    full.charge(super::super::zip::MAX_TOTAL_BYTES)
        .expect("exact budget");
    assert!(matches!(
        full.feed(entry, &mut |_| {}),
        Err(AsicReadError::TooLarge { .. })
    ));
}

#[test]
fn central_zip64_sizes_widen_a_streamed_descriptor() {
    let mut entry = raw::Declared::truthful(FIRST_NAME, TEXT);
    entry.flags = FLAG_DATA_DESCRIPTOR;
    let mut local = entry.clone();
    local.compressed = 0;
    local.uncompressed = 0;
    let mut archive = container();
    let offset = archive.add_unlisted_declaring(TEXT, &local);
    archive.append(&entry.crc.to_le_bytes());
    let size = u64::from(entry.compressed);
    archive.append(&size.to_le_bytes());
    archive.append(&size.to_le_bytes());
    entry.compressed = u32::MAX;
    entry.uncompressed = u32::MAX;
    entry.extra = zip64_extra(&[size, size]);
    archive.add_record(&entry, offset);
    assert!(parse(&archive.finish()).is_ok());
}
