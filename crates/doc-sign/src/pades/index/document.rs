// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! The revision index over a PDF's cross-reference chain and object streams.

use core::cell::RefCell;
use std::collections::{HashMap, HashSet};

use super::super::{PdfError, xref_stream};
use super::dictionary::{
    PdfDictionary, PdfObjectReference, complete_object_reference, complete_reference_array,
};
use super::parser::{ARRAY_OPEN, PdfValueParser};
use super::xref::{
    KEY_ENCRYPT, KEY_PREV, XrefEntry, XrefLocation, entries_read, find_start_xref,
    leading_dictionary, object_body_at, object_dictionary_at, parse_xref_section, trailer_offset,
};

/// The xref view of the current PDF revision, whichever shape its
/// sections take.
pub(crate) struct PdfIndex<'a> {
    /// The whole file.
    pdf: &'a [u8],
    /// The newest section's trailer dictionary.
    trailer: Vec<u8>,
    /// The offset the last `startxref` names.
    start_xref: usize,
    /// Whether the newest section is a cross-reference stream, which
    /// decides the shape of the section an update appends.
    newest_is_stream: bool,
    /// The newest entry for each object number.
    objects: HashMap<u32, XrefEntry>,
    /// Every section's own entries, newest section first.
    sections: Vec<Vec<XrefEntry>>,
    /// Object streams decoded so far, by file offset; `None` for one
    /// that does not decode. Each is decoded once however many lookups
    /// read it.
    object_streams: RefCell<HashMap<usize, Option<xref_stream::ObjectStream>>>,
}

impl<'a> PdfIndex<'a> {
    /// Most cross-reference sections followed through `/Prev`; a
    /// longer chain is refused rather than read in part.
    pub(crate) const MAX_XREF_SECTIONS: usize = 64;

    /// Index `pdf` from its last `startxref` through every `/Prev`.
    ///
    /// # Errors
    /// [`PdfError::MissingStartXref`] without a usable `startxref`,
    /// [`PdfError::MissingTrailer`] when a section, a trailer or a
    /// `/Prev` link does not read, the chain loops, or the sections
    /// together hold more than
    /// [`MAX_XREF_ENTRIES_READ`](super::xref::MAX_XREF_ENTRIES_READ) entries,
    /// [`PdfError::TooManyRevisions`] past
    /// [`Self::MAX_XREF_SECTIONS`], and
    /// [`PdfError::UnsupportedCrossReferenceStream`] for a stream
    /// encoding `xref_stream` does not decode.
    pub(crate) fn parse(pdf: &'a [u8]) -> Result<Self, PdfError> {
        let start_xref = find_start_xref(pdf)?;
        let mut next = Some(start_xref);
        let mut visited = HashSet::new();
        let mut newest: Option<(Vec<u8>, bool)> = None;
        let mut objects: HashMap<u32, XrefEntry> = HashMap::new();
        let mut sections = Vec::new();
        let mut read = 0_usize;

        while let Some(offset) = next {
            if visited.len() == Self::MAX_XREF_SECTIONS {
                return Err(PdfError::TooManyRevisions);
            }
            if !visited.insert(offset) {
                return Err(PdfError::MissingTrailer);
            }
            let section = parse_xref_section(pdf, offset)?;
            read = entries_read(read, section.entries.len())?;
            // An encrypted revision anywhere in the chain leaves its
            // strings and streams unreadable without the document key
            // (ISO 32000-1 sec.7.6.1).
            if PdfDictionary::parse(&section.trailer)
                .map_err(|_ignored| PdfError::MissingTrailer)?
                .entry(KEY_ENCRYPT)
                .map_err(|_ignored| PdfError::MissingTrailer)?
                .is_some()
            {
                return Err(PdfError::UnsupportedEncryption);
            }
            next = trailer_offset(&section.trailer, KEY_PREV)?;
            for entry in &section.entries {
                // Newer sections win. A newer free entry is kept too:
                // it deletes the object and must suppress older copies.
                objects.entry(entry.number).or_insert(*entry);
            }
            sections.push(section.entries);
            if newest.is_none() {
                newest = Some((section.trailer, section.is_stream));
            }
        }

        let (trailer, newest_is_stream) = newest.ok_or(PdfError::MissingTrailer)?;
        Ok(Self {
            pdf,
            trailer,
            start_xref,
            newest_is_stream,
            objects,
            sections,
            object_streams: RefCell::new(HashMap::new()),
        })
    }

    /// An index over `objects` with an empty trailer, for tests that
    /// read fragments without a cross-reference chain.
    #[cfg(test)]
    pub(crate) fn from_entries(pdf: &'a [u8], objects: HashMap<u32, XrefEntry>) -> Self {
        let sections = vec![objects.values().copied().collect()];
        Self {
            pdf,
            trailer: Vec::new(),
            start_xref: 0,
            newest_is_stream: false,
            objects,
            sections,
            object_streams: RefCell::new(HashMap::new()),
        }
    }

    /// The newest section's trailer dictionary.
    pub(crate) fn trailer(&self) -> &[u8] {
        &self.trailer
    }

    /// Smallest object number strictly greater than every entry recorded in
    /// the cross-reference index, or `None` if adding one would overflow `u32`.
    pub(crate) fn min_next_object_number(&self) -> Option<u32> {
        match self.objects.keys().copied().max() {
            Some(max) => max.checked_add(1),
            None => Some(1),
        }
    }

    /// The offset the last `startxref` names.
    pub(crate) const fn start_xref(&self) -> usize {
        self.start_xref
    }

    /// Whether an update must close with a cross-reference stream.
    pub(crate) const fn newest_is_stream(&self) -> bool {
        self.newest_is_stream
    }

    /// The body of object `number` at generation zero.
    pub(crate) fn object_body(&self, number: u32) -> Option<Vec<u8>> {
        self.object_body_reference(PdfObjectReference {
            number,
            generation: 0,
        })
    }

    /// The file offset of the object header of the direct object
    /// `reference` names; `None` for a free entry or an object inside
    /// an object stream, whose bytes are not at a file offset of their
    /// own.
    pub(crate) fn object_offset(&self, reference: PdfObjectReference) -> Option<usize> {
        match self.live_entry(reference)?.location {
            XrefLocation::Direct { offset } => Some(offset),
            XrefLocation::Free | XrefLocation::Compressed { .. } => None,
        }
    }

    /// The body of the object `reference` names, between `obj` and
    /// `endobj`, or its slice of the object stream holding it.
    pub(crate) fn object_body_reference(&self, reference: PdfObjectReference) -> Option<Vec<u8>> {
        let entry = self.live_entry(reference)?;
        match entry.location {
            XrefLocation::Free => None,
            XrefLocation::Direct { offset } => {
                object_body_at(self.pdf, reference.number, reference.generation, offset)
            }
            XrefLocation::Compressed {
                container,
                position,
            } => {
                let offset = self.container_offset(container)?;
                self.compressed_body(offset, reference.number, position)
            }
        }
    }

    /// Object `number` at `position` of the object stream at
    /// `container_offset`, decoding the stream on first use only.
    fn compressed_body(
        &self,
        container_offset: usize,
        number: u32,
        position: u32,
    ) -> Option<Vec<u8>> {
        self.object_streams
            .borrow_mut()
            .entry(container_offset)
            .or_insert_with(|| xref_stream::ObjectStream::at(self.pdf, container_offset))
            .as_ref()
            .and_then(|stream| stream.body(number, position))
    }

    /// The dictionary of every object any cross-reference section lists
    /// as in use, newest view or not, that is one or that opens a
    /// stream with one, in object-number order, each with the file
    /// offset of its `<<` when the object is not inside an object
    /// stream. An object a later revision frees or replaces is still
    /// listed from the section that wrote it, so every signature ever
    /// written is found; the same object listed by several sections is
    /// listed once.
    ///
    /// Each object stream is decoded once however many objects it
    /// holds. An object that is some other value, such as a number or
    /// an array, is left out.
    ///
    /// # Errors
    /// [`PdfError::MissingObject`] when an in-use entry does not lead
    /// to an object with its number and generation, its body is no
    /// value, or a dictionary there does not close: an unreadable
    /// object is never skipped, so a malformed signature dictionary
    /// cannot hide.
    pub(crate) fn object_dictionaries(&self) -> Result<Vec<ObjectDictionary>, PdfError> {
        /// Where one object is written, for listing it once.
        #[derive(PartialEq, Eq, Hash)]
        enum Written {
            /// At this header offset.
            Direct(usize),
            /// In the object stream at this offset, at this position.
            Compressed(usize, u32),
        }
        let mut seen: HashSet<Written> = HashSet::new();
        let mut found: Vec<(PdfObjectReference, ObjectDictionary)> = Vec::new();
        for (section, entries) in self.sections.iter().enumerate() {
            for entry in entries {
                let reference = PdfObjectReference {
                    number: entry.number,
                    generation: entry.generation,
                };
                let unreadable = PdfError::MissingObject(reference.number);
                let dictionary = match entry.location {
                    XrefLocation::Free => continue,
                    XrefLocation::Direct { offset } => {
                        if !seen.insert(Written::Direct(offset)) {
                            continue;
                        }
                        object_dictionary_at(self.pdf, reference, offset)
                            .ok_or(unreadable)?
                            .map(|(start, bytes)| (Some(start), bytes))
                    }
                    XrefLocation::Compressed {
                        container,
                        position,
                    } => {
                        let offset = self
                            .section_container_offset(section, container)
                            .ok_or(unreadable)?;
                        if !seen.insert(Written::Compressed(offset, position)) {
                            continue;
                        }
                        let body = self
                            .compressed_body(offset, reference.number, position)
                            .ok_or(unreadable)?;
                        leading_dictionary(&body, 0)
                            .ok_or(unreadable)?
                            .map(|(_start, bytes)| (None, bytes))
                    }
                };
                if let Some((file_offset, bytes)) = dictionary {
                    found.push((
                        reference,
                        ObjectDictionary {
                            number: reference.number,
                            file_offset,
                            bytes,
                        },
                    ));
                }
            }
        }
        found.sort_by_key(|(reference, _)| (reference.number, reference.generation));
        Ok(found
            .into_iter()
            .map(|(_, dictionary)| dictionary)
            .collect())
    }

    /// The offset of the object stream `container` as the section
    /// `section` or an older one lists it.
    fn section_container_offset(&self, section: usize, container: u32) -> Option<usize> {
        self.sections.get(section..)?.iter().find_map(|entries| {
            entries
                .iter()
                .find(|entry| entry.number == container)
                .and_then(|entry| match entry.location {
                    XrefLocation::Direct { offset } => Some(offset),
                    XrefLocation::Free | XrefLocation::Compressed { .. } => None,
                })
        })
    }

    /// The decoded payload of the stream object `reference` names.
    ///
    /// A stream is always a direct object (ISO 32000-1 sec.7.3.8.1,
    /// sec.7.5.7), so an entry inside an object stream, a free entry
    /// or a missing one is `None`.
    ///
    /// # Errors
    /// [`PdfError`] when the object is not a stream or its filter is
    /// not one `xref_stream` decodes.
    pub(crate) fn stream_payload(
        &self,
        reference: PdfObjectReference,
    ) -> Result<Option<Vec<u8>>, PdfError> {
        let Some(entry) = self.live_entry(reference) else {
            return Ok(None);
        };
        let XrefLocation::Direct { offset } = entry.location else {
            return Ok(None);
        };
        xref_stream::stream_payload(self.pdf, offset, reference).map(Some)
    }

    /// Every object the newest view of the document holds: the newest
    /// in-use entry of each object number, in number order.
    pub(crate) fn live_references(&self) -> Vec<PdfObjectReference> {
        let mut live: Vec<PdfObjectReference> = self
            .objects
            .values()
            .filter(|entry| !matches!(entry.location, XrefLocation::Free))
            .map(|entry| PdfObjectReference {
                number: entry.number,
                generation: entry.generation,
            })
            .collect();
        live.sort_by_key(|reference| (reference.number, reference.generation));
        live
    }

    /// The entry naming exactly `reference`, number and generation.
    fn live_entry(&self, reference: PdfObjectReference) -> Option<&XrefEntry> {
        self.objects
            .get(&reference.number)
            .filter(|entry| entry.generation == reference.generation)
    }

    /// The file offset of the object stream `container`, which is
    /// always a direct object.
    fn container_offset(&self, container: u32) -> Option<usize> {
        match self.objects.get(&container)?.location {
            XrefLocation::Direct { offset } => Some(offset),
            XrefLocation::Free | XrefLocation::Compressed { .. } => None,
        }
    }
}

/// One live object's dictionary, as [`PdfIndex::object_dictionaries`]
/// lists it.
pub(crate) struct ObjectDictionary {
    /// The object number its header names.
    pub(crate) number: u32,
    /// Offset of its `<<` in the file; `None` inside an object stream,
    /// where the bytes are not the file's.
    pub(crate) file_offset: Option<usize>,
    /// The dictionary, from `<<` to `>>`.
    pub(crate) bytes: Vec<u8>,
}

/// Resolve a direct or indirect array of indirect references, as a
/// `/DSS` category, `/Fields` or `/Kids` carries.
///
/// # Errors
/// [`PdfError::MalformedValue`] for another shape,
/// [`PdfError::MissingObject`] when an indirect array is not in the
/// file.
pub(crate) fn validation_references(
    index: &PdfIndex<'_>,
    value: &[u8],
) -> Result<Vec<PdfObjectReference>, PdfError> {
    let mut parser = PdfValueParser::new(value);
    parser.skip_trivia();
    if parser.starts_with(ARRAY_OPEN) {
        return complete_reference_array(value);
    }
    let reference = complete_object_reference(value)?.ok_or(PdfError::MalformedValue)?;
    let array = index
        .object_body_reference(reference)
        .ok_or(PdfError::MissingObject(reference.number))?;
    complete_reference_array(&array)
}
