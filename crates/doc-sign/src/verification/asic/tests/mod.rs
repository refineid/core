// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

pub(super) use super::{
    AsicContainer, AsicReadError, DOS_DIRECTORY_ATTRIBUTE, EXTRA_UNICODE_PATH, EXTRA_ZIP64, Entry,
    FLAG_DATA_DESCRIPTOR, FLAG_ENCRYPTED, MAX_DATA_FILES, MAX_ENTRIES, MAX_ENTRY_BYTES,
    MAX_METADATA_BYTES, MAX_TOTAL_BYTES, METHOD_DEFLATED, MIMETYPE_BDOC, Mimetype,
    SIGNATURE_DATA_DESCRIPTOR, UNIX_DIRECTORY, UNIX_MODE_SHIFT, UNIX_REGULAR_FILE,
    UNIX_SYMBOLIC_LINK, percent_decode, uri_names,
};

pub(super) use crate::asic::{DataObject, MIMETYPE_ASICE, MIMETYPE_ENTRY, crc32, plan};

pub(super) use crate::cades::DigestAlgorithm;

pub(super) use crate::verification::exactly;

mod part_1;

mod part_2;

mod part_3;

/// Test-only archive assembler: every record is a plain function,
/// so a test can duplicate, hide, misplace or contradict one.
mod raw {
    use super::super::{
        METHOD_DEFLATED, METHOD_STORED, SIGNATURE_CENTRAL_HEADER, SIGNATURE_END_OF_DIRECTORY,
        SIGNATURE_LOCAL_HEADER, SIGNATURE_ZIP64_END, SIGNATURE_ZIP64_LOCATOR, ZIP64_LOCATOR_LEN,
        ZIP64_MARKER_U16, ZIP64_MARKER_U32, crc32,
    };

    /// Version needed to extract: 2.0 (APPNOTE 4.4.3.2).
    const VERSION: u16 = 20;
    /// No general-purpose flags: not encrypted, no data descriptor.
    const NO_FLAGS: u16 = 0;
    /// Single-volume disk number (ISO/IEC 21320-1).
    const DISK: u16 = 0;
    /// External attributes of a plain file as a DOS archiver writes
    /// them.
    const PLAIN_FILE: u32 = 0;
    /// `deflate` level for the hand-built archives: the default.
    const DEFLATE_LEVEL: u8 = 6;
    /// Size of a ZIP64 end record past its signature and size field
    /// (APPNOTE 4.3.14).
    const ZIP64_END_SIZE: u64 = 44;
    /// Total disks a single-volume ZIP64 locator declares.
    const SINGLE_DISK_COUNT: u32 = 1;

    /// What a header declares about its data; a test may declare
    /// something other than the truth.
    #[derive(Clone)]
    pub struct Declared {
        pub name: Vec<u8>,
        pub flags: u16,
        pub method: u16,
        pub compressed: u32,
        pub uncompressed: u32,
        pub crc: u32,
        pub extra: Vec<u8>,
        pub external: u32,
    }

    impl Declared {
        /// A stored entry declaring `data` truthfully.
        pub fn truthful(name: &[u8], data: &[u8]) -> Self {
            let size = u32::try_from(data.len()).expect("fixture fits");
            Self {
                name: name.to_vec(),
                flags: NO_FLAGS,
                method: METHOD_STORED,
                compressed: size,
                uncompressed: size,
                crc: crc32(data),
                extra: Vec::new(),
                external: PLAIN_FILE,
            }
        }
    }

    /// `content` deflated, and the header declaring it truthfully.
    pub fn deflated(name: &[u8], content: &[u8]) -> (Declared, Vec<u8>) {
        let stored = miniz_oxide::deflate::compress_to_vec(content, DEFLATE_LEVEL);
        let mut declared = Declared::truthful(name, content);
        declared.method = METHOD_DEFLATED;
        declared.compressed = u32::try_from(stored.len()).expect("fixture fits");
        (declared, stored)
    }

    /// One extra-field record (APPNOTE 4.5.1).
    pub fn extra_field(id: u16, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&id.to_le_bytes());
        let size = u16::try_from(data.len()).expect("fixture fits");
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(data);
        out
    }

    /// A local file header declaring `declared`.
    pub fn local_header(declared: &Declared) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&SIGNATURE_LOCAL_HEADER.to_le_bytes());
        out.extend_from_slice(&VERSION.to_le_bytes());
        out.extend_from_slice(&declared.flags.to_le_bytes());
        out.extend_from_slice(&declared.method.to_le_bytes());
        out.extend_from_slice(&u16::MIN.to_le_bytes());
        out.extend_from_slice(&u16::MIN.to_le_bytes());
        out.extend_from_slice(&declared.crc.to_le_bytes());
        out.extend_from_slice(&declared.compressed.to_le_bytes());
        out.extend_from_slice(&declared.uncompressed.to_le_bytes());
        let name_len = u16::try_from(declared.name.len()).expect("fixture name fits");
        out.extend_from_slice(&name_len.to_le_bytes());
        let extra_len = u16::try_from(declared.extra.len()).expect("fixture extra fits");
        out.extend_from_slice(&extra_len.to_le_bytes());
        out.extend_from_slice(&declared.name);
        out.extend_from_slice(&declared.extra);
        out
    }

    /// A central directory record declaring `declared` at
    /// `local_offset`.
    pub fn central_record(declared: &Declared, local_offset: u32) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&SIGNATURE_CENTRAL_HEADER.to_le_bytes());
        out.extend_from_slice(&VERSION.to_le_bytes());
        out.extend_from_slice(&VERSION.to_le_bytes());
        out.extend_from_slice(&declared.flags.to_le_bytes());
        out.extend_from_slice(&declared.method.to_le_bytes());
        out.extend_from_slice(&u16::MIN.to_le_bytes());
        out.extend_from_slice(&u16::MIN.to_le_bytes());
        out.extend_from_slice(&declared.crc.to_le_bytes());
        out.extend_from_slice(&declared.compressed.to_le_bytes());
        out.extend_from_slice(&declared.uncompressed.to_le_bytes());
        let name_len = u16::try_from(declared.name.len()).expect("fixture name fits");
        out.extend_from_slice(&name_len.to_le_bytes());
        let extra_len = u16::try_from(declared.extra.len()).expect("fixture extra fits");
        out.extend_from_slice(&extra_len.to_le_bytes());
        // Comment length.
        out.extend_from_slice(&u16::MIN.to_le_bytes());
        out.extend_from_slice(&DISK.to_le_bytes());
        // Internal attributes.
        out.extend_from_slice(&u16::MIN.to_le_bytes());
        out.extend_from_slice(&declared.external.to_le_bytes());
        out.extend_from_slice(&local_offset.to_le_bytes());
        out.extend_from_slice(&declared.name);
        out.extend_from_slice(&declared.extra);
        out
    }

    /// What the end record declares; a test may declare otherwise.
    pub struct Ending {
        pub disk: u16,
        pub comment: Vec<u8>,
        pub zip64_locator: bool,
        /// Write a truthful ZIP64 end record and locator before
        /// the classic record.
        pub zip64_end: bool,
        /// Classic fields carry ZIP64 markers instead of values.
        pub classic_markers: bool,
        /// The ZIP64 record declares this count instead of the
        /// truth.
        pub zip64_count: Option<u64>,
        /// The ZIP64 record declares this central offset instead
        /// of the truth.
        pub zip64_central_offset: Option<u64>,
    }

    impl Default for Ending {
        fn default() -> Self {
            Self {
                disk: DISK,
                comment: Vec::new(),
                zip64_locator: false,
                zip64_end: false,
                classic_markers: false,
                zip64_count: None,
                zip64_central_offset: None,
            }
        }
    }

    /// An archive under construction.
    pub struct Archive {
        body: Vec<u8>,
        directory: Vec<Vec<u8>>,
    }

    impl Archive {
        /// An empty archive.
        pub const fn new() -> Self {
            Self {
                body: Vec::new(),
                directory: Vec::new(),
            }
        }

        /// An archive whose first entry is a stored `mimetype`
        /// holding `media_type`.
        pub fn with_mimetype(name: &[u8], media_type: &[u8]) -> Self {
            let mut archive = Self::new();
            archive.add(name, media_type);
            archive
        }

        /// A well-formed stored entry: local header and central
        /// record agree.
        pub fn add(&mut self, name: &[u8], data: &[u8]) {
            let declared = Declared::truthful(name, data);
            self.add_declaring(data, &declared, &declared);
        }

        /// An entry whose local header and central record declare
        /// what the test says, truthful or not.
        pub fn add_declaring(&mut self, data: &[u8], local: &Declared, central: &Declared) {
            let offset = self.add_unlisted_declaring(data, local);
            self.add_record(central, offset);
        }

        /// A local entry the central directory does not list.
        pub fn add_unlisted(&mut self, name: &[u8], data: &[u8]) -> u32 {
            let declared = Declared::truthful(name, data);
            self.add_unlisted_declaring(data, &declared)
        }

        /// A local entry declaring what the test says, unlisted;
        /// returns its offset.
        pub fn add_unlisted_declaring(&mut self, data: &[u8], local: &Declared) -> u32 {
            let offset = u32::try_from(self.body.len()).expect("fixture fits");
            self.body.extend_from_slice(&local_header(local));
            self.body.extend_from_slice(data);
            offset
        }

        /// Bytes written straight after the last entry's data, such
        /// as a data descriptor.
        pub fn append(&mut self, bytes: &[u8]) {
            self.body.extend_from_slice(bytes);
        }

        /// A central record for whatever sits at `offset`.
        pub fn add_record(&mut self, central: &Declared, offset: u32) {
            self.directory.push(central_record(central, offset));
        }

        /// Central directory and a truthful end record.
        pub fn finish(self) -> Vec<u8> {
            self.finish_declaring(Ending::default())
        }

        /// Central directory and an end record as `ending` says.
        pub fn finish_declaring(mut self, ending: Ending) -> Vec<u8> {
            let directory_at = u32::try_from(self.body.len()).expect("fixture fits");
            let count = u16::try_from(self.directory.len()).expect("fixture fits");
            let directory: Vec<u8> = self.directory.concat();
            let directory_size = u32::try_from(directory.len()).expect("fixture fits");
            self.body.extend_from_slice(&directory);
            if ending.zip64_end {
                let end_at = u64::try_from(self.body.len()).expect("fixture fits");
                let declared_count = ending
                    .zip64_count
                    .unwrap_or_else(|| u64::try_from(self.directory.len()).expect("fits"));
                let declared_offset = ending
                    .zip64_central_offset
                    .unwrap_or_else(|| u64::from(directory_at));
                // ZIP64 end record (APPNOTE 4.3.14), then its
                // locator (4.3.15).
                self.body
                    .extend_from_slice(&SIGNATURE_ZIP64_END.to_le_bytes());
                self.body.extend_from_slice(&ZIP64_END_SIZE.to_le_bytes());
                self.body.extend_from_slice(&VERSION.to_le_bytes());
                self.body.extend_from_slice(&VERSION.to_le_bytes());
                self.body.extend_from_slice(&u32::MIN.to_le_bytes());
                self.body.extend_from_slice(&u32::MIN.to_le_bytes());
                self.body.extend_from_slice(&declared_count.to_le_bytes());
                self.body.extend_from_slice(&declared_count.to_le_bytes());
                self.body
                    .extend_from_slice(&u64::from(directory_size).to_le_bytes());
                self.body.extend_from_slice(&declared_offset.to_le_bytes());
                self.body
                    .extend_from_slice(&SIGNATURE_ZIP64_LOCATOR.to_le_bytes());
                self.body.extend_from_slice(&u32::MIN.to_le_bytes());
                self.body.extend_from_slice(&end_at.to_le_bytes());
                self.body
                    .extend_from_slice(&SINGLE_DISK_COUNT.to_le_bytes());
            }
            if ending.zip64_locator {
                self.body
                    .extend_from_slice(&SIGNATURE_ZIP64_LOCATOR.to_le_bytes());
                let padding = ZIP64_LOCATOR_LEN - SIGNATURE_ZIP64_LOCATOR.to_le_bytes().len();
                self.body
                    .extend(core::iter::repeat_n(u8::MIN, padding - size_of::<u32>()));
                self.body
                    .extend_from_slice(&SINGLE_DISK_COUNT.to_le_bytes());
            }
            self.body
                .extend_from_slice(&SIGNATURE_END_OF_DIRECTORY.to_le_bytes());
            self.body.extend_from_slice(&ending.disk.to_le_bytes());
            self.body.extend_from_slice(&ending.disk.to_le_bytes());
            if ending.classic_markers {
                self.body.extend_from_slice(&ZIP64_MARKER_U16.to_le_bytes());
                self.body.extend_from_slice(&ZIP64_MARKER_U16.to_le_bytes());
                self.body.extend_from_slice(&ZIP64_MARKER_U32.to_le_bytes());
                self.body.extend_from_slice(&ZIP64_MARKER_U32.to_le_bytes());
            } else {
                self.body.extend_from_slice(&count.to_le_bytes());
                self.body.extend_from_slice(&count.to_le_bytes());
                self.body.extend_from_slice(&directory_size.to_le_bytes());
                self.body.extend_from_slice(&directory_at.to_le_bytes());
            }
            let comment_len = u16::try_from(ending.comment.len()).expect("fixture fits");
            self.body.extend_from_slice(&comment_len.to_le_bytes());
            self.body.extend_from_slice(&ending.comment);
            self.body
        }
    }
}

const TEXT: &[u8] = b"a declaration of a means of cryptology, repeated, repeated, repeated";

const FIRST_NAME: &[u8] = b"contract.pdf";

const SECOND_NAME: &[u8] = b"annex.txt";

const SECOND_DATA: &[u8] = b"an annex";

const XADES_NAME: &[u8] = b"META-INF/signatures0.xml";

const XADES_CONTENT: &[u8] = b"<x/>";

const CADES_NAME: &str = "META-INF/signature.p7s";

const MANIFEST_NAME: &str = "META-INF/ASiCManifest.xml";

const CMS: &[u8] = b"cms";

/// A container archive with the `ASiC-E` media type first.
fn container() -> raw::Archive {
    raw::Archive::with_mimetype(MIMETYPE_ENTRY.as_bytes(), MIMETYPE_ASICE.as_bytes())
}

fn parse(bytes: &[u8]) -> Result<AsicContainer, AsicReadError> {
    AsicContainer::parse(super::AsicSource::new(std::io::Cursor::new(
        bytes.to_vec(),
    ))?)
}

fn content_of(container: &AsicContainer, file: &super::DataFile) -> Vec<u8> {
    let mut content = Vec::new();
    container
        .replay()
        .feed(file, &mut |chunk| content.extend_from_slice(chunk))
        .expect("replay");
    content
}

/// One data entry behind the mimetype, both declaring `declared`
/// over `data`.
fn single(data: &[u8], declared: &raw::Declared) -> Vec<u8> {
    let mut archive = container();
    archive.add_declaring(data, declared, declared);
    archive.finish()
}

fn malformed(bytes: &[u8]) -> &'static str {
    match parse(bytes) {
        Err(AsicReadError::Malformed(what)) => what,
        _ => "not a malformed refusal",
    }
}

fn unsupported(bytes: &[u8]) -> &'static str {
    match parse(bytes) {
        Err(AsicReadError::Unsupported(what)) => what,
        _ => "not an unsupported refusal",
    }
}

fn signed_objects() -> Vec<DataObject> {
    vec![
        DataObject {
            name: "dossier.pdf".to_owned(),
            mime_type: "application/pdf".to_owned(),
            content: TEXT.to_vec(),
        },
        DataObject {
            name: "annex one.txt".to_owned(),
            mime_type: "text/plain".to_owned(),
            content: SECOND_DATA.to_vec(),
        },
    ]
}

/// A `CAdES` container with `objects` as data files and `manifest`
/// in place of the writer's.
fn cades_container(objects: &[DataObject], manifest: Option<Vec<u8>>) -> Vec<u8> {
    let plan = plan(signed_objects(), DigestAlgorithm::Sha256);
    let manifest = manifest.unwrap_or_else(|| plan.manifest().to_vec());
    let mut archive = container();
    for object in objects {
        archive.add(object.name.as_bytes(), &object.content);
    }
    archive.add(MANIFEST_NAME.as_bytes(), &manifest);
    archive.add(CADES_NAME.as_bytes(), CMS);
    archive.finish()
}

fn manifest_intact(archive: &[u8]) -> bool {
    let container = parse(archive).expect("reads");
    let [cades] = exactly(container.cades_signatures(), "one CAdES signature");
    container.manifest_intact(cades)
}

/// A `CAdES` container with `objects` and the manifests
/// `manifests`, named in turn, read back.
fn cades_archive(objects: &[DataObject], manifests: &[Vec<u8>]) -> Vec<u8> {
    let mut archive = container();
    for object in objects {
        archive.add(object.name.as_bytes(), &object.content);
    }
    for (index, manifest) in manifests.iter().enumerate() {
        let name = if index == 0 {
            MANIFEST_NAME.to_owned()
        } else {
            format!("META-INF/ASiCManifest{index}.xml")
        };
        archive.add(name.as_bytes(), manifest);
    }
    archive.add(CADES_NAME.as_bytes(), CMS);
    archive.finish()
}

/// The writer's manifest over [`signed_objects`].
fn writers_manifest() -> String {
    String::from_utf8(
        plan(signed_objects(), DigestAlgorithm::Sha256)
            .manifest()
            .to_vec(),
    )
    .expect("utf-8")
}

/// The writer's manifest with every `DataObjectReference` removed.
fn writers_manifest_without_references() -> Vec<u8> {
    let manifest = writers_manifest();
    let first = manifest
        .find("<asic:DataObjectReference")
        .expect("references");
    let last = manifest
        .rfind("</asic:DataObjectReference>")
        .expect("references")
        + "</asic:DataObjectReference>".len();
    format!("{}{}", &manifest[..first], &manifest[last..]).into_bytes()
}

/// A `CAdES` signature file with the `.p7m` extension.
const P7M_NAME: &str = "META-INF/signature.p7m";

/// An entry name holding a literal percent escape.
const LITERAL_ESCAPE_NAME: &str = "a%20b.txt";

/// LATIN SMALL LETTER A WITH DIAERESIS, which UTF-8 spells as the
/// two octets `%C3%A4` escape.
const A_DIAERESIS: char = '\u{e4}';
