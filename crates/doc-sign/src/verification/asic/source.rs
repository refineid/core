// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Seekable input and checked regions of one archive.

use std::io::{Read, Seek, SeekFrom};
use std::sync::{Arc, Mutex};

use super::container::AsicReadError;
use super::zip::starts_as_zip;

/// Maximum physical read, independent of declared entry sizes.
pub(super) const CHUNK: usize = 64 << 10;
/// Local header signature, APPNOTE 4.3.7.
const PREFIX: usize = size_of::<u32>();
const OUTSIDE: AsicReadError = AsicReadError::Malformed("range outside container");

trait Input: Read + Seek + Send {}
impl<T: Read + Seek + Send> Input for T {}

/// A seekable ZIP source. Supply an open file or an I/O cursor over a
/// memory mapping or test fixture. Offsets are relative to the file start.
/// Keep the underlying file stable throughout verification.
#[derive(Clone)]
pub struct AsicSource {
    reader: Arc<Mutex<dyn Input>>,
    pub(super) length: u64,
}

impl core::fmt::Debug for AsicSource {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AsicSource")
            .field("length", &self.length)
            .finish_non_exhaustive()
    }
}

impl AsicSource {
    /// Establish the file extent and check the local ZIP signature.
    ///
    /// # Errors
    /// Refuses unreadable files and non-ZIP input.
    pub fn new(mut input: impl Read + Seek + Send + 'static) -> Result<Self, AsicReadError> {
        let length = input
            .seek(SeekFrom::End(0))
            .map_err(|_| AsicReadError::Read)?;
        let source = Self {
            reader: Arc::new(Mutex::new(input)),
            length,
        };
        if length < PREFIX as u64 || !starts_as_zip(&source.block(0, PREFIX)?) {
            return Err(AsicReadError::NotAZip);
        }
        Ok(source)
    }

    /// Only fixed headers, the end-record search window and ZIP u16 fields.
    pub(super) fn block(&self, offset: u64, length: usize) -> Result<Vec<u8>, AsicReadError> {
        let range = self.range(offset, length as u64)?;
        let mut bytes = vec![0; length];
        self.read(range.start, &mut bytes)?;
        Ok(bytes)
    }

    fn read(&self, offset: u64, dest: &mut [u8]) -> Result<(), AsicReadError> {
        let mut input = self.reader.lock().map_err(|_| AsicReadError::Read)?;
        input
            .seek(SeekFrom::Start(offset))
            .map_err(|_| AsicReadError::Read)?;
        for chunk in dest.chunks_mut(CHUNK) {
            input.read_exact(chunk).map_err(|_| AsicReadError::Read)?;
        }
        Ok(())
    }

    pub(super) fn range(&self, start: u64, size: u64) -> Result<EntryRange, AsicReadError> {
        let end = start
            .checked_add(size)
            .filter(|end| *end <= self.length)
            .ok_or(OUTSIDE)?;
        Ok(EntryRange { start, end })
    }
}

/// A range wholly inside the source, advanced only after a successful read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct EntryRange {
    start: u64,
    end: u64,
}

impl EntryRange {
    pub(super) const fn end(self) -> u64 {
        self.end
    }
    pub(super) const fn remaining(self) -> u64 {
        self.end - self.start
    }
    pub(super) fn next<'a>(
        &mut self,
        source: &AsicSource,
        buffer: &'a mut [u8],
    ) -> Result<&'a [u8], AsicReadError> {
        let len =
            usize::try_from(self.remaining().min(buffer.len() as u64)).map_err(|_| OUTSIDE)?;
        source.read(self.start, &mut buffer[..len])?;
        self.start += len as u64;
        Ok(&buffer[..len])
    }
}
