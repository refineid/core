// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Bounded inflation shared by metadata, data digests and timestamp replay.

use super::AsicSource;
use super::container::AsicReadError;
use super::source::{CHUNK, EntryRange};
use super::zip_entry::METHOD_DEFLATED;
use crate::asic::{METHOD_STORED, crc32_update};

const INVALID: AsicReadError =
    AsicReadError::Malformed("deflated data does not inflate to its size");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Encoding {
    Stored,
    Deflated,
}

/// Validated input geometry and output budget for one ZIP member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Payload {
    range: EntryRange,
    encoding: Encoding,
    length: u64,
    crc: u32,
}

impl Payload {
    pub(super) fn new(
        range: EntryRange,
        method: u16,
        length: u64,
        crc: u32,
    ) -> Result<Self, AsicReadError> {
        let encoding = match method {
            METHOD_STORED if range.remaining() == length => Encoding::Stored,
            METHOD_STORED => return Err(AsicReadError::Malformed("stored entry sizes disagree")),
            METHOD_DEFLATED => Encoding::Deflated,
            _ => return Err(AsicReadError::Unsupported("compression method")),
        };
        Ok(Self {
            range,
            encoding,
            length,
            crc,
        })
    }

    pub(super) const fn length(self) -> u64 {
        self.length
    }

    /// The caller commits the sink only on success.
    pub(super) fn feed(
        self,
        source: &AsicSource,
        mut sink: impl FnMut(&[u8]),
    ) -> Result<(), AsicReadError> {
        let mut crc = u32::MAX;
        let mut accept = |chunk: &[u8]| {
            crc = crc32_update(crc, chunk);
            sink(chunk);
        };
        let mut range = self.range;
        let mut input = vec![0; CHUNK];
        match self.encoding {
            Encoding::Stored => {
                while range.remaining() != 0 {
                    accept(range.next(source, &mut input)?);
                }
            }
            Encoding::Deflated => self.inflate(source, &mut input, &mut accept)?,
        }
        if !crc != self.crc {
            return Err(AsicReadError::Malformed(
                "entry data does not match its CRC-32",
            ));
        }
        Ok(())
    }

    fn inflate(
        self,
        source: &AsicSource,
        input: &mut [u8],
        sink: &mut dyn FnMut(&[u8]),
    ) -> Result<(), AsicReadError> {
        let mut state =
            miniz_oxide::inflate::stream::InflateState::new_boxed(miniz_oxide::DataFormat::Raw);
        let mut output = vec![0; CHUNK];
        let mut range = self.range;
        let mut remaining = self.length;
        loop {
            let mut chunk = range.next(source, input)?;
            loop {
                let step = miniz_oxide::inflate::stream::inflate(
                    &mut state,
                    chunk,
                    &mut output,
                    miniz_oxide::MZFlush::None,
                );
                remaining = remaining
                    .checked_sub(step.bytes_written as u64)
                    .ok_or(INVALID)?;
                sink(&output[..step.bytes_written]);
                chunk = &chunk[step.bytes_consumed..];
                match step.status {
                    Ok(miniz_oxide::MZStatus::StreamEnd)
                        if remaining == 0 && chunk.is_empty() && range.remaining() == 0 =>
                    {
                        return Ok(());
                    }
                    Ok(miniz_oxide::MZStatus::Ok)
                        if step.bytes_written != 0 || step.bytes_consumed != 0 =>
                    {
                        if chunk.is_empty() && range.remaining() != 0 {
                            break;
                        }
                    }
                    _ => return Err(INVALID),
                }
            }
        }
    }
}
