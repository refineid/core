// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Parsed PDF values and object bodies for revision comparison.

use std::collections::BTreeMap;

use refineid_digest::Sha256;

use super::constants::{
    ARRAY_CLOSE, ARRAY_OPEN, DICTIONARY_CLOSE, DICTIONARY_OPEN, HEX_OPEN, KEY_BYTE_RANGE,
    KEY_CONTENTS, KEY_RECT, KEY_SUBTYPE, KEY_TYPE, LITERAL_OPEN, NAME_OPEN, STREAM_KEYWORD,
    TYPE_ANNOT, TYPE_OBJECT_STREAM, TYPE_XREF,
};
use crate::pades::index::{PdfObjectReference, PdfValueParser};

/// One PDF value, read for comparison: dictionaries by key, arrays in
/// order, names decoded, every other token as written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Value {
    /// A dictionary.
    Dictionary(BTreeMap<Vec<u8>, Value>),
    /// An array.
    Array(Vec<Value>),
    /// A name, decoded.
    Name(Vec<u8>),
    /// An indirect reference.
    Reference(PdfObjectReference),
    /// A number, string, boolean or null, as written.
    Token(Vec<u8>),
}

impl Value {
    /// Read one value at the parser's position, `depth` levels deep.
    pub(super) fn read(parser: &mut PdfValueParser<'_>, depth: usize) -> Option<Self> {
        PdfValueParser::check_depth(depth).ok()?;
        parser.skip_trivia();
        if parser.consume(DICTIONARY_OPEN) {
            let mut entries = BTreeMap::new();
            loop {
                parser.skip_trivia();
                if parser.consume(DICTIONARY_CLOSE) {
                    return Some(Self::Dictionary(entries));
                }
                let name = parser.name().ok()?;
                let value = Self::read(parser, depth.saturating_add(1))?;
                if entries.insert(name, value).is_some() {
                    return None;
                }
            }
        }
        if parser.consume(ARRAY_OPEN) {
            let mut items = Vec::new();
            loop {
                parser.skip_trivia();
                if parser.consume(ARRAY_CLOSE) {
                    return Some(Self::Array(items));
                }
                items.push(Self::read(parser, depth.saturating_add(1))?);
            }
        }
        if parser.starts_with(NAME_OPEN) {
            return parser.name().ok().map(Self::Name);
        }
        if parser.starts_with(LITERAL_OPEN) || parser.starts_with(HEX_OPEN) {
            let span = parser.value(depth).ok()?;
            return parser
                .bytes
                .get(span)
                .map(|token| Self::Token(token.to_vec()));
        }
        if let Some(reference) = parser.reference() {
            return Some(Self::Reference(reference));
        }
        let span = parser.atom().ok()?;
        parser
            .bytes
            .get(span)
            .map(|token| Self::Token(token.to_vec()))
    }

    /// The entries, when this is a dictionary.
    pub(super) const fn dictionary(&self) -> Option<&BTreeMap<Vec<u8>, Self>> {
        match self {
            Self::Dictionary(entries) => Some(entries),
            Self::Array(_) | Self::Name(_) | Self::Reference(_) | Self::Token(_) => None,
        }
    }

    /// Every indirect reference inside this value.
    pub(super) fn references(&self, out: &mut Vec<PdfObjectReference>) {
        match self {
            Self::Dictionary(entries) => {
                for value in entries.values() {
                    value.references(out);
                }
            }
            Self::Array(items) => {
                for item in items {
                    item.references(out);
                }
            }
            Self::Reference(reference) => out.push(*reference),
            Self::Name(_) | Self::Token(_) => {}
        }
    }
}

/// One object's body, read once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Object {
    /// A value with nothing after it.
    Parsed(Value),
    /// A stream: its dictionary and the SHA-256 of the keyword and
    /// payload that follow it.
    Stream(Value, Vec<u8>),
    /// A body that is no value this reader reads, by its SHA-256.
    Unparsed(Vec<u8>),
}

impl Object {
    /// Read the body of one object.
    pub(super) fn read(body: &[u8]) -> Self {
        let mut parser = PdfValueParser::new(body);
        let Some(value) = Value::read(&mut parser, 1) else {
            return Self::Unparsed(Sha256::of(body).as_bytes().to_vec());
        };
        parser.skip_trivia();
        let rest = body.get(parser.offset..).unwrap_or_default();
        if rest.is_empty() {
            Self::Parsed(value)
        } else if rest.starts_with(STREAM_KEYWORD) && value.dictionary().is_some() {
            Self::Stream(value, Sha256::of(rest).as_bytes().to_vec())
        } else {
            Self::Unparsed(Sha256::of(body).as_bytes().to_vec())
        }
    }

    /// The value, unless the body does not read.
    pub(super) const fn value(&self) -> Option<&Value> {
        match self {
            Self::Parsed(value) | Self::Stream(value, _) => Some(value),
            Self::Unparsed(_) => None,
        }
    }

    /// The dictionary the object is or opens.
    pub(super) fn dictionary(&self) -> Option<&BTreeMap<Vec<u8>, Value>> {
        self.value().and_then(Value::dictionary)
    }

    /// The value under `key` of the object's dictionary.
    pub(super) fn entry(&self, key: &[u8]) -> Option<&Value> {
        self.dictionary().and_then(|entries| entries.get(key))
    }

    /// Whether the object's dictionary names `name` under `key`.
    pub(super) fn names(&self, key: &[u8], name: &[u8]) -> bool {
        matches!(self.entry(key), Some(Value::Name(found)) if found == name)
    }

    /// Whether the object is a cross-reference or object stream.
    pub(super) fn is_structure_stream(&self) -> bool {
        matches!(self, Self::Stream(..))
            && (self.names(KEY_TYPE, TYPE_XREF) || self.names(KEY_TYPE, TYPE_OBJECT_STREAM))
    }

    /// Whether the object is a stream other than a cross-reference or
    /// object stream.
    pub(super) fn is_data_stream(&self) -> bool {
        matches!(self, Self::Stream(..)) && !self.is_structure_stream()
    }

    /// Whether the object is a signature or document timestamp
    /// dictionary (ISO 32000-1 sec.12.8.1).
    pub(super) fn is_signature_value(&self) -> bool {
        self.entry(KEY_BYTE_RANGE).is_some() && self.entry(KEY_CONTENTS).is_some()
    }

    /// Whether the object is an annotation: `/Type /Annot`, or a
    /// dictionary with `/Subtype` and `/Rect`.
    pub(super) fn is_annotation(&self) -> bool {
        self.names(KEY_TYPE, TYPE_ANNOT)
            || (self.entry(KEY_SUBTYPE).is_some() && self.entry(KEY_RECT).is_some())
    }
}

/// What a field's `/FT`, own or inherited, says it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FieldType {
    /// `/FT /Sig`.
    Signature,
    /// Any other field type.
    Other,
}
