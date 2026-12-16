// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Public error and canonicalisation configuration types for the XML reader.

/// The `PrefixList` token naming the default namespace (xml-exc-c14n
/// sec.4).
const PREFIX_LIST_DEFAULT: &str = "#default";

/// XML white space (XML 1.0 sec.2.3 production 3).
const XML_WHITE_SPACE: [char; 4] = [' ', '\t', '\n', '\r'];

/// Why a document did not parse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XmlError {
    /// The bytes are not UTF-8.
    NotUtf8,
    /// The text is not well-formed XML, or misuses namespaces.
    Malformed(&'static str),
    /// Well-formed XML using a feature this reader refuses.
    Unsupported(&'static str),
    /// Elements nest deeper than this reader accepts.
    TooDeep,
    /// The document holds more nodes than this reader accepts.
    TooManyNodes,
}

impl core::fmt::Display for XmlError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NotUtf8 => f.write_str("the XML is not UTF-8"),
            Self::Malformed(what) => write!(f, "malformed XML: {what}"),
            Self::Unsupported(what) => write!(f, "unsupported XML: {what}"),
            Self::TooDeep => f.write_str("XML elements nest too deeply"),
            Self::TooManyNodes => f.write_str("XML document holds too many nodes"),
        }
    }
}

impl core::error::Error for XmlError {}

/// More than one direct child element matched a singleton lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DuplicateChild;

impl core::fmt::Display for DuplicateChild {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("duplicate child element")
    }
}

impl core::error::Error for DuplicateChild {}

/// Whether canonicalisation keeps comments: the `#WithComments`
/// variant of each algorithm retains them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Comments {
    /// Comment nodes are not rendered.
    Omitted,
    /// Comment nodes are rendered.
    Retained,
}

/// The canonicalisation algorithms this reader computes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Algorithm {
    /// Canonical XML 1.0: every namespace in scope rendered at the
    /// apex, every `xml:` attribute inherited from omitted ancestors.
    Canonical10,
    /// Canonical XML 1.1: as 1.0, with only `xml:lang` and `xml:space`
    /// inherited and `xml:base` fixed up.
    Canonical11,
    /// Exclusive XML Canonicalization 1.0, the prefixes of its
    /// `InclusiveNamespaces PrefixList` rendered as inclusive Canonical
    /// XML renders them.
    Exclusive(InclusivePrefixes),
}

/// One canonicalisation method: the algorithm and its comment mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Canonicalization {
    /// The algorithm.
    pub algorithm: Algorithm,
    /// Whether comments are kept.
    pub comments: Comments,
}

impl Canonicalization {
    /// Exclusive XML Canonicalization 1.0 without a prefix list.
    #[must_use]
    pub fn exclusive(comments: Comments) -> Self {
        Self {
            algorithm: Algorithm::Exclusive(InclusivePrefixes::default()),
            comments,
        }
    }
}

/// The prefixes an `InclusiveNamespaces PrefixList` names
/// (xml-exc-c14n sec.4), the default namespace as the empty string.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InclusivePrefixes {
    /// The named prefixes; the empty string is `#default`.
    pub(super) prefixes: Vec<String>,
}

impl InclusivePrefixes {
    /// The prefixes a `PrefixList` attribute value names: tokens
    /// separated by white space, each `#default` or a prefix without a
    /// colon. `None` for any other token.
    #[must_use]
    pub fn parse(list: &str) -> Option<Self> {
        let mut prefixes = Vec::new();
        for token in list.split(|character: char| XML_WHITE_SPACE.contains(&character)) {
            if token.is_empty() {
                continue;
            }
            let prefix = if token == PREFIX_LIST_DEFAULT {
                String::new()
            } else if token.contains(':') || token.starts_with('#') {
                return None;
            } else {
                token.to_owned()
            };
            if !prefixes.contains(&prefix) {
                prefixes.push(prefix);
            }
        }
        Some(Self { prefixes })
    }
}
