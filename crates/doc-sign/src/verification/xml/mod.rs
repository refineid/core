// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! A small XML reader for signature files, and canonicalisation of one
//! element subtree under Canonical XML 1.0, Canonical XML 1.1 or
//! Exclusive XML Canonicalization 1.0.
//!
//! The reader accepts the XML an `XAdES` signature file is made of:
//! elements with namespaces, attributes, character data, `CDATA`
//! sections, the five predefined entity references and character
//! references, comments and processing instructions. Every element
//! records the byte range it occupies in the source. A document type
//! declaration, any other entity reference, an encoding other than
//! UTF-8 and every namespace misuse are refused: `ETSI EN 319 132-1`
//! signatures carry none of them, and a reader that resolves less than
//! the producer wrote would digest different bytes. Two elements
//! carrying the same `Id` are refused too, so a same-document
//! reference names one element or none (W3C XML Signature 1.1
//! sec.4.4.3.3).
//!
//! The canonicaliser renders one element and its descendants, the
//! element being the apex of the node set and its ancestors omitted, as
//! each of the three algorithms does, with or without comments: the
//! inclusive ones with every namespace in scope and the inherited
//! `xml:` attributes on the apex, the exclusive one with the prefixes
//! each element visibly utilises and those of an `InclusiveNamespaces
//! PrefixList`.
//!
//! # Conformance
//!
//! - W3C XML 1.0 (Fifth Edition) <https://www.w3.org/TR/xml/>: sec.2.2
//!   characters, sec.2.11 end-of-line handling, sec.3.3.3 attribute
//!   value normalisation (every attribute is `CDATA` without a DTD),
//!   sec.4.1 character and entity references, sec.4.6 the predefined
//!   entities.
//! - W3C Namespaces in XML 1.0 (Third Edition)
//!   <https://www.w3.org/TR/xml-names/>: sec.3 declaring namespaces,
//!   sec.6 applying them to elements and attributes.
//! - W3C Canonical XML 1.0
//!   <https://www.w3.org/TR/2001/REC-xml-c14n-20010315> sec.2.2 and
//!   sec.2.3: UTF-8, end tags for empty elements, attribute order, the
//!   escaping of attribute values and text, comments and processing
//!   instructions, a namespace node rendered unless the output parent
//!   carries it with the same value, `xmlns=""` only under an output
//!   parent with a default namespace, the `xml` namespace node never;
//!   sec.2.4: the apex of a subset renders the `xml:` attributes of
//!   its ancestors it does not carry itself.
//! - W3C Canonical XML 1.1 <https://www.w3.org/TR/xml-c14n11/>
//!   sec.2.4: only `xml:lang` and `xml:space` are inherited, `xml:id`
//!   is not, and `xml:base` is fixed up with the `join-URI-References`
//!   function over RFC 3986 sec.5.2.
//! - W3C Exclusive XML Canonicalization 1.0
//!   <https://www.w3.org/TR/xml-exc-c14n/> sec.3: a namespace
//!   declaration is rendered on the outermost element of the subset
//!   that visibly utilises its prefix, and `xml:` attributes are not
//!   inherited from ancestors; sec.4: a prefix the `PrefixList` names
//!   is rendered wherever it is in scope and differs from what the
//!   nearest output ancestor rendered, `#default` naming the default
//!   namespace.

mod c14n;
mod document;
mod parser;
mod tags;
mod types;
mod uri;

#[cfg(test)]
mod tests;

pub use document::{ElementRef, XmlDocument};
pub use types::{
    Algorithm, Canonicalization, Comments, DuplicateChild, InclusivePrefixes, XmlError,
};

#[cfg(test)]
use tags::{MAX_DEPTH, MAX_NODES};
#[cfg(test)]
use uri::join_uri_references;

/// The namespace the `xml` prefix is bound to by definition
/// (Namespaces in XML 1.0 sec.3).
pub const NAMESPACE_XML: &str = "http://www.w3.org/XML/1998/namespace";

/// The namespace the `xmlns` prefix is bound to by definition
/// (Namespaces in XML 1.0 sec.3).
const NAMESPACE_XMLNS: &str = "http://www.w3.org/2000/xmlns/";

/// The prefix bound to [`NAMESPACE_XML`].
const PREFIX_XML: &str = "xml";

/// The attribute name, or prefix, of a namespace declaration.
const PREFIX_XMLNS: &str = "xmlns";

/// Opens a comment (XML 1.0 sec.2.5).
const COMMENT_OPEN: &str = "<!--";

/// Closes a comment.
const COMMENT_CLOSE: &str = "-->";

/// Opens a processing instruction (XML 1.0 sec.2.6).
const PI_OPEN: &str = "<?";

/// Closes a processing instruction or the XML declaration.
const PI_CLOSE: &str = "?>";

/// Opens an end tag (XML 1.0 sec.3.1).
const END_TAG_OPEN: &str = "</";

/// The identifier attribute a same-document reference names (W3C XML
/// Signature 1.1 sec.4.4.3.3, `ETSI EN 319 132-1` sec.4.2).
pub(crate) const ATTRIBUTE_ID: &str = "Id";
