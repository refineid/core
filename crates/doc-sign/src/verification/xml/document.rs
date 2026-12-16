// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Parsed XML document model and tree navigation.

use core::ops::Range;

use super::NAMESPACE_XML;
use super::parser::Parser;
use super::types::{DuplicateChild, XmlError};

/// One parsed attribute, namespace declarations excluded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Attribute {
    /// The prefix as written.
    pub(super) prefix: Option<String>,
    /// The local part of the name.
    pub(super) local: String,
    /// The namespace the prefix resolves to; `None` for an unprefixed
    /// attribute, which is in no namespace.
    pub(super) namespace: Option<String>,
    /// The normalised value, references resolved.
    pub(super) value: String,
}

impl Attribute {
    /// Whether this is the `xml:` attribute named `local`.
    pub(super) fn is_xml(&self, local: &str) -> bool {
        self.namespace.as_deref() == Some(NAMESPACE_XML) && self.local == local
    }
}

/// One namespace declaration made on an element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Declaration {
    /// The declared prefix; `None` for the default namespace.
    pub(super) prefix: Option<String>,
    /// The namespace name; empty only when undeclaring the default.
    pub(super) uri: String,
}

/// One child of an element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Node {
    /// A child element, by index into the document's elements.
    Element(usize),
    /// Character data, references resolved and line ends normalised.
    Text(String),
    /// A comment's text.
    Comment(String),
    /// A processing instruction's target and data.
    ProcessingInstruction {
        /// The target name.
        target: String,
        /// The data after the separating whitespace; may be empty.
        data: String,
    },
}

/// One parsed element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ElementData {
    /// The prefix as written.
    pub(super) prefix: Option<String>,
    /// The local part of the name.
    pub(super) local: String,
    /// The namespace the element is in, if any.
    pub(super) namespace: Option<String>,
    /// The attributes, in source order.
    pub(super) attributes: Vec<Attribute>,
    /// The namespace declarations made on this element.
    pub(super) declarations: Vec<Declaration>,
    /// The children, in document order.
    pub(super) children: Vec<Node>,
    /// The enclosing element.
    pub(super) parent: Option<usize>,
    /// The bytes of the source the element occupies, start tag through
    /// end tag.
    pub(super) span: Range<usize>,
}

/// Every element of a document, in document order, the root stored
/// apart so a document always has one.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Elements {
    /// The document element, index zero.
    root: ElementData,
    /// The elements after it, from index one.
    rest: Vec<ElementData>,
}

impl Elements {
    /// Split the parsed elements into the root and the rest.
    fn new(parsed: Vec<ElementData>) -> Result<Self, XmlError> {
        let mut parsed = parsed.into_iter();
        let root = parsed
            .next()
            .ok_or(XmlError::Malformed("no document element"))?;
        Ok(Self {
            root,
            rest: parsed.collect(),
        })
    }

    /// The element at `index`.
    fn get(&self, index: usize) -> Option<&ElementData> {
        match index.checked_sub(1) {
            None => Some(&self.root),
            Some(after_root) => self.rest.get(after_root),
        }
    }

    /// How many elements there are.
    fn len(&self) -> usize {
        self.rest.len().saturating_add(1)
    }
}

/// A parsed XML document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlDocument {
    /// The source text.
    source: String,
    /// Every element, in document order.
    elements: Elements,
}

impl XmlDocument {
    /// Parse a complete document.
    ///
    /// # Errors
    /// [`XmlError`] when the bytes are not UTF-8, not well-formed, use
    /// a refused feature, or nest deeper than this reader accepts.
    pub fn parse(source: Vec<u8>) -> Result<Self, XmlError> {
        let source = String::from_utf8(source).map_err(|_ignored| XmlError::NotUtf8)?;
        let elements = Elements::new(Parser::new(&source).document()?)?;
        Ok(Self { source, elements })
    }

    /// The document element.
    #[must_use]
    pub const fn root(&self) -> ElementRef<'_> {
        ElementRef {
            document: self,
            index: 0,
            data: &self.elements.root,
        }
    }

    /// Every element, in document order.
    pub fn elements(&self) -> impl Iterator<Item = ElementRef<'_>> {
        (0..self.elements.len()).filter_map(|index| self.element(index))
    }

    /// The source text the document was parsed from.
    #[must_use]
    pub fn source(&self) -> &str {
        &self.source
    }

    /// The element at `index`.
    pub(super) fn element(&self, index: usize) -> Option<ElementRef<'_>> {
        self.elements.get(index).map(|data| ElementRef {
            document: self,
            index,
            data,
        })
    }
}

/// One element of a parsed document.
#[derive(Debug, Clone, Copy)]
pub struct ElementRef<'a> {
    /// The document the element belongs to.
    pub(super) document: &'a XmlDocument,
    /// Its index in the document's elements.
    pub(super) index: usize,
    /// Its parsed data.
    pub(super) data: &'a ElementData,
}

impl PartialEq for ElementRef<'_> {
    fn eq(&self, other: &Self) -> bool {
        core::ptr::eq(self.document, other.document) && self.index == other.index
    }
}

impl Eq for ElementRef<'_> {}

impl<'a> ElementRef<'a> {
    /// The element's parsed data.
    pub(super) const fn data(&self) -> &'a ElementData {
        self.data
    }

    /// The namespace the element is in, if any.
    #[must_use]
    pub fn namespace(&self) -> Option<&'a str> {
        self.data().namespace.as_deref()
    }

    /// The local part of the element's name.
    #[must_use]
    pub fn local_name(&self) -> &'a str {
        &self.data().local
    }

    /// Whether the element has this namespace and local name.
    #[must_use]
    pub fn is(&self, namespace: &str, local: &str) -> bool {
        self.namespace() == Some(namespace) && self.local_name() == local
    }

    /// The value of the attribute with this local name and no
    /// namespace.
    #[must_use]
    pub fn attribute(&self, local: &str) -> Option<&'a str> {
        self.data()
            .attributes
            .iter()
            .find(|attribute| attribute.namespace.is_none() && attribute.local == local)
            .map(|attribute| attribute.value.as_str())
    }

    /// The value of this element's own `xml:` attribute `local`.
    pub(crate) fn xml_attribute(&self, local: &str) -> Option<&'a str> {
        self.data()
            .attributes
            .iter()
            .find(|attribute| attribute.is_xml(local))
            .map(|attribute| attribute.value.as_str())
    }

    /// The enclosing element.
    #[must_use]
    pub fn parent(&self) -> Option<Self> {
        self.document.element(self.data().parent?)
    }

    /// The child elements, in document order.
    pub fn children(self) -> impl Iterator<Item = ElementRef<'a>> + 'a {
        let document = self.document;
        self.data()
            .children
            .iter()
            .filter_map(move |node| match node {
                Node::Element(index) => document.element(*index),
                Node::Text(_) | Node::Comment(_) | Node::ProcessingInstruction { .. } => None,
            })
    }

    /// The child elements with this namespace and local name.
    pub fn children_named(
        self,
        namespace: &'a str,
        local: &'a str,
    ) -> impl Iterator<Item = ElementRef<'a>> + 'a {
        self.children()
            .filter(move |child| child.is(namespace, local))
    }

    /// The first child element with this namespace and local name.
    #[must_use]
    pub fn child(&self, namespace: &'a str, local: &'a str) -> Option<Self> {
        self.children_named(namespace, local).next()
    }

    /// The sole child element with this namespace and local name, or
    /// [`DuplicateChild`] when more than one matching direct child is present.
    ///
    /// # Errors
    /// Returns [`DuplicateChild`] if two or more direct children match.
    pub fn unique_child(
        &self,
        namespace: &'a str,
        local: &'a str,
    ) -> Result<Option<Self>, DuplicateChild> {
        let mut matches = self.children_named(namespace, local);
        let first = matches.next();
        if matches.next().is_some() {
            return Err(DuplicateChild);
        }
        Ok(first)
    }

    /// The element and every element inside it, in document order.
    pub fn descendants(self) -> impl Iterator<Item = ElementRef<'a>> + 'a {
        let document = self.document;
        let root = self;
        let end = self.data().span.end;
        let start = self.index;
        // Elements are stored in document order, so a subtree is the
        // contiguous run of elements that start inside its span.
        (start..document.elements.len())
            .filter_map(move |index| document.element(index))
            .take_while(move |element| element == &root || element.data().span.start < end)
    }

    /// The concatenated character data of the element's direct
    /// children.
    #[must_use]
    pub fn text(&self) -> String {
        let mut out = String::new();
        for node in &self.data().children {
            if let Node::Text(text) = node {
                out.push_str(text);
            }
        }
        out
    }

    /// The bytes of the source the element occupies, from the `<` of
    /// its start tag through the `>` of its end tag.
    #[must_use]
    pub fn span(&self) -> Range<usize> {
        self.data().span.clone()
    }
}
