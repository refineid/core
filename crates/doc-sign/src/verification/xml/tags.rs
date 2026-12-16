// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Start/end tag parsing, attribute value normalisation, node insertion,
//! and namespace prefix resolution.

use super::document::{Attribute, Declaration, ElementData, Node};
use super::parser::{Parser, QualifiedName, is_xml_char};
use super::types::XmlError;
use super::uri::{RELATIVE_NAMESPACE, is_absolute_uri};
use super::{ATTRIBUTE_ID, NAMESPACE_XML, NAMESPACE_XMLNS, PREFIX_XML, PREFIX_XMLNS};

/// Deepest element nesting accepted. A signature file nests about ten
/// levels deep; the bound keeps the recursive canonicaliser's stack
/// small whatever the input.
pub(super) const MAX_DEPTH: usize = 128;

/// Most nodes (elements, text runs, comments and processing
/// instructions) a document may hold. A signature file over a
/// container of thousands of files holds tens of thousands; the bound
/// keeps a hostile file from growing the tree without limit.
pub(super) const MAX_NODES: usize = 1 << 18;

/// Closes an empty-element tag (XML 1.0 sec.3.1).
const EMPTY_TAG_CLOSE: &str = "/>";

/// An attribute as written, before namespace resolution.
struct RawAttribute {
    /// The name.
    name: QualifiedName,
    /// The normalised value.
    value: String,
}

impl Parser<'_> {
    /// Count one more node against [`MAX_NODES`].
    fn count_node(&mut self) -> Result<(), XmlError> {
        self.nodes = self.nodes.saturating_add(1);
        if self.nodes > MAX_NODES {
            return Err(XmlError::TooManyNodes);
        }
        Ok(())
    }

    /// Append `node` to the children of the element at `parent`.
    pub(super) fn push_node(&mut self, parent: usize, node: Node) -> Result<(), XmlError> {
        self.count_node()?;
        if let Some(element) = self.elements.get_mut(parent) {
            element.children.push(node);
        }
        Ok(())
    }

    /// Append character data to `parent`, merging with a preceding
    /// text child.
    pub(super) fn push_text(&mut self, parent: usize, text: &str) -> Result<(), XmlError> {
        if text.is_empty() {
            return Ok(());
        }
        let merges = self
            .elements
            .get(parent)
            .is_some_and(|element| matches!(element.children.last(), Some(Node::Text(_))));
        if !merges {
            self.count_node()?;
        }
        if let Some(element) = self.elements.get_mut(parent) {
            if let Some(Node::Text(previous)) = element.children.last_mut() {
                previous.push_str(text);
            } else {
                element.children.push(Node::Text(text.to_owned()));
            }
        }
        Ok(())
    }

    /// A start tag or empty-element tag at `<`.
    pub(super) fn start_tag(&mut self) -> Result<(), XmlError> {
        if self.open.len() >= MAX_DEPTH {
            return Err(XmlError::TooDeep);
        }
        self.count_node()?;
        let start = self.position;
        self.expect("<", "start tag")?;
        let name = self.qualified_name()?;
        let mut raw = Vec::new();
        let empty = loop {
            let spaced = self.skip_whitespace();
            if self.eat(EMPTY_TAG_CLOSE) {
                break true;
            }
            if self.eat(">") {
                break false;
            }
            if !spaced {
                return Err(XmlError::Malformed(
                    "attributes must be separated by whitespace",
                ));
            }
            let attribute_name = self.qualified_name()?;
            self.skip_whitespace();
            self.expect("=", "attribute without a value")?;
            self.skip_whitespace();
            let value = self.attribute_value()?;
            raw.push(RawAttribute {
                name: attribute_name,
                value,
            });
        };

        let index = self.elements.len();
        let parent = self.open.last().copied();
        let mut declarations = Vec::new();
        let mut plain = Vec::new();
        for attribute in raw {
            match (
                attribute.name.prefix.as_deref(),
                attribute.name.local.as_str(),
            ) {
                (None, PREFIX_XMLNS) => {
                    if attribute.value == NAMESPACE_XML || attribute.value == NAMESPACE_XMLNS {
                        return Err(XmlError::Malformed("reserved namespace as the default"));
                    }
                    if !attribute.value.is_empty() && !is_absolute_uri(&attribute.value) {
                        return Err(XmlError::Malformed(RELATIVE_NAMESPACE));
                    }
                    declarations.push(Declaration {
                        prefix: None,
                        uri: attribute.value,
                    });
                }
                (Some(PREFIX_XMLNS), PREFIX_XML) => {
                    if attribute.value != NAMESPACE_XML {
                        return Err(XmlError::Malformed("xml prefix rebound"));
                    }
                }
                (Some(PREFIX_XMLNS), PREFIX_XMLNS) => {
                    return Err(XmlError::Malformed("xmlns prefix declared"));
                }
                (Some(PREFIX_XMLNS), prefix) => {
                    if attribute.value.is_empty() {
                        return Err(XmlError::Malformed("prefix undeclared"));
                    }
                    if attribute.value == NAMESPACE_XML || attribute.value == NAMESPACE_XMLNS {
                        return Err(XmlError::Malformed("reserved namespace bound to a prefix"));
                    }
                    if !is_absolute_uri(&attribute.value) {
                        return Err(XmlError::Malformed(RELATIVE_NAMESPACE));
                    }
                    declarations.push(Declaration {
                        prefix: Some(prefix.to_owned()),
                        uri: attribute.value,
                    });
                }
                _ => plain.push(attribute),
            }
        }
        for (position, declaration) in declarations.iter().enumerate() {
            if declarations
                .iter()
                .skip(position.saturating_add(1))
                .any(|other| other.prefix == declaration.prefix)
            {
                return Err(XmlError::Malformed("duplicate namespace declaration"));
            }
        }
        if name.prefix.as_deref() == Some(PREFIX_XMLNS) {
            return Err(XmlError::Malformed("element in the xmlns namespace"));
        }

        self.elements.push(ElementData {
            prefix: name.prefix,
            local: name.local,
            namespace: None,
            attributes: Vec::new(),
            declarations,
            children: Vec::new(),
            parent,
            span: start..start,
        });
        let resolver = ResolveAt {
            elements: &self.elements,
            index,
        };
        let element_prefix = self
            .elements
            .get(index)
            .and_then(|element| element.prefix.clone());
        let namespace = match element_prefix.as_deref() {
            None => resolver.resolve(None).map(str::to_owned),
            Some(prefix) => Some(
                resolver
                    .resolve(Some(prefix))
                    .ok_or(XmlError::Malformed("undeclared element prefix"))?
                    .to_owned(),
            ),
        };
        let mut attributes: Vec<Attribute> = Vec::with_capacity(plain.len());
        for attribute in plain {
            let attribute_namespace = match attribute.name.prefix.as_deref() {
                None => None,
                Some(prefix) => Some(
                    resolver
                        .resolve(Some(prefix))
                        .ok_or(XmlError::Malformed("undeclared attribute prefix"))?
                        .to_owned(),
                ),
            };
            if attributes.iter().any(|existing| {
                existing.local == attribute.name.local && existing.namespace == attribute_namespace
            }) {
                return Err(XmlError::Malformed("duplicate attribute"));
            }
            if attribute_namespace.is_none()
                && attribute.name.local == ATTRIBUTE_ID
                && !self.ids.insert(attribute.value.clone())
            {
                return Err(XmlError::Malformed("duplicate Id"));
            }
            attributes.push(Attribute {
                prefix: attribute.name.prefix,
                local: attribute.name.local,
                namespace: attribute_namespace,
                value: attribute.value,
            });
        }
        if let Some(element) = self.elements.get_mut(index) {
            element.namespace = namespace;
            element.attributes = attributes;
            element.span = start..self.position;
        }
        // The element was counted when its start tag opened.
        if let Some(parent) = parent
            && let Some(element) = self.elements.get_mut(parent)
        {
            element.children.push(Node::Element(index));
        }
        if !empty {
            self.open.push(index);
        }
        Ok(())
    }

    /// An end tag after its `</`, which must name the open element.
    pub(super) fn end_tag(&mut self, current: usize) -> Result<(), XmlError> {
        let name = self.qualified_name()?;
        self.skip_whitespace();
        self.expect(">", "unterminated end tag")?;
        let end = self.position;
        let element = self
            .elements
            .get_mut(current)
            .ok_or(XmlError::Malformed("end tag without a start tag"))?;
        if element.prefix != name.prefix || element.local != name.local {
            return Err(XmlError::Malformed("end tag does not match the start tag"));
        }
        element.span.end = end;
        self.open.pop();
        Ok(())
    }

    /// A quoted attribute value, normalised as XML 1.0 sec.3.3.3 does
    /// for `CDATA`: each literal whitespace character becomes a space,
    /// a CR LF pair one space, and references are resolved without
    /// normalisation.
    fn attribute_value(&mut self) -> Result<String, XmlError> {
        let quote = self
            .bump()
            .ok_or(XmlError::Malformed("attribute value expected"))?;
        if quote != '"' && quote != '\'' {
            return Err(XmlError::Malformed("attribute value must be quoted"));
        }
        let mut out = String::new();
        loop {
            match self.peek() {
                None => return Err(XmlError::Malformed("unterminated attribute value")),
                Some(character) if character == quote => {
                    self.bump();
                    return Ok(out);
                }
                Some('<') => return Err(XmlError::Malformed("< in an attribute value")),
                Some('&') => out.push(self.reference()?),
                Some('\r') => {
                    self.bump();
                    self.eat("\n");
                    out.push(' ');
                }
                Some('\n' | '\t') => {
                    self.bump();
                    out.push(' ');
                }
                Some(_) => {
                    let character = self.bump().ok_or(XmlError::Malformed("truncated"))?;
                    if !is_xml_char(character) {
                        return Err(XmlError::Malformed("character outside the XML Char set"));
                    }
                    out.push(character);
                }
            }
        }
    }
}

/// Namespace resolution over the elements parsed so far.
struct ResolveAt<'a> {
    /// The element arena.
    elements: &'a [ElementData],
    /// The element resolution starts at.
    index: usize,
}

impl<'a> ResolveAt<'a> {
    /// What `prefix` resolves to at the element: its declarations, then
    /// its ancestors'.
    fn resolve(&self, prefix: Option<&str>) -> Option<&'a str> {
        if prefix == Some(PREFIX_XML) {
            return Some(NAMESPACE_XML);
        }
        let mut current = Some(self.index);
        while let Some(index) = current {
            let element = self.elements.get(index)?;
            if let Some(declaration) = element
                .declarations
                .iter()
                .find(|declaration| declaration.prefix.as_deref() == prefix)
            {
                return if declaration.uri.is_empty() {
                    None
                } else {
                    Some(declaration.uri.as_str())
                };
            }
            current = element.parent;
        }
        None
    }
}
