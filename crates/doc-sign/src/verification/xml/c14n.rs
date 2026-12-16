// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Canonical XML 1.0, Canonical XML 1.1 and Exclusive XML Canonicalization 1.0
//! rendering over parsed [`ElementRef`] subtrees.

use super::document::{Attribute, ElementRef, Node};
use super::types::{Algorithm, Canonicalization, Comments};
use super::uri::join_uri_references;
use super::{
    COMMENT_CLOSE, COMMENT_OPEN, END_TAG_OPEN, NAMESPACE_XML, PI_CLOSE, PI_OPEN, PREFIX_XML,
    PREFIX_XMLNS,
};

/// The local name of `xml:base` (W3C XML Base sec.3).
const XML_BASE: &str = "base";

/// The local name of `xml:lang` (XML 1.0 sec.2.12).
const XML_LANG: &str = "lang";

/// The simple inheritable attributes of Canonical XML 1.1 sec.2.4,
/// `xml:lang` and `xml:space`, by local name.
const SIMPLE_INHERITABLE: [&str; 2] = [XML_LANG, "space"];

/// The `xml:` attributes the apex of a subset renders from its omitted
/// ancestors.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct InheritedXml {
    /// Attributes taken from the nearest ancestor that carries them.
    added: Vec<Attribute>,
    /// What becomes of the element's `xml:base`.
    base: BaseFixup,
}

/// The `xml:base` an element renders under Canonical XML 1.1 sec.2.4.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
enum BaseFixup {
    /// No omitted ancestor carries `xml:base`: the element's own, if
    /// any, is rendered as written.
    #[default]
    KeepOwn,
    /// The joined value is empty, so no `xml:base` is rendered at all
    /// ("in which case xml:base MUST NOT be rendered").
    Suppress,
    /// The joined value, rendered in place of the element's own.
    Fixed(String),
}

impl<'a> ElementRef<'a> {
    /// The element and its descendants under `method`, as the node set
    /// of this subtree: the form a same-document reference yields, and
    /// the form `ds:SignedInfo` is canonicalised in (W3C XML Signature
    /// 1.1 sec.4.4.3.3 and sec.4.4.1). The element is the apex of the
    /// subset; its ancestors are omitted, and the context they give is
    /// rendered as `method` says.
    #[must_use]
    pub fn canonicalize(&self, method: &Canonicalization) -> Vec<u8> {
        self.render_subtree(method, None)
    }

    /// As [`Self::canonicalize`], with the subtree of `omitted`, an
    /// element inside this one, left out of the node set: the
    /// enveloped-signature transform, which removes the `ds:Signature`
    /// that holds the reference from what the reference digests (W3C
    /// XML Signature 1.1 sec.6.6.4). An `omitted` that is not inside
    /// this element changes nothing.
    #[must_use]
    pub fn canonicalize_omitting(&self, method: &Canonicalization, omitted: Self) -> Vec<u8> {
        self.render_subtree(method, Some(omitted.index))
    }

    /// Render this element as the apex of a subset, without the element
    /// at `omitted`.
    fn render_subtree(&self, method: &Canonicalization, omitted: Option<usize>) -> Vec<u8> {
        let mut out = String::new();
        let mut rendered = Vec::new();
        let inherited = self.inherited_xml_attributes(&method.algorithm);
        let outer_scope = self
            .parent()
            .map_or_else(Vec::new, |parent| parent.in_scope());
        self.render(
            &mut out,
            &mut rendered,
            method,
            &inherited,
            &outer_scope,
            omitted,
        );
        out.into_bytes()
    }

    /// The namespace scope at this element: `parent_scope`, the scope
    /// of its parent, with this element's own declarations in effect.
    fn scope_from(
        &self,
        parent_scope: &[(Option<&'a str>, &'a str)],
    ) -> Vec<(Option<&'a str>, &'a str)> {
        let mut scope = parent_scope.to_vec();
        for declaration in &self.data().declarations {
            let prefix = declaration.prefix.as_deref();
            let uri = declaration.uri.as_str();
            match scope.iter_mut().find(|(seen, _)| *seen == prefix) {
                Some(entry) => entry.1 = uri,
                None => scope.push((prefix, uri)),
            }
        }
        scope
    }

    /// The namespace declarations in scope at this element, the
    /// innermost for each prefix, the default prefix as `None` and an
    /// undeclared default as the empty URI. The `xml` prefix is never
    /// listed: Canonical XML 1.0 sec.2.3 omits its namespace node.
    fn in_scope(&self) -> Vec<(Option<&'a str>, &'a str)> {
        let mut scope: Vec<(Option<&'a str>, &'a str)> = Vec::new();
        let mut current = Some(*self);
        while let Some(element) = current {
            for declaration in &element.data().declarations {
                let prefix = declaration.prefix.as_deref();
                if !scope.iter().any(|(seen, _)| *seen == prefix) {
                    scope.push((prefix, declaration.uri.as_str()));
                }
            }
            current = element.parent();
        }
        scope
    }

    /// The `xml:` attributes this element renders from its omitted
    /// ancestors when it is the apex of the subset, in place of or
    /// beside its own.
    ///
    /// Canonical XML 1.0 sec.2.4: every attribute in the XML namespace
    /// nearest along the ancestor axis that the element does not carry
    /// itself. Canonical XML 1.1 sec.2.4: only the simple inheritable
    /// `xml:lang` and `xml:space` that way, `xml:id` never, and
    /// `xml:base` fixed up by joining the omitted ancestors' values with
    /// the element's own. Exclusive XML Canonicalization 1.0 sec.3:
    /// none.
    fn inherited_xml_attributes(&self, algorithm: &Algorithm) -> InheritedXml {
        let mut inherited = InheritedXml::default();
        let own = |local: &str| {
            self.data()
                .attributes
                .iter()
                .any(|attribute| attribute.is_xml(local))
        };
        let mut ancestors = Vec::new();
        let mut current = self.parent();
        while let Some(ancestor) = current {
            ancestors.push(ancestor);
            current = ancestor.parent();
        }
        match algorithm {
            Algorithm::Exclusive(_) => {}
            Algorithm::Canonical10 => {
                for ancestor in &ancestors {
                    for attribute in &ancestor.data().attributes {
                        if attribute.namespace.as_deref() == Some(NAMESPACE_XML)
                            && !own(&attribute.local)
                            && !inherited
                                .added
                                .iter()
                                .any(|added| added.local == attribute.local)
                        {
                            inherited.added.push(attribute.clone());
                        }
                    }
                }
            }
            Algorithm::Canonical11 => {
                for local in SIMPLE_INHERITABLE {
                    if own(local) {
                        continue;
                    }
                    if let Some(attribute) = ancestors.iter().find_map(|ancestor| {
                        ancestor
                            .data()
                            .attributes
                            .iter()
                            .find(|attribute| attribute.is_xml(local))
                    }) && !(local == XML_LANG && attribute.value.is_empty())
                    {
                        inherited.added.push(attribute.clone());
                    }
                }
                // Outermost first, the element's own value last.
                let mut bases: Vec<&str> = ancestors
                    .iter()
                    .rev()
                    .filter_map(|ancestor| ancestor.xml_attribute(XML_BASE))
                    .collect();
                if bases.is_empty() {
                    // An empty value is never rendered.
                    if self.xml_attribute(XML_BASE) == Some("") {
                        inherited.base = BaseFixup::Suppress;
                    }
                } else {
                    bases.extend(self.xml_attribute(XML_BASE));
                    let joined = bases
                        .iter()
                        .rev()
                        .copied()
                        .map(str::to_owned)
                        .reduce(|reference, base| join_uri_references(&base, &reference))
                        .unwrap_or_default();
                    inherited.base = if joined.is_empty() {
                        BaseFixup::Suppress
                    } else {
                        BaseFixup::Fixed(joined)
                    };
                }
            }
        }
        inherited
    }

    /// The namespace declarations this element renders: for each
    /// prefix it must render, the URI in scope here, when it differs
    /// from the one in effect from its nearest output ancestor.
    ///
    /// Exclusive XML Canonicalization 1.0 sec.3 renders the prefixes
    /// the element visibly utilises -- its own, and those of its
    /// prefixed attributes; an unprefixed attribute is in no namespace
    /// and uses none -- and sec.4 adds the `PrefixList` prefixes.
    /// Canonical XML 1.0 and 1.1 sec.2.3 render every namespace in
    /// scope that the output parent does not already carry with the
    /// same value, and `xmlns=""` when the output parent has a default
    /// and this element has none.
    fn declarations_to_render(
        &self,
        rendered: &[(String, String)],
        algorithm: &Algorithm,
        scope: &[(Option<&'a str>, &'a str)],
    ) -> Vec<(String, String)> {
        let data = self.data();
        let mut candidates: Vec<Option<&str>> = Vec::new();
        match algorithm {
            Algorithm::Exclusive(inclusive) => {
                candidates.push(data.prefix.as_deref());
                for attribute in &data.attributes {
                    if let Some(prefix) = attribute.prefix.as_deref()
                        && !candidates.contains(&Some(prefix))
                    {
                        candidates.push(Some(prefix));
                    }
                }
                for listed in &inclusive.prefixes {
                    let prefix = (!listed.is_empty()).then_some(listed.as_str());
                    if !candidates.contains(&prefix) {
                        candidates.push(prefix);
                    }
                }
            }
            Algorithm::Canonical10 | Algorithm::Canonical11 => {
                candidates.push(None);
                for (prefix, _uri) in scope {
                    let prefix = *prefix;
                    if !candidates.contains(&prefix) {
                        candidates.push(prefix);
                    }
                }
            }
        }
        let mut declarations: Vec<(String, String)> = Vec::new();
        for prefix in candidates {
            if prefix == Some(PREFIX_XML) {
                continue;
            }
            let key = prefix.unwrap_or_default();
            let uri = scope
                .iter()
                .find(|(declared, _)| *declared == prefix)
                .map_or("", |(_, uri)| *uri);
            let in_effect = rendered
                .iter()
                .rev()
                .find(|(rendered_prefix, _)| rendered_prefix == key)
                .map_or("", |(_, rendered_uri)| rendered_uri.as_str());
            if uri != in_effect {
                declarations.push((key.to_owned(), uri.to_owned()));
            }
        }
        // Namespace nodes sort by local name, the default first
        // (Canonical XML 1.0 sec.2.2 document order).
        declarations.sort();
        declarations
    }

    /// Render this element into `out`. `rendered` holds the namespace
    /// declarations in effect from output ancestors, innermost last,
    /// with the empty string standing for the default prefix.
    /// `inherited` holds the `xml:` attributes the apex takes from its
    /// omitted ancestors; it is empty below the apex, whose parent is
    /// always in the output. The element at `omitted` and its subtree
    /// are not rendered.
    fn render(
        &self,
        out: &mut String,
        rendered: &mut Vec<(String, String)>,
        method: &Canonicalization,
        inherited: &InheritedXml,
        parent_scope: &[(Option<&'a str>, &'a str)],
        omitted: Option<usize>,
    ) {
        let data = self.data();
        let scope_depth = rendered.len();
        let scope = self.scope_from(parent_scope);
        let declarations = self.declarations_to_render(rendered, &method.algorithm, &scope);

        let mut attributes: Vec<&Attribute> = data
            .attributes
            .iter()
            .filter(|attribute| inherited.base == BaseFixup::KeepOwn || !attribute.is_xml(XML_BASE))
            .chain(&inherited.added)
            .collect();
        let fixed_base = match &inherited.base {
            BaseFixup::Fixed(base) => Some(base),
            BaseFixup::KeepOwn | BaseFixup::Suppress => None,
        }
        .map(|base| Attribute {
            prefix: Some(PREFIX_XML.to_owned()),
            local: XML_BASE.to_owned(),
            namespace: Some(NAMESPACE_XML.to_owned()),
            value: base.to_owned(),
        });
        attributes.extend(fixed_base.as_ref());
        // Attribute nodes sort by namespace URI, then local name; an
        // attribute in no namespace has the empty URI and sorts first.
        attributes.sort_by(|left, right| {
            (left.namespace.as_deref().unwrap_or_default(), &left.local)
                .cmp(&(right.namespace.as_deref().unwrap_or_default(), &right.local))
        });

        out.push('<');
        push_qualified_name(out, data.prefix.as_deref(), &data.local);
        for (prefix, uri) in &declarations {
            out.push(' ');
            out.push_str(PREFIX_XMLNS);
            if !prefix.is_empty() {
                out.push(':');
                out.push_str(prefix);
            }
            out.push_str("=\"");
            escape_attribute_into(out, uri);
            out.push('"');
        }
        for attribute in attributes {
            out.push(' ');
            push_qualified_name(out, attribute.prefix.as_deref(), &attribute.local);
            out.push_str("=\"");
            escape_attribute_into(out, &attribute.value);
            out.push('"');
        }
        out.push('>');
        rendered.extend(declarations);

        let below_apex = InheritedXml::default();
        for node in &data.children {
            match node {
                Node::Element(index) => {
                    if omitted != Some(*index)
                        && let Some(child) = self.document.element(*index)
                    {
                        child.render(out, rendered, method, &below_apex, &scope, omitted);
                    }
                }
                Node::Text(text) => escape_text_into(out, text),
                Node::Comment(text) => {
                    if method.comments == Comments::Retained {
                        out.push_str(COMMENT_OPEN);
                        out.push_str(text);
                        out.push_str(COMMENT_CLOSE);
                    }
                }
                Node::ProcessingInstruction { target, data } => {
                    out.push_str(PI_OPEN);
                    out.push_str(target);
                    if !data.is_empty() {
                        out.push(' ');
                        out.push_str(data);
                    }
                    out.push_str(PI_CLOSE);
                }
            }
        }

        out.push_str(END_TAG_OPEN);
        push_qualified_name(out, data.prefix.as_deref(), &data.local);
        out.push('>');
        rendered.truncate(scope_depth);
    }
}

/// Append `prefix:local`, or `local` alone.
fn push_qualified_name(out: &mut String, prefix: Option<&str>, local: &str) {
    if let Some(prefix) = prefix {
        out.push_str(prefix);
        out.push(':');
    }
    out.push_str(local);
}

/// Escape an attribute value as Canonical XML 1.0 sec.2.3 writes it:
/// `&`, `<`, `"`, TAB, LF and CR.
fn escape_attribute_into(out: &mut String, value: &str) {
    for character in value.chars() {
        match character {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '"' => out.push_str("&quot;"),
            '\t' => out.push_str("&#x9;"),
            '\n' => out.push_str("&#xA;"),
            '\r' => out.push_str("&#xD;"),
            other => out.push(other),
        }
    }
}

/// Escape character data as Canonical XML 1.0 sec.2.3 writes it: `&`,
/// `<`, `>` and CR.
fn escape_text_into(out: &mut String, text: &str) {
    for character in text.chars() {
        match character {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' => out.push_str("&#xD;"),
            other => out.push(other),
        }
    }
}
