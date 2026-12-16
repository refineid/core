// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! XML lexer, prolog, content, character data, and reference parsing.

use super::document::{ElementData, Node};
use super::types::XmlError;
use super::{COMMENT_CLOSE, COMMENT_OPEN, END_TAG_OPEN, PI_CLOSE, PI_OPEN, PREFIX_XML};

/// The byte order mark a UTF-8 document may start with (XML 1.0
/// sec.4.3.3).
const BYTE_ORDER_MARK: char = '\u{FEFF}';

/// Opens an XML declaration (XML 1.0 sec.2.8).
const XML_DECLARATION_OPEN: &str = "<?xml";

/// Opens a document type declaration (XML 1.0 sec.2.8).
const DOCTYPE_OPEN: &str = "<!DOCTYPE";

/// Opens a `CDATA` section (XML 1.0 sec.2.7).
const CDATA_OPEN: &str = "<![CDATA[";

/// Closes a `CDATA` section.
const CDATA_CLOSE: &str = "]]>";

/// Prefix of a hexadecimal character reference (XML 1.0 sec.4.1).
const CHAR_REF_HEX: &str = "#x";

/// Prefix of a decimal character reference.
const CHAR_REF_DECIMAL: &str = "#";

/// Radix of a hexadecimal character reference.
const RADIX_HEX: u32 = 16;

/// Radix of a decimal character reference.
const RADIX_DECIMAL: u32 = 10;

/// Lower bound of the first `Char` range above the control characters
/// (XML 1.0 sec.2.2 production 2).
const CHAR_RANGE_1_START: char = '\u{20}';

/// Upper bound of the first `Char` range, below the surrogates.
const CHAR_RANGE_1_END: char = '\u{D7FF}';

/// Lower bound of the second `Char` range, above the surrogates.
const CHAR_RANGE_2_START: char = '\u{E000}';

/// Upper bound of the second `Char` range; U+FFFE and U+FFFF are not
/// characters.
const CHAR_RANGE_2_END: char = '\u{FFFD}';

/// Lower bound of the supplementary-plane `Char` range.
const CHAR_RANGE_3_START: char = '\u{10000}';

/// The encoding name the XML declaration may carry (XML 1.0 sec.4.3.3).
const ENCODING_UTF8: &str = "UTF-8";

/// Whether `character` is an XML `Char` (XML 1.0 sec.2.2 production 2).
pub(super) fn is_xml_char(character: char) -> bool {
    matches!(character, '\t' | '\n' | '\r')
        || (CHAR_RANGE_1_START..=CHAR_RANGE_1_END).contains(&character)
        || (CHAR_RANGE_2_START..=CHAR_RANGE_2_END).contains(&character)
        || character >= CHAR_RANGE_3_START
}

/// Whether `character` may start an `NCName` (Namespaces in XML 1.0
/// sec.3 over XML 1.0 sec.2.3 `NameStartChar`, colon excluded). Every
/// non-ASCII character is accepted; the ASCII subset is exact.
const fn is_name_start(character: char) -> bool {
    character.is_ascii_alphabetic() || character == '_' || !character.is_ascii()
}

/// Whether `character` may continue an `NCName`.
const fn is_name_char(character: char) -> bool {
    is_name_start(character) || character.is_ascii_digit() || matches!(character, '-' | '.')
}

/// A name as written: optional prefix and local part.
pub(super) struct QualifiedName {
    /// The part before the colon.
    pub(super) prefix: Option<String>,
    /// The part after it, or the whole name.
    pub(super) local: String,
}

/// The parser state: the source and the position in it.
pub(super) struct Parser<'a> {
    /// The whole source.
    pub(super) text: &'a str,
    /// The byte offset of the next unread character.
    pub(super) position: usize,
    /// The elements parsed so far.
    pub(super) elements: Vec<ElementData>,
    /// The open elements, innermost last.
    pub(super) open: Vec<usize>,
    /// Every `Id` attribute value seen so far.
    pub(super) ids: std::collections::HashSet<String>,
    /// Nodes created so far, bounded by [`super::tags::MAX_NODES`].
    pub(super) nodes: usize,
}

impl<'a> Parser<'a> {
    /// A parser at the start of `text`.
    pub(super) fn new(text: &'a str) -> Self {
        Self {
            text,
            position: 0,
            elements: Vec::new(),
            open: Vec::new(),
            nodes: 0,
            ids: std::collections::HashSet::new(),
        }
    }

    /// The unread text.
    pub(super) fn rest(&self) -> &'a str {
        self.text.get(self.position..).unwrap_or_default()
    }

    /// The next unread character.
    pub(super) fn peek(&self) -> Option<char> {
        self.rest().chars().next()
    }

    /// Whether the unread text starts with `token`.
    pub(super) fn at(&self, token: &str) -> bool {
        self.rest().starts_with(token)
    }

    /// Consume `token` if the unread text starts with it.
    pub(super) fn eat(&mut self, token: &str) -> bool {
        if self.at(token) {
            self.position = self.position.saturating_add(token.len());
            true
        } else {
            false
        }
    }

    /// Consume `token` or fail with `what`.
    pub(super) fn expect(&mut self, token: &str, what: &'static str) -> Result<(), XmlError> {
        if self.eat(token) {
            Ok(())
        } else {
            Err(XmlError::Malformed(what))
        }
    }

    /// Consume one character.
    pub(super) fn bump(&mut self) -> Option<char> {
        let character = self.peek()?;
        self.position = self.position.saturating_add(character.len_utf8());
        Some(character)
    }

    /// Consume XML whitespace (XML 1.0 sec.2.3 production 3); report
    /// whether there was any.
    pub(super) fn skip_whitespace(&mut self) -> bool {
        let start = self.position;
        while matches!(self.peek(), Some(' ' | '\t' | '\n' | '\r')) {
            self.position = self.position.saturating_add(1);
        }
        self.position != start
    }

    /// Consume the text up to `close` and `close` itself, returning
    /// the text.
    fn until(&mut self, close: &str, what: &'static str) -> Result<&'a str, XmlError> {
        let rest = self.rest();
        let end = rest.find(close).ok_or(XmlError::Malformed(what))?;
        let body = rest.get(..end).ok_or(XmlError::Malformed(what))?;
        self.position = self
            .position
            .saturating_add(end)
            .saturating_add(close.len());
        if !body.chars().all(is_xml_char) {
            return Err(XmlError::Malformed("character outside the XML Char set"));
        }
        Ok(body)
    }

    /// The whole document: prolog, one element, trailing misc.
    pub(super) fn document(mut self) -> Result<Vec<ElementData>, XmlError> {
        if self.peek() == Some(BYTE_ORDER_MARK) {
            self.bump();
        }
        if self.at(XML_DECLARATION_OPEN)
            && self
                .rest()
                .get(XML_DECLARATION_OPEN.len()..)
                .and_then(|after| after.chars().next())
                .is_some_and(|character| matches!(character, ' ' | '\t' | '\n' | '\r'))
        {
            self.xml_declaration()?;
        }
        self.misc()?;
        if self.at(DOCTYPE_OPEN) {
            return Err(XmlError::Unsupported("document type declaration"));
        }
        if self.peek() != Some('<') {
            return Err(XmlError::Malformed("no document element"));
        }
        self.content()?;
        self.misc()?;
        if self.position != self.text.len() {
            return Err(XmlError::Malformed("content after the document element"));
        }
        Ok(self.elements)
    }

    /// The XML declaration: version and an encoding, when named, of
    /// UTF-8 (XML 1.0 sec.2.8 and sec.4.3.3).
    fn xml_declaration(&mut self) -> Result<(), XmlError> {
        self.expect(XML_DECLARATION_OPEN, "XML declaration")?;
        let body = self.until(PI_CLOSE, "unterminated XML declaration")?;
        let mut declaration = Parser::new(body);
        let mut first = true;
        loop {
            let spaced = declaration.skip_whitespace();
            if declaration.position == body.len() {
                break;
            }
            if !spaced {
                return Err(XmlError::Malformed("XML declaration"));
            }
            let name = declaration.name_token()?;
            declaration.skip_whitespace();
            declaration.expect("=", "XML declaration")?;
            declaration.skip_whitespace();
            let value = declaration.quoted_literal()?;
            match name {
                "version" if first => {}
                "encoding" if !first => {
                    if !value.eq_ignore_ascii_case(ENCODING_UTF8) {
                        return Err(XmlError::Unsupported("an encoding other than UTF-8"));
                    }
                }
                "standalone" if !first => {}
                _ => return Err(XmlError::Malformed("XML declaration")),
            }
            first = false;
        }
        if first {
            return Err(XmlError::Malformed("XML declaration without a version"));
        }
        Ok(())
    }

    /// A quoted literal with no references, for the XML declaration.
    fn quoted_literal(&mut self) -> Result<&'a str, XmlError> {
        let quote = self.bump().ok_or(XmlError::Malformed("missing quote"))?;
        let close = match quote {
            '"' => "\"",
            '\'' => "'",
            _ => return Err(XmlError::Malformed("missing quote")),
        };
        self.until(close, "unterminated literal")
    }

    /// A run of name characters, colons included.
    fn name_token(&mut self) -> Result<&'a str, XmlError> {
        let start = self.position;
        match self.peek() {
            Some(character) if is_name_start(character) => {
                self.bump();
            }
            _ => return Err(XmlError::Malformed("name expected")),
        }
        while self
            .peek()
            .is_some_and(|character| is_name_char(character) || character == ':')
        {
            self.bump();
        }
        self.text
            .get(start..self.position)
            .ok_or(XmlError::Malformed("name expected"))
    }

    /// A `QName` (Namespaces in XML 1.0 sec.4): one optional prefix and
    /// a local part, both `NCName`s.
    pub(super) fn qualified_name(&mut self) -> Result<QualifiedName, XmlError> {
        let token = self.name_token()?;
        let mut parts = token.split(':');
        let (Some(first), second, None) = (parts.next(), parts.next(), parts.next()) else {
            return Err(XmlError::Malformed("name with more than one colon"));
        };
        let valid = |part: &str| part.chars().next().is_some_and(is_name_start);
        match second {
            None => Ok(QualifiedName {
                prefix: None,
                local: first.to_owned(),
            }),
            Some(local) if valid(first) && valid(local) => Ok(QualifiedName {
                prefix: Some(first.to_owned()),
                local: local.to_owned(),
            }),
            Some(_) => Err(XmlError::Malformed("empty name part")),
        }
    }

    /// Comments, processing instructions and whitespace outside the
    /// document element.
    fn misc(&mut self) -> Result<(), XmlError> {
        loop {
            self.skip_whitespace();
            if self.eat(COMMENT_OPEN) {
                self.comment_body()?;
            } else if self.at(PI_OPEN) {
                self.processing_instruction()?;
            } else {
                return Ok(());
            }
        }
    }

    /// The rest of a comment after its opening; `--` may not occur in
    /// it (XML 1.0 sec.2.5).
    fn comment_body(&mut self) -> Result<String, XmlError> {
        let body = self.until(COMMENT_CLOSE, "unterminated comment")?;
        if body.contains("--") || body.ends_with('-') {
            return Err(XmlError::Malformed("double hyphen in a comment"));
        }
        Ok(normalise_line_ends(body))
    }

    /// A processing instruction; its target may not be `xml` in any
    /// case (XML 1.0 sec.2.6).
    fn processing_instruction(&mut self) -> Result<Node, XmlError> {
        self.expect(PI_OPEN, "processing instruction")?;
        let target = self.name_token()?;
        if target.eq_ignore_ascii_case(PREFIX_XML) {
            return Err(XmlError::Malformed("misplaced XML declaration"));
        }
        if target.contains(':') {
            return Err(XmlError::Malformed(
                "colon in a processing instruction target",
            ));
        }
        let spaced = self.skip_whitespace();
        let data = self.until(PI_CLOSE, "unterminated processing instruction")?;
        if !spaced && !data.is_empty() {
            return Err(XmlError::Malformed("processing instruction target"));
        }
        Ok(Node::ProcessingInstruction {
            target: target.to_owned(),
            data: normalise_line_ends(data),
        })
    }

    /// The document element and everything inside it.
    fn content(&mut self) -> Result<(), XmlError> {
        self.start_tag()?;
        while let Some(&current) = self.open.last() {
            if self.eat(END_TAG_OPEN) {
                self.end_tag(current)?;
            } else if self.eat(COMMENT_OPEN) {
                let text = self.comment_body()?;
                self.push_node(current, Node::Comment(text))?;
            } else if self.eat(CDATA_OPEN) {
                let text = normalise_line_ends(self.until(CDATA_CLOSE, "unterminated CDATA")?);
                self.push_text(current, &text)?;
            } else if self.at(DOCTYPE_OPEN) {
                return Err(XmlError::Unsupported("document type declaration"));
            } else if self.at(PI_OPEN) {
                let node = self.processing_instruction()?;
                self.push_node(current, node)?;
            } else if self.at("<") {
                self.start_tag()?;
            } else {
                let text = self.character_data()?;
                self.push_text(current, &text)?;
            }
        }
        Ok(())
    }

    /// Character data up to the next markup.
    fn character_data(&mut self) -> Result<String, XmlError> {
        let mut out = String::new();
        loop {
            match self.peek() {
                None => return Err(XmlError::Malformed("unterminated element")),
                Some('<') => return Ok(out),
                Some('&') => out.push(self.reference()?),
                Some('\r') => {
                    self.bump();
                    self.eat("\n");
                    out.push('\n');
                }
                Some(_) => {
                    if self.at(CDATA_CLOSE) {
                        return Err(XmlError::Malformed("]]> in character data"));
                    }
                    let character = self.bump().ok_or(XmlError::Malformed("truncated"))?;
                    if !is_xml_char(character) {
                        return Err(XmlError::Malformed("character outside the XML Char set"));
                    }
                    out.push(character);
                }
            }
        }
    }

    /// A reference starting at `&` (XML 1.0 sec.4.1): one of the five
    /// predefined entities or a character reference.
    pub(super) fn reference(&mut self) -> Result<char, XmlError> {
        self.expect("&", "reference")?;
        let body = self.until(";", "unterminated reference")?;
        let resolved = match body {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ => {
                if let Some(digits) = body.strip_prefix(CHAR_REF_HEX) {
                    character_reference(digits, RADIX_HEX)
                } else if let Some(digits) = body.strip_prefix(CHAR_REF_DECIMAL) {
                    character_reference(digits, RADIX_DECIMAL)
                } else {
                    return Err(XmlError::Unsupported("entity reference"));
                }
            }
        };
        resolved.ok_or(XmlError::Malformed("character reference"))
    }
}

/// Resolve the digits of a character reference to a `Char`.
fn character_reference(digits: &str, radix: u32) -> Option<char> {
    if digits.is_empty() || !digits.chars().all(|digit| digit.is_digit(radix)) {
        return None;
    }
    u32::from_str_radix(digits, radix)
        .ok()
        .and_then(char::from_u32)
        .filter(|character| is_xml_char(*character))
}

/// End-of-line handling (XML 1.0 sec.2.11): CR LF and a lone CR both
/// become LF.
fn normalise_line_ends(text: &str) -> String {
    text.replace("\r\n", "\n").replace('\r', "\n")
}
