// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Lexer over a decoded PDF content stream.

use super::super::index::{COMMENT_MARK, HEX_RADIX, NAME_ESCAPE, NAME_ESCAPE_LEN, PdfValueParser};
use super::STACK_LIMIT;
use super::pdf::is_whitespace;

/// One content-stream operand, reduced to what occupancy needs.
pub(super) enum Operand {
    Number(f64),
    Name(Vec<u8>),
    /// A shown string, reduced to its byte count.
    Text(usize),
    Array(Vec<Self>),
    /// A dictionary or brace, carried only so operand counts line up.
    Opaque,
}

/// One lexed content token.
pub(super) enum Token {
    Operand(Operand),
    Operator(Vec<u8>),
    End,
}

/// Lexer over one decoded content stream.
pub(super) struct Tokens<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Tokens<'a> {
    pub(super) const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    /// The next token, or `None` when the stream cannot be lexed.
    pub(super) fn next(&mut self) -> Option<Token> {
        self.skip_trivia();
        let Some(&byte) = self.bytes.get(self.offset) else {
            return Some(Token::End);
        };
        match byte {
            b'[' => {
                self.offset = self.offset.saturating_add(1);
                self.array(1).map(Token::Operand)
            }
            b'(' => {
                self.offset = self.offset.saturating_add(1);
                self.literal_string().map(Token::Operand)
            }
            b'<' => {
                if self.bytes.get(self.offset.saturating_add(1)) == Some(&b'<') {
                    self.dictionary().map(Token::Operand)
                } else {
                    self.offset = self.offset.saturating_add(1);
                    self.hex_string().map(Token::Operand)
                }
            }
            b'/' => {
                self.offset = self.offset.saturating_add(1);
                Some(Token::Operand(Operand::Name(self.name())))
            }
            b'{' | b'}' => {
                self.offset = self.offset.saturating_add(1);
                Some(Token::Operand(Operand::Opaque))
            }
            b']' | b')' | b'>' => None,
            _ => self.atom(),
        }
    }

    fn skip_trivia(&mut self) {
        while let Some(&byte) = self.bytes.get(self.offset) {
            if is_whitespace(&byte) {
                self.offset = self.offset.saturating_add(1);
            } else if byte == COMMENT_MARK {
                while self
                    .bytes
                    .get(self.offset)
                    .is_some_and(|byte| *byte != b'\n' && *byte != b'\r')
                {
                    self.offset = self.offset.saturating_add(1);
                }
            } else {
                return;
            }
        }
    }

    /// An array of operands, after its opening bracket.
    fn array(&mut self, depth: usize) -> Option<Operand> {
        if depth > STACK_LIMIT {
            return None;
        }
        let mut elements = Vec::new();
        loop {
            self.skip_trivia();
            if self.bytes.get(self.offset) == Some(&b']') {
                self.offset = self.offset.saturating_add(1);
                return Some(Operand::Array(elements));
            }
            if self.bytes.get(self.offset) == Some(&b'[') {
                self.offset = self.offset.saturating_add(1);
                elements.push(self.array(depth.saturating_add(1))?);
                continue;
            }
            match self.next()? {
                Token::Operand(operand) => elements.push(operand),
                // An operator inside an array, or a truncated one, is
                // not content this module can trust.
                Token::Operator(_) | Token::End => return None,
            }
            if elements.len() > STACK_LIMIT {
                return None;
            }
        }
    }

    /// A literal string, after its opening parenthesis, as a byte
    /// count that can only overstate the shown glyphs.
    fn literal_string(&mut self) -> Option<Operand> {
        let start = self.offset;
        let mut depth = 1_usize;
        while let Some(&byte) = self.bytes.get(self.offset) {
            self.offset = self.offset.saturating_add(1);
            match byte {
                b'\\' => self.offset = self.offset.saturating_add(1),
                b'(' => depth = depth.saturating_add(1),
                b')' => {
                    depth = depth.checked_sub(1)?;
                    if depth == 0 {
                        let span = self.offset.saturating_sub(start).saturating_sub(1);
                        return Some(Operand::Text(span));
                    }
                }
                _ => {}
            }
        }
        None
    }

    /// A hex string, after its opening bracket.
    fn hex_string(&mut self) -> Option<Operand> {
        let mut digits = 0_usize;
        while let Some(&byte) = self.bytes.get(self.offset) {
            self.offset = self.offset.saturating_add(1);
            if byte == b'>' {
                return Some(Operand::Text(digits.div_ceil(2)));
            }
            if PdfValueParser::hex_digit(byte).is_some() {
                digits = digits.saturating_add(1);
            }
        }
        None
    }

    /// A dictionary operand, kept only for operand counting.
    fn dictionary(&mut self) -> Option<Operand> {
        let mut parser = PdfValueParser::new(self.bytes.get(self.offset..)?);
        parser.skip_trivia();
        parser.dictionary(1).ok()?;
        self.offset = self.offset.saturating_add(parser.offset);
        Some(Operand::Opaque)
    }

    /// A name's bytes, after its slash, decoding `#xx` escapes.
    fn name(&mut self) -> Vec<u8> {
        let mut decoded = Vec::new();
        while let Some(&byte) = self.bytes.get(self.offset) {
            if is_whitespace(&byte) || PdfValueParser::is_delimiter(byte) {
                break;
            }
            if byte == NAME_ESCAPE {
                let high = self
                    .bytes
                    .get(self.offset.saturating_add(1))
                    .copied()
                    .and_then(PdfValueParser::hex_digit);
                let low = self
                    .bytes
                    .get(self.offset.saturating_add(2))
                    .copied()
                    .and_then(PdfValueParser::hex_digit);
                if let (Some(high), Some(low)) = (high, low) {
                    decoded.push(high.saturating_mul(HEX_RADIX).saturating_add(low));
                    self.offset = self.offset.saturating_add(NAME_ESCAPE_LEN);
                    continue;
                }
            }
            decoded.push(byte);
            self.offset = self.offset.saturating_add(1);
        }
        decoded
    }

    /// A number or an operator.
    fn atom(&mut self) -> Option<Token> {
        let start = self.offset;
        while self
            .bytes
            .get(self.offset)
            .is_some_and(|byte| !is_whitespace(byte) && !PdfValueParser::is_delimiter(*byte))
        {
            self.offset = self.offset.saturating_add(1);
        }
        if start == self.offset {
            return None;
        }
        let atom = &self.bytes[start..self.offset];
        let number = core::str::from_utf8(atom)
            .ok()
            .and_then(|text| text.parse::<f64>().ok());
        match number {
            Some(value) if value.is_finite() => Some(Token::Operand(Operand::Number(value))),
            Some(_) => None,
            None => Some(Token::Operator(atom.to_vec())),
        }
    }
}
