// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Mechanical checks for recognizable APDU fields. Reviewers verify the
//! cited clause, the encoding and the choice of specification terminology.

use syn::visit::Visit;
use syn::{Attribute, Expr, Lit, Meta};

pub(super) fn placeholder(name: &str) -> bool {
    let stem = name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '_');
    matches!(
        stem,
        "" | "FOO" | "BAR" | "VALUE" | "NUMBER" | "NUM" | "MAGIC_NUMBER"
    )
}

pub(super) fn requires_source(name: &str, attrs: &[Attribute], expr: &Expr) -> bool {
    if !matches!(
        name.split('_').next(),
        Some("CLA" | "INS" | "P1" | "P2" | "SW" | "SW1" | "SW2" | "DO97" | "DO8E")
    ) {
        return false;
    }
    let mut raw = RawValue(false);
    raw.visit_expr(expr);
    raw.0 && !attrs.iter().any(cites_standard)
}

struct RawValue(bool);

impl<'ast> Visit<'ast> for RawValue {
    fn visit_lit(&mut self, literal: &'ast Lit) {
        self.0 |= matches!(literal, Lit::Int(_) | Lit::Byte(_) | Lit::ByteStr(_));
    }
}

fn cites_standard(attr: &Attribute) -> bool {
    if !attr.path().is_ident("doc") {
        return false;
    }
    let Meta::NameValue(meta) = &attr.meta else {
        return false;
    };
    let Expr::Lit(doc) = &meta.value else {
        return false;
    };
    let Lit::Str(text) = &doc.lit else {
        return false;
    };
    let line = text.value();
    [
        "ISO/IEC 7816-",
        "ISO 7816-",
        "BSI TR-03110",
        "FINEID S1",
        "ICAO 9303",
    ]
    .iter()
    .any(|reference| line.contains(reference))
}
