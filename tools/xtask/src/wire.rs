// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Mechanical checks for recognizable APDU fields. Reviewers verify the
//! cited clause, the encoding and the choice of specification terminology.

use syn::visit::Visit;
use syn::{Attribute, Expr, Lit, Meta};

pub(super) fn placeholder(name: &str) -> bool {
    let normalized = name.replace('_', "").to_ascii_uppercase();
    // A file-format MAGIC field can have meaning. MAGIC_42 carries only
    // the value, just like NUMBER_42 or LITERAL_0X2A.
    let numbered_alias = ["MAGIC", "CONST", "LITERAL"].iter().any(|stem| {
        normalized
            .strip_prefix(stem)
            .is_some_and(|tail| !tail.is_empty() && numeric_suffix(tail))
    });
    numbered_alias
        || normalized.is_empty()
        || ["FOO", "BAR", "VALUE", "NUMBER", "NUM", "MAGICNUMBER"]
            .iter()
            .any(|stem| normalized.strip_prefix(stem).is_some_and(numeric_suffix))
}

fn numeric_suffix(tail: &str) -> bool {
    tail.strip_prefix("0X").map_or_else(
        || tail.bytes().all(|b| b.is_ascii_digit()),
        |hex| hex.bytes().all(|b| b.is_ascii_hexdigit()),
    )
}

pub(super) fn requires_source(name: &str, attrs: &[Attribute], expr: &Expr) -> bool {
    let name = name.to_ascii_uppercase();
    let instruction = name.contains("INSTRUCTION_")
        && name.split('_').any(|part| {
            matches!(
                part,
                "APDU"
                    | "VERIFY"
                    | "SELECT"
                    | "MSE"
                    | "PSO"
                    | "AUTHENTICATE"
                    | "BINARY"
                    | "DATA"
                    | "RESPONSE"
            )
        });
    if !instruction
        && !name.split('_').any(|part| {
            matches!(
                part,
                "CLA" | "INS" | "P1" | "P2" | "SW" | "SW1" | "SW2" | "DO97" | "DO8E"
            )
        })
        && !matches!(
            name.as_str(),
            "GET_DATA" | "LE_MAX_READ" | "SELECT_BY_AID" | "EXTENDED_LC" | "EXTENDED_LE_ALL"
        )
    {
        return false;
    }
    let mut raw = RawValue(false);
    raw.visit_expr(expr);
    raw.0 && !attrs.iter().any(cites_standard)
}

struct RawValue(bool);

impl<'ast> Visit<'ast> for RawValue {
    fn visit_expr_macro(&mut self, _: &'ast syn::ExprMacro) {
        self.0 = true;
    }

    fn visit_expr_index(&mut self, index: &'ast syn::ExprIndex) {
        // A projection from a cited field does not introduce new wire bytes.
        self.visit_expr(&index.expr);
    }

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
        "ISO/IEC 7816-4",
        "ISO 7816-4",
        "ISO/IEC 7816-3",
        "ISO 7816-3",
        "BSI TR-03110",
        "FINEID S1",
        "ICAO 9303",
    ]
    .iter()
    .any(|reference| line.contains(reference))
}
