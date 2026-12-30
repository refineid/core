// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Repository policy tasks.

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{self, Command};

use proc_macro2::{Spacing, Span, TokenStream, TokenTree};
use rustc_lexer::TokenKind;
use sha2::{Digest, Sha256};
use syn::ext::IdentExt;
use syn::parse::Parser;
use syn::punctuated::Punctuated;
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{
    Attribute, Expr, ExprAsync, ExprClosure, ImplItemConst, Item, ItemConst, ItemMacro, ItemStatic,
    ItemUse, Lit, LitByte, LitByteStr, LitCStr, LitChar, LitFloat, LitInt, LitStr, Macro, Meta,
    TraitItemConst, UseTree, Variant,
};
use walkdir::{DirEntry, WalkDir};

mod wire;

const USAGE_EXIT_CODE: i32 = 2;
const POLICY_EXIT_CODE: i32 = 1;

fn main() {
    let mut args = std::env::args_os().skip(1);
    let command = args.next();
    let result = match (
        command.as_deref().and_then(OsStr::to_str),
        args.next(),
        args.next(),
    ) {
        (Some("check-magic-numbers"), None, None) => {
            workspace_root().and_then(|root| check_magic_numbers(&root))
        }
        (Some("check-rust-tree"), Some(path), None) => check_rust_tree(Path::new(&path)),
        _ => {
            eprintln!(
                "usage: cargo run -p xtask -- check-magic-numbers | check-rust-tree <source-directory>"
            );
            process::exit(USAGE_EXIT_CODE);
        }
    };
    if let Err(error) = result {
        eprintln!("{error}");
        process::exit(POLICY_EXIT_CODE);
    }
}

/// The workspace this run checks: two directories above the manifest
/// `cargo run` names at run time, never the one compiled in, so a
/// binary built in one checkout and reused from another, as a shared
/// target directory allows, still checks the checkout it runs in.
fn workspace_root() -> Result<PathBuf, String> {
    let manifest_dir = std::env::var_os("CARGO_MANIFEST_DIR")
        .ok_or_else(|| "CARGO_MANIFEST_DIR is not set (run xtask via cargo run)".to_owned())?;
    Path::new(&manifest_dir)
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .ok_or_else(|| {
            format!(
                "CARGO_MANIFEST_DIR '{}' is not nested under tools/xtask",
                Path::new(&manifest_dir).display()
            )
        })
}

/// DER certificate bytes may coincide with escape sequences. The reference
/// stamp streams encode WinAnsi glyphs as PDF octal escapes. Check those exact
/// independent inputs byte-for-byte by digest, including their presence.
/// No other file inherits this treatment from its extension or directory.
const REFERENCE_DATA: &[(&str, &str)] = &[
    (
        "crates/doc-sign/test-vectors/sectigo-qualified-tsa-ca-r35.der",
        "cd0a3e00a1bdae3a159fa9e3d70f8e664f560fdce16357cbe440ed0b0d88244f",
    ),
    (
        "crates/doc-sign/test-vectors/sectigo-qualified-tsa-signer-3.der",
        "4ffc3bcb2da5c1623a5e98714df0c4e9ca622db07cb0eb6b2083388a0602029d",
    ),
    (
        "crates/doc-sign/test-vectors/verification-stamp-english.txt",
        "fe978232a8654cb3e75d47dcd392b18cba5b4c78deda1e15013436d4fb01ce65",
    ),
    (
        "crates/doc-sign/test-vectors/verification-stamp-estonian.txt",
        "2f737229fe53a2eefed5d7699882d66cc8b163a33959019aeb3603c167a4df0e",
    ),
    (
        "crates/doc-sign/test-vectors/verification-stamp-finnish.txt",
        "73c4c27ca33d668bdf9f40050ae645b517cc47e0767b13622c859d6204f89c84",
    ),
    (
        "crates/doc-sign/test-vectors/verification-stamp-swedish.txt",
        "06b151bee6365d3a301dcba0f4c2346cc5f52d618b31b53955b5c4d0f3c471a3",
    ),
];

fn verify_reference_data(relative: &Path, bytes: &[u8]) -> Result<bool, String> {
    let Some((name, expected)) = REFERENCE_DATA
        .iter()
        .find(|(name, _)| relative == Path::new(name))
    else {
        return Ok(false);
    };
    let mut digest = String::new();
    for byte in Sha256::digest(bytes) {
        use std::fmt::Write as _;
        write!(&mut digest, "{byte:02x}").map_err(|error| error.to_string())?;
    }
    if digest != *expected {
        return Err(format!(
            "reference data changed: {name}. Review the independent fixture and its digest together"
        ));
    }
    Ok(true)
}

fn check_magic_numbers(root: &Path) -> Result<(), String> {
    validate_cargo_targets(root)?;

    let mut all_violations = Vec::new();
    let mut verified = 0_usize;
    for entry in WalkDir::new(root)
        .into_iter()
        .filter_entry(|entry| is_source_tree_entry(root, entry))
    {
        let entry = entry.map_err(|error| format!("cannot walk source tree: {error}"))?;
        reject_source_tree_symlink(&entry)?;
        if !entry.file_type().is_file() || is_policy_exempt_path(root, entry.path()) {
            continue;
        }
        let bytes = fs::read(entry.path())
            .map_err(|error| format!("cannot read {}: {error}", entry.path().display()))?;
        if entry.path().extension() == Some(OsStr::new("rs")) {
            let relative = entry
                .path()
                .strip_prefix(root)
                .map_err(|error| error.to_string())?;
            all_violations.extend(inspect_source(relative, &bytes)?);
        } else if !is_markdown_doc(entry.path()) {
            let relative = entry
                .path()
                .strip_prefix(root)
                .map_err(|error| error.to_string())?;
            if verify_reference_data(relative, &bytes)? {
                verified += 1;
            } else {
                inspect_non_rust_bytes(entry.path(), &bytes, &mut all_violations);
            }
        }
    }

    if verified != REFERENCE_DATA.len() {
        return Err("missing required document-signing reference data".to_owned());
    }
    report_violations(all_violations)
}

fn inspect_source(path: &Path, bytes: &[u8]) -> Result<Vec<Violation>, String> {
    let source = str::from_utf8(bytes)
        .map_err(|error| format!("{} is not UTF-8: {error}", path.display()))?;
    let syntax = syn::parse_file(source)
        .map_err(|error| format!("cannot parse {}: {error}", path.display()))?;
    let mut visitor = MagicNumberVisitor::new(path);
    inspect_rust_comments(path, source, &mut visitor.violations);
    visitor.visit_file(&syntax);
    Ok(visitor.violations)
}

/// Platform repositories have their own Cargo manifests and non-Rust
/// assets. Apply the same Rust visitor to all of their authored Rust,
/// without granting Core-specific macro paths or fixture exceptions.
fn check_rust_tree(root: &Path) -> Result<(), String> {
    if !root.is_dir() || root.is_symlink() {
        return Err("expected a Rust source directory".to_owned());
    }
    let mut seen = false;
    let mut violations = Vec::new();
    for entry in WalkDir::new(root) {
        let entry = entry.map_err(|error| error.to_string())?;
        reject_source_tree_symlink(&entry)?;
        if entry.file_type().is_file() && entry.path().extension() == Some(OsStr::new("rs")) {
            seen = true;
            let relative = entry
                .path()
                .strip_prefix(root)
                .map_err(|error| error.to_string())?;
            let path = Path::new("platform").join(relative);
            let bytes = fs::read(entry.path())
                .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
            violations.extend(inspect_source(&path, &bytes)?);
        }
    }
    if !seen {
        return Err("no Rust sources found".to_owned());
    }
    report_violations(violations)
}

fn report_violations(mut all_violations: Vec<Violation>) -> Result<(), String> {
    if all_violations.is_empty() {
        println!("magic-number policy: clean");
        return Ok(());
    }

    all_violations.sort_by(|left, right| {
        left.path
            .cmp(&right.path)
            .then(left.line.cmp(&right.line))
            .then(left.column.cmp(&right.column))
    });
    for violation in &all_violations {
        let location = format!(
            "{}:{}:{}",
            violation.path.display(),
            violation.line,
            violation.column
        );
        match &violation.kind {
            ViolationKind::MissingWireSource(name) => {
                eprintln!("{location}: cite the primary APDU source on {name}");
            }
            ViolationKind::AnonymousLiteral(_) => {
                eprintln!("{location}: anonymous numeric spelling");
            }
            ViolationKind::SourceIndirection(form) => {
                eprintln!("{location}: source indirection `{form}` is prohibited");
            }
            ViolationKind::TextNumericSpelling(form) => {
                eprintln!("{location}: {form} in untyped text or a comment is prohibited");
            }
        }
    }
    Err(format!(
        "magic-number policy rejected {} issue(s); name the domain concept",
        all_violations.len()
    ))
}

fn validate_cargo_targets(root: &Path) -> Result<(), String> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let output = Command::new(cargo)
        .arg("metadata")
        .arg("--format-version=1")
        .arg("--locked")
        .arg("--manifest-path")
        .arg(root.join("Cargo.toml"))
        .output()
        .map_err(|error| format!("cannot run cargo metadata: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "cargo metadata failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }

    let metadata: serde_json::Value = serde_json::from_slice(&output.stdout)
        .map_err(|error| format!("cannot parse cargo metadata: {error}"))?;
    validate_cargo_metadata(root, &metadata)
}

fn validate_cargo_metadata(root: &Path, metadata: &serde_json::Value) -> Result<(), String> {
    let packages = metadata
        .get("packages")
        .and_then(serde_json::Value::as_array)
        .ok_or("cargo metadata omitted packages")?;

    for package in packages {
        let manifest = package
            .get("manifest_path")
            .and_then(serde_json::Value::as_str)
            .ok_or("cargo metadata package omitted manifest_path")?;
        let manifest = Path::new(manifest);
        let is_path_package = package.get("source").is_none_or(serde_json::Value::is_null);
        if is_path_package && !manifest.starts_with(root) {
            return Err(format!(
                "Cargo path dependency must remain inside the repository: {}",
                manifest.display()
            ));
        }
        let targets = package
            .get("targets")
            .and_then(serde_json::Value::as_array)
            .ok_or("cargo metadata package omitted targets")?;
        for target in targets {
            let source = target
                .get("src_path")
                .and_then(serde_json::Value::as_str)
                .ok_or("cargo metadata target omitted src_path")?;
            let source = Path::new(source);
            if is_path_package || source.starts_with(root) {
                validate_cargo_target_source(root, source)?;
                let doctest = target
                    .get("doctest")
                    .and_then(serde_json::Value::as_bool)
                    .ok_or("cargo metadata target omitted doctest")?;
                reject_executable_doctests(source, doctest)?;
            }
        }
    }
    Ok(())
}

fn reject_executable_doctests(source: &Path, enabled: bool) -> Result<(), String> {
    if enabled {
        return Err(format!(
            "Executable doctests are prohibited for policy-visible targets: {}",
            source.display()
        ));
    }
    Ok(())
}

fn validate_cargo_target_source(root: &Path, source: &Path) -> Result<(), String> {
    if !source.starts_with(root)
        || source.extension() != Some(OsStr::new("rs"))
        || is_ignored_root_path(root, source)
    {
        return Err(format!(
            "Cargo target source must be an in-repository .rs file: {}",
            source.display()
        ));
    }
    Ok(())
}

/// Markdown prose documents may show illustrative radix/hex examples.
/// Symlinks to Markdown paths are still rejected before this check.
fn is_markdown_doc(path: &Path) -> bool {
    path.extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("md"))
}

fn is_source_tree_entry(root: &Path, entry: &DirEntry) -> bool {
    !is_ignored_root_path(root, entry.path())
}

fn reject_source_tree_symlink(entry: &DirEntry) -> Result<(), String> {
    if entry.file_type().is_symlink() {
        return Err(format!(
            "source-tree symlinks are prohibited: {}",
            entry.path().display()
        ));
    }
    Ok(())
}

fn is_ignored_root_path(root: &Path, path: &Path) -> bool {
    let Ok(relative) = path.strip_prefix(root) else {
        return false;
    };
    // The lock file is generated, not authored; its dependency checksums
    // are hex strings that can contain radix-prefix lookalikes.
    if relative == Path::new("Cargo.lock") {
        return true;
    }
    if FUZZ_GENERATED_PATHS
        .iter()
        .any(|generated| relative.starts_with(generated))
    {
        return true;
    }
    matches!(
        relative.components().next(),
        Some(std::path::Component::Normal(name))
            if name == OsStr::new(".git") || name == OsStr::new("target")
    )
}

/// Output cargo-fuzz writes inside the fuzz workspace: its build directory,
/// lock file, the corpora and crash artifacts libFuzzer generates, and
/// coverage data. None of it is authored source.
const FUZZ_GENERATED_PATHS: &[&str] = &[
    "fuzz/target",
    "fuzz/Cargo.lock",
    "fuzz/corpus",
    "fuzz/artifacts",
    "fuzz/coverage",
];

/// Only the published specifications and their non-Rust conformance data
/// contain literal protocol examples. Rust sources are checked everywhere.
fn is_policy_exempt_path(root: &Path, path: &Path) -> bool {
    path.extension() != Some(OsStr::new("rs"))
        && path
            .strip_prefix(root)
            .is_ok_and(|relative| relative.starts_with("Documentation/protocols"))
}

#[derive(Debug, PartialEq, Eq)]
struct Violation {
    path: PathBuf,
    line: usize,
    column: usize,
    kind: ViolationKind,
}

#[derive(Debug, PartialEq, Eq)]
enum ViolationKind {
    AnonymousLiteral(String),
    MissingWireSource(String),
    SourceIndirection(&'static str),
    TextNumericSpelling(&'static str),
}

fn inspect_non_rust_bytes(path: &Path, bytes: &[u8], violations: &mut Vec<Violation>) {
    inspect_numeric_bytes(path, bytes, 1, 0, violations);
}

fn inspect_rust_comments(path: &Path, source: &str, violations: &mut Vec<Violation>) {
    if let Some(shebang_length) = rustc_lexer::strip_shebang(source) {
        inspect_numeric_bytes(path, &source.as_bytes()[..shebang_length], 1, 0, violations);
    }
    let mut offset = 0;
    let mut line = 1;
    let mut column = 0;
    for token in rustc_lexer::tokenize(source) {
        let token_end = offset + token.len;
        let token_text = &source.as_bytes()[offset..token_end];
        if matches!(
            token.kind,
            TokenKind::LineComment | TokenKind::BlockComment { .. }
        ) {
            inspect_numeric_bytes(path, token_text, line, column, violations);
        }
        advance_location(token_text, &mut line, &mut column);
        offset = token_end;
    }
}

fn inspect_numeric_bytes(
    path: &Path,
    bytes: &[u8],
    mut line: usize,
    mut column: usize,
    violations: &mut Vec<Violation>,
) {
    let mut at = 0;
    while at < bytes.len() {
        if let Some((width, form)) = numeric_spelling_at(bytes, at) {
            violations.push(Violation {
                path: path.to_path_buf(),
                line,
                column,
                kind: ViolationKind::TextNumericSpelling(form),
            });
            advance_location(&bytes[at..at + width], &mut line, &mut column);
            at += width;
        } else {
            advance_location(&bytes[at..at + 1], &mut line, &mut column);
            at += 1;
        }
    }
}

fn advance_location(bytes: &[u8], line: &mut usize, column: &mut usize) {
    for byte in bytes {
        if *byte == b'\n' {
            *line += 1;
            *column = 0;
        } else {
            *column += 1;
        }
    }
}

fn is_word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

const RADIX_SPECIFIER_WIDTH: usize = 2;

fn is_binary_literal(bytes: &[u8], at: usize) -> bool {
    let rest = match bytes.get(at..) {
        Some(rest) => rest,
        None => return false,
    };
    if !matches!(rest, [b'0', b'b' | b'B', b'0' | b'1', ..]) {
        return false;
    }
    let mut end = at;
    while end < bytes.len() && is_word_byte(bytes[end]) {
        end += 1;
    }
    let word = &bytes[at..end];
    let after_prefix = &word[RADIX_SPECIFIER_WIDTH..];

    const SUFFIXES: &[&[u8]] = &[
        b"usize", b"isize", b"u128", b"i128", b"u64", b"i64", b"u32", b"i32", b"u16", b"i16",
        b"u8", b"i8",
    ];
    let mut digits = after_prefix;
    for suffix in SUFFIXES {
        if digits.ends_with(suffix) {
            digits = &digits[..digits.len() - suffix.len()];
            break;
        }
    }
    !digits.is_empty() && digits.iter().all(|&b| b == b'0' || b == b'1' || b == b'_')
}

fn is_octal_literal(bytes: &[u8], at: usize) -> bool {
    let rest = match bytes.get(at..) {
        Some(rest) => rest,
        None => return false,
    };
    if !matches!(rest, [b'0', b'o' | b'O', b'0'..=b'7', ..]) {
        return false;
    }
    let mut end = at;
    while end < bytes.len() && is_word_byte(bytes[end]) {
        end += 1;
    }
    let word = &bytes[at..end];
    let after_prefix = &word[RADIX_SPECIFIER_WIDTH..];

    const SUFFIXES: &[&[u8]] = &[
        b"usize", b"isize", b"u128", b"i128", b"u64", b"i64", b"u32", b"i32", b"u16", b"i16",
        b"u8", b"i8",
    ];
    let mut digits = after_prefix;
    for suffix in SUFFIXES {
        if digits.ends_with(suffix) {
            digits = &digits[..digits.len() - suffix.len()];
            break;
        }
    }
    !digits.is_empty() && digits.iter().all(|&b| matches!(b, b'0'..=b'7' | b'_'))
}

fn numeric_spelling_at(bytes: &[u8], at: usize) -> Option<(usize, &'static str)> {
    const RADIX_PREFIX_WIDTH: usize = 3;
    const HEX_ESCAPE_WIDTH: usize = 4;
    const UNICODE_ESCAPE_PREFIX_WIDTH: usize = 4;
    const JSON_UNICODE_ESCAPE_WIDTH: usize = 6;
    const LONG_UNICODE_ESCAPE_WIDTH: usize = 10;
    const OCTAL_ESCAPE_PREFIX_WIDTH: usize = 2;
    const ESCAPE_PREFIX_WIDTH: usize = 2;

    let rest = bytes.get(at..)?;

    let at_word_boundary = at == 0 || !is_word_byte(bytes[at - 1]);
    if at_word_boundary {
        match rest {
            [b'0', b'x' | b'X', digit, ..] if digit.is_ascii_hexdigit() => {
                return Some((RADIX_PREFIX_WIDTH, "radix numeric spelling"));
            }
            [b'0', b'b' | b'B', ..] if is_binary_literal(bytes, at) => {
                return Some((RADIX_PREFIX_WIDTH, "radix numeric spelling"));
            }
            [b'0', b'o' | b'O', ..] if is_octal_literal(bytes, at) => {
                return Some((RADIX_PREFIX_WIDTH, "radix numeric spelling"));
            }
            _ => {}
        }
    }

    match rest {
        [b'\\', b'x', high, low, ..] if high.is_ascii_hexdigit() && low.is_ascii_hexdigit() => {
            Some((HEX_ESCAPE_WIDTH, "numeric escape"))
        }
        [b'\\', b'u', b'{', digit, ..] if digit.is_ascii_hexdigit() => {
            Some((UNICODE_ESCAPE_PREFIX_WIDTH, "numeric escape"))
        }
        [b'\\', b'u', first, second, third, fourth, ..]
            if [first, second, third, fourth]
                .iter()
                .all(|digit| digit.is_ascii_hexdigit()) =>
        {
            Some((JSON_UNICODE_ESCAPE_WIDTH, "numeric escape"))
        }
        [b'\\', b'U', digits @ ..]
            if digits.len() >= LONG_UNICODE_ESCAPE_WIDTH - ESCAPE_PREFIX_WIDTH =>
        {
            let digits = &digits[..LONG_UNICODE_ESCAPE_WIDTH - ESCAPE_PREFIX_WIDTH];
            if digits.iter().all(|digit| digit.is_ascii_hexdigit()) {
                Some((LONG_UNICODE_ESCAPE_WIDTH, "numeric escape"))
            } else {
                None
            }
        }
        [b'\\', b'0'..=b'7', ..] => Some((OCTAL_ESCAPE_PREFIX_WIDTH, "numeric escape")),
        _ => None,
    }
}

struct MagicNumberVisitor<'path> {
    path: &'path Path,
    named_value_depth: usize,
    violations: Vec<Violation>,
}

impl<'path> MagicNumberVisitor<'path> {
    fn new(path: &'path Path) -> Self {
        Self {
            path,
            named_value_depth: 0,
            violations: Vec::new(),
        }
    }

    fn visit_named_value(&mut self, expression: &Expr) {
        self.named_value_depth += 1;
        self.visit_expr(expression);
        self.named_value_depth -= 1;
    }

    fn visit_constant_value(&mut self, ident: &syn::Ident, attrs: &[Attribute], expression: &Expr) {
        let name = ident.unraw().to_string();
        if wire::requires_source(&name, attrs, expression) {
            self.record(ident.span(), ViolationKind::MissingWireSource(name.clone()));
        }
        if wire::placeholder(&name) {
            self.visit_expr(expression);
        } else {
            self.visit_named_value(expression);
        }
    }

    fn record(&mut self, span: Span, kind: ViolationKind) {
        let start = span.start();
        self.violations.push(Violation {
            path: self.path.to_path_buf(),
            line: start.line,
            column: start.column,
            kind,
        });
    }

    fn inspect_integer(&mut self, literal: &LitInt) {
        if self.named_value_depth > 0 || is_tier_zero_literal(literal) {
            return;
        }
        self.record(
            literal.span(),
            ViolationKind::AnonymousLiteral(literal.to_string()),
        );
    }

    fn inspect_float(&mut self, literal: &LitFloat) {
        if self.named_value_depth == 0 {
            self.record(
                literal.span(),
                ViolationKind::AnonymousLiteral(literal.to_string()),
            );
        }
    }

    fn inspect_encoded_literal(&mut self, span: Span, spelling: String, decoded: Option<&[u8]>) {
        if self.named_value_depth == 0
            && (contains_numeric_spelling(&spelling)
                || decoded.is_some_and(is_anonymous_decimal_bytes))
        {
            self.record(span, ViolationKind::AnonymousLiteral(spelling));
        }
    }

    fn inspect_literal(&mut self, literal: Lit) {
        match literal {
            Lit::Int(integer) => self.inspect_integer(&integer),
            Lit::Float(float) => self.inspect_float(&float),
            Lit::Byte(byte) => {
                self.inspect_encoded_literal(byte.span(), byte.token().to_string(), None);
            }
            Lit::ByteStr(bytes) => {
                let decoded = bytes.value();
                self.inspect_encoded_literal(
                    bytes.span(),
                    bytes.token().to_string(),
                    Some(&decoded),
                );
            }
            Lit::CStr(text) => {
                let decoded = text.value();
                self.inspect_encoded_literal(
                    text.span(),
                    text.token().to_string(),
                    Some(decoded.as_bytes()),
                );
            }
            Lit::Char(character) => {
                self.inspect_encoded_literal(character.span(), character.token().to_string(), None);
            }
            Lit::Str(text) => {
                let decoded = text.value();
                self.inspect_encoded_literal(
                    text.span(),
                    text.token().to_string(),
                    Some(decoded.as_bytes()),
                );
            }
            Lit::Bool(_) | Lit::Verbatim(_) => {}
            _ => {}
        }
    }

    fn inspect_tokens(&mut self, tokens: TokenStream) {
        const TOKEN_PAIR_WIDTH: usize = 2;

        let tokens: Vec<_> = tokens.into_iter().collect();
        for (index, pair) in tokens.windows(TOKEN_PAIR_WIDTH).enumerate() {
            if let [TokenTree::Ident(ident), TokenTree::Punct(punctuation)] = pair {
                let name = normalized_ident(ident);
                // A joint `!` opens the `!=` operator, not a macro call.
                if punctuation.as_char() == '!' && punctuation.spacing() == Spacing::Alone {
                    let is_qualified = index > 0
                        && matches!(
                            tokens.get(index - 1),
                            Some(TokenTree::Punct(previous)) if previous.as_char() == ':'
                        );
                    if name == "include" {
                        self.record(
                            ident.span(),
                            ViolationKind::SourceIndirection("macro-generated include!"),
                        );
                    } else if is_qualified && nested_jni_call(self.path, &tokens, index) {
                        // Each argument group is still traversed below.
                    } else if is_qualified || !is_trusted_macro_name(&name) {
                        self.record(
                            ident.span(),
                            ViolationKind::SourceIndirection("nested unapproved opaque macro"),
                        );
                    }
                } else if name == "path" && punctuation.as_char() == '=' {
                    self.record(
                        ident.span(),
                        ViolationKind::SourceIndirection("macro-generated path attribute"),
                    );
                }
            }
        }
        for token in tokens {
            match token {
                TokenTree::Group(group) => self.inspect_tokens(group.stream()),
                TokenTree::Literal(literal) => self.inspect_literal(Lit::new(literal)),
                TokenTree::Ident(_) | TokenTree::Punct(_) => {}
            }
        }
    }

    fn inspect_use_tree(&mut self, tree: &UseTree, root_crate: Option<&str>) {
        match tree {
            UseTree::Path(path) => {
                if ident_is(&path.ident, "include") {
                    self.record(
                        path.ident.span(),
                        ViolationKind::SourceIndirection("include! import"),
                    );
                }
                let path_root = normalized_ident(&path.ident);
                let effective_root = root_crate.unwrap_or(path_root.as_str());
                self.inspect_use_tree(&path.tree, Some(effective_root));
            }
            UseTree::Name(name) => {
                let ident = normalized_ident(&name.ident);
                if ident == "include" {
                    self.record(
                        name.ident.span(),
                        ViolationKind::SourceIndirection("include! import"),
                    );
                } else if is_reserved_macro_binding(&ident) {
                    self.record(
                        name.ident.span(),
                        ViolationKind::SourceIndirection("trusted macro name import"),
                    );
                } else if is_reserved_builtin_derive_name(&ident)
                    && !matches!(root_crate, Some("core" | "std"))
                {
                    self.record(
                        name.ident.span(),
                        ViolationKind::SourceIndirection("trusted derive name import"),
                    );
                }
            }
            UseTree::Rename(rename) => {
                let ident = normalized_ident(&rename.ident);
                let alias = normalized_ident(&rename.rename);
                if ident == "include" {
                    self.record(
                        rename.ident.span(),
                        ViolationKind::SourceIndirection("include! import"),
                    );
                }
                if is_reserved_macro_binding(&alias) {
                    self.record(
                        rename.rename.span(),
                        ViolationKind::SourceIndirection("trusted macro name alias"),
                    );
                }
                if is_reserved_builtin_derive_name(&alias)
                    && !matches!(root_crate, Some("core" | "std"))
                {
                    self.record(
                        rename.rename.span(),
                        ViolationKind::SourceIndirection("trusted derive name alias"),
                    );
                }
            }
            UseTree::Glob(glob) => self.record(
                glob.star_token.span(),
                ViolationKind::SourceIndirection("glob import"),
            ),
            UseTree::Group(group) => {
                for item in &group.items {
                    self.inspect_use_tree(item, root_crate);
                }
            }
        }
    }

    fn inspect_derive_attribute(&mut self, attribute: &Attribute) {
        let Meta::List(list) = &attribute.meta else {
            self.record(
                attribute.span(),
                ViolationKind::SourceIndirection("malformed derive attribute"),
            );
            return;
        };
        let parser = Punctuated::<syn::Path, syn::token::Comma>::parse_terminated;
        let Ok(derives) = parser.parse2(list.tokens.clone()) else {
            self.record(
                attribute.span(),
                ViolationKind::SourceIndirection("unparsed derive attribute"),
            );
            return;
        };
        for derive in derives {
            if !is_trusted_derive(&derive) {
                self.record(
                    derive.span(),
                    ViolationKind::SourceIndirection("unapproved derive macro"),
                );
            }
        }
    }
}

impl<'ast> Visit<'ast> for MagicNumberVisitor<'_> {
    fn visit_item(&mut self, node: &'ast Item) {
        if let Item::ExternCrate(item) = node {
            let name = item.rename.as_ref().map_or(&item.ident, |(_, alias)| alias);
            if ident_is(name, "jni") && !ident_is(&item.ident, "jni") {
                self.record(
                    name.span(),
                    ViolationKind::SourceIndirection("JNI dependency alias"),
                );
            }
        }
        let outer_depth = self.named_value_depth;
        self.named_value_depth = 0;
        visit::visit_item(self, node);
        self.named_value_depth = outer_depth;
    }

    fn visit_item_macro(&mut self, node: &'ast ItemMacro) {
        if let Some(ident) = &node.ident
            && is_reserved_macro_binding(&normalized_ident(ident))
        {
            self.record(
                ident.span(),
                ViolationKind::SourceIndirection("trusted macro name definition"),
            );
        }
        visit::visit_item_macro(self, node);
    }

    fn visit_item_use(&mut self, node: &'ast ItemUse) {
        self.inspect_use_tree(&node.tree, None);
        visit::visit_item_use(self, node);
    }

    fn visit_expr_closure(&mut self, node: &'ast ExprClosure) {
        let outer_depth = self.named_value_depth;
        self.named_value_depth = 0;
        visit::visit_expr_closure(self, node);
        self.named_value_depth = outer_depth;
    }

    fn visit_expr_async(&mut self, node: &'ast ExprAsync) {
        let outer_depth = self.named_value_depth;
        self.named_value_depth = 0;
        visit::visit_expr_async(self, node);
        self.named_value_depth = outer_depth;
    }

    fn visit_attribute(&mut self, node: &'ast Attribute) {
        let outer_depth = self.named_value_depth;
        self.named_value_depth = 0;
        if path_is_ident(node.path(), "path") {
            self.record(
                node.path().span(),
                ViolationKind::SourceIndirection("path attribute"),
            );
        } else if path_is_ident(node.path(), "macro_use") {
            self.record(
                node.path().span(),
                ViolationKind::SourceIndirection("macro_use attribute"),
            );
        } else if path_is_ident(node.path(), "derive") {
            self.inspect_derive_attribute(node);
        } else if path_is_ident(node.path(), "cfg_attr") && reviewed_conditional(node) {
            // visit::visit_attribute below still inspects the full token stream.
        } else if path_is_ident(node.path(), "unsafe")
            && node
                .parse_args::<syn::Ident>()
                .is_ok_and(|item| item == "no_mangle")
        {
            // The PKCS#11 C entry point uses the built-in symbol-name attribute.
        } else if !is_trusted_inert_attribute(node.path())
            && !is_trusted_qualified_path(node.path(), TRUSTED_QUALIFIED_ATTRIBUTES)
        {
            self.record(
                node.path().span(),
                ViolationKind::SourceIndirection("unapproved attribute macro"),
            );
        }
        visit::visit_attribute(self, node);
        self.named_value_depth = outer_depth;
    }

    fn visit_item_const(&mut self, node: &'ast ItemConst) {
        for attribute in &node.attrs {
            self.visit_attribute(attribute);
        }
        self.visit_visibility(&node.vis);
        self.visit_ident(&node.ident);
        self.visit_generics(&node.generics);
        self.visit_type(&node.ty);
        self.visit_constant_value(&node.ident, &node.attrs, &node.expr);
    }

    fn visit_item_static(&mut self, node: &'ast ItemStatic) {
        for attribute in &node.attrs {
            self.visit_attribute(attribute);
        }
        self.visit_visibility(&node.vis);
        self.visit_static_mutability(&node.mutability);
        self.visit_ident(&node.ident);
        self.visit_type(&node.ty);
        self.visit_constant_value(&node.ident, &node.attrs, &node.expr);
    }

    fn visit_impl_item_const(&mut self, node: &'ast ImplItemConst) {
        for attribute in &node.attrs {
            self.visit_attribute(attribute);
        }
        self.visit_visibility(&node.vis);
        self.visit_ident(&node.ident);
        self.visit_generics(&node.generics);
        self.visit_type(&node.ty);
        self.visit_constant_value(&node.ident, &node.attrs, &node.expr);
    }

    fn visit_trait_item_const(&mut self, node: &'ast TraitItemConst) {
        for attribute in &node.attrs {
            self.visit_attribute(attribute);
        }
        self.visit_ident(&node.ident);
        self.visit_generics(&node.generics);
        self.visit_type(&node.ty);
        if let Some((_, expression)) = &node.default {
            self.visit_constant_value(&node.ident, &node.attrs, expression);
        }
    }

    fn visit_variant(&mut self, node: &'ast Variant) {
        for attribute in &node.attrs {
            self.visit_attribute(attribute);
        }
        self.visit_ident(&node.ident);
        self.visit_fields(&node.fields);
        if let Some((_, expression)) = &node.discriminant {
            self.visit_constant_value(&node.ident, &node.attrs, expression);
        }
    }

    fn visit_lit_int(&mut self, node: &'ast LitInt) {
        self.inspect_integer(node);
    }

    fn visit_lit_float(&mut self, node: &'ast LitFloat) {
        self.inspect_float(node);
    }

    fn visit_lit_byte(&mut self, node: &'ast LitByte) {
        self.inspect_encoded_literal(node.span(), node.token().to_string(), None);
    }

    fn visit_lit_byte_str(&mut self, node: &'ast LitByteStr) {
        let decoded = node.value();
        self.inspect_encoded_literal(node.span(), node.token().to_string(), Some(&decoded));
    }

    fn visit_lit_cstr(&mut self, node: &'ast LitCStr) {
        let decoded = node.value();
        self.inspect_encoded_literal(
            node.span(),
            node.token().to_string(),
            Some(decoded.as_bytes()),
        );
    }

    fn visit_lit_char(&mut self, node: &'ast LitChar) {
        self.inspect_encoded_literal(node.span(), node.token().to_string(), None);
    }

    fn visit_lit_str(&mut self, node: &'ast LitStr) {
        let decoded = node.value();
        self.inspect_encoded_literal(
            node.span(),
            node.token().to_string(),
            Some(decoded.as_bytes()),
        );
    }

    fn visit_macro(&mut self, node: &'ast Macro) {
        let outer_depth = self.named_value_depth;
        self.named_value_depth = 0;
        let is_include = node
            .path
            .segments
            .last()
            .is_some_and(|segment| ident_is(&segment.ident, "include"));
        if is_include {
            self.record(
                node.path.span(),
                ViolationKind::SourceIndirection("include!"),
            );
        } else if !path_is_ident(&node.path, "macro_rules")
            && !is_trusted_macro(&node.path)
            && !reviewed_project_macro(self.path, node)
            && !is_trusted_qualified_path(&node.path, TRUSTED_QUALIFIED_MACROS)
        {
            self.record(
                node.path.span(),
                ViolationKind::SourceIndirection("unapproved opaque macro"),
            );
        }
        visit::visit_macro(self, node);
        self.named_value_depth = outer_depth;
    }

    fn visit_token_stream(&mut self, tokens: &'ast TokenStream) {
        self.inspect_tokens(tokens.clone());
    }
}

/// An absolute JNI call inside another macro's arguments has the form
/// ::jni::name!(...). Parse that call and use the same path rules.
fn nested_jni_call(source: &Path, tokens: &[TokenTree], index: usize) -> bool {
    let [.., colon, second, TokenTree::Ident(namespace), left, right] = &tokens[..index] else {
        return false;
    };
    if !ident_is(namespace, "jni")
        || ![colon, second, left, right]
            .iter()
            .all(|token| matches!(token, TokenTree::Punct(p) if p.as_char()==':'))
    {
        return false;
    }
    const ABSOLUTE_PREFIX_TOKENS: usize = 5;
    let Some([name, bang, TokenTree::Group(group), ..]) = tokens.get(index..) else {
        return false;
    };
    let mut call: TokenStream = tokens[index - ABSOLUTE_PREFIX_TOKENS..index]
        .iter()
        .cloned()
        .collect();
    call.extend([name.clone(), bang.clone(), TokenTree::Group(group.clone())]);
    syn::parse2::<Macro>(call).is_ok_and(|node| reviewed_project_macro(source, &node))
}

// These macros are local to the files that use them. A macro with the
// same name in another crate must still fail. Always inspect its arguments.
fn reviewed_project_macro(source: &Path, node: &Macro) -> bool {
    // Only the Android adapters use JNI. Require qualified calls to
    // avoid treating a same-named local macro as a JNI binding.
    if source == Path::new("platform/refineid-doc-sign-android/src/lib.rs")
        && is_trusted_qualified_path(&node.path, &[&["uniffi", "setup_scaffolding"]])
    {
        return node.tokens.is_empty();
    }
    const JNI_ADAPTERS: &[&str] = &[
        "platform/refineid-android-core/src/lib.rs",
        "platform/refineid-android-core/src/organization_jni.rs",
        "platform/refineid-android-core/src/travel.rs",
        "platform/refineid-android-core/src/timestamp_trust.rs",
        "platform/refineid-android-core/src/ccid_transport.rs",
        "platform/refineid-android-core/src/jni_card_exchange.rs",
    ];
    if JNI_ADAPTERS.iter().any(|name| source == Path::new(name))
        && node.path.leading_colon.is_some()
        && matches_qualified_segments(
            &node.path,
            &[
                &["jni", "native_method"],
                &["jni", "jni_str"],
                &["jni", "jni_sig"],
            ],
        )
    {
        return true;
    }
    if source == Path::new("crates/rapp/src/types.rs")
        && path_is_ident(&node.path, "public_identifier")
    {
        return true;
    }
    if source == Path::new("crates/rapp/src/lib.rs")
        && is_trusted_qualified_path(&node.path, &[&["uniffi", "setup_scaffolding"]])
    {
        return node.tokens.is_empty();
    }
    if source == Path::new("crates/doc-sign/src/trust.rs")
        && path_is_ident(&node.path, "include_bytes")
    {
        return syn::parse2::<LitStr>(node.tokens.clone()).is_ok_and(|literal| {
            let path = literal.value();
            path.strip_prefix("../trust-anchors/eu-lotl-signer-")
                .and_then(|tail| tail.strip_suffix(".der"))
                .is_some_and(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()))
        });
    }
    const DIAGNOSTIC_SOURCES: &[&str] = &[
        "crates/pkcs11/src/api/lifecycle.rs",
        "crates/pkcs11/src/api/objects.rs",
        "crates/pkcs11/src/api/sessions.rs",
        "crates/pkcs11/src/api/sign.rs",
        "crates/pkcs11/src/api/slots.rs",
        "crates/pkcs11/src/api/verify.rs",
        "crates/pkcs11/src/token/remote.rs",
    ];
    is_trusted_qualified_path(&node.path, &[&["crate", "diag", "diag"]])
        && DIAGNOSTIC_SOURCES
            .iter()
            .any(|name| source == Path::new(name))
}

// cfg_attr may introduce a path, derive or another macro. Parse its
// generated attributes and admit only reviewed layout, lint and derive forms.
fn reviewed_conditional(attribute: &Attribute) -> bool {
    let parse = Punctuated::<Meta, syn::token::Comma>::parse_terminated;
    let Ok(items) = attribute.parse_args_with(parse) else {
        return false;
    };
    items.len() > 1
        && items.iter().skip(1).all(|meta| {
            let Meta::List(list) = meta else { return false };
            if path_is_ident(&list.path, "derive") {
                let parse = Punctuated::<syn::Path, syn::token::Comma>::parse_terminated;
                return parse
                    .parse2(list.tokens.clone())
                    .is_ok_and(|paths| !paths.is_empty() && paths.iter().all(is_trusted_derive));
            }
            ["allow", "expect", "repr"]
                .iter()
                .any(|name| path_is_ident(&list.path, name))
        })
}

fn is_trusted_macro(path: &syn::Path) -> bool {
    let mut segments = path.segments.iter();
    let Some(segment) = segments.next() else {
        return false;
    };
    if path.leading_colon.is_some() || segments.next().is_some() {
        return false;
    }
    is_trusted_macro_name(&normalized_ident(&segment.ident))
}

/// Attribute macros admitted by their full path: `kani::proof` marks a
/// Kani proof harness, and exists only in a build `cargo kani` makes.
const TRUSTED_QUALIFIED_ATTRIBUTES: &[&[&str]] = &[
    &["kani", "proof"],
    &["uniffi", "export"],
    &["uniffi", "constructor"],
];

/// Function-like macros admitted by their full path: `libfuzzer_sys::fuzz_target`
/// is the entry point of a cargo-fuzz target.
const TRUSTED_QUALIFIED_MACROS: &[&[&str]] =
    &[&["libfuzzer_sys", "fuzz_target"], &["alloc", "vec"]];

/// Whether `path` spells, segment for segment and with no leading `::` or
/// generic arguments, one of the reviewed `trusted` paths.
fn is_trusted_qualified_path(path: &syn::Path, trusted: &[&[&str]]) -> bool {
    path.leading_colon.is_none() && matches_qualified_segments(path, trusted)
}

fn matches_qualified_segments(path: &syn::Path, trusted: &[&[&str]]) -> bool {
    trusted.iter().any(|expected| {
        path.segments.len() == expected.len()
            && path
                .segments
                .iter()
                .zip(expected.iter())
                .all(|(segment, name)| {
                    segment.arguments.is_none() && ident_is(&segment.ident, name)
                })
    })
}

fn is_trusted_inert_attribute(path: &syn::Path) -> bool {
    [
        "allow",
        "cfg",
        "doc",
        "expect",
        "ignore",
        "must_use",
        "no_main",
        "serde",
        "test",
        "default",
        "deny",
        "forbid",
        "inline",
        "non_exhaustive",
        "repr",
        "zeroize",
    ]
    .iter()
    .any(|name| path_is_ident(path, name))
}

fn is_trusted_derive(path: &syn::Path) -> bool {
    if is_trusted_qualified_path(
        path,
        &[
            &["uniffi", "Enum"],
            &["uniffi", "Object"],
            &["uniffi", "Record"],
            &["uniffi", "Error"],
        ],
    ) {
        return true;
    }
    let mut segments = path.segments.iter();
    let Some(segment) = segments.next() else {
        return false;
    };
    if path.leading_colon.is_some() || segments.next().is_some() {
        return false;
    }
    matches!(
        normalized_ident(&segment.ident).as_str(),
        "Clone"
            | "Copy"
            | "Debug"
            | "Default"
            | "Deserialize"
            | "Eq"
            | "Hash"
            | "PartialEq"
            | "Ord"
            | "PartialOrd"
            | "Zeroize"
            | "ZeroizeOnDrop"
    )
}

fn is_trusted_macro_name(name: &str) -> bool {
    matches!(
        name,
        "assert"
            | "assert_eq"
            | "assert_ne"
            | "concat"
            | "env"
            | "eprintln"
            | "format"
            | "matches"
            | "println"
            | "vec"
            | "write"
            | "writeln"
            | "debug_assert_eq"
            | "format_args"
            | "cfg"
            | "stringify"
            | "panic"
            | "unreachable"
    )
}

fn is_reserved_macro_binding(name: &str) -> bool {
    is_trusted_macro_name(name)
}

fn is_reserved_builtin_derive_name(name: &str) -> bool {
    matches!(
        name,
        "Clone" | "Copy" | "Debug" | "Default" | "Eq" | "Hash" | "PartialEq" | "Ord" | "PartialOrd"
    )
}

fn normalized_ident(ident: &syn::Ident) -> String {
    ident.unraw().to_string()
}

fn ident_is(ident: &syn::Ident, expected: &str) -> bool {
    normalized_ident(ident) == expected
}

fn path_is_ident(path: &syn::Path, expected: &str) -> bool {
    let mut segments = path.segments.iter();
    let Some(segment) = segments.next() else {
        return false;
    };
    path.leading_colon.is_none() && segments.next().is_none() && ident_is(&segment.ident, expected)
}

fn contains_numeric_spelling(spelling: &str) -> bool {
    let bytes = spelling.as_bytes();
    let is_raw =
        spelling.starts_with('r') || spelling.starts_with("br") || spelling.starts_with("cr");

    let mut at = 0;
    while at < bytes.len() {
        if let Some((_, form)) = numeric_spelling_at(bytes, at) {
            if form == "numeric escape" && is_raw {
                at += 1;
                continue;
            }
            return true;
        }
        at += 1;
    }
    false
}

/// Whether a decoded string or byte-string literal consists solely of ASCII
/// digits representing a non-tier-zero numeric constant (e.g. `"123456"`,
/// `b"1234"`, `"000000"`). Tier-zero single digits `"0"` and `"1"` stay
/// available, matching [`is_tier_zero_literal`].
fn is_anonymous_decimal_bytes(bytes: &[u8]) -> bool {
    !bytes.is_empty() && bytes.iter().all(u8::is_ascii_digit) && !matches!(bytes, b"0" | b"1")
}

fn is_tier_zero_literal(literal: &LitInt) -> bool {
    let spelling = literal.to_string();
    let has_domain_base = spelling.starts_with("0x")
        || spelling.starts_with("0X")
        || spelling.starts_with("0b")
        || spelling.starts_with("0B")
        || spelling.starts_with("0o")
        || spelling.starts_with("0O");
    !has_domain_base && matches!(literal.base10_digits(), "0" | "1")
}

#[cfg(test)]
mod tests;
