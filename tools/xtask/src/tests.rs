// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::symlink;
use std::path::Path;
#[cfg(unix)]
use std::process;

use syn::visit::Visit;
#[cfg(unix)]
use walkdir::WalkDir;

#[cfg(unix)]
use super::reject_source_tree_symlink;
use super::{
    MagicNumberVisitor, Violation, ViolationKind, inspect_non_rust_bytes, inspect_rust_comments,
    is_ignored_root_path, is_markdown_doc, is_policy_exempt_path, reject_executable_doctests,
    validate_cargo_target_source,
};

fn literals(source: &str) -> Vec<String> {
    let syntax = syn::parse_file(source).expect("test source parses");
    let mut visitor = MagicNumberVisitor::new(Path::new("fixture.rs"));
    visitor.visit_file(&syntax);
    visitor
        .violations
        .into_iter()
        .filter_map(|violation| match violation.kind {
            ViolationKind::AnonymousLiteral(literal) => Some(literal),
            ViolationKind::MissingWireSource(_) => None,
            ViolationKind::SourceIndirection(_) | ViolationKind::TextNumericSpelling(_) => None,
        })
        .collect()
}

fn source_indirections(source: &str) -> Vec<&'static str> {
    let syntax = syn::parse_file(source).expect("test source parses");
    let mut visitor = MagicNumberVisitor::new(Path::new("fixture.rs"));
    visitor.visit_file(&syntax);
    visitor
        .violations
        .into_iter()
        .filter_map(|violation| match violation.kind {
            ViolationKind::AnonymousLiteral(_) | ViolationKind::MissingWireSource(_) => None,
            ViolationKind::SourceIndirection(form) => Some(form),
            ViolationKind::TextNumericSpelling(_) => None,
        })
        .collect()
}

fn text_issues(violations: Vec<Violation>) -> Vec<&'static str> {
    violations
        .into_iter()
        .filter_map(|violation| match violation.kind {
            ViolationKind::TextNumericSpelling(form) => Some(form),
            ViolationKind::MissingWireSource(_) => None,
            ViolationKind::AnonymousLiteral(_) | ViolationKind::SourceIndirection(_) => None,
        })
        .collect()
}

fn non_rust_issues(source: &str) -> Vec<&'static str> {
    let mut violations: Vec<Violation> = Vec::new();
    inspect_non_rust_bytes(Path::new("fixture.md"), source.as_bytes(), &mut violations);
    text_issues(violations)
}

fn rust_comment_issues(source: &str) -> Vec<&'static str> {
    let mut violations: Vec<Violation> = Vec::new();
    inspect_rust_comments(Path::new("fixture.rs"), source, &mut violations);
    text_issues(violations)
}

#[test]
fn allows_literals_in_named_constant_definitions() {
    // Split the base prefix so the checker fixture itself does not leave
    // an anonymous hexadecimal spelling in the repository.
    let source = concat!(
        "const ISO_COMMAND_CLASS: u8 = 0",
        "x00; enum Tag { Application = 0",
        "x60 }"
    );
    assert!(literals(source).is_empty());
}

#[test]
fn catches_nested_patterns_masks_arrays_and_macro_tokens() {
    for source in [
        concat!(
            "fn f(x: Option<u8>) { match x { Some(0",
            "x80) => (), _ => () } }"
        ),
        concat!("fn f(x: u8) { let _ = x & 0", "x80; }"),
        concat!("fn f() { let _ = [0", "x01, 0", "x02]; }"),
        concat!("fn f(x: u8) { let _ = matches!(x, 0", "x80); }"),
    ] {
        assert!(!literals(source).is_empty(), "missed source: {source}");
    }
}

#[test]
fn delayed_executable_bodies_do_not_inherit_a_constant_name() {
    const EXPECTED: &str = "128";
    assert_eq!(
        literals("static CALLBACK: fn() -> u8 = || 128;"),
        [EXPECTED]
    );
    assert_eq!(
        literals("const WRAPPER: () = { fn delayed() -> u8 { 128 } };"),
        [EXPECTED]
    );
    assert_eq!(
        literals("const FUTURE: () = async { let _ = 128; };"),
        [EXPECTED]
    );
}

#[test]
fn opaque_macro_tokens_never_inherit_a_constant_name() {
    const EXPECTED: &str = "128";
    let delayed = concat!(
        "macro_rules! pass { ($e:expr) => { $e } } ",
        "static CALLBACK: fn() -> u8 = pass!(|| 128);"
    );
    assert_eq!(literals(delayed), [EXPECTED]);
    assert_eq!(literals("const CODE: u8 = identity!(128);"), [EXPECTED]);
}

#[test]
fn enum_fields_and_attributes_are_not_named_values() {
    const EXPECTED: &str = "128";
    assert_eq!(literals("enum Example { Value([u8; 128]) }"), [EXPECTED]);
    assert_eq!(
        literals("#[some_attr(code = 128)] const CODE: usize = 2;"),
        [EXPECTED]
    );
}

#[test]
fn decimal_laundering_is_rejected() {
    const EXPECTED: &str = "128";
    assert_eq!(literals("fn f() { let _ = 128; }"), [EXPECTED]);
    assert_eq!(literals("fn f() { let _ = 128.0 as u8; }"), ["128.0"]);
    assert_eq!(
        literals(r#"fn f() { let _ = "123456"; let _ = b"1234"; }"#),
        [r#""123456""#, r#"b"1234""#]
    );
    assert!(
        literals(r#"const CAN: &str = "123456"; fn f() { let _ = "0"; let _ = b"1"; }"#).is_empty()
    );
}

#[test]
fn anonymous_constants_are_not_named_definitions() {
    const EXPECTED: &str = "128";
    assert_eq!(literals("const _: u8 = 128;"), [EXPECTED]);
    assert!(literals("const NAMED_VALUE: u8 = 128;").is_empty());
}

#[test]
fn numeric_escapes_and_documented_hex_are_rejected() {
    let byte_literals = concat!(
        "fn f() { let _ = b'\\",
        "x80'; let _ = b\"\\",
        "x00\\",
        "xa4\"; }"
    );
    assert_eq!(
        literals(byte_literals),
        [concat!("b'\\", "x80'"), concat!("b\"\\", "x00\\", "xa4\"")]
    );

    let documented_hex = concat!("/// `0", "x80` is anonymous.\nfn f() {}");
    assert!(!literals(documented_hex).is_empty());
}

#[test]
fn source_indirection_is_prohibited() {
    assert_eq!(
        source_indirections("include!(\"hidden.inc\");"),
        ["include!"]
    );
    assert_eq!(
        source_indirections("std::include!(\"hidden.inc\");"),
        ["include!"]
    );
    assert_eq!(
        source_indirections("#[path = \"hidden.inc\"] mod hidden;"),
        ["path attribute"]
    );
    assert_eq!(
        source_indirections("#[r#path = \"hidden.inc\"] mod hidden;"),
        ["path attribute"]
    );
    assert_eq!(
        source_indirections("#[cfg_attr(not(any()), path = \"hidden.inc\")] mod hidden;"),
        [
            "unapproved attribute macro",
            "macro-generated path attribute"
        ]
    );
    assert_eq!(
        source_indirections("macro_rules! hidden { () => { include!(\"hidden.inc\"); } }"),
        ["macro-generated include!"]
    );
    assert_eq!(
        source_indirections("use std::include as hidden; hidden!(\"/dev/null\");"),
        ["include! import", "unapproved opaque macro"]
    );
    assert_eq!(
        source_indirections(concat!(
            "macro_rules! module_with_attribute { ",
            "($attribute:ident) => { #[$attribute = \"/dev/null\"] mod hidden; }; } ",
            "module_with_attribute!(path);"
        )),
        ["unapproved opaque macro"]
    );
    assert_eq!(
        source_indirections(concat!(
            "macro_rules! dispatch { ",
            "($attribute:ident) => { #[$attribute = \"/dev/null\"] mod hidden; }; } ",
            "fn f() { assert!({ dispatch!(path); true }); }"
        )),
        ["nested unapproved opaque macro"]
    );
    assert_eq!(
        source_indirections("#[macro_use] extern crate hidden;"),
        ["macro_use attribute"]
    );
}

#[test]
fn only_reviewed_transparent_macros_are_accepted() {
    assert!(source_indirections("fn f() { assert!(true); println!(\"ok\"); }").is_empty());
    assert_eq!(
        source_indirections("fn f() { opaque_macro!(); }"),
        ["unapproved opaque macro"]
    );
    assert_eq!(
        source_indirections("use hidden::format; fn f() { format!(\"ok\"); }"),
        ["trusted macro name import"]
    );
    assert_eq!(
        source_indirections("macro_rules! format { () => {} }"),
        ["trusted macro name definition"]
    );
    assert_eq!(
        source_indirections("macro_rules! r#format { () => {} } fn f() { format!(); }"),
        ["trusted macro name definition"]
    );
    assert_eq!(
        source_indirections("#[evil] fn generated() {}"),
        ["unapproved attribute macro"]
    );
    assert_eq!(
        source_indirections("#[derive(evil::Generate)] struct Generated;"),
        ["unapproved derive macro"]
    );
    assert!(
        source_indirections(
            "#[derive(Debug, Default, Hash, Zeroize, ZeroizeOnDrop)] struct Reviewed;"
        )
        .is_empty()
    );
    assert_eq!(
        source_indirections("#[derive(evil::Default)] struct Qualified;"),
        ["unapproved derive macro"]
    );
    assert_eq!(
        source_indirections("use evil::Default; #[derive(Default)] struct Shadowed;"),
        ["trusted derive name import"]
    );
    assert_eq!(
        source_indirections("use evil::Evil as Hash; #[derive(Hash)] struct Aliased;"),
        ["trusted derive name alias"]
    );
    assert!(
        source_indirections("use core::hash::Hash; #[derive(Hash)] struct Standard;").is_empty()
    );
}

#[test]
fn only_the_reviewed_proof_and_fuzz_entry_points_are_accepted() {
    assert!(source_indirections("#[kani::proof] fn harness() {}").is_empty());
    assert!(
        source_indirections("#![no_main] libfuzzer_sys::fuzz_target!(|bytes: &[u8]| {});")
            .is_empty()
    );
    assert_eq!(
        source_indirections("#[kani::unwind] fn harness() {}"),
        ["unapproved attribute macro"]
    );
    assert_eq!(
        source_indirections("#[::kani::proof] fn harness() {}"),
        ["unapproved attribute macro"]
    );
    assert_eq!(
        source_indirections("#[proof] fn harness() {}"),
        ["unapproved attribute macro"]
    );
    assert_eq!(
        source_indirections("fn f() { fuzz_target!(|bytes: &[u8]| {}); }"),
        ["unapproved opaque macro"]
    );
    assert_eq!(
        source_indirections("fn f() { other::fuzz_target!(|bytes: &[u8]| {}); }"),
        ["unapproved opaque macro"]
    );
    assert_eq!(
        source_indirections("libfuzzer_sys::fuzz_target!(|bytes: &[u8]| { hidden::emit!(); });"),
        ["nested unapproved opaque macro"]
    );
    assert!(source_indirections("fn f(a: u8, b: u8) { assert!(a != b); }").is_empty());
    assert_eq!(
        source_indirections("fn f() { assert!(hidden ! ()); }"),
        ["nested unapproved opaque macro"]
    );
}

#[test]
fn non_rust_text_has_a_strict_zero_radix_policy() {
    let source = concat!(
        "wire value 0",
        "x80\nbinary 0",
        "b10\nescape \\",
        "x7f\njson \\",
        "u0080\noctal \\",
        "200\nshort octal \\",
        "7\n"
    );
    assert_eq!(
        non_rust_issues(source),
        [
            "radix numeric spelling",
            "radix numeric spelling",
            "numeric escape",
            "numeric escape",
            "numeric escape",
            "numeric escape"
        ]
    );

    let bytes = [u8::MAX, b'\n', b'0', b'x', b'8', b'0'];
    let mut violations = Vec::new();
    inspect_non_rust_bytes(Path::new("fixture.bin"), &bytes, &mut violations);
    assert_eq!(text_issues(violations), ["radix numeric spelling"]);
}

#[test]
fn hex_hashes_and_commit_shas_do_not_trigger_false_radix_violations() {
    assert!(
        non_rust_issues("uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1")
            .is_empty()
    );
    assert!(rust_comment_issues("// commit 3d3c42e5aac5ba805825da76410c181273ba90b1").is_empty());
    assert!(non_rust_issues("commit 0b1a2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b").is_empty());
    assert!(non_rust_issues("hash 1234567890b0abcdef1234567890abcdef123456").is_empty());
    assert!(non_rust_issues("node0b1 worker0x80 file_0o7").is_empty());

    let genuine_binary = concat!("literal 0", "b10 and 0", "b1");
    assert_eq!(
        non_rust_issues(genuine_binary),
        ["radix numeric spelling", "radix numeric spelling"]
    );
}

#[test]
fn ordinary_rust_comments_are_checked_lexically() {
    let source = concat!(
        "const NAMED: u8 = 0",
        "x80; // anonymous 0",
        "x81\nlet text = \"0",
        "x82\"; /* escape \\",
        "x7f */"
    );
    assert_eq!(
        rust_comment_issues(source),
        ["radix numeric spelling", "numeric escape"]
    );

    let shebang = concat!("#!/usr/bin/env rust-script 0", "x80\nfn main() {}");
    assert_eq!(rust_comment_issues(shebang), ["radix numeric spelling"]);
}

#[test]
fn cargo_targets_must_be_in_repository_rust_files() {
    let root = Path::new("/workspace");
    assert!(validate_cargo_target_source(root, Path::new("/workspace/src/lib.rs")).is_ok());
    assert!(validate_cargo_target_source(root, Path::new("/workspace/src/lib.inc")).is_err());
    assert!(validate_cargo_target_source(root, Path::new("/elsewhere/lib.rs")).is_err());
    assert!(validate_cargo_target_source(root, Path::new("/workspace/target/lib.rs")).is_err());
    assert!(reject_executable_doctests(Path::new("/workspace/src/lib.rs"), false).is_ok());
    assert!(reject_executable_doctests(Path::new("/workspace/src/lib.rs"), true).is_err());
}

#[test]
fn only_generated_build_and_git_paths_are_ignored() {
    let root = Path::new("/workspace");
    assert!(is_ignored_root_path(root, Path::new("/workspace/target")));
    assert!(is_ignored_root_path(
        root,
        Path::new("/workspace/.git/objects")
    ));
    assert!(is_ignored_root_path(
        root,
        Path::new("/workspace/Cargo.lock")
    ));
    assert!(!is_ignored_root_path(
        root,
        Path::new("/workspace/src/target/mod.rs")
    ));
    assert!(!is_ignored_root_path(
        root,
        Path::new("/workspace/crates/apdu/Cargo.lock")
    ));
    for generated in [
        "/workspace/fuzz/target/debug/build",
        "/workspace/fuzz/Cargo.lock",
        "/workspace/fuzz/corpus/ber/input",
        "/workspace/fuzz/artifacts/ber/crash",
        "/workspace/fuzz/coverage/ber",
    ] {
        assert!(
            is_ignored_root_path(root, Path::new(generated)),
            "{generated}"
        );
    }
    assert!(!is_ignored_root_path(
        root,
        Path::new("/workspace/fuzz/fuzz_targets/ber.rs")
    ));
    assert!(!is_ignored_root_path(
        root,
        Path::new("/workspace/fuzz/Cargo.toml")
    ));
}

#[test]
fn policy_covers_production_and_test_sources_in_every_crate() {
    let root = Path::new("/workspace");
    for relative in [
        "crates/ccid/src/codec.rs",
        "crates/doc-sign/src/lib.rs",
        "crates/pcsc/src/backend.rs",
        "crates/pkcs11/src/lib.rs",
        "crates/rapp/src/wire.rs",
        "Documentation/protocols/example.rs",
    ] {
        assert!(
            !is_policy_exempt_path(root, &root.join(relative)),
            "{relative}"
        );
    }
    assert!(is_policy_exempt_path(
        root,
        Path::new("/workspace/Documentation/protocols/vectors/rapp-v26.9.13.json")
    ));
    assert!(!is_policy_exempt_path(
        root,
        Path::new("/workspace/crates/rapp-other/src/lib.rs")
    ));
    assert!(!is_policy_exempt_path(
        root,
        Path::new("/workspace/crates/apdu/src/lib.rs")
    ));
    assert!(!is_policy_exempt_path(
        root,
        Path::new("/workspace/crates/rapp/src/wire/tests.rs")
    ));
    assert!(!is_policy_exempt_path(
        root,
        Path::new("/workspace/crates/doc-sign/tests/dss_gate.rs")
    ));
    assert!(!is_policy_exempt_path(
        root,
        Path::new("/workspace/crates/pcsc/src/tests.rs")
    ));
    assert!(!is_policy_exempt_path(
        root,
        Path::new("/workspace/crates/pkcs11/src/token/tests/part_1.rs")
    ));
    assert!(!is_policy_exempt_path(
        root,
        Path::new("/workspace/crates/ccid/src/codec/tests.rs")
    ));
}

#[test]
#[cfg(unix)]
fn source_tree_symlinks_are_rejected() {
    let root = std::env::temp_dir().join(format!("refineid-xtask-symlink-{}", process::id()));
    let link = root.join("linked.rs");
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).expect("temporary fixture directory is created");
    symlink("missing.rs", &link).expect("fixture symlink is created");

    let entry = WalkDir::new(&root)
        .into_iter()
        .filter_map(Result::ok)
        .find(|entry| entry.path() == link)
        .expect("fixture symlink is walked");
    let result = reject_source_tree_symlink(&entry);

    fs::remove_dir_all(&root).expect("temporary fixture directory is removed");
    assert!(result.is_err());
}

#[test]
fn markdown_docs_skip_text_numeric_scan_while_code_and_data_do_not() {
    assert!(is_markdown_doc(Path::new(
        "/workspace/Documentation/policy/refinement-types.md"
    )));
    assert!(is_markdown_doc(Path::new("/workspace/README.MD")));
    assert!(!is_markdown_doc(Path::new(
        "/workspace/crates/foo/src/lib.rs"
    )));
    assert!(!is_markdown_doc(Path::new("/workspace/tools/check.sh")));
    assert!(!is_markdown_doc(Path::new("/workspace/fixture.md.rs")));
    assert!(!is_markdown_doc(Path::new("/workspace/fixture.json")));
}

#[test]
fn tier_zero_control_values_remain_available() {
    assert!(literals("fn f() { let _ = 0; let _ = 1; }").is_empty());
    assert_eq!(
        literals(concat!("fn f() { let _ = 0", "x0; }")),
        [concat!("0", "x0")]
    );
}

#[test]
fn reviewed_rust_forms_still_check_their_contents() {
    const EXPECTED: &str = "756";
    assert!(source_indirections("#[cfg_attr(windows, repr(packed))] struct Info;").is_empty());
    assert!(
        source_indirections("#[cfg_attr(test, derive(uniffi::Record))] struct Info;").is_empty()
    );
    for code in [
        "#[cfg_attr(test, derive(other::Record))] struct Info;",
        "#[cfg_attr(test, allow(dead_code), evil)] struct X;",
        "#[cfg_attr(test, cfg_attr(test, evil))] struct X;",
        "use evil::Ord;",
        "fn f() { include_bytes!(\"file\"); }",
        "fn f() { crate::diag::diag!(); }",
        "fn f() { public_identifier!(); }",
        "macro_rules! writeln { () => {} }",
    ] {
        assert!(!source_indirections(code).is_empty(), "{code}");
    }
    assert_eq!(
        literals("fn f() { writeln!(stream, \"{}\", 756); }"),
        [EXPECTED]
    );
    assert_eq!(
        literals("#[cfg_attr(windows, repr(align(756)))] struct X;"),
        [EXPECTED]
    );
}

#[test]
fn reference_data_is_bound_to_both_path_and_contents() {
    let root = super::workspace_root().expect("xtask has a workspace");
    for &(path, _) in super::REFERENCE_DATA {
        let path = Path::new(path);
        let mut bytes = std::fs::read(root.join(path)).expect("reference file");
        assert_eq!(super::verify_reference_data(path, &bytes), Ok(true));
        assert_eq!(
            super::verify_reference_data(&path.with_extension("other"), &bytes),
            Ok(false)
        );
        bytes.push(b'!');
        assert!(super::verify_reference_data(path, &bytes).is_err());
    }
}

#[test]
fn only_the_builtin_export_marker_is_recognised() {
    assert!(source_indirections("#[unsafe(no_mangle)] fn entry() {}").is_empty());
    assert!(!source_indirections("#[unsafe(other)] fn entry() {}").is_empty());
}

#[test]
fn reviewed_project_macros_are_bound_to_exact_workspace_paths() {
    let identifier = syn::parse_str("public_identifier!(Identifier)").expect("macro");
    let diag = syn::parse_str("crate::diag::diag!(message)").expect("macro");
    for (mac, path) in [
        (&identifier, "crates/rapp/src/types.rs"),
        (&diag, "crates/pkcs11/src/api/sign.rs"),
    ] {
        assert!(super::reviewed_project_macro(Path::new(path), mac));
        assert!(!super::reviewed_project_macro(
            &Path::new("nested").join(path),
            mac
        ));
    }
    assert!(!super::reviewed_project_macro(
        Path::new("crates/pkcs11/src/api/new.rs"),
        &diag
    ));
}

#[test]
fn platform_sources_use_the_rust_policy_outside_core() {
    let path = Path::new("platform/crates/rapp/src/types.rs");
    assert!(
        super::inspect_source(path, b"const SIZE: usize = 42;")
            .expect("constant")
            .is_empty()
    );
    assert!(
        !super::inspect_source(path, b"fn f(){let value=42;}")
            .expect("literal")
            .is_empty()
    );
    assert!(
        !super::inspect_source(path, b"public_identifier!(Identifier);")
            .expect("macro")
            .is_empty()
    );
    assert!(super::inspect_source(path, b"fn invalid").is_err());
}

#[test]
fn platform_jni_adapters_still_check_arguments() {
    let path = Path::new("platform/refineid-android-core/src/lib.rs");
    assert!(
        super::inspect_source(path, b"fn f(){let _ = vec![::jni::jni_sig!(method)];}")
            .expect("nested")
            .is_empty()
    );
    assert!(
        super::inspect_source(path, b"::jni::jni_sig!(method);")
            .expect("qualified")
            .is_empty()
    );
    for source in [
        "jni_sig!(method);",
        "::jni::jni_sig!(42);",
        "jni::jni_sig!(method);",
        "extern crate other as jni;",
        "vec![::jni::jni_sig!(42)];",
        "jni::unknown!(method);",
    ] {
        assert!(
            !super::inspect_source(path, source.as_bytes())
                .expect("macro")
                .is_empty()
        );
    }
}

#[test]
fn placeholder_names_do_not_authorize_numeric_literals() {
    const EXPECTED: &str = "128";
    for name in ["SHA256_BYTES", "MAGIC_HEADER_LEN", "HTTP_429_RETRY_SECONDS"] {
        assert!(literals(&format!("const {name}: u8 = 128;")).is_empty());
    }
    for name in [
        "FOO",
        "VALUE_128",
        "MAGIC_NUMBER",
        "NUMBER42",
        "_VALUE_128",
        "MAGIC_NUMBER_0X80",
        "Value128",
        "MAGIC_42",
        "LITERAL_0X2A",
        "CONST_128",
        "VALUE_0X",
    ] {
        assert_eq!(literals(&format!("const {name}: u8 = 128;")), [EXPECTED]);
    }
}

#[test]
fn apdu_fields_require_an_item_source_even_in_associated_constants() {
    let path = Path::new("crates/example/src/lib.rs");
    for source in [
        "const INS_SELECT: u8 = 164;",
        "const GET_DATA_INS: u8 = 203;",
        "const SYNTHETIC_INSTRUCTION_VERIFY: u8 = 32;",
        "const LE_MAX_READ: usize = 256;",
        "/// ISO/IEC 7816-\nconst CLA: u8 = 0;",
        "const INS_SELECT: u8 = identity!(164);",
        "/// This is the command.\nstatic CLA: u8 = 0;",
        "impl Command { const SW_OK: Status = Status(36864); }",
        "trait Test { const P1: u8 = 4; }",
        "enum Status { SW_OK = 36864 }",
        "/// ISO/IEC 7816-4\nconst INS: u8 = 164;\nconst P2_NO_FCI: u8 = 12;",
    ] {
        let findings = super::inspect_source(path, source.as_bytes()).expect("valid fixture");
        assert!(
            findings
                .iter()
                .any(|v| matches!(v.kind, ViolationKind::MissingWireSource(_)))
        );
    }
    for source in [
        "/// ISO/IEC 7816-4 SELECT FILE\nconst INS_SELECT: u8 = 164;",
        "const MAX_INSTRUCTION_COUNT: usize = 4096;",
        "const INS_SELECT: u8 = SelectFile::INS;",
        "const SW1: u8 = SW_OK.to_be_bytes()[0];",
        "/// BSI TR-03110-3 Annex F.3\nconst DO97: u8 = 151;",
    ] {
        assert!(
            super::inspect_source(path, source.as_bytes())
                .expect("valid fixture")
                .is_empty()
        );
    }
}
