// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    Algorithm, Comments, EXC_2_1_ENVELOPED, EXC_2_1_EXCLUSIVE, EXC_2_1_INCLUSIVE,
    EXC_2_2_EXCLUSIVE, EXC_2_2_FIRST, EXC_2_2_FIRST_INCLUSIVE, EXC_2_2_SECOND,
    EXC_2_2_SECOND_INCLUSIVE, InclusivePrefixes, XmlError, canonical, join_uri_references, named,
    parse, refuse, under,
};

/// `xmlns:xml` bound to its own namespace is legal (Namespaces in
/// XML 1.0 sec.3) and never rendered; another URI for it is not.
#[test]
fn the_xml_prefix_may_be_declared_to_its_own_namespace() {
    let xml = format!(
        "<r xmlns:xml=\"{}\" xml:lang=\"fi\"/>",
        super::super::NAMESPACE_XML
    );
    let _document = parse(&xml);
    assert_eq!(
        canonical(&xml, Comments::Omitted),
        r#"<r xml:lang="fi"></r>"#
    );
    assert!(matches!(
        refuse("<r xmlns:xml='urn:other'/>"),
        Some(XmlError::Malformed(_))
    ));
}

/// A scheme is a letter then letters, digits, `+`, `-` or `.` (RFC
/// 3986 sec.3.1); anything else before a colon is a relative path.
#[test]
fn a_reference_has_a_scheme_only_when_rfc_3986_says_so() {
    assert_eq!(
        join_uri_references("http://a/b/", "1x:y"),
        "http://a/b/1x:y"
    );
    assert_eq!(
        join_uri_references("http://a/b/", "a/b:c"),
        "http://a/b/a/b:c"
    );
    assert_eq!(join_uri_references("http://a/b/", "x+y.z-w:q"), "x+y.z-w:q");
}

/// Canonical XML 1.1 sec.2.4 reduces the values "in reverse document
/// order ... by first combining Xm with Xm-1, then the result with
/// Xm-2"; over this chain both orders land on the same value.
#[test]
fn a_three_level_xml_base_chain_joins_innermost_first() {
    let document = parse(
        r#"<a xml:base="http://example.org/a/b/"><b xml:base="c/d"><c xml:base="../e"/></b></a>"#,
    );
    assert_eq!(
        under(
            named(&document, "c"),
            Algorithm::Canonical11,
            Comments::Omitted
        ),
        r#"<c xml:base="http://example.org/a/b/e"></c>"#
    );
    assert_eq!(
        join_uri_references(
            "http://example.org/a/b/",
            &join_uri_references("c/d", "../e")
        ),
        join_uri_references(
            &join_uri_references("http://example.org/a/b/", "c/d"),
            "../e"
        )
    );
}

/// Canonical XML 1.1 sec.2.4: an empty `xml:base` is not rendered,
/// whether it comes from the fix-up or stands alone on the apex,
/// and an empty `xml:lang` is not inherited.
#[test]
fn empty_xml_base_and_lang_are_not_rendered_under_1_1() {
    let alone = parse(r#"<o><i xml:base=""/></o>"#);
    assert_eq!(
        under(
            named(&alone, "i"),
            Algorithm::Canonical11,
            Comments::Omitted
        ),
        "<i></i>"
    );
    let lang = parse(r#"<o xml:lang="fi"><m xml:lang=""><i/></m></o>"#);
    assert_eq!(
        under(named(&lang, "i"), Algorithm::Canonical11, Comments::Omitted),
        "<i></i>"
    );
    assert_eq!(
        under(named(&lang, "i"), Algorithm::Canonical10, Comments::Omitted),
        r#"<i xml:lang=""></i>"#
    );
}

/// Canonical XML 1.0 sec.2.3: a processing instruction inside the
/// subset is rendered as `<?target data?>`, without the data's
/// leading space when it is empty, under every algorithm.
#[test]
fn processing_instructions_inside_the_subset_are_rendered() {
    let document = parse("<o><i><?target  some data?><?bare?><c/></i></o>");
    for algorithm in [
        Algorithm::Canonical10,
        Algorithm::Canonical11,
        Algorithm::Exclusive(InclusivePrefixes::default()),
    ] {
        assert_eq!(
            under(named(&document, "i"), algorithm, Comments::Omitted),
            "<i><?target some data?><?bare?><c></c></i>"
        );
    }
}

/// Canonical XML 1.0 sec.2.3: in attribute values TAB, LF and CR are
/// written as character references, in text only CR.
#[test]
fn whitespace_characters_are_escaped_as_canonical_xml_says() {
    assert_eq!(
        canonical(
            "<r a='&#9;&#10;&#13;'>&#9;&#10;&#13;</r>",
            Comments::Omitted
        ),
        "<r a=\"&#x9;&#xA;&#xD;\">\t\n&#xD;</r>"
    );
}

/// The worked examples of Exclusive XML Canonicalization sec.2.1 and
/// sec.2.2, under both the inclusive and the exclusive algorithm.
#[test]
fn the_exclusive_canonicalization_examples_canonicalise_as_shown() {
    let exclusive = || Algorithm::Exclusive(InclusivePrefixes::default());
    let enveloped = parse(EXC_2_1_ENVELOPED);
    let elem1 = named(&enveloped, "elem1");
    assert_eq!(
        under(elem1, Algorithm::Canonical10, Comments::Omitted),
        EXC_2_1_INCLUSIVE
    );
    assert_eq!(
        under(elem1, exclusive(), Comments::Omitted),
        EXC_2_1_EXCLUSIVE
    );

    let first = parse(EXC_2_2_FIRST);
    let second = parse(EXC_2_2_SECOND);
    assert_eq!(
        under(
            named(&first, "elem2"),
            Algorithm::Canonical10,
            Comments::Omitted
        ),
        EXC_2_2_FIRST_INCLUSIVE
    );
    assert_eq!(
        under(
            named(&second, "elem2"),
            Algorithm::Canonical10,
            Comments::Omitted
        ),
        EXC_2_2_SECOND_INCLUSIVE
    );
    for document in [&first, &second] {
        assert_eq!(
            under(named(document, "elem2"), exclusive(), Comments::Omitted),
            EXC_2_2_EXCLUSIVE
        );
    }
}
