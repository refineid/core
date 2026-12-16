// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    Algorithm, C14N_3_1_COMMENTED, C14N_3_1_INPUT, C14N_3_1_UNCOMMENTED, C14N_3_2,
    C14N_3_3_CANONICAL, C14N_3_3_INPUT, C14N_3_4_CANONICAL, C14N_3_4_INPUT, C14N_3_6_INPUT,
    C14N_3_7_E1, C14N_3_7_INPUT, C14N10_3_8_E3, C14N11_3_8_E1, C14N11_3_8_E3, C14N11_3_8_INPUT,
    COPYRIGHT_SIGN, Canonicalization, Comments, EXCLUSIVE_3_8_E3, InclusivePrefixes, MAX_DEPTH,
    MAX_NODES, XmlDocument, XmlError, canonical, exactly, join_uri_references, named, parse,
    refuse, under,
};

#[test]
fn prefixes_resolve_through_declarations_in_scope() {
    let document = parse(r#"<a:x xmlns:a="urn:a" xmlns="urn:d"><y a:k="v"/><a:z/></a:x>"#);
    let root = document.root();
    assert!(root.is("urn:a", "x"));
    let children: Vec<_> = root.children().collect();
    let [y, z] = exactly(children.as_slice(), "two children");
    assert!(y.is("urn:d", "y"));
    assert!(z.is("urn:a", "z"));
    assert_eq!(y.attribute("k"), None, "a prefixed attribute is namespaced");
    assert_eq!(y.parent(), Some(root));
}

#[test]
fn spans_cover_the_element_exactly() {
    let text = r#"<?xml version="1.0"?><r><c a="v">t</c><e/></r>"#;
    let document = parse(text);
    let spans: Vec<&str> = document
        .elements()
        .map(|element| &text[element.span()])
        .collect();
    assert_eq!(
        spans,
        [r#"<r><c a="v">t</c><e/></r>"#, r#"<c a="v">t</c>"#, "<e/>"]
    );
}

#[test]
fn references_comments_and_cdata_are_resolved() {
    let document = parse("<r>&amp;&lt;&#x41;&#66;<!-- c --><![CDATA[<raw>]]>\r\n</r>");
    assert_eq!(document.root().text(), "&<AB<raw>\n");
}

#[test]
fn exotic_constructs_are_refused() {
    assert_eq!(
        refuse("<!DOCTYPE r><r/>"),
        Some(XmlError::Unsupported("document type declaration"))
    );
    assert_eq!(
        refuse("<r><!DOCTYPE r></r>"),
        Some(XmlError::Unsupported("document type declaration"))
    );
    assert_eq!(
        refuse("<r>&custom;</r>"),
        Some(XmlError::Unsupported("entity reference"))
    );
    assert_eq!(
        refuse("<r a='&custom;'/>"),
        Some(XmlError::Unsupported("entity reference"))
    );
    assert!(matches!(
        refuse(r#"<?xml version="1.0" encoding="ISO-8859-1"?><r/>"#),
        Some(XmlError::Unsupported(_))
    ));
    for malformed in [
        "<p:r/>",
        "<r a='v' a='w'/>",
        "<r></s>",
        "<r/><s/>",
        "<r>]]></r>",
        "<r><!-- a -- b --></r>",
        "<r a=v/>",
        "<r xmlns:p=''/>",
        "<r xmlns:xmlns='urn:x'/>",
        "<r xmlns:xml='urn:x'/>",
        "<r xmlns='relative/path'/>",
        "<r xmlns:p='../up'/>",
        "<r xmlns:p='1urn:x'/>",
        "<r>&#0;</r>",
        "",
        "text",
    ] {
        assert!(
            matches!(refuse(malformed), Some(XmlError::Malformed(_))),
            "{malformed}"
        );
    }
    assert_eq!(
        XmlDocument::parse(vec![u8::MAX]).err(),
        Some(XmlError::NotUtf8)
    );
}

/// A relative namespace URI fails every canonicalisation (Canonical
/// XML 1.0 sec.2.1), so the reader refuses the document; an absolute
/// one and the undeclared default pass.
#[test]
fn a_relative_namespace_uri_is_refused() {
    assert_eq!(
        refuse("<r xmlns:p='relative'><p:c/></r>"),
        Some(XmlError::Malformed("relative namespace URI"))
    );
    assert_eq!(
        refuse("<r><c xmlns='#fragment'/></r>"),
        Some(XmlError::Malformed("relative namespace URI"))
    );
    for accepted in [
        "<r xmlns='urn:x' xmlns:p='http://example.org/p'><c xmlns=''/></r>",
        "<r xmlns:p='urn:example:p'/>",
    ] {
        assert!(
            XmlDocument::parse(accepted.as_bytes().to_vec()).is_ok(),
            "{accepted}"
        );
    }
}

#[test]
fn a_repeated_id_is_refused() {
    assert_eq!(
        refuse(r#"<r><a Id="one"/><b Id="one"/></r>"#),
        Some(XmlError::Malformed("duplicate Id"))
    );
    let document = parse(r#"<r xmlns:p="urn:p"><a Id="one"/><b p:Id="one"/></r>"#);
    let ids: Vec<_> = document
        .elements()
        .filter_map(|element| element.attribute("Id"))
        .collect();
    assert_eq!(ids, ["one"], "a namespaced Id is another attribute");
}

#[test]
fn nesting_is_bounded() {
    let at_bound = format!("{}{}", "<a>".repeat(MAX_DEPTH), "</a>".repeat(MAX_DEPTH));
    assert!(XmlDocument::parse(at_bound.into_bytes()).is_ok());
    let depth = MAX_DEPTH.saturating_add(1);
    let text = format!("{}{}", "<a>".repeat(depth), "</a>".repeat(depth));
    assert_eq!(
        XmlDocument::parse(text.into_bytes()).err(),
        Some(XmlError::TooDeep)
    );
}

/// Canonical XML 1.0 sec.3.2 and sec.3.3 in miniature: empty
/// elements get end tags, attributes are sorted and requoted,
/// values are normalised, and only the escapes c14n names remain.
#[test]
fn canonical_form_follows_canonical_xml_section_2_3() {
    assert_eq!(
        canonical(
            "<r b='w' a=\"x&#9;y\n z\" c='&apos;&gt;'><e/>a&gt;b&#13;</r>",
            Comments::Omitted
        ),
        "<r a=\"x&#x9;y  z\" b=\"w\" c=\"'>\"><e></e>a&gt;b&#xD;</r>"
    );
}

/// Namespaced attributes sort after unqualified ones, by URI then
/// local name, whatever their prefixes.
#[test]
fn attributes_sort_by_namespace_uri_then_local_name() {
    assert_eq!(
        canonical(
            r#"<r xmlns:z="urn:a" xmlns:a="urn:b" a:x="u" z:y="v" b="w"/>"#,
            Comments::Omitted
        ),
        r#"<r xmlns:a="urn:b" xmlns:z="urn:a" b="w" z:y="v" a:x="u"></r>"#
    );
}

/// The exclusive rule: a declaration appears where the prefix is
/// first visibly used, an unused one never, and one already in
/// effect is not repeated.
#[test]
fn exclusive_canonicalisation_renders_declarations_where_used() {
    let document =
        parse(r#"<o xmlns:u="urn:unused" xmlns:a="urn:a" xmlns="urn:d"><a:x><a:y/><z/></a:x></o>"#);
    let inner = document.root().children().next().expect("child");
    let bytes = inner.canonicalize(&Canonicalization::exclusive(Comments::Omitted));
    assert_eq!(
        String::from_utf8(bytes).expect("utf-8"),
        r#"<a:x xmlns:a="urn:a"><a:y></a:y><z xmlns="urn:d"></z></a:x>"#
    );
    assert_eq!(
        canonical(r#"<r xmlns="urn:d"><s xmlns=""/></r>"#, Comments::Omitted),
        r#"<r xmlns="urn:d"><s xmlns=""></s></r>"#
    );
}

/// `xml:` attributes are not inherited by an exclusive subset
/// (xml-exc-c14n sec.3), and the `xml` prefix is never declared.
#[test]
fn xml_attributes_stay_where_they_are_written() {
    let document = parse(
        r#"<o xml:lang="fi" xml:base="urn:base" xml:space="default"><i xml:space="preserve"/></o>"#,
    );
    let inner = document.root().children().next().expect("child");
    assert_eq!(
        String::from_utf8(inner.canonicalize(&Canonicalization::exclusive(Comments::Omitted)))
            .expect("utf-8"),
        r#"<i xml:space="preserve"></i>"#
    );
}

/// A prefix the `PrefixList` names is rendered where it is in scope
/// and not yet in effect (xml-exc-c14n sec.4); others stay
/// exclusive.
#[test]
fn listed_prefixes_are_rendered_inclusively() {
    let document = parse(
        r#"<n0:o xmlns:n0="urn:zero" xmlns:n1="urn:one" xmlns:n2="urn:two" xmlns="urn:default"><n0:i><n0:j/></n0:i></n0:o>"#,
    );
    let inner = document.root().children().next().expect("child");
    assert_eq!(
        String::from_utf8(inner.canonicalize(&Canonicalization::exclusive(Comments::Omitted)))
            .expect("utf-8"),
        r#"<n0:i xmlns:n0="urn:zero"><n0:j></n0:j></n0:i>"#
    );
    let listed = InclusivePrefixes::parse(" n1\t#default ").expect("a prefix list");
    assert_eq!(
        String::from_utf8(inner.canonicalize(&Canonicalization {
            algorithm: Algorithm::Exclusive(listed),
            comments: Comments::Omitted,
        }))
        .expect("utf-8"),
        r#"<n0:i xmlns="urn:default" xmlns:n0="urn:zero" xmlns:n1="urn:one"><n0:j></n0:j></n0:i>"#
    );
    assert_eq!(InclusivePrefixes::parse("n:1"), None);
    assert_eq!(InclusivePrefixes::parse("#other"), None);
}

#[test]
fn the_node_count_is_bounded() {
    let at_bound = format!("<a>{}</a>", "<b/>".repeat(MAX_NODES - 1));
    assert!(XmlDocument::parse(at_bound.into_bytes()).is_ok());
    let over = format!("<a>{}</a>", "<b/>".repeat(MAX_NODES));
    assert_eq!(
        XmlDocument::parse(over.into_bytes()).err(),
        Some(XmlError::TooManyNodes)
    );
}

#[test]
fn comments_are_kept_only_when_asked() {
    let text = "<r><!--c--><?p d?></r>";
    assert_eq!(
        canonical(text, Comments::Retained),
        "<r><!--c--><?p d?></r>"
    );
    assert_eq!(canonical(text, Comments::Omitted), "<r><?p d?></r>");
}

#[test]
fn descendants_stay_inside_the_subtree() {
    let document = parse("<r><a><b/></a><c/></r>");
    let first = document.root().children().next().expect("a");
    let names: Vec<_> = first
        .descendants()
        .map(|element| element.local_name())
        .collect();
    assert_eq!(names, ["a", "b"]);
}

#[test]
fn the_canonical_xml_examples_canonicalise_as_the_recommendation_shows() {
    for algorithm in [Algorithm::Canonical10, Algorithm::Canonical11] {
        let document = parse(C14N_3_1_INPUT);
        assert_eq!(
            under(document.root(), algorithm.clone(), Comments::Omitted),
            C14N_3_1_UNCOMMENTED
        );
        assert_eq!(
            under(document.root(), algorithm.clone(), Comments::Retained),
            C14N_3_1_COMMENTED
        );
        assert_eq!(
            under(parse(C14N_3_2).root(), algorithm.clone(), Comments::Omitted),
            C14N_3_2
        );
        assert_eq!(
            under(
                parse(C14N_3_3_INPUT).root(),
                algorithm.clone(),
                Comments::Omitted
            ),
            C14N_3_3_CANONICAL
        );
        assert_eq!(
            under(
                parse(C14N_3_4_INPUT).root(),
                algorithm.clone(),
                Comments::Omitted
            ),
            C14N_3_4_CANONICAL
        );
        assert_eq!(
            under(
                parse(C14N_3_6_INPUT).root(),
                algorithm.clone(),
                Comments::Omitted
            ),
            format!("<doc>{COPYRIGHT_SIGN}</doc>")
        );
        let subset = parse(C14N_3_7_INPUT);
        assert_eq!(
            under(named(&subset, "e1"), algorithm, Comments::Omitted),
            C14N_3_7_E1
        );
    }
}

#[test]
fn xml_attributes_are_inherited_as_each_algorithm_says() {
    let document = parse(C14N11_3_8_INPUT);
    assert_eq!(
        under(
            named(&document, "e1"),
            Algorithm::Canonical11,
            Comments::Omitted
        ),
        C14N11_3_8_E1
    );
    assert_eq!(
        under(
            named(&document, "e3"),
            Algorithm::Canonical11,
            Comments::Omitted
        ),
        C14N11_3_8_E3
    );
    assert_eq!(
        under(
            named(&document, "e3"),
            Algorithm::Canonical10,
            Comments::Omitted
        ),
        C14N10_3_8_E3
    );
    assert_eq!(
        under(
            named(&document, "e3"),
            Algorithm::Exclusive(InclusivePrefixes::default()),
            Comments::Omitted
        ),
        EXCLUSIVE_3_8_E3
    );
}

/// The `join-URI-References` examples of Canonical XML 1.1 sec.2.4,
/// and RFC 3986 sec.5.4.1 cases the modification leaves alone.
#[test]
fn xml_base_values_join_as_canonical_xml_1_1_says() {
    assert_eq!(join_uri_references("abc/", "../"), "");
    assert_eq!(join_uri_references("../", "../"), "../../");
    assert_eq!(join_uri_references("..", ".."), "../../");
    // The sec.2.4 document with b and c omitted: d's value is
    // joined with theirs, innermost first.
    assert_eq!(
        join_uri_references("..", &join_uri_references("..", "x")),
        "../../x"
    );
    assert_eq!(
        join_uri_references("http://a/b/c/d;p?q", "../g"),
        "http://a/b/g"
    );
    assert_eq!(
        join_uri_references("http://a/b/c/d;p?q", "g?y#s"),
        "http://a/b/c/g?y"
    );
    assert_eq!(join_uri_references("http://a/b/c/d;p?q", "//g"), "http://g");
    assert_eq!(
        join_uri_references("http://a/b/c/d;p?q", "/./g"),
        "http://a/g"
    );
    assert_eq!(join_uri_references("a//b/", "c"), "a/b/c");
    // An empty result renders no xml:base at all.
    let document = parse(r#"<o xml:base="abc/"><i xml:base="../"/></o>"#);
    assert_eq!(
        under(
            named(&document, "i"),
            Algorithm::Canonical11,
            Comments::Omitted
        ),
        "<i></i>"
    );
}

/// The rule for a default namespace: rendered at the apex only when
/// one is in scope, and `xmlns=""` only below a rendered default.
#[test]
fn inclusive_canonicalisation_renders_every_namespace_in_scope_at_the_apex() {
    let document = parse(
        r#"<o xmlns:u="urn:unused" xmlns:a="urn:a" xmlns="urn:d"><a:x><a:y/><z xmlns=""/></a:x></o>"#,
    );
    assert_eq!(
        under(
            named(&document, "x"),
            Algorithm::Canonical10,
            Comments::Omitted
        ),
        r#"<a:x xmlns="urn:d" xmlns:a="urn:a" xmlns:u="urn:unused"><a:y></a:y><z xmlns=""></z></a:x>"#
    );
    assert_eq!(
        under(
            named(&document, "z"),
            Algorithm::Canonical10,
            Comments::Omitted
        ),
        r#"<z xmlns:a="urn:a" xmlns:u="urn:unused"></z>"#
    );
}
