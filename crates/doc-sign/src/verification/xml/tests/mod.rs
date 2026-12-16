// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

pub(super) use super::{
    Algorithm, Canonicalization, Comments, InclusivePrefixes, MAX_DEPTH, MAX_NODES, XmlDocument,
    XmlError, join_uri_references,
};

pub(super) use crate::verification::exactly;

mod part_1;

mod part_2;

fn parse(text: &str) -> XmlDocument {
    XmlDocument::parse(text.as_bytes().to_vec()).expect("parses")
}

fn refuse(text: &str) -> Option<XmlError> {
    XmlDocument::parse(text.as_bytes().to_vec()).err()
}

fn canonical(text: &str, comments: Comments) -> String {
    String::from_utf8(
        parse(text)
            .root()
            .canonicalize(&Canonicalization::exclusive(comments)),
    )
    .expect("utf-8")
}

/// `element` under `algorithm` without comments, as text.
fn under(element: super::ElementRef<'_>, algorithm: Algorithm, comments: Comments) -> String {
    String::from_utf8(element.canonicalize(&Canonicalization {
        algorithm,
        comments,
    }))
    .expect("utf-8")
}

/// The first element of `document` named `local`.
fn named<'a>(document: &'a XmlDocument, local: &str) -> super::ElementRef<'a> {
    document
        .elements()
        .find(|element| element.local_name() == local)
        .expect("element")
}

// The examples of W3C Canonical XML 1.0 sec.3 and Canonical XML 1.1
// sec.3, as far as this reader takes them: it refuses a document
// type declaration, so each input below is the recommendation's
// without it, and a value the declaration would have supplied (a
// default attribute, an attribute type) is left out of the expected
// form, as the note on each constant says. The examples canonicalise
// a whole document; here the document element is the apex.

/// Canonical XML 1.0 sec.3.1, the document element and the
/// constructs around it; the `DOCTYPE` line is left out.
const C14N_3_1_INPUT: &str = "<?xml version=\"1.0\"?>\n\n<?xml-stylesheet   href=\"doc.xsl\"\n   type=\"text/xsl\"   ?>\n\n<doc>Hello, world!<!-- Comment 1 --></doc>\n\n<?pi-without-data     ?>\n\n<!-- Comment 2 -->\n\n<!-- Comment 3 -->";

/// The document element of sec.3.1 in the uncommented canonical
/// form.
const C14N_3_1_UNCOMMENTED: &str = "<doc>Hello, world!</doc>";

/// The document element of sec.3.1 in the commented canonical form.
const C14N_3_1_COMMENTED: &str = "<doc>Hello, world!<!-- Comment 1 --></doc>";

/// Canonical XML 1.0 sec.3.2, whose input and canonical form are
/// identical.
const C14N_3_2: &str = "<doc>\n   <clean>   </clean>\n   <dirty>   A   B   </dirty>\n   <mixed>\n      A\n      <clean>   </clean>\n      B\n      <dirty>   A   B   </dirty>\n      C\n   </mixed>\n</doc>";

/// Canonical XML 1.0 sec.3.3, the input without its `DOCTYPE`.
const C14N_3_3_INPUT: &str = "<doc>\n   <e1   />\n   <e2   ></e2>\n   <e3   name = \"elem3\"   id=\"elem3\"   />\n   <e4   name=\"elem4\"   id=\"elem4\"   ></e4>\n   <e5 a:attr=\"out\" b:attr=\"sorted\" attr2=\"all\" attr=\"I'm\"\n      xmlns:b=\"http://www.ietf.org\"\n      xmlns:a=\"http://www.w3.org\"\n      xmlns=\"http://example.org\"/>\n   <e6 xmlns=\"\" xmlns:a=\"http://www.w3.org\">\n      <e7 xmlns=\"http://www.ietf.org\">\n         <e8 xmlns=\"\" xmlns:a=\"http://www.w3.org\">\n            <e9 xmlns=\"\" xmlns:a=\"http://www.ietf.org\"/>\n         </e8>\n      </e7>\n   </e6>\n</doc>";

/// The canonical form of sec.3.3, without the `attr="default"` of
/// `e9` the left-out declaration supplied.
const C14N_3_3_CANONICAL: &str = "<doc>\n   <e1></e1>\n   <e2></e2>\n   <e3 id=\"elem3\" name=\"elem3\"></e3>\n   <e4 id=\"elem4\" name=\"elem4\"></e4>\n   <e5 xmlns=\"http://example.org\" xmlns:a=\"http://www.w3.org\" xmlns:b=\"http://www.ietf.org\" attr=\"I'm\" attr2=\"all\" b:attr=\"sorted\" a:attr=\"out\"></e5>\n   <e6 xmlns:a=\"http://www.w3.org\">\n      <e7 xmlns=\"http://www.ietf.org\">\n         <e8 xmlns=\"\">\n            <e9 xmlns:a=\"http://www.ietf.org\"></e9>\n         </e8>\n      </e7>\n   </e6>\n</doc>";

/// Canonical XML 1.0 sec.3.4, the input without its `DOCTYPE` and
/// without `normNames` and `normId`, whose canonical forms depend
/// on the attribute types the declaration gave them.
const C14N_3_4_INPUT: &str = "<doc>\n   <text>First line&#x0d;&#10;Second line</text>\n   <value>&#x32;</value>\n   <compute><![CDATA[value>\"0\" && value<\"10\" ?\"valid\":\"error\"]]></compute>\n   <compute expr='value>\"0\" &amp;&amp; value&lt;\"10\" ?\"valid\":\"error\"'>valid</compute>\n   <norm attr=' &apos;   &#x20;&#13;&#xa;&#9;   &apos; '/>\n</doc>";

/// The canonical form of sec.3.4 for those elements.
const C14N_3_4_CANONICAL: &str = "<doc>\n   <text>First line&#xD;\nSecond line</text>\n   <value>2</value>\n   <compute>value&gt;\"0\" &amp;&amp; value&lt;\"10\" ?\"valid\":\"error\"</compute>\n   <compute expr=\"value>&quot;0&quot; &amp;&amp; value&lt;&quot;10&quot; ?&quot;valid&quot;:&quot;error&quot;\">valid</compute>\n   <norm attr=\" '    &#xD;&#xA;&#x9;   ' \"></norm>\n</doc>";

/// Canonical XML 1.0 sec.3.6, the input without its ISO-8859-1
/// declaration, which this reader refuses; the character reference
/// stands for the same character.
const C14N_3_6_INPUT: &str = "<doc>&#169;</doc>";

/// The copyright sign of sec.3.6, which canonicalises to its UTF-8
/// encoding.
const COPYRIGHT_SIGN: char = '\u{A9}';

/// Canonical XML 1.0 sec.3.7, the input without its `DOCTYPE`.
const C14N_3_7_INPUT: &str = "<doc xmlns=\"http://www.ietf.org\" xmlns:w3c=\"http://www.w3.org\">\n   <e1>\n      <e2 xmlns=\"\">\n         <e3 id=\"E3\"/>\n      </e2>\n   </e1>\n</doc>";

/// The subtree of `e1` from sec.3.7 under inclusive
/// canonicalisation: the namespaces in scope at the apex rendered on
/// it, and `xmlns=""` where the default is undeclared below a
/// rendered one, as the recommendation's subset renders them.
const C14N_3_7_E1: &str = "<e1 xmlns=\"http://www.ietf.org\" xmlns:w3c=\"http://www.w3.org\">\n      <e2 xmlns=\"\">\n         <e3 id=\"E3\"></e3>\n      </e2>\n   </e1>";

/// Canonical XML 1.1 sec.3.8, the input without its `DOCTYPE`; the
/// `xml:space="preserve"` the declaration defaulted on `e2` is
/// written on it.
const C14N11_3_8_INPUT: &str = "<doc xmlns=\"http://www.ietf.org\" xmlns:w3c=\"http://www.w3.org\" xml:base=\"something/else\">\n   <e1>\n      <e2 xmlns=\"\" xml:id=\"abc\" xml:base=\"bar/\" xml:space=\"preserve\">\n         <e3 id=\"E3\" xml:base=\"foo\"/>\n      </e2>\n   </e1>\n</doc>";

/// The subtree of `e1` from sec.3.8 under Canonical XML 1.1: the
/// omitted `doc`'s `xml:base` fixed up onto the apex, as in the
/// recommendation's canonical form.
const C14N11_3_8_E1: &str = "<e1 xmlns=\"http://www.ietf.org\" xmlns:w3c=\"http://www.w3.org\" xml:base=\"something/else\">\n      <e2 xmlns=\"\" xml:base=\"bar/\" xml:id=\"abc\" xml:space=\"preserve\">\n         <e3 id=\"E3\" xml:base=\"foo\"></e3>\n      </e2>\n   </e1>";

/// `e3` from sec.3.8 as the apex under Canonical XML 1.1: `xml:id`
/// not inherited, `xml:space` inherited, `xml:base` joined from the
/// omitted ancestors to the value of the recommendation's canonical
/// form.
const C14N11_3_8_E3: &str = "<e3 xmlns:w3c=\"http://www.w3.org\" id=\"E3\" xml:base=\"something/bar/foo\" xml:space=\"preserve\"></e3>";

/// `e3` from sec.3.8 as the apex under Canonical XML 1.0: every
/// `xml:` attribute of the nearest ancestor inherited, its own
/// `xml:base` kept as written.
const C14N10_3_8_E3: &str = "<e3 xmlns:w3c=\"http://www.w3.org\" id=\"E3\" xml:base=\"foo\" xml:id=\"abc\" xml:space=\"preserve\"></e3>";

/// `e3` from sec.3.8 under exclusive canonicalisation: no ancestor
/// context at all.
const EXCLUSIVE_3_8_E3: &str = "<e3 id=\"E3\" xml:base=\"foo\"></e3>";

/// Exclusive XML Canonicalization sec.2.1, the document `elem1` is
/// enveloped in.
const EXC_2_1_ENVELOPED: &str = "<n0:pdu xmlns:n0=\"http://a.example\">\n      <n1:elem1 xmlns:n1=\"http://b.example\">\n          content\n      </n1:elem1>\n   </n0:pdu>";

/// `elem1` of sec.2.1 under Canonical XML, which carries `n0` in
/// from the context, as the recommendation shows it (its line
/// wrapping in the start tag removed).
const EXC_2_1_INCLUSIVE: &str = "<n1:elem1 xmlns:n0=\"http://a.example\" xmlns:n1=\"http://b.example\">\n          content\n      </n1:elem1>";

/// `elem1` of sec.2.1 under Exclusive XML Canonicalization: the
/// form it had before it was enveloped.
const EXC_2_1_EXCLUSIVE: &str =
    "<n1:elem1 xmlns:n1=\"http://b.example\">\n          content\n      </n1:elem1>";

/// Exclusive XML Canonicalization sec.2.2, the first enveloping of
/// `elem2`.
const EXC_2_2_FIRST: &str = "<n0:local xmlns:n0=\"foo:bar\" xmlns:n3=\"ftp://example.org\">\n      <n1:elem2 xmlns:n1=\"http://example.net\" xml:lang=\"en\">\n          <n3:stuff xmlns:n3=\"ftp://example.org\"/>\n      </n1:elem2>\n   </n0:local>";

/// The second enveloping of `elem2` in sec.2.2.
const EXC_2_2_SECOND: &str = "<n2:pdu xmlns:n1=\"http://example.com\" xmlns:n2=\"http://foo.example\" xml:lang=\"fr\" xml:space=\"retain\">\n      <n1:elem2 xmlns:n1=\"http://example.net\" xml:lang=\"en\">\n          <n3:stuff xmlns:n3=\"ftp://example.org\"/>\n      </n1:elem2>\n   </n2:pdu>";

/// `elem2` of the first enveloping under Canonical XML: `n0` from
/// the context and `n3` elevated to the apex.
const EXC_2_2_FIRST_INCLUSIVE: &str = "<n1:elem2 xmlns:n0=\"foo:bar\" xmlns:n1=\"http://example.net\" xmlns:n3=\"ftp://example.org\" xml:lang=\"en\">\n          <n3:stuff></n3:stuff>\n      </n1:elem2>";

/// `elem2` of the second enveloping under Canonical XML: `n2` and
/// `xml:space` from the context, `n3` no longer elevated.
const EXC_2_2_SECOND_INCLUSIVE: &str = "<n1:elem2 xmlns:n1=\"http://example.net\" xmlns:n2=\"http://foo.example\" xml:lang=\"en\" xml:space=\"retain\">\n          <n3:stuff xmlns:n3=\"ftp://example.org\"></n3:stuff>\n      </n1:elem2>";

/// `elem2` under Exclusive XML Canonicalization, the same in both
/// envelopings.
const EXC_2_2_EXCLUSIVE: &str = "<n1:elem2 xmlns:n1=\"http://example.net\" xml:lang=\"en\">\n          <n3:stuff xmlns:n3=\"ftp://example.org\"></n3:stuff>\n      </n1:elem2>";
