// Copyright Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{Assembly, Exchange, Request, assemble, json, jwt, preflight, text};
use crate::values;

/// The body length the parsed head fixture declares.
const FIXTURE_BODY_LENGTH: usize = 12;

/// Bytes that are never valid UTF-8.
const NON_UTF8: &[u8] = &[0xFF, 0xFE];

/// A head parses to its routing fields; the query string is cut.
#[test]
fn head_parses() {
    let request = Request::parse(
        b"POST /sign?x=1 HTTP/1.1\r\nOrigin: https://example.com\r\nContent-Type: application/json\r\nContent-Length: 12",
    );
    assert_eq!(
        request,
        Some(Request {
            method: "POST".to_owned(),
            path: "/sign".to_owned(),
            host: None,
            origin: Some("https://example.com".to_owned()),
            content_type: Some("application/json".to_owned()),
            body_length: FIXTURE_BODY_LENGTH,
        })
    );
}

/// Host headers must name loopback; non-loopback or duplicate
/// headers refuse the head.
#[test]
fn host_validation() {
    for valid in [
        "127.0.0.1",
        "127.0.0.1:53952",
        "localhost",
        "localhost:53952",
        "[::1]",
        "[::1]:53952",
        "LOCALHOST:53952",
    ] {
        let head = format!("GET /version HTTP/1.1\r\nHost: {valid}\r\n\r\n");
        let req = Request::parse(head.as_bytes()).expect(valid);
        assert_eq!(req.host.as_deref(), Some(valid));
    }
    for invalid in [
        "evil.example",
        "evil.example:53952",
        "127.0.0.1:80",
        "127.0.0.2:53952",
        "localhost:8080",
        "attacker.com",
    ] {
        let head = format!("GET /version HTTP/1.1\r\nHost: {invalid}\r\n\r\n");
        assert_eq!(Request::parse(head.as_bytes()), None, "{invalid}");
    }
    let dup = b"GET /version HTTP/1.1\r\nHost: localhost:53952\r\nHost: localhost:53952\r\n\r\n";
    assert_eq!(Request::parse(dup), None);
}

/// Header names match case-insensitively; unknown ones are kept
/// out.
#[test]
fn headers_match_case_insensitively() {
    let request =
        Request::parse(b"GET /version HTTP/1.1\r\noRiGiN: https://a.example\r\nX-Thing: 1")
            .expect("parses");
    assert_eq!(request.origin.as_deref(), Some("https://a.example"));
    assert_eq!(request.body_length, 0);
}

/// A declared length that is not a non-negative integer refuses
/// the head.
#[test]
fn bad_content_length_refuses_the_head() {
    for head in [
        "POST /sign HTTP/1.1\r\nContent-Length: many",
        "POST /sign HTTP/1.1\r\nContent-Length: -1",
        "POST /sign HTTP/1.1\r\nContent-Length: +12",
        "POST /sign HTTP/1.1\r\nContent-Length: 99999999999999999999999",
    ] {
        assert_eq!(Request::parse(head.as_bytes()), None, "{head:?}");
    }
    assert_eq!(Request::parse(b"BARELY"), None);
    assert_eq!(Request::parse(NON_UTF8), None);
}

/// Smuggled line breaks, controls, and a second length refuse
/// the head.
#[test]
fn smuggling_shapes_refuse_the_head() {
    for head in [
        "POST /sign HTTP/1.1\rX-Origin: https://evil.example\r\n\r\n",
        "POST /sign HTTP/1.1\r\nOrigin: https://a.example\rEvil: 1\r\n\r\n",
        "POST /sign HTTP/1.1\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n",
        "POST /sign HTTP/1.1\r\nOrigin: https://a.example\r\nOrigin: https://b.example\r\n\r\n",
        "POST /sign HTTP/1.1\r\nContent-Type: application/json\r\nContent-Type: application/jwt\r\n\r\n",
        "POST /sign HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n",
        "POST /sign HTTP/1.1\r\nMalformedHeaderWithoutColon\r\n\r\n",
        "POST /sign HTTP/1.1\r\nHost : localhost:53952\r\n\r\n",
        "POST /sign HTTP/1.1\r\n: empty-name\r\n\r\n",
        "POST /sign HTTP/1.1 extra\r\n\r\n",
        "POST /sign\r\n\r\n",
    ] {
        assert_eq!(Request::parse(head.as_bytes()), None, "{head:?}");
    }
    let del = [
        b"POST /sign".as_slice(),
        &[super::DELETE_CHARACTER],
        b" HTTP/1.1\r\n\r\n".as_slice(),
    ]
    .concat();
    assert_eq!(Request::parse(&del), None);
    // A tab inside a value is legal HTTP and survives.
    let request = Request::parse(b"POST /sign HTTP/1.1\r\nX-Note: a\tb\r\n\r\n").expect("parses");
    assert_eq!(request.method, "POST");
}

/// Assembly answers need-more-data, then the exchange, and
/// refuses an overlong head or body.
#[test]
fn assembly_classifies() {
    assert_eq!(assemble(b"POST /sign"), Assembly::NeedMoreData);
    let full = b"POST /sign HTTP/1.1\r\nContent-Length: 3\r\n\r\nabc";
    let assembled = assemble(full);
    assert!(matches!(assembled, Assembly::Complete(_)), "{assembled:?}");
    let Assembly::Complete(Exchange { request, body }) = assembled else {
        return;
    };
    assert_eq!(request.method, "POST");
    assert_eq!(body, b"abc");
    let short = b"POST /sign HTTP/1.1\r\nContent-Length: 4\r\n\r\nabc";
    assert_eq!(assemble(short), Assembly::NeedMoreData);
    let exact_unterminated = vec![b'A'; values::HTTP_HEAD_MAXIMUM_LENGTH];
    assert_eq!(assemble(&exact_unterminated), Assembly::Invalid);
    let long_head = vec![b'A'; values::HTTP_HEAD_MAXIMUM_LENGTH + 1];
    assert_eq!(assemble(&long_head), Assembly::Invalid);

    // A terminated head is capped at `HTTP_HEAD_MAXIMUM_LENGTH` including `\r\n\r\n`.
    let head_prefix = b"GET /health HTTP/1.1\r\nX-Pad: ";
    let head_suffix = b"\r\n\r\n";
    let exact_pad = values::HTTP_HEAD_MAXIMUM_LENGTH - head_prefix.len() - head_suffix.len();
    let mut exact_head = Vec::with_capacity(values::HTTP_HEAD_MAXIMUM_LENGTH);
    exact_head.extend_from_slice(head_prefix);
    exact_head.resize(head_prefix.len() + exact_pad, b'a');
    exact_head.extend_from_slice(head_suffix);
    assert_eq!(exact_head.len(), values::HTTP_HEAD_MAXIMUM_LENGTH);
    assert!(matches!(assemble(&exact_head), Assembly::Complete(_)));

    let mut over_head = Vec::with_capacity(values::HTTP_HEAD_MAXIMUM_LENGTH + 1);
    over_head.extend_from_slice(head_prefix);
    over_head.resize(head_prefix.len() + exact_pad + 1, b'a');
    over_head.extend_from_slice(head_suffix);
    assert_eq!(over_head.len(), values::HTTP_HEAD_MAXIMUM_LENGTH + 1);
    assert_eq!(assemble(&over_head), Assembly::Invalid);

    let long_body = format!(
        "POST /sign HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
        values::HTTP_BODY_MAXIMUM_LENGTH + 1
    );
    assert_eq!(assemble(long_body.as_bytes()), Assembly::Invalid);
}

/// Responses carry the CORS set, the origin echo, and close the
/// connection.
#[test]
fn responses_carry_cors_and_close() {
    let response = json(values::HTTP_OK, br#"{"a":1}"#, Some("https://a.example"));
    let rendered = core::str::from_utf8(&response).expect("ascii");
    assert!(rendered.starts_with("HTTP/1.1 200 OK\r\n"), "{rendered:?}");
    assert!(
        rendered.contains("Access-Control-Allow-Origin: https://a.example\r\n"),
        "{rendered:?}"
    );
    assert!(rendered.contains("Connection: close\r\n"), "{rendered:?}");
    assert!(rendered.ends_with(r#"{"a":1}"#), "{rendered:?}");

    let anonymous = preflight(None);
    let rendered = core::str::from_utf8(&anonymous).expect("ascii");
    assert!(
        rendered.contains("Access-Control-Allow-Origin: *\r\n"),
        "{rendered:?}"
    );
    assert!(
        rendered.contains("Access-Control-Allow-Methods: GET, POST\r\n"),
        "{rendered:?}"
    );

    let invalid_origin = json(
        values::HTTP_OK,
        br#"{"a":1}"#,
        Some("http://insecure.example"),
    );
    let rendered = core::str::from_utf8(&invalid_origin).expect("ascii");
    assert!(
        !rendered.contains("Access-Control-Allow-Origin"),
        "{rendered:?}"
    );

    let token = jwt("a.b.c", None);
    let rendered = core::str::from_utf8(&token).expect("ascii");
    assert!(
        rendered.contains("Content-Type: application/jwt\r\n"),
        "{rendered:?}"
    );

    let missing = text(values::HTTP_NOT_FOUND, "Not Found", None);
    let rendered = core::str::from_utf8(&missing).expect("ascii");
    assert!(
        rendered.starts_with("HTTP/1.1 404 Not Found\r\n"),
        "{rendered:?}"
    );
}
