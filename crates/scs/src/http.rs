// Copyright Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! The SCS HTTP framing: one parsed request head, incremental
//! assembly, and the CORS-carrying responses.
//!
//! The SCS serves exactly one request per connection and closes it, so
//! the head plus a `Content-Length` body is the whole exchange. That
//! is a local framing choice rather than a specified one: the
//! specification's own examples use `Connection: keep-alive` (v1.3
//! sec.2.4), and single-use connections remove any question of one
//! request's bytes being read as another's.

use crate::values;

/// Bytes in the head/body separator.
const HEAD_SEPARATOR_LENGTH: usize = 4;

/// The head/body separator.
const HEAD_SEPARATOR: &[u8; HEAD_SEPARATOR_LENGTH] = b"\r\n\r\n";

/// The head/body separator as UTF-8.
const HEAD_SEPARATOR_STR: &str = "\r\n\r\n";

/// The line separator inside the head.
const LINE_SEPARATOR: &str = "\r\n";

/// First printable ASCII byte; below it are controls.
const FIRST_PRINTABLE: u8 = 0x20;

/// The DEL byte, never valid in a head.
const DELETE_CHARACTER: u8 = 0x7F;

/// Horizontal tab, the one control a field value may carry.
const HORIZONTAL_TAB: u8 = 0x09;

/// Whether `name` is a valid HTTP field-name token (RFC 9110 sec.5.6.2).
fn is_valid_field_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// One parsed SCS request head.
///
/// Only the fields the protocol acts on are kept: the method and path
/// route, the Origin binds challenges and CORS answers, the content
/// type selects the JSON or JWT branch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// The request method, verbatim.
    pub method: String,
    /// The request path with any query string removed.
    pub path: String,
    /// The Host header, when present.
    pub host: Option<String>,
    /// The Origin header, when the browser sent one.
    pub origin: Option<String>,
    /// The Content-Type header, when present.
    pub content_type: Option<String>,
    /// The Content-Length header, parsed; zero when absent.
    pub body_length: usize,
}

impl Request {
    /// Parse one head block (the bytes before the blank line).
    ///
    /// Returns `None` when the block is not UTF-8, has a malformed request
    /// line or header line, smuggles bare line breaks or controls, carries
    /// `Transfer-Encoding`, declares `Host`/`Origin`/`Content-Type`/
    /// `Content-Length` twice, or specifies a non-loopback `Host`; unknown
    /// well-formed headers are ignored.
    #[must_use]
    pub fn parse(head: &[u8]) -> Option<Self> {
        let text = core::str::from_utf8(head).ok()?;
        let text = text.strip_suffix(HEAD_SEPARATOR_STR).unwrap_or(text);
        let lines: Vec<&str> = text.split(LINE_SEPARATOR).collect();
        if lines
            .iter()
            .any(|line| line.contains('\r') || line.contains('\n'))
        {
            return None;
        }
        let mut lines = lines.into_iter();
        let request_line = lines.next()?;
        let parts: Vec<&str> = request_line.split(' ').collect();
        let &[method, target, version] = parts.as_slice() else {
            return None;
        };
        if method.is_empty()
            || target.is_empty()
            || !matches!(version, "HTTP/1.0" | "HTTP/1.1")
            || !is_valid_field_name(method)
            || has_control(target, false)
        {
            return None;
        }
        let path = target.split('?').next().unwrap_or(target).to_owned();
        let mut host = None;
        let mut origin = None;
        let mut content_type = None;
        let mut body_length = 0_usize;
        let mut saw_length = false;
        for line in lines {
            let (name, value) = line.split_once(':')?;
            // RFC 9112 sec.5.1 forbids whitespace before the colon and requires
            // a non-empty token field-name.
            if !is_valid_field_name(name) {
                return None;
            }
            let value = value.trim();
            if has_control(value, true) {
                return None;
            }
            if name.eq_ignore_ascii_case("Transfer-Encoding") {
                return None;
            } else if name.eq_ignore_ascii_case("Host") {
                if host.is_some() || !is_allowed_host(value) {
                    return None;
                }
                host = Some(value.to_owned());
            } else if name.eq_ignore_ascii_case("Origin") {
                if origin.is_some() {
                    return None;
                }
                origin = Some(value.to_owned());
            } else if name.eq_ignore_ascii_case("Content-Type") {
                if content_type.is_some() {
                    return None;
                }
                content_type = Some(value.to_owned());
            } else if name.eq_ignore_ascii_case("Content-Length") {
                // A declared length that is not a non-negative
                // integer is a malformed head: falling back to zero
                // would accept garbage or an overflowing number as a
                // valid empty body, and a negative count would reach
                // the body assembly. A second declaration refuses
                // the head outright: conflicting lengths are how
                // smuggled bodies hide.
                if saw_length || value.is_empty() || !value.chars().all(|c| c.is_ascii_digit()) {
                    return None;
                }
                saw_length = true;
                body_length = value.parse::<usize>().ok()?;
            }
        }
        Some(Self {
            method: method.to_owned(),
            path,
            host,
            origin,
            content_type,
            body_length,
        })
    }
}

/// One completely received SCS request: the parsed head and its body,
/// ready to dispatch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exchange {
    /// The parsed request head.
    pub request: Request,
    /// The request body, exactly `Content-Length` bytes.
    pub body: Vec<u8>,
}

/// Incremental assembly of one SCS HTTP exchange from transport
/// bytes.
///
/// The transport hands over whatever it has read so far; assembly
/// answers whether the buffer already holds the complete request. The
/// caller keeps accumulating until `Complete` or `Invalid` -- one
/// request per connection, which this implementation chooses so a
/// connection's bytes can only ever form one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Assembly {
    /// The buffer holds a complete request head and body.
    Complete(Exchange),
    /// The buffer can never become a valid request; close the
    /// connection.
    Invalid,
    /// The buffer is a valid prefix; read more bytes.
    NeedMoreData,
}

/// Classify the buffer as read so far.
#[must_use]
pub fn assemble(buffer: &[u8]) -> Assembly {
    let Some(boundary) = find_subslice(buffer, HEAD_SEPARATOR) else {
        if buffer.len() >= values::HTTP_HEAD_MAXIMUM_LENGTH {
            return Assembly::Invalid;
        }
        return Assembly::NeedMoreData;
    };
    if boundary + HEAD_SEPARATOR_LENGTH > values::HTTP_HEAD_MAXIMUM_LENGTH {
        return Assembly::Invalid;
    }
    let Some((head_bytes, after_head)) = buffer.split_at_checked(boundary) else {
        return Assembly::Invalid;
    };
    let Some(request) = Request::parse(head_bytes) else {
        return Assembly::Invalid;
    };
    if request.body_length > values::HTTP_BODY_MAXIMUM_LENGTH {
        return Assembly::Invalid;
    }
    let Some(body) = after_head.strip_prefix(HEAD_SEPARATOR) else {
        return Assembly::Invalid;
    };
    let body_length = request.body_length;
    let Some((complete_body, _)) = body.split_at_checked(body_length) else {
        return Assembly::NeedMoreData;
    };
    Assembly::Complete(Exchange {
        request,
        body: complete_body.to_vec(),
    })
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Whether `text` carries control bytes: anything below printable or
/// DEL, except a horizontal tab in a field value.
fn has_control(text: &str, allow_tab: bool) -> bool {
    text.bytes().any(|byte| {
        byte == DELETE_CHARACTER
            || (byte < FIRST_PRINTABLE && (!allow_tab || byte != HORIZONTAL_TAB))
    })
}

/// Whether `host` names the loopback SCS endpoint (`127.0.0.1`,
/// `localhost`, or `[::1]`, with or without `:53952`).
#[must_use]
pub fn is_allowed_host(host: &str) -> bool {
    if !host.is_ascii() || has_control(host, false) || host.chars().any(|c| c.is_ascii_whitespace())
    {
        return false;
    }
    let normalized = host.to_ascii_lowercase();
    let port_suffix = format!(":{}", values::PORT);
    normalized == "127.0.0.1"
        || normalized == format!("127.0.0.1{port_suffix}")
        || normalized == "localhost"
        || normalized == format!("localhost{port_suffix}")
        || normalized == "[::1]"
        || normalized == format!("[::1]{port_suffix}")
}

/// A JSON response with CORS headers.
#[must_use]
pub fn json(status: u16, body: &[u8], origin: Option<&str>) -> Vec<u8> {
    let mut headers = cors_headers(origin);
    headers.push(("Content-Type".to_owned(), "application/json".to_owned()));
    build(status, &headers, body)
}

/// A compact JWT/JWE response with CORS headers.
#[must_use]
pub fn jwt(compact: &str, origin: Option<&str>) -> Vec<u8> {
    let mut headers = cors_headers(origin);
    headers.push(("Content-Type".to_owned(), "application/jwt".to_owned()));
    build(values::HTTP_OK, &headers, compact.as_bytes())
}

/// A plain-text response with CORS headers.
#[must_use]
pub fn text(status: u16, body: &str, origin: Option<&str>) -> Vec<u8> {
    let mut headers = cors_headers(origin);
    headers.push((
        "Content-Type".to_owned(),
        "text/plain; charset=utf-8".to_owned(),
    ));
    build(status, &headers, body.as_bytes())
}

/// The CORS preflight acknowledgement.
#[must_use]
pub fn preflight(origin: Option<&str>) -> Vec<u8> {
    build(values::HTTP_OK, &cors_headers(origin), &[])
}

/// CORS preflight cache lifetime advertised in `Access-Control-Max-Age` (one hour, in seconds; Fetch Standard).
const CORS_PREFLIGHT_MAX_AGE_SECONDS: &str = "3600";

/// The CORS headers every response carries.
///
/// The specification requires the Access-Control-Allow-Origin header
/// on every response and fixes its value to `*` (DVV SCS
/// specification v1.3 sec.2.1); echoing the request's own Origin
/// instead is a narrowing of that, which is why `Vary: Origin`
/// accompanies it.
fn cors_headers(origin: Option<&str>) -> Vec<(String, String)> {
    let mut headers = Vec::new();
    if let Some(o) = origin {
        if crate::codec::is_valid_origin(o) {
            headers.push(("Access-Control-Allow-Origin".to_owned(), o.to_owned()));
        }
    } else {
        headers.push(("Access-Control-Allow-Origin".to_owned(), "*".to_owned()));
    }
    headers.push((
        "Access-Control-Allow-Methods".to_owned(),
        "GET, POST".to_owned(),
    ));
    headers.push((
        "Access-Control-Allow-Headers".to_owned(),
        "Accept, Content-Type".to_owned(),
    ));
    headers.push((
        "Access-Control-Max-Age".to_owned(),
        CORS_PREFLIGHT_MAX_AGE_SECONDS.to_owned(),
    ));
    headers.push(("Vary".to_owned(), "Origin".to_owned()));
    headers
}

fn build(status: u16, headers: &[(String, String)], body: &[u8]) -> Vec<u8> {
    let mut head = format!("HTTP/1.1 {status} {}\r\n", reason(status));
    head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    head.push_str("Connection: close\r\n");
    for (name, value) in headers {
        head.push_str(name);
        head.push_str(": ");
        head.push_str(value);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    let mut out = head.into_bytes();
    out.extend_from_slice(body);
    out
}

fn reason(status: u16) -> &'static str {
    if status == values::HTTP_OK {
        "OK"
    } else if status == values::HTTP_NOT_FOUND {
        "Not Found"
    } else if status == values::HTTP_FORBIDDEN {
        "Forbidden"
    } else if status == values::HTTP_BAD_REQUEST {
        "Bad Request"
    } else {
        "Status"
    }
}

#[cfg(test)]
mod tests;
