// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! RFC 3986 URI reference joining for Canonical XML 1.1 `xml:base` fixup and
//! namespace URI validation.

/// The `..` path segment (RFC 3986 sec.3.3).
const DOT_DOT: &str = "..";

/// The `.` path segment.
const DOT: &str = ".";

/// Why a document declaring a relative namespace URI is refused.
pub(super) const RELATIVE_NAMESPACE: &str = "relative namespace URI";

/// A URI reference split as RFC 3986 appendix B splits it, the
/// fragment dropped.
struct UriParts<'a> {
    /// The scheme, without its colon.
    scheme: Option<&'a str>,
    /// The authority, without its leading slashes.
    authority: Option<&'a str>,
    /// The path, possibly empty.
    path: &'a str,
    /// The query, without its question mark.
    query: Option<&'a str>,
}

impl<'a> UriParts<'a> {
    /// Split `reference`.
    fn split(reference: &'a str) -> Self {
        let reference = reference
            .split_once('#')
            .map_or(reference, |(before, _fragment)| before);
        // A scheme is a letter, then letters, digits, `+`, `-` or `.`,
        // up to the first colon (RFC 3986 sec.3.1); anything else
        // before a colon makes the whole a relative reference.
        let (scheme, rest) = match reference.split_once(':') {
            Some((scheme, rest)) if is_scheme(scheme) => (Some(scheme), rest),
            _ => (None, reference),
        };
        let (authority, rest) = match rest.strip_prefix("//") {
            Some(after) => {
                let end = after.find(['/', '?']).unwrap_or(after.len());
                (after.get(..end), after.get(end..).unwrap_or_default())
            }
            None => (None, rest),
        };
        let (path, query) = match rest.split_once('?') {
            Some((path, query)) => (path, Some(query)),
            None => (rest, None),
        };
        Self {
            scheme,
            authority,
            path,
            query,
        }
    }
}

/// The `join-URI-References` function of Canonical XML 1.1 sec.2.4:
/// `reference` resolved against `base` as RFC 3986 sec.5.2.2 resolves
/// it, with the fragment ignored, a scheme not required in `base`, a
/// trailing `..` segment of `base` read as `../`, and dot segments
/// removed by [`remove_dot_segments`], which keeps a relative path
/// relative.
pub(super) fn join_uri_references(base: &str, reference: &str) -> String {
    let base_parts = UriParts::split(base);
    let reference_parts = UriParts::split(reference);
    let base_path = if base_parts.path == DOT_DOT || base_parts.path.ends_with("/..") {
        format!("{}/", base_parts.path)
    } else {
        base_parts.path.to_owned()
    };
    let (scheme, authority, path, query) = if reference_parts.scheme.is_some() {
        (
            reference_parts.scheme,
            reference_parts.authority,
            remove_dot_segments(reference_parts.path),
            reference_parts.query,
        )
    } else if reference_parts.authority.is_some() {
        (
            base_parts.scheme,
            reference_parts.authority,
            remove_dot_segments(reference_parts.path),
            reference_parts.query,
        )
    } else if reference_parts.path.is_empty() {
        (
            base_parts.scheme,
            base_parts.authority,
            base_path,
            reference_parts.query.or(base_parts.query),
        )
    } else if reference_parts.path.starts_with('/') {
        (
            base_parts.scheme,
            base_parts.authority,
            remove_dot_segments(reference_parts.path),
            reference_parts.query,
        )
    } else {
        // RFC 3986 sec.5.2.3: merge the paths.
        let merged = if base_parts.authority.is_some() && base_path.is_empty() {
            format!("/{}", reference_parts.path)
        } else {
            match base_path.rfind('/') {
                Some(slash) => format!(
                    "{}{}",
                    base_path.get(..=slash).unwrap_or_default(),
                    reference_parts.path
                ),
                None => reference_parts.path.to_owned(),
            }
        };
        (
            base_parts.scheme,
            base_parts.authority,
            remove_dot_segments(&merged),
            reference_parts.query,
        )
    };
    // RFC 3986 sec.5.3: recompose, without a fragment.
    let mut out = String::new();
    if let Some(scheme) = scheme {
        out.push_str(scheme);
        out.push(':');
    }
    if let Some(authority) = authority {
        out.push_str("//");
        out.push_str(authority);
    }
    out.push_str(&path);
    if let Some(query) = query {
        out.push('?');
        out.push_str(query);
    }
    out
}

/// RFC 3986 sec.5.2.4 "Remove Dot Segments" as Canonical XML 1.1
/// sec.2.4 modifies it for `xml:base` joining: leading `../` segments
/// of a relative path are kept, consecutive slashes collapse into one
/// ("Replace multiple consecutive "/" characters with a single "/"
/// character"), and a trailing `..` gains a slash.
fn remove_dot_segments(path: &str) -> String {
    let absolute = path.starts_with('/');
    let mut kept: Vec<&str> = Vec::new();
    let mut trailing_slash = false;
    for segment in path.split('/') {
        trailing_slash = false;
        match segment {
            "" => trailing_slash = true,
            DOT => trailing_slash = true,
            DOT_DOT => {
                trailing_slash = true;
                match kept.last() {
                    Some(&last) if last != DOT_DOT => {
                        kept.pop();
                    }
                    _ if !absolute => kept.push(DOT_DOT),
                    _ => {}
                }
            }
            other => kept.push(other),
        }
    }
    let mut out = String::new();
    if absolute {
        out.push('/');
    }
    out.push_str(&kept.join("/"));
    if trailing_slash && !kept.is_empty() {
        out.push('/');
    }
    out
}

/// Whether `uri` is absolute: it opens with a scheme, a letter then
/// letters, digits, `+`, `-` or `.`, and a colon (RFC 3986 sec.3.1).
/// Canonical XML 1.0 sec.2.1 requires canonicalisation to fail on a
/// document with a relative namespace URI, so the reader refuses one
/// and no canonicalisation ever meets it.
pub(super) fn is_absolute_uri(uri: &str) -> bool {
    uri.split_once(':')
        .is_some_and(|(scheme, _rest)| is_scheme(scheme))
}

/// Whether `scheme` is an RFC 3986 sec.3.1 scheme: `ALPHA *( ALPHA /
/// DIGIT / "+" / "-" / "." )`.
fn is_scheme(scheme: &str) -> bool {
    let mut characters = scheme.chars();
    characters
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic())
        && characters.all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '+' | '-' | '.')
        })
}
