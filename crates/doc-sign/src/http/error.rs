// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Error types for synchronous HTTP transport operations.

use std::io;

/// Errors from `get` / `post` / `post_authority`. Same shape across platforms
/// so callers handle errors uniformly.
#[derive(Debug)]
pub enum HttpError {
    /// URL did not parse as a supported HTTP or HTTPS URL.
    BadUrl(&'static str),
    /// The URL used a scheme other than HTTP or HTTPS.
    UnsupportedScheme(String),
    /// TCP / I/O failure.
    Io(io::Error),
    /// HTTP status line wasn't well-formed.
    BadStatusLine(String),
    /// Non-2xx status.
    HttpStatus {
        /// HTTP status code returned by the server.
        code: u16,
        /// Reason-phrase from the status line.
        reason: String,
        /// Where the server said the resource moved to, when it
        /// said so.
        location: Option<String>,
    },
    /// Response had no readable body length.
    UnknownBodyLength,
    /// Chunked encoding chunk-size line wasn't valid hex.
    BadChunkSize(String),
    /// `Content-Length` exceeded the supplied `max_bytes`.
    BodyTooLarge {
        /// `Content-Length` value the server announced.
        content_length: usize,
        /// The caller-supplied `max_bytes` ceiling.
        limit: usize,
    },
    /// A certificate-published endpoint resolved to a
    /// non-public destination.
    UnsafeDestination(String),
    /// A redirect crossed a policy boundary or exceeded its hop
    /// budget.
    UnsafeRedirect(String),
    /// Authentication material was offered without
    /// server-authenticated TLS.
    InsecureCredentials,
    /// HTTPS failed in the TLS path.
    Https {
        /// Redacted transport detail.
        detail: String,
        /// Whether reconnecting may recover without changing
        /// policy or input.
        retryable: bool,
    },
}

impl core::fmt::Display for HttpError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::BadUrl(s) => write!(f, "bad URL: {s}"),
            Self::UnsupportedScheme(s) => write!(f, "unsupported URL scheme: {s}"),
            Self::Io(e) => write!(f, "i/o: {e}"),
            Self::BadStatusLine(s) => write!(f, "bad HTTP status line: {s:?}"),
            Self::HttpStatus { code, reason, .. } => write!(f, "HTTP {code} {reason}"),
            Self::UnknownBodyLength => write!(
                f,
                "response had no Content-Length and was not chunked; refusing"
            ),
            Self::BadChunkSize(s) => write!(f, "bad chunk-size: {s:?}"),
            Self::BodyTooLarge {
                content_length,
                limit,
            } => write!(
                f,
                "Content-Length {content_length} exceeds caller limit {limit}"
            ),
            Self::UnsafeDestination(detail) => write!(f, "unsafe destination: {detail}"),
            Self::UnsafeRedirect(detail) => write!(f, "unsafe redirect: {detail}"),
            Self::InsecureCredentials => {
                f.write_str("timestamp credentials require an HTTPS authority")
            }
            Self::Https { detail, .. } => write!(f, "HTTPS: {detail}"),
        }
    }
}

impl core::error::Error for HttpError {}

impl From<io::Error> for HttpError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl HttpError {
    /// Whether a timestamp authority request may be repeated
    /// unchanged.
    #[must_use]
    pub fn is_retryable_authority_failure(&self) -> bool {
        match self {
            Self::Io(error) => matches!(
                error.kind(),
                io::ErrorKind::TimedOut
                    | io::ErrorKind::Interrupted
                    | io::ErrorKind::WouldBlock
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::ConnectionRefused
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::NotConnected
                    | io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::BrokenPipe
            ),
            Self::HttpStatus { code, .. } => {
                // RFC 9110 sections 15.5 and 15.6, RFC 8470 section 5.2
                // and RFC 6585 section 4. Other failures need a changed request.
                const REQUEST_TIMEOUT: u16 = 408;
                const TOO_EARLY: u16 = 425;
                const TOO_MANY_REQUESTS: u16 = 429;
                const INTERNAL_SERVER_ERROR: u16 = 500;
                const BAD_GATEWAY: u16 = 502;
                const SERVICE_UNAVAILABLE: u16 = 503;
                const GATEWAY_TIMEOUT: u16 = 504;
                matches!(
                    *code,
                    REQUEST_TIMEOUT
                        | TOO_EARLY
                        | TOO_MANY_REQUESTS
                        | INTERNAL_SERVER_ERROR
                        | BAD_GATEWAY
                        | SERVICE_UNAVAILABLE
                        | GATEWAY_TIMEOUT
                )
            }
            Self::Https { retryable, .. } => *retryable,
            Self::BadUrl(_)
            | Self::UnsupportedScheme(_)
            | Self::BadStatusLine(_)
            | Self::UnknownBodyLength
            | Self::BadChunkSize(_)
            | Self::BodyTooLarge { .. }
            | Self::UnsafeDestination(_)
            | Self::UnsafeRedirect(_)
            | Self::InsecureCredentials => false,
        }
    }
}
