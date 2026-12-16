// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Pluggable HTTP transport trait, global registry, and request entrypoints.

use std::io;
use std::net::SocketAddr;
use std::sync::RwLock;

use super::error::HttpError;
use super::guard::guard_destination;
use crate::uri::{Scheme, Uri};

/// Pluggable HTTP transport interface for revocation and timestamp queries.
///
/// The transport resolves host names ([`resolve`](Self::resolve)) with
/// whatever resolver the platform trusts. [`get`](Self::get) and
/// [`post`](Self::post) serve URLs a certificate published. They receive
/// the addresses [`guard_destination`] vetted for the URL's host, from
/// the transport's own answers: the transport connects to one of those
/// addresses and never resolves the host again, and it follows a
/// redirect only to a URL that itself passes [`guard_destination`],
/// connecting to the addresses that call returns. The transport names
/// its own client in the requests it sends, `User-Agent` included.
pub trait HttpTransport: Send + Sync {
    /// The addresses `host` (a name or an address literal) resolves to,
    /// each with `port`.
    ///
    /// # Errors
    /// The resolver's failure.
    fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, HttpError>;

    /// Perform an HTTP GET request to one of the vetted `addresses`.
    fn get(
        &self,
        url: &Uri,
        addresses: &[SocketAddr],
        max_bytes: usize,
    ) -> Result<Vec<u8>, HttpError>;

    /// Perform an HTTP POST request to one of the vetted `addresses`.
    fn post(
        &self,
        url: &Uri,
        addresses: &[SocketAddr],
        content_type: &str,
        body: &[u8],
        max_bytes: usize,
    ) -> Result<Vec<u8>, HttpError>;

    /// Perform an HTTP POST request to an authority endpoint with optional credentials.
    fn post_authority(
        &self,
        url: &Uri,
        content_type: &str,
        body: &[u8],
        max_bytes: usize,
        auth_header: Option<&str>,
    ) -> Result<Vec<u8>, HttpError>;
}

/// Default HTTP transport stub when no platform transport has been registered.
#[derive(Debug, Clone, Copy, Default)]
pub struct DefaultHttpTransport;

impl HttpTransport for DefaultHttpTransport {
    fn resolve(&self, _host: &str, _port: u16) -> Result<Vec<SocketAddr>, HttpError> {
        Err(HttpError::Io(io::Error::new(
            io::ErrorKind::Unsupported,
            "HTTP transport not configured for refineid-doc-sign",
        )))
    }

    fn get(
        &self,
        _url: &Uri,
        _addresses: &[SocketAddr],
        _max_bytes: usize,
    ) -> Result<Vec<u8>, HttpError> {
        Err(HttpError::Io(io::Error::new(
            io::ErrorKind::Unsupported,
            "HTTP transport not configured for refineid-doc-sign",
        )))
    }

    fn post(
        &self,
        _url: &Uri,
        _addresses: &[SocketAddr],
        _content_type: &str,
        _body: &[u8],
        _max_bytes: usize,
    ) -> Result<Vec<u8>, HttpError> {
        Err(HttpError::Io(io::Error::new(
            io::ErrorKind::Unsupported,
            "HTTP transport not configured for refineid-doc-sign",
        )))
    }

    fn post_authority(
        &self,
        _url: &Uri,
        _content_type: &str,
        _body: &[u8],
        _max_bytes: usize,
        _auth_header: Option<&str>,
    ) -> Result<Vec<u8>, HttpError> {
        Err(HttpError::Io(io::Error::new(
            io::ErrorKind::Unsupported,
            "HTTP transport not configured for refineid-doc-sign",
        )))
    }
}

static GLOBAL_TRANSPORT: RwLock<Option<Box<dyn HttpTransport>>> = RwLock::new(None);

/// Register the global HTTP transport for document signing operations.
pub fn set_http_transport(transport: Box<dyn HttpTransport>) {
    if let Ok(mut lock) = GLOBAL_TRANSPORT.write() {
        *lock = Some(transport);
    }
}

/// Clear any registered global HTTP transport.
pub fn clear_http_transport() {
    if let Ok(mut lock) = GLOBAL_TRANSPORT.write() {
        *lock = None;
    }
}

/// GET a certificate-published `url` and return the response body,
/// capped at `max_bytes`. The host is vetted by [`guard_destination`]
/// before the transport is called.
///
/// # Errors
/// [`HttpError::UnsafeDestination`] when the host does not resolve to
/// public addresses only; otherwise URL parse failure, TCP failure,
/// non-2xx HTTP status, malformed HTTP framing, body exceeding
/// `max_bytes`.
pub fn get(url: &Uri, max_bytes: usize) -> Result<Vec<u8>, HttpError> {
    with_transport(|transport| {
        let addresses = guard_destination(transport, url)?;
        transport.get(url, &addresses, max_bytes)
    })
}

/// Run `operation` on the registered transport, or on the
/// not-configured stub, which refuses everything.
fn with_transport<R>(operation: impl FnOnce(&dyn HttpTransport) -> R) -> R {
    if let Ok(guard) = GLOBAL_TRANSPORT.read()
        && let Some(transport) = guard.as_ref()
    {
        return operation(transport.as_ref());
    }
    operation(&DefaultHttpTransport)
}

/// POST `body` to a certificate-published `url` with the supplied
/// `content_type` header. Returns the response body capped at
/// `max_bytes`. The host is vetted by [`guard_destination`] before the
/// transport is called.
///
/// # Errors
/// As for [`get`].
pub fn post(
    url: &Uri,
    content_type: &str,
    body: &[u8],
    max_bytes: usize,
) -> Result<Vec<u8>, HttpError> {
    with_transport(|transport| {
        let addresses = guard_destination(transport, url)?;
        transport.post(url, &addresses, content_type, body, max_bytes)
    })
}

/// POST to an explicitly configured timestamp authority.
///
/// Unlike certificate-controlled URLs, an authority may
/// intentionally be a service on a private development network.
/// Any redirect is constrained to the same origin or a same-host
/// HTTP-to-HTTPS upgrade.
pub fn post_authority(
    url: &Uri,
    content_type: &str,
    body: &[u8],
    max_bytes: usize,
    authorization: Option<&str>,
) -> Result<Vec<u8>, HttpError> {
    if authorization.is_some() && url.scheme() != Scheme::Https {
        return Err(HttpError::InsecureCredentials);
    }
    if let Ok(guard) = GLOBAL_TRANSPORT.read()
        && let Some(transport) = guard.as_ref()
    {
        return transport.post_authority(url, content_type, body, max_bytes, authorization);
    }
    DefaultHttpTransport.post_authority(url, content_type, body, max_bytes, authorization)
}
