// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Synchronous HTTP transport abstraction for revocation and timestamp fetch paths.
//!
//! Network I/O is abstracted across platforms (Windows, Unix, Android) via the
//! [`HttpTransport`] trait, keeping `refineid-doc-sign` purely Safe Rust.

mod error;
mod guard;
mod transport;

pub use error::HttpError;
pub use guard::{authority_redirect_ok, embedded_ipv4, guard_destination, is_non_public};
pub use transport::{
    DefaultHttpTransport, HttpTransport, clear_http_transport, get, post, post_authority,
    set_http_transport,
};

#[cfg(test)]
use std::net::SocketAddr;

#[cfg(test)]
use crate::uri::Uri;
#[cfg(test)]
use guard::{BENCHMARKING, DOCUMENTATION_V6, RESERVED_V4, THIS_NETWORK};

#[cfg(test)]
mod tests;
