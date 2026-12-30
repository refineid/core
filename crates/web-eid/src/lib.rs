// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Web eID authentication binding shared with the RAPP verifier.
//! Only the browser side sees the original printable challenge. The
//! phone receives its hash and can reconstruct the digest independently.

use sha2::{Digest as _, Sha256, Sha384};

/// HTTPS authority syntax accepted by the existing RAPP wire format.
/// Browser input has additional canonicalization requirements.
#[must_use]
pub fn valid_web_origin(origin: &str) -> bool {
    const MAX_LABEL_BYTES: usize = 63;
    let Some(authority) = origin.strip_prefix("https://") else {
        return false;
    };
    let host = if let Some((host, port)) = authority.split_once(':') {
        if port.starts_with('0')
            || !port.bytes().all(|b| b.is_ascii_digit())
            || port.parse::<u16>().is_err()
        {
            return false;
        }
        host
    } else {
        authority
    };
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= MAX_LABEL_BYTES
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

/// The exact serialized origin reported by the Web eID extension.
#[derive(Clone, Copy)]
pub struct Origin<'a>(&'a str);

impl<'a> Origin<'a> {
    /// Accept only a canonical HTTPS origin that can also travel over
    /// RAPP. Reject ambiguous spellings instead of changing signed input.
    #[must_use]
    pub fn parse(text: &'a str) -> Option<Self> {
        // A DNS name is at most 253 printable bytes without a root dot.
        const MAX_DNS_NAME: usize = 253;
        let authority = text.strip_prefix("https://")?;
        let host = authority
            .split_once(':')
            .map_or(authority, |(host, _)| host);
        // Browser URL serialization expands numeric addresses to dotted
        // decimal. A numeric last label cannot be a non-address DNS host.
        let last = host.rsplit('.').next()?;
        let numeric = last.bytes().all(|b| b.is_ascii_digit())
            || last
                .strip_prefix("0x")
                .is_some_and(|s| s.bytes().all(|b| b.is_ascii_hexdigit()));
        if numeric && host.parse::<std::net::Ipv4Addr>().is_err() {
            return None;
        }
        (host.len() <= MAX_DNS_NAME && !authority.ends_with(":443") && valid_web_origin(text))
            .then_some(Self(text))
    }

    /// The same bytes must be displayed to the holder and hashed.
    #[must_use]
    pub const fn as_str(self) -> &'a str {
        self.0
    }
}

/// A Web eID v1 challenge in its wire spelling, never base64-decoded.
#[derive(Clone, Copy)]
pub struct Challenge<'a>(&'a str);

impl<'a> Challenge<'a> {
    /// The Web eID authentication protocol requires 44 to 128 printable
    /// ASCII characters. No trimming, normalization or generated nonce.
    #[must_use]
    pub fn parse(text: &'a str) -> Option<Self> {
        const NONCE_CHARS: core::ops::RangeInclusive<usize> = 44..=128;
        (NONCE_CHARS.contains(&text.len()) && text.bytes().all(|b| b.is_ascii_graphic()))
            .then_some(Self(text))
    }

    /// Bind an ES256 or RS256 login to its relying party.
    #[must_use]
    pub fn sha256(self, origin: Origin<'_>) -> Binding<Sha256> {
        Binding::new(origin.0, Sha256::digest(self.0))
    }

    /// Bind an ES384 login to its relying party.
    #[must_use]
    pub fn sha384(self, origin: Origin<'_>) -> Binding<Sha384> {
        Binding::new(origin.0, Sha384::digest(self.0))
    }
}

/// A challenge hash paired with the only digest that the requester
/// may ask to sign. No constructor accepts a precomputed final digest.
pub struct Binding<D: sha2::Digest> {
    nonce_hash: sha2::digest::Output<D>,
    digest: sha2::digest::Output<D>,
}

impl<D: sha2::Digest> Binding<D> {
    fn new(origin: &str, nonce_hash: sha2::digest::Output<D>) -> Self {
        let digest = D::new()
            .chain_update(D::digest(origin))
            .chain_update(&nonce_hash)
            .finalize();
        Self { nonce_hash, digest }
    }

    /// Challenge hash sent to a remote reader.
    #[must_use]
    pub const fn nonce_hash(&self) -> &sha2::digest::Output<D> {
        &self.nonce_hash
    }

    /// Digest for the authentication key.
    #[must_use]
    pub const fn digest(&self) -> &sha2::digest::Output<D> {
        &self.digest
    }

    /// Check the binding at the RAPP boundary. Origin syntax and the
    /// algorithm/profile pairing are checked by the wire decoder.
    #[must_use]
    pub fn matches(origin: &str, nonce_hash: &[u8], digest: &[u8]) -> bool {
        let Ok(hash) = sha2::digest::Output::<D>::try_from(nonce_hash) else {
            return false;
        };
        Self::new(origin, hash).digest.as_slice() == digest
    }
}

#[cfg(test)]
mod tests;
