// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! RFC 3161 Time Stamp Authority client, credentials, retry policy, and
//! live-clock window verification.

use core::fmt;

use crate::cades::{DigestAlgorithm, SignerParameters};
use crate::document::DocumentPlan;
use crate::material::now_date_time;
use crate::rng;
use crate::timestamp::{self, TimestampError, VerifiedTimestampToken};
use crate::uri::Uri;
use refineid_cms::x509::DateTime;
use zeroize::Zeroizing;

use super::error::SignErrorKind;

/// Maximum tolerated difference between this host and a live TSA.
///
/// A nonce proves that a response belongs to this request, but does not
/// make an authority's asserted time sensible. A newly requested token
/// outside this window must not choose the certificate-validation instant.
const MAX_TIMESTAMP_CLOCK_SKEW: core::time::Duration = core::time::Duration::from_mins(5);

// A timestamp authority meters tokens and holds concurrent requests
// (HTTP 429), so finishing stays sequential and bounded.

/// Initial wait after a transient timestamp-authority failure.
const TIMESTAMP_RETRY_INITIAL_DELAY: core::time::Duration = core::time::Duration::from_secs(1);
/// Ceiling for repeated timestamp-authority retries.
pub(super) const TIMESTAMP_RETRY_MAX_DELAY: core::time::Duration =
    core::time::Duration::from_mins(1);
/// Most attempts made against one authority before giving up.
///
/// With the doubling schedule above this spends a little over two
/// minutes waiting; an authority still down after that is reported
/// rather than waited on, because the reader session stays open for
/// the whole wait.
pub(super) const TIMESTAMP_RETRY_MAX_ATTEMPTS: u32 = 8;
/// Most time spent waiting on one authority across all attempts.
///
/// Same allowance as `MAX_TIMESTAMP_CLOCK_SKEW`: a holder with a card
/// in the reader waits no longer than that for an attested time.
pub(super) const TIMESTAMP_RETRY_TOTAL_BUDGET: core::time::Duration =
    core::time::Duration::from_mins(5);
/// Backoff multiplier applied after each retryable timestamp failure.
const TIMESTAMP_RETRY_BACKOFF_FACTOR: u32 = 2;
/// Prefix for HTTP Basic authorization headers.
const BASIC_AUTH_PREFIX: &str = "Basic ";

/// Candidate EU-qualified timestamp endpoints used by first-party clients.
///
/// Whoever configures an authority answers for it: every returned
/// token is cryptographically verified against the request digest and
/// nonce, and nothing beyond that is checked about the operator.
pub const EU_QUALIFIED_TIMESTAMP_AUTHORITIES: &[&str] = &[DEFAULT_TIMESTAMP_AUTHORITY];

/// The timestamp authority used when the operator configures none.
///
/// The Sectigo qualified endpoint, shared by every first-party
/// `RefineID` client and documented at
/// <https://www.sectigo.com/resource-library/time-stamping-server>.
pub const DEFAULT_TIMESTAMP_AUTHORITY: &str = "http://timestamp.sectigo.com/qualified";

/// HTTP Basic credentials for one explicitly configured timestamp authority.
///
/// Both fields and the derived authorization header are zeroized on drop. The
/// custom [`Debug`] implementation deliberately exposes neither field.
#[derive(Clone)]
pub struct TimestampCredentials {
    username: Zeroizing<String>,
    password: Zeroizing<String>,
}

impl TimestampCredentials {
    /// Construct credentials supplied by an interactive caller.
    ///
    /// # Errors
    /// An empty username or a username containing the Basic-auth separator is
    /// rejected before any network request is attempted.
    pub fn new(username: String, password: String) -> Result<Self, &'static str> {
        let username = Zeroizing::new(username);
        let password = Zeroizing::new(password);
        if username.is_empty() {
            return Err("timestamp username is empty");
        }
        if username.contains(':') {
            return Err("timestamp username cannot contain ':'");
        }
        Ok(Self { username, password })
    }

    pub(super) fn authorization_header(&self) -> Zeroizing<String> {
        let mut plain = Zeroizing::new(Vec::with_capacity(
            self.username.len() + 1 + self.password.len(),
        ));
        plain.extend_from_slice(self.username.as_bytes());
        plain.push(b':');
        plain.extend_from_slice(self.password.as_bytes());
        let encoded = Zeroizing::new(crate::base64::encode(&plain));
        let mut header = Zeroizing::new(String::with_capacity(
            BASIC_AUTH_PREFIX.len() + encoded.len(),
        ));
        header.push_str(BASIC_AUTH_PREFIX);
        header.push_str(&encoded);
        header
    }

    fn with_authorization_header<T>(&self, operation: impl FnOnce(&str) -> T) -> T {
        let header = self.authorization_header();
        operation(header.as_str())
    }
}

impl fmt::Debug for TimestampCredentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("TimestampCredentials(REDACTED)")
    }
}

/// Ask a Time Stamp Authority to attest the signature's time.
///
/// The digest goes over the signature value as the format will store
/// it, which [`DocumentPlan::timestamp_digest`] works out; this only
/// carries it there and back.
pub(super) fn fetch_timestamp(
    url: &str,
    credentials: Option<&TimestampCredentials>,
    retry_transient: bool,
    plan: &DocumentPlan,
    parameters: &SignerParameters<'_>,
    signature: &[u8],
    algorithm: DigestAlgorithm,
) -> Result<VerifiedTimestampToken, SignErrorKind> {
    /// A timestamp token with the TSA's certificate in it. Comfortably
    /// above what any TSA returns, and a bound rather than a promise.
    const MAX_RESPONSE: usize = 64 * 1024;
    /// Nonce width. RFC 3161 sets no size; 64 bits is what the TSA
    /// needs to tell one request from another.
    const NONCE_BYTES: usize = 8;

    // What gets timestamped depends on the format, so the plan is
    // asked rather than assumed.
    let digest = plan
        .timestamp_digest(parameters, signature, algorithm)
        .map_err(SignErrorKind::Document)?;
    let nonce = rng::array::<NONCE_BYTES>()
        .map_err(|e| SignErrorKind::Timestamp(format!("no random nonce: {e}")))?;
    let timestamp_query_der = timestamp::request(&digest, algorithm, Some(&nonce), true);

    let uri =
        Uri::parse(url.to_owned()).map_err(|e| SignErrorKind::Timestamp(format!("{url}: {e}")))?;
    let requested_at = now_date_time();
    let response = post_timestamp_query(
        &uri,
        &timestamp_query_der,
        MAX_RESPONSE,
        credentials,
        retry_transient,
    )
    .map_err(|e| SignErrorKind::Timestamp(format!("POST {url}: {e}")))?;
    let received_at = now_date_time();

    // Bound to this request: the digest we sent and the nonce we drew.
    // Authenticated transport alone would still not prove that a valid
    // old token answered this particular request.
    let token = timestamp::verified_token(&response, &digest, algorithm, Some(&nonce))
        .map_err(|e: TimestampError| SignErrorKind::Timestamp(format!("{e}")))?;
    require_live_timestamp_time(&token, requested_at, received_at)?;
    Ok(token)
}

/// One RFC 3161 token from one authority, over `digest`.
///
/// The nonce is checked back, so an answer replayed from an earlier
/// exchange is refused rather than accepted as fresh.
pub(super) fn request_token(
    url: &str,
    credentials: Option<&TimestampCredentials>,
    retry_transient: bool,
    digest: &[u8],
    algorithm: DigestAlgorithm,
) -> Result<VerifiedTimestampToken, SignErrorKind> {
    /// Nonce width, as for the signature timestamps.
    const NONCE_BYTES: usize = 8;
    /// Cap on the authority's answer.
    const MAX_RESPONSE: usize = 64 * 1024;

    let nonce = rng::array::<NONCE_BYTES>()
        .map_err(|e| SignErrorKind::Timestamp(format!("no random nonce: {e}")))?;
    let timestamp_query_der = timestamp::request(digest, algorithm, Some(&nonce), true);
    let uri =
        Uri::parse(url.to_owned()).map_err(|e| SignErrorKind::Timestamp(format!("{url}: {e}")))?;
    let requested_at = now_date_time();
    let response = post_timestamp_query(
        &uri,
        &timestamp_query_der,
        MAX_RESPONSE,
        credentials,
        retry_transient,
    )
    .map_err(|e| SignErrorKind::Timestamp(format!("POST {url}: {e}")))?;
    let received_at = now_date_time();
    let token = timestamp::verified_token(&response, digest, algorithm, Some(&nonce))
        .map_err(|e: TimestampError| SignErrorKind::Timestamp(format!("{e}")))?;
    require_live_timestamp_time(&token, requested_at, received_at)?;
    Ok(token)
}

fn post_timestamp_query(
    uri: &Uri,
    timestamp_query_der: &[u8],
    max_response: usize,
    credentials: Option<&TimestampCredentials>,
    retry_transient: bool,
) -> Result<Vec<u8>, crate::http::HttpError> {
    if !retry_transient {
        return post_timestamp_query_once(uri, timestamp_query_der, max_response, credentials);
    }
    retry_timestamp_query(
        || post_timestamp_query_once(uri, timestamp_query_der, max_response, credentials),
        |_attempt, delay, _error| {
            std::thread::sleep(delay);
        },
    )
}

fn post_timestamp_query_once(
    uri: &Uri,
    timestamp_query_der: &[u8],
    max_response: usize,
    credentials: Option<&TimestampCredentials>,
) -> Result<Vec<u8>, crate::http::HttpError> {
    credentials.map_or_else(
        || {
            crate::http::post_authority(
                uri,
                "application/timestamp-query",
                timestamp_query_der,
                max_response,
                None,
            )
        },
        |credentials| {
            credentials.with_authorization_header(|header| {
                crate::http::post_authority(
                    uri,
                    "application/timestamp-query",
                    timestamp_query_der,
                    max_response,
                    Some(header),
                )
            })
        },
    )
}

/// Repeats `post` on transient authority failures with a doubling delay.
///
/// The loop stops at `TIMESTAMP_RETRY_MAX_ATTEMPTS` attempts or when the
/// next wait would push the accumulated waiting past
/// `TIMESTAMP_RETRY_TOTAL_BUDGET`, whichever comes first, and returns the
/// last transient error unchanged. `wait` receives the number of the
/// attempt that just failed, the delay before the next one, and the
/// error.
pub(super) fn retry_timestamp_query<T>(
    mut post: impl FnMut() -> Result<T, crate::http::HttpError>,
    mut wait: impl FnMut(u32, core::time::Duration, &crate::http::HttpError),
) -> Result<T, crate::http::HttpError> {
    let mut delay = TIMESTAMP_RETRY_INITIAL_DELAY;
    let mut waited = core::time::Duration::ZERO;
    let mut attempts: u32 = 0;
    loop {
        attempts = attempts.saturating_add(1);
        match post() {
            Ok(response) => return Ok(response),
            Err(error) if error.is_retryable_authority_failure() => {
                let next_waited = waited.saturating_add(delay);
                if attempts >= TIMESTAMP_RETRY_MAX_ATTEMPTS
                    || next_waited > TIMESTAMP_RETRY_TOTAL_BUDGET
                {
                    return Err(error);
                }
                wait(attempts, delay, &error);
                waited = next_waited;
                delay = delay
                    .checked_mul(TIMESTAMP_RETRY_BACKOFF_FACTOR)
                    .unwrap_or(TIMESTAMP_RETRY_MAX_DELAY)
                    .min(TIMESTAMP_RETRY_MAX_DELAY);
            }
            Err(error) => return Err(error),
        }
    }
}

pub(super) const fn retry_transient_authority_failures(authority_count: usize) -> bool {
    authority_count == 1
}

/// Require a nonce-bound response to describe the exchange that just ran.
pub(super) fn require_live_timestamp_time(
    token: &VerifiedTimestampToken,
    requested_at: DateTime,
    received_at: DateTime,
) -> Result<(), SignErrorKind> {
    let earliest = requested_at
        .unix_duration()
        .saturating_sub(MAX_TIMESTAMP_CLOCK_SKEW);
    let latest = received_at
        .unix_duration()
        .saturating_add(MAX_TIMESTAMP_CLOCK_SKEW);
    let generated = token.generated_at().unix_duration();
    if generated < earliest || generated > latest {
        return Err(SignErrorKind::Timestamp(format!(
            "authenticated genTime {} is outside this request's clock-skew window",
            token.generated_at()
        )));
    }
    Ok(())
}
