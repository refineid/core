// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Web eID native messaging. The extension opens one process per call.
//! The hello is a protocol compatibility level, not the product version.

use crate::{Challenge, Failure, Origin, OwnedCert, Platform, Request};
use base64ct::{Base64, Encoding as _};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{self, Read, Write};

// web-eid-webextension config.NATIVE_MESSAGE_MAX_BYTES.
const MAX_REQUEST: usize = 8192;
const COMPATIBILITY: &str = "2.6.0";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Message<'a> {
    command: String,
    #[serde(borrow)]
    arguments: &'a serde_json::value::RawValue,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Quit {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct LoginArguments {
    origin: String,
    challenge_nonce: String,
    // Use the system language for consent. Never display caller text.
    #[serde(rename = "lang")]
    _language: Option<String>,
}

// Serde also accepts positional arrays for structs. Require objects and
// retain duplicate-field rejection, including inside the argument object.
fn object<'a, T: Deserialize<'a>>(bytes: &'a [u8]) -> Result<T, Failure> {
    if !bytes.trim_ascii_start().starts_with(b"{") {
        return Err(Failure::Invalid);
    }
    serde_json::from_slice(bytes).map_err(|_| Failure::Invalid)
}

pub(super) struct Token {
    format: &'static str,
    algorithm: &'static str,
    unverified_certificate: String,
    signature: String,
}

impl Token {
    pub(super) fn verified(leaf: &OwnedCert, algorithm: &'static str, signature: &[u8]) -> Self {
        Self {
            format: "web-eid:1.0",
            algorithm,
            unverified_certificate: Base64::encode_string(&leaf.to_der()),
            signature: Base64::encode_string(signature),
        }
    }
}

fn handle(
    input: &mut impl Read,
    authenticate: impl FnOnce(Request<'_>) -> Result<Token, Failure>,
) -> Result<Option<Token>, Failure> {
    let mut prefix = [0; size_of::<u32>()];
    input
        .read_exact(&mut prefix)
        .map_err(|_| Failure::Invalid)?;
    let len = usize::try_from(u32::from_ne_bytes(prefix)).map_err(|_| Failure::Invalid)?;
    let mut storage = [0; MAX_REQUEST];
    let frame = storage.get_mut(..len).ok_or(Failure::Invalid)?;
    input.read_exact(frame).map_err(|_| Failure::Invalid)?;
    let message: Message<'_> = object(frame)?;
    let arguments = message.arguments.get().as_bytes();
    match message.command.as_str() {
        "quit" => object::<Quit>(arguments).map(|_| None),
        "authenticate" => {
            let args: LoginArguments = object(arguments)?;
            authenticate(Request {
                origin: Origin::parse(&args.origin).ok_or(Failure::Invalid)?,
                challenge: Challenge::parse(&args.challenge_nonce).ok_or(Failure::Invalid)?,
            })
            .map(Some)
        }
        _ => Err(Failure::Invalid),
    }
}

fn send(output: &mut impl Write, response: &impl Serialize) -> io::Result<()> {
    let payload = serde_json::to_vec(response)?;
    let size = u32::try_from(payload.len()).map_err(|_| io::ErrorKind::InvalidData)?;
    output.write_all(&size.to_ne_bytes())?;
    output.write_all(&payload)?;
    output.flush()
}

/// Serve the official extension on already authenticated browser pipes.
/// `app_version` is the installed release's public provenance URL.
///
/// # Errors
/// Returns an I/O failure when the pipe cannot carry the reply.
pub fn serve(
    input: impl Read,
    output: impl Write,
    app_version: &str,
    platform: &impl Platform,
) -> io::Result<()> {
    exchange(input, output, app_version, |request| {
        request.authenticate(platform)
    })
}

fn exchange(
    mut input: impl Read,
    mut output: impl Write,
    app_version: &str,
    authenticate: impl FnOnce(Request<'_>) -> Result<Token, Failure>,
) -> io::Result<()> {
    send(&mut output, &BTreeMap::from([("version", COMPATIBILITY)]))?;
    match handle(&mut input, authenticate) {
        Ok(None) => send(&mut output, &BTreeMap::<&str, &str>::new()),
        Ok(Some(token)) => send(
            &mut output,
            &BTreeMap::from([
                ("format", token.format),
                ("algorithm", token.algorithm),
                (
                    "unverifiedCertificate",
                    token.unverified_certificate.as_str(),
                ),
                ("signature", token.signature.as_str()),
                ("appVersion", app_version),
            ]),
        ),
        Err(failure) => {
            let (code, message) = match failure {
                Failure::Invalid => ("ERR_WEBEID_NATIVE_INVALID_ARGUMENT", "Invalid request"),
                Failure::Unavailable => ("ERR_WEBEID_NATIVE_FATAL", "Authentication unavailable"),
                Failure::Cancelled => ("ERR_WEBEID_USER_CANCELLED", "Cancelled"),
                Failure::Busy => ("ERR_WEBEID_ACTION_PENDING", "Busy"),
            };
            send(
                &mut output,
                &BTreeMap::from([(
                    "error",
                    BTreeMap::from([("code", code), ("message", message)]),
                )]),
            )
        }
    }
}

#[cfg(test)]
mod tests;
