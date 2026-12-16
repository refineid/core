// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Error and poisoned-transport types for the secure-messaging layer.

use refineid_apdu::{StatusWord, TransportErrorExt, TransportErrorKind};

/// A failure from the secure-messaging layer.
#[derive(Debug)]
pub enum SmError<E> {
    /// An adapter-level transport failure.
    Transport(E),
    /// A malformed command or response at a named point.
    Malformed(&'static str),
    /// The card's message-authentication tag did not match; the channel
    /// is broken.
    MacMismatch,
    /// The response carried no secure-messaging protection. On an
    /// established channel every response carries the protected status
    /// object and the authentication object (ISO 7816-4; BSI TR-03110-3
    /// section F); a response without them cannot be authenticated. The
    /// enclosed status word is unauthenticated -- it may be exactly what
    /// the card sent or exactly what an active attacker chose, and nothing
    /// in the response distinguishes the two, so it must never be read as a
    /// result. The only safe response is to abandon the channel.
    Unprotected(StatusWord),
    /// The channel was poisoned by an earlier authentication, framing,
    /// or transport failure and cannot be reused.
    Poisoned,
    /// A wrapped command exceeded the short form.
    CommandTooLong,
}

impl<E: core::fmt::Display> core::fmt::Display for SmError<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Transport(e) => write!(f, "SM transport: {e}"),
            Self::Malformed(what) => write!(f, "SM: malformed {what}"),
            Self::MacMismatch => f.write_str("SM: card authentication tag did not match"),
            Self::Unprotected(_) => f.write_str("SM: response carried no authentication"),
            Self::Poisoned => f.write_str("SM: channel poisoned after earlier failure"),
            Self::CommandTooLong => f.write_str("SM: wrapped command exceeds the short form"),
        }
    }
}

impl<E: core::fmt::Debug + core::fmt::Display + 'static> core::error::Error for SmError<E> {}

impl<E: TransportErrorExt> TransportErrorExt for SmError<E> {
    fn kind(&self) -> TransportErrorKind {
        match self {
            Self::Transport(error) => error.kind(),
            Self::Malformed(_) | Self::MacMismatch | Self::Unprotected(_) | Self::Poisoned => {
                TransportErrorKind::ProtocolDesync
            }
            Self::CommandTooLong => TransportErrorKind::Backend,
        }
    }
}

/// Raw card transport recovered from a poisoned
/// [`super::SmTransport`].
///
/// Returned as the `Err` variant of [`super::SmTransport::into_inner`] so
/// callers cannot accidentally continue using a card whose secure-messaging
/// state desynchronized or failed authentication without explicitly
/// acknowledging the poisoned state (for example, to issue a power reset
/// before discarding).
pub struct PoisonedTransport<T>(pub(super) T);

impl<T> PoisonedTransport<T> {
    /// Extract the underlying transport explicitly for cleanup or power reset.
    #[must_use]
    pub fn into_transport_for_reset(self) -> T {
        self.0
    }
}

impl<T> core::fmt::Debug for PoisonedTransport<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PoisonedTransport(..)")
    }
}

impl<T> core::fmt::Display for PoisonedTransport<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("secure-messaging channel was poisoned before transport release")
    }
}

impl<T> core::error::Error for PoisonedTransport<T> {}
