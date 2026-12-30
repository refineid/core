// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! ISO 7816 response continuation for basic-channel card transports.
//! A card can split a response on either T=0 or T=1. The pending state
//! owns only the accumulated response and can request only GET RESPONSE.
//! The original command (including a credential or signature) is never replayed.

use crate::{ApduClass, CommandApdu, ResponseApdu, iso7816::GetResponse};

/// ISO 7816-4 extended response data ceiling, excluding status bytes.
pub const EXTENDED_RESPONSE_DATA_MAX_BYTES: usize = 1 << 16;
/// Bound the number of follow-up calls even for one-byte chunks.
pub const MAX_GET_RESPONSE_CHUNKS: usize = 256;
/// ISO 7816-4 SW1 indicating additional response data.
pub const SW1_BYTES_AVAILABLE: u8 = 0x61;
/// ISO/IEC 7816-4 response status indicating wrong Le, corrected by SW2.
pub const SW1_WRONG_LE: u8 = 0x6C;

/// Failure to assemble one logical response.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChainError {
    /// A continuation reported success or requested more without delivering data.
    Stalled,
    /// The logical response exceeds the extended-length limit.
    TooLong,
    /// Too many GET RESPONSE commands.
    IterationLimit,
}

/// The only two possible states after a successful transport exchange.
pub enum ResponseChain {
    /// Terminal status, including error statuses.
    Complete(ResponseApdu),
    /// The card reported more bytes available.
    More(PendingResponse),
}

/// Only a validated, bounded response ending in 61xx can construct this state.
pub struct PendingResponse {
    partial: ResponseApdu,
    remaining: usize,
}

impl ResponseChain {
    /// Classify the first response. A bare 61xx without initial data is legal.
    ///
    /// # Errors
    /// Rejects oversized input even when no further bytes are requested.
    pub fn start(first: ResponseApdu) -> Result<Self, ChainError> {
        if first.body.len() > EXTENDED_RESPONSE_DATA_MAX_BYTES {
            return Err(ChainError::TooLong);
        }
        Ok(Self::classify(first, MAX_GET_RESPONSE_CHUNKS))
    }

    fn classify(partial: ResponseApdu, remaining: usize) -> Self {
        if partial.sw1 == SW1_BYTES_AVAILABLE {
            Self::More(PendingResponse { partial, remaining })
        } else {
            Self::Complete(partial)
        }
    }
}

impl PendingResponse {
    /// Fetch the advertised remainder on the basic channel. Zero encodes 256.
    #[must_use]
    pub fn command(&self) -> CommandApdu {
        GetResponse {
            class: ApduClass::Plain,
            le: self.partial.sw2,
        }
        .into_apdu()
    }

    /// Consume the pending state and attach one GET RESPONSE result.
    ///
    /// # Errors
    /// Rejects a stalled, overlong or over-budget continuation.
    pub fn append(mut self, next: ResponseApdu) -> Result<ResponseChain, ChainError> {
        if next.body.len() > EXTENDED_RESPONSE_DATA_MAX_BYTES - self.partial.body.len() {
            return Err(ChainError::TooLong);
        }
        if next.body.is_empty() && (next.sw1 == SW1_BYTES_AVAILABLE || next.is_ok()) {
            return Err(ChainError::Stalled);
        }
        if next.sw1 == SW1_BYTES_AVAILABLE && self.remaining == 1 {
            return Err(ChainError::IterationLimit);
        }
        self.partial.body.extend(next.body);
        self.partial.sw1 = next.sw1;
        self.partial.sw2 = next.sw2;
        Ok(ResponseChain::classify(self.partial, self.remaining - 1))
    }
}
