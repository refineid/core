// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! The transport-profile contract of RAPP v26.12.25 section 2.2.
//!
//! A transport delivers bounded binary frames in order, reports EOF, the
//! receive deadline and failure distinctly, and names the registered
//! transport profile both endpoints bind into their handshakes. Nothing
//! here contributes identity: every channel runs the RAPP Noise handshake on
//! top, and an already encrypted underlay changes nothing.
//!
//! Two implementations ship with the crate: an in-memory pair for loopback
//! conformance tests, and the length-prefixed byte-stream framing of the
//! stream profile `fi.refineid.stream` (section 2.2.2).

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::time::Duration;

use crate::limits;
pub use refineid_rapp::{BinaryFrame, FrameError};

/// The local byte-stream transport profile name.
pub const STREAM_PROFILE: &str = refineid_rapp::STREAM_PROFILE;

/// How long a frame that has begun to arrive may take to complete: the
/// silence that ends a session (section 8.3).
const FRAME_COMPLETION_LIMIT: Duration =
    Duration::from_millis(refineid_rapp::SESSION_SILENCE_LIMIT_MS);

/// Bytes in the frame length prefix of the byte-stream framing.
const LENGTH_PREFIX_BYTES: usize = 2;

/// Maximum socket read timeout slice when a [`crate::engine::Withdrawal`] is
/// attached to [`TcpFrameTransport`], so a caller withdrawing from remote use
/// (for instance `C_Finalize` stopping a worker thread) never sits in a
/// multi-second blocking receive.
const WITHDRAWAL_READ_SLICE: Duration = Duration::from_millis(200);

/// Why a frame could not be moved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportError {
    /// The peer closed the channel in an orderly way.
    Eof,
    /// The channel failed; no further frames will move.
    Failed,
    /// A frame exceeded [`limits::NOISE_MAX_MESSAGE`] and was refused
    /// before allocation.
    OversizedFrame,
    /// A blocking receive reached its deadline with no frame.
    TimedOut,
    /// The peer refused a sent frame with the RAPP application error: on
    /// BLE, the ATT Application Error a Custodian answers to a
    /// `CPace` step 1 it cannot admit (RAPP v26.12.25 section 4.2, "Busy
    /// Refusal" item 2). The connection stays up.
    Refused,
}

impl core::fmt::Display for TransportError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Eof => write!(f, "transport reached end of file"),
            Self::Failed => write!(f, "transport failed"),
            Self::OversizedFrame => write!(f, "oversized frame"),
            Self::TimedOut => write!(f, "transport timed out"),
            Self::Refused => write!(f, "the peer refused the frame"),
        }
    }
}

impl core::error::Error for TransportError {}

/// Ordered, bounded, reliable frame delivery between two RAPP endpoints.
pub trait FrameTransport {
    /// Sends one frame.
    ///
    /// # Errors
    ///
    /// Fails when the frame is oversized or the channel is unusable.
    fn send_frame(&mut self, frame: &[u8]) -> Result<(), TransportError>;

    /// Receives the next frame, blocking up to the transport's deadline.
    ///
    /// # Errors
    ///
    /// Fails distinctly on orderly EOF, channel failure, an oversized
    /// incoming frame, or the deadline.
    fn receive_frame(&mut self) -> Result<Vec<u8>, TransportError>;

    /// Sets how long each later receive waits, and returns the deadline it
    /// replaces.
    ///
    /// # Errors
    ///
    /// Fails when the channel cannot take the deadline.
    fn set_receive_deadline(&mut self, deadline: Duration) -> Result<Duration, TransportError>;

    /// The transport profile name for prologue and parameter echo.
    fn profile(&self) -> &str;

    /// The candidate identifier of the transport's offer entry (section
    /// 4.2).
    fn candidate_id(&self) -> &str;
}

/// One side of an in-memory transport pair.
///
/// Loopback tests run the requester and a test proxy on two threads joined
/// by this transport, so protocol behavior is exercised without sockets.
#[derive(Debug)]
pub struct MemoryTransport {
    sender: Sender<Vec<u8>>,
    receiver: Receiver<Vec<u8>>,
    candidate_id: String,
    receive_deadline: Duration,
}

impl MemoryTransport {
    /// Creates a connected transport pair with one candidate identifier.
    #[must_use]
    pub fn pair(candidate_id: &str, receive_deadline: Duration) -> (Self, Self) {
        let (left_sender, right_receiver) = channel();
        let (right_sender, left_receiver) = channel();
        let left = Self {
            sender: left_sender,
            receiver: left_receiver,
            candidate_id: candidate_id.to_owned(),
            receive_deadline,
        };
        let right = Self {
            sender: right_sender,
            receiver: right_receiver,
            candidate_id: candidate_id.to_owned(),
            receive_deadline,
        };
        (left, right)
    }
}

impl FrameTransport for MemoryTransport {
    fn send_frame(&mut self, frame: &[u8]) -> Result<(), TransportError> {
        if frame.len() > limits::NOISE_MAX_MESSAGE {
            return Err(TransportError::OversizedFrame);
        }
        self.sender
            .send(frame.to_vec())
            .map_err(|_| TransportError::Eof)
    }

    fn receive_frame(&mut self) -> Result<Vec<u8>, TransportError> {
        match self.receiver.recv_timeout(self.receive_deadline) {
            Ok(frame) if frame.len() > limits::NOISE_MAX_MESSAGE => {
                Err(TransportError::OversizedFrame)
            }
            Ok(frame) => Ok(frame),
            Err(RecvTimeoutError::Timeout) => Err(TransportError::TimedOut),
            Err(RecvTimeoutError::Disconnected) => Err(TransportError::Eof),
        }
    }

    fn set_receive_deadline(&mut self, deadline: Duration) -> Result<Duration, TransportError> {
        Ok(core::mem::replace(&mut self.receive_deadline, deadline))
    }

    fn profile(&self) -> &str {
        STREAM_PROFILE
    }

    fn candidate_id(&self) -> &str {
        &self.candidate_id
    }
}

impl refineid_rapp::FrameTransport for MemoryTransport {
    type Error = TransportError;

    fn candidate_id(&self) -> &str {
        &self.candidate_id
    }

    fn send(&mut self, frame: BinaryFrame) -> Result<(), Self::Error> {
        self.send_frame(frame.as_bytes())
    }

    fn receive(&mut self) -> Result<Option<BinaryFrame>, Self::Error> {
        match self.receive_frame() {
            Ok(bytes) => {
                let frame =
                    BinaryFrame::reconstruct(bytes).map_err(|_| TransportError::OversizedFrame)?;
                Ok(Some(frame))
            }
            Err(TransportError::Eof) => Ok(None),
            Err(err) => Err(err),
        }
    }

    fn close(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }
}

/// Length-prefixed framing over one TCP stream.
///
/// Each frame is a two-byte big-endian length followed by that many bytes.
/// The length ceiling is [`limits::NOISE_MAX_MESSAGE`], which a two-byte
/// prefix expresses exactly, so an oversized frame is unrepresentable on the
/// wire and a zero length is refused as malformed framing.
#[derive(Debug)]
pub struct TcpFrameTransport {
    stream: TcpStream,
    candidate_id: String,
    receive_deadline: Duration,
    withdrawal: Option<crate::engine::Withdrawal>,
}

impl TcpFrameTransport {
    /// Wraps a connected stream under a candidate identifier.
    ///
    /// # Errors
    ///
    /// Fails when the receive deadline cannot be applied to the socket.
    pub fn new(
        stream: TcpStream,
        candidate_id: &str,
        receive_deadline: Duration,
    ) -> Result<Self, TransportError> {
        stream
            .set_read_timeout(Some(receive_deadline))
            .map_err(|_| TransportError::Failed)?;
        Ok(Self {
            stream,
            candidate_id: candidate_id.to_owned(),
            receive_deadline,
            withdrawal: None,
        })
    }

    /// Attaches a [`crate::engine::Withdrawal`] so blocking receives poll in
    /// bounded slices and return [`TransportError::TimedOut`] promptly once
    /// raised.
    ///
    /// # Errors
    ///
    /// Fails when the bounded socket read timeout cannot be applied.
    pub fn set_withdrawal(
        &mut self,
        withdrawal: crate::engine::Withdrawal,
    ) -> Result<(), TransportError> {
        let slice = self.receive_deadline.min(WITHDRAWAL_READ_SLICE);
        self.stream
            .set_read_timeout(Some(slice))
            .map_err(|_| TransportError::Failed)?;
        self.withdrawal = Some(withdrawal);
        Ok(())
    }
}

impl FrameTransport for TcpFrameTransport {
    fn send_frame(&mut self, frame: &[u8]) -> Result<(), TransportError> {
        if frame.is_empty() || frame.len() > limits::NOISE_MAX_MESSAGE {
            return Err(TransportError::OversizedFrame);
        }
        let length = u16::try_from(frame.len()).map_err(|_| TransportError::OversizedFrame)?;
        let prefix = length.to_be_bytes();
        self.stream
            .write_all(&prefix)
            .and_then(|()| self.stream.write_all(frame))
            .map_err(|_| TransportError::Failed)
    }

    fn receive_frame(&mut self) -> Result<Vec<u8>, TransportError> {
        let started = std::time::Instant::now();
        let mut began = None;
        let mut prefix = [0u8; LENGTH_PREFIX_BYTES];
        read_exact_classified(
            &mut self.stream,
            &mut prefix,
            &mut began,
            started,
            self.receive_deadline,
            self.withdrawal.as_ref(),
        )?;
        let length = usize::from(u16::from_be_bytes(prefix));
        if length == 0 {
            return Err(TransportError::Failed);
        }
        let mut frame = vec![0u8; length];
        read_exact_classified(
            &mut self.stream,
            &mut frame,
            &mut began,
            started,
            self.receive_deadline,
            self.withdrawal.as_ref(),
        )?;
        Ok(frame)
    }

    fn set_receive_deadline(&mut self, deadline: Duration) -> Result<Duration, TransportError> {
        let replaced = self.receive_deadline;
        let socket_timeout = if self.withdrawal.is_some() {
            deadline.min(WITHDRAWAL_READ_SLICE)
        } else {
            deadline
        };
        self.stream
            .set_read_timeout(Some(socket_timeout))
            .map_err(|_| TransportError::Failed)?;
        self.receive_deadline = deadline;
        Ok(replaced)
    }

    fn profile(&self) -> &str {
        STREAM_PROFILE
    }

    fn candidate_id(&self) -> &str {
        &self.candidate_id
    }
}

impl refineid_rapp::FrameTransport for TcpFrameTransport {
    type Error = TransportError;

    fn candidate_id(&self) -> &str {
        &self.candidate_id
    }

    fn send(&mut self, frame: BinaryFrame) -> Result<(), Self::Error> {
        self.send_frame(frame.as_bytes())
    }

    fn receive(&mut self) -> Result<Option<BinaryFrame>, Self::Error> {
        match self.receive_frame() {
            Ok(bytes) => {
                let frame =
                    BinaryFrame::reconstruct(bytes).map_err(|_| TransportError::OversizedFrame)?;
                Ok(Some(frame))
            }
            Err(TransportError::Eof) => Ok(None),
            Err(err) => Err(err),
        }
    }

    fn close(&mut self) -> Result<(), Self::Error> {
        self.stream
            .shutdown(std::net::Shutdown::Both)
            .map_err(|_| TransportError::Failed)
    }
}

/// Reads exactly one buffer of a frame, classifying EOF, deadline, and
/// failure. `began` holds when the frame's first byte arrived: before it,
/// the receive deadline reports [`TransportError::TimedOut`] and nothing
/// is lost; after it, the rest of the frame is awaited for at most
/// [`FRAME_COMPLETION_LIMIT`], and an end of stream truncates the frame
/// (section 2.2.2).
fn read_exact_classified(
    stream: &mut TcpStream,
    buffer: &mut [u8],
    began: &mut Option<std::time::Instant>,
    started: std::time::Instant,
    receive_deadline: Duration,
    withdrawal: Option<&crate::engine::Withdrawal>,
) -> Result<(), TransportError> {
    let mut filled = 0;
    while filled < buffer.len() {
        if withdrawal.is_some_and(crate::engine::Withdrawal::raised) {
            return Err(TransportError::TimedOut);
        }
        match stream.read(&mut buffer[filled..]) {
            Ok(0) => {
                return Err(if began.is_none() {
                    TransportError::Eof
                } else {
                    TransportError::Failed
                });
            }
            Ok(count) => {
                filled += count;
                began.get_or_insert_with(std::time::Instant::now);
            }
            Err(error)
                if error.kind() == std::io::ErrorKind::WouldBlock
                    || error.kind() == std::io::ErrorKind::TimedOut =>
            {
                if withdrawal.is_some_and(crate::engine::Withdrawal::raised) {
                    return Err(TransportError::TimedOut);
                }
                match began {
                    None if withdrawal.is_none() || started.elapsed() >= receive_deadline => {
                        return Err(TransportError::TimedOut);
                    }
                    None => {}
                    Some(start) if start.elapsed() >= FRAME_COMPLETION_LIMIT => {
                        return Err(TransportError::Failed);
                    }
                    Some(_) => {}
                }
            }
            Err(_) => return Err(TransportError::Failed),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
