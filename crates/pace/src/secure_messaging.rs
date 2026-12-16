// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! ISO 7816-4 secure messaging over the AES-256 session keys PACE
//! produces (BSI TR-03110-3 section F).
//!
//! A wrapped command sets the secure-messaging class, steps the send
//! sequence counter, encrypts any command data into a cryptogram
//! object, protects the expected-length byte, and appends a
//! message-authentication object over the counter, padded header, and
//! objects. A wrapped response is authenticated the same way before its
//! cryptogram is decrypted and its status object is read. A failed
//! authentication breaks the channel.
//!
//! [`SmTransport`] is itself a card transport, so the layers above it
//! see an ordinary transport and the secure-messaging mechanics stay
//! invisible. Credential commands are protected the same way and remain
//! consumed exactly once end to end.

use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

use refineid_apdu::iso7816::ReadBinary;
use refineid_apdu::{
    ApduClass, CardTransport, CommandApdu, CommandHeader, CredentialCommand, ResponseApdu,
    StatusWord, TransportErrorExt, TransportErrorKind, TransportOutcome,
};
use refineid_auth::{
    ManageOutcome, Pin1PaceChannel, Pin2PaceChannel, PinStatus, PukPaceChannel, VerifyOutcome,
};
use refineid_ber::BerTlvIter;

use crate::crypto::container::{AesCbc, Ciphertext};
use crate::crypto::symmetric::{
    AES_BLOCK, Aes256Key, aes256_cbc_decrypt_no_padding, aes256_cbc_encrypt_no_padding,
    aes256_cmac_truncated, aes256_ecb_encrypt_block,
};
use crate::handshake::{
    OpenedByPin1, OpenedByPin2, OpenedByPuk, PaceSession, Pin2PresentationSpent, SessionKeys, Ssc,
};

/// Cryptogram object tag: the encrypted, padded command or response
/// body. The first value byte is the padding-content indicator.
pub(crate) const TAG_CRYPTOGRAM: u8 = 0x87;
/// Cryptogram object tag for odd instructions (ISO 7816-4:2020 section 6.2.3.1):
/// ciphertext directly without padding-content indicator.
const TAG_CRYPTOGRAM_ODD: u8 = 0x85;
/// Bit indicating an odd instruction code in ISO/IEC 7816-4 (least significant bit of INS).
const INS_ODD_MASK: u8 = 0x01;
/// Protected expected-length object tag.
pub(crate) const TAG_PROTECTED_LE: u8 = 0x97;
/// Protected status-word object tag.
pub(crate) const TAG_PROTECTED_STATUS: u8 = 0x99;
/// Message-authentication object tag.
pub(crate) const TAG_MAC: u8 = 0x8E;

/// Padding-content indicator for ISO 7816-4 padding.
pub(crate) const PADDING_INDICATOR: u8 = 0x01;
/// ISO 7816-4 padding marker byte.
const PAD_MARKER: u8 = 0x80;
/// ISO 7816-4 padding filler byte.
const PAD_FILLER: u8 = 0x00;

/// Expected-length byte requesting every available response byte.
const SM_LE_ANY: u8 = 0x00;

/// Largest READ BINARY length the protected channel issues on the
/// wire. A wrapped response carries the cryptogram object, the
/// two-byte protected status, and the eight-byte authentication tag,
/// so a 224-byte span wraps to 258 response bytes: more than one
/// short-APDU response holds. The card answers 61F2 and the recovered
/// span fails framing, observed on production hardware. At 223 bytes
/// the wrapped response is 242 bytes, inside both the 256-byte
/// short-APDU response and the smallest CCID payload ceilings, so
/// every span completes in one staging exchange plus one GET RESPONSE.
/// Plain transports are unaffected and keep their own chunk sizes;
/// only the wrapped command fragments here.
const SM_READ_BINARY_MAX_LE: u8 = 0xDF;
/// READ BINARY lengths are case-2 commands: the four header bytes
/// plus the Le byte.
const CASE2_COMMAND_LEN: usize = 5;
/// Class index in a raw command.
const CLA_INDEX: usize = 0;
/// Instruction index in a raw command.
const INS_INDEX: usize = 1;
/// P1 index in a raw command.
const P1_INDEX: usize = 2;
/// P2 index in a raw command.
const P2_INDEX: usize = 3;
/// Le index in a case-2 command.
const LE_INDEX: usize = 4;
/// P1 flag selecting the short-file-identifier offset form.
const P1_SFI_FORM_FLAG: u8 = 0x80;
/// P1 low bits carrying the offset high bits in the SFI form.
const P1_SFI_OFFSET_HIGH_MASK: u8 = 0x07;
/// Short-form Le byte meaning "all", 256 bytes.
const LE_ALL_BYTES: usize = 256;
/// Largest direct-form offset: fifteen bits.
const DIRECT_OFFSET_MAX: u16 = 0x7FFF;
/// Largest SFI-form offset: eleven bits.
const SFI_OFFSET_MAX: u16 = 0x07FF;

/// The command-header length in bytes.
pub(crate) const HEADER_LEN: usize = 4;
/// Length of a protected status word, in bytes.
const STATUS_LEN: usize = 2;
/// Length of the truncated message-authentication tag, in bytes.
const MAC_LEN: usize = 8;

/// A secure-messaging channel over a raw transport with an established
/// PACE session.
///
/// `O` is the proof of the password that opened the session
/// ([`crate::OpenedByCan`], [`crate::OpenedByPin1`],
/// [`crate::OpenedByPin2`] or [`crate::OpenedByPuk`]); it travels with
/// the keys, so the channel's type says which credential opened it.
///
/// No `Debug`: the channel holds the session keys, which must never
/// reach a formatter.
pub struct SmTransport<T: CardTransport, O> {
    inner: T,
    k_enc: Aes256Key,
    k_mac: Aes256Key,
    ssc: Ssc,
    opened_by: O,
    /// Set once an exchange fails authentication, framing, or transport
    /// after advancing the send-sequence counter. A poisoned channel
    /// refuses all further operations and refuses to hand back session
    /// keys through [`Self::into_parts`].
    poisoned: bool,
}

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

/// Raw card transport recovered from a poisoned [`SmTransport`].
///
/// Returned as the `Err` variant of [`SmTransport::into_inner`] so callers
/// cannot accidentally continue using a card whose secure-messaging state
/// desynchronized or failed authentication without explicitly acknowledging
/// the poisoned state (for example, to issue a power reset before discarding).
pub struct PoisonedTransport<T>(T);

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

impl<T: CardTransport, O> SmTransport<T, O> {
    /// Adopt the keys, counter and password proof from a completed PACE
    /// handshake. The session is consumed, so the caller keeps no copy
    /// of the keys.
    pub fn new(inner: T, session: PaceSession<O>) -> Self {
        let PaceSession { keys, opened_by } = session;
        Self {
            inner,
            k_enc: keys.k_enc,
            k_mac: keys.k_mac,
            ssc: keys.ssc,
            opened_by,
            poisoned: false,
        }
    }

    /// Rotate the channel's session keys from a freshly agreed shared secret
    /// (Chip Authentication, BSI TR-03110-3 section 3.4) and reset the send
    /// sequence counter to [`Ssc::INITIAL`]. The previous [`Aes256Key`]s are
    /// dropped and zeroized in place.
    ///
    /// Refuses to resurrect an already-poisoned channel.
    pub(crate) fn rekey_from_shared_secret(
        &mut self,
        shared_secret: &[u8],
    ) -> Result<(), SmError<T::Error>> {
        if self.poisoned {
            return Err(SmError::Poisoned);
        }
        self.k_enc = crate::crypto::symmetric::kdf_aes256(
            shared_secret,
            crate::crypto::symmetric::KdfParam::Encryption,
        );
        self.k_mac = crate::crypto::symmetric::kdf_aes256(
            shared_secret,
            crate::crypto::symmetric::KdfParam::Mac,
        );
        self.ssc = Ssc::INITIAL;
        Ok(())
    }

    /// Permanently poison the channel so no subsequent transmit can use it
    /// and [`Self::into_parts`] drops the session keys.
    pub(crate) fn poison(&mut self) {
        self.poisoned = true;
    }

    /// Whether the secure-messaging channel has been poisoned.
    #[must_use]
    pub const fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    /// Drop the secure-messaging layer and return the raw transport when the
    /// channel is still intact.
    ///
    /// # Errors
    /// Returns [`PoisonedTransport`] wrapping the raw transport when the
    /// channel was poisoned so callers cannot silently continue as if the
    /// secure channel exited cleanly.
    pub fn into_inner(self) -> Result<T, PoisonedTransport<T>> {
        if self.poisoned {
            return Err(PoisonedTransport(self.inner));
        }
        Ok(self.inner)
    }

    /// Split into the raw transport and, when the channel is still intact,
    /// the live session keys and counter, so a caller that holds the field
    /// open can rebuild the channel on the next exchange without a fresh
    /// PACE handshake. Returns `None` for the session if the channel was
    /// poisoned after an authentication, framing, or transport failure,
    /// dropping and zeroizing the compromised session keys instead of
    /// handing them back.
    pub fn into_parts(self) -> (T, Option<PaceSession<O>>) {
        if self.poisoned {
            return (self.inner, None);
        }
        (
            self.inner,
            Some(PaceSession {
                keys: SessionKeys {
                    k_enc: self.k_enc,
                    k_mac: self.k_mac,
                    ssc: self.ssc,
                },
                opened_by: self.opened_by,
            }),
        )
    }

    /// Wrap a plain command APDU into a secure-messaging command,
    /// returning its header and protected body. The command data, when
    /// present, is encrypted; the padded plaintext is held in a
    /// zeroizing buffer and wiped before return.
    fn wrap(&mut self, plain: &[u8]) -> Result<(CommandHeader, Vec<u8>), SmError<T::Error>> {
        if self.poisoned {
            return Err(SmError::Poisoned);
        }
        let header: [u8; HEADER_LEN] = plain
            .get(..HEADER_LEN)
            .and_then(|slice| <[u8; HEADER_LEN]>::try_from(slice).ok())
            .ok_or(SmError::Malformed("command shorter than its header"))?;
        let [class, instruction, p1, p2] = header;
        let sm_class = if (class & ApduClass::ChainedFirst.as_byte()) != 0 {
            ApduClass::ChainedSecureMessaging
        } else {
            ApduClass::SecureMessaging
        };
        let sm_header = CommandHeader {
            class: sm_class,
            instruction,
            p1,
            p2,
        };

        let (data, le) = decode_short_apdu(plain)
            .ok_or(SmError::Malformed("command is not a short-form case"))?;

        self.ssc.increment();
        match self.wrap_with_current_ssc(sm_header, data, le) {
            Ok(wrapped) => Ok(wrapped),
            Err(error) => {
                self.poisoned = true;
                Err(error)
            }
        }
    }

    /// Complete command wrapping after `self.ssc` has been incremented. Any
    /// error returned from here leaves the channel desynchronized with the
    /// card, so the caller poisons the transport.
    fn wrap_with_current_ssc(
        &self,
        sm_header: CommandHeader,
        data: &[u8],
        le: Option<u8>,
    ) -> Result<(CommandHeader, Vec<u8>), SmError<T::Error>> {
        let cryptogram = if data.is_empty() {
            Vec::new()
        } else {
            let padded = Zeroizing::new(iso7816_4_pad(data));
            let block_iv = aes256_ecb_encrypt_block(self.k_enc.as_bytes(), self.ssc.as_bytes());
            let cipher = aes256_cbc_encrypt_no_padding(self.k_enc.as_bytes(), &block_iv, &padded)
                .map_err(|_unaligned| {
                SmError::Malformed("padded plaintext not block-aligned")
            })?;
            let (tag, value) = if (sm_header.instruction & INS_ODD_MASK) != 0 {
                (TAG_CRYPTOGRAM_ODD, cipher.as_bytes().to_vec())
            } else {
                let mut v = Vec::with_capacity(1_usize.saturating_add(cipher.as_bytes().len()));
                v.push(PADDING_INDICATOR);
                v.extend_from_slice(cipher.as_bytes());
                (TAG_CRYPTOGRAM, v)
            };
            refineid_ber::tlv(tag, &value).map_err(|_too_long| SmError::CommandTooLong)?
        };

        let protected_le = match le {
            Some(le_byte) => refineid_ber::tlv(TAG_PROTECTED_LE, [le_byte])
                .map_err(|_too_long| SmError::CommandTooLong)?,
            None => Vec::new(),
        };

        let sm_header_bytes = sm_header.to_bytes();
        let mut mac_input = Vec::new();
        mac_input.extend_from_slice(self.ssc.as_bytes());
        mac_input.extend_from_slice(&iso7816_4_pad(&sm_header_bytes));
        // BSI TR-03110-3 section F.3 / ISO/IEC 7816-4 section 10.2.3:
        // pad the command header unconditionally, and pad the protected data
        // objects (DO'87'/DO'85' and DO'97') only when at least one is present.
        // A Case 1 command (such as an empty VERIFY status probe) has neither
        // object; appending an extra padding block makes strict cards (Idemia
        // Cosmo X) answer 6988.
        let mac_input = if cryptogram.is_empty() && protected_le.is_empty() {
            mac_input
        } else {
            mac_input.extend_from_slice(&cryptogram);
            mac_input.extend_from_slice(&protected_le);
            iso7816_4_pad(&mac_input)
        };
        let tag = aes256_cmac_truncated(self.k_mac.as_bytes(), &mac_input);
        let mac_object = refineid_ber::tlv(TAG_MAC, tag.as_bytes())
            .map_err(|_too_long| SmError::CommandTooLong)?;

        let mut body = Vec::with_capacity(
            cryptogram
                .len()
                .saturating_add(protected_le.len())
                .saturating_add(mac_object.len()),
        );
        body.extend_from_slice(&cryptogram);
        body.extend_from_slice(&protected_le);
        body.extend_from_slice(&mac_object);
        Ok((sm_header, body))
    }

    /// Verify and decrypt a secure-messaging response body, returning the
    /// recovered data and the protected status word.
    fn unwrap(&mut self, response: &[u8]) -> Result<(Vec<u8>, StatusWord), SmError<T::Error>> {
        self.ssc.increment();

        let mut cryptogram: Option<(u8, &[u8], &[u8])> = None;
        let mut status: Option<(&[u8], &[u8])> = None;
        let mut mac: Option<&[u8]> = None;
        let mut offset = 0_usize;

        for parsed in BerTlvIter::new(response) {
            let tlv = parsed.map_err(|_ber| SmError::Malformed("response BER parse"))?;
            let end = offset
                .checked_add(tlv.size())
                .ok_or(SmError::Malformed("response TLV bounds"))?;
            let raw_tlv = response
                .get(offset..end)
                .ok_or(SmError::Malformed("response TLV bounds"))?;
            offset = end;

            let tag = tlv.tag();
            if tag == u16::from(TAG_CRYPTOGRAM) || tag == u16::from(TAG_CRYPTOGRAM_ODD) {
                if cryptogram.is_some() {
                    return Err(SmError::Malformed("duplicate cryptogram object"));
                }
                if status.is_some() || mac.is_some() {
                    return Err(SmError::Malformed("cryptogram object out of order"));
                }
                cryptogram = Some((tag as u8, tlv.value(), raw_tlv));
            } else if tag == u16::from(TAG_PROTECTED_STATUS) {
                if status.is_some() {
                    return Err(SmError::Malformed("duplicate protected status object"));
                }
                if mac.is_some() {
                    return Err(SmError::Malformed("protected status object out of order"));
                }
                status = Some((tlv.value(), raw_tlv));
            } else if tag == u16::from(TAG_MAC) {
                if mac.is_some() {
                    return Err(SmError::Malformed("duplicate authentication object"));
                }
                mac = Some(tlv.value());
            } else {
                return Err(SmError::Malformed("unexpected response object"));
            }
        }

        let (status_value, status_raw) =
            status.ok_or(SmError::Malformed("no protected status object"))?;
        let mac = mac.ok_or(SmError::Malformed("no authentication object"))?;
        let status_bytes: [u8; STATUS_LEN] = status_value
            .try_into()
            .map_err(|_len| SmError::Malformed("status object wrong length"))?;
        let mac_bytes: [u8; MAC_LEN] = mac
            .try_into()
            .map_err(|_len| SmError::Malformed("authentication object wrong length"))?;

        let mut mac_input = Vec::new();
        mac_input.extend_from_slice(self.ssc.as_bytes());
        if let Some((_, _, raw_tlv)) = cryptogram {
            mac_input.extend_from_slice(raw_tlv);
        }
        mac_input.extend_from_slice(status_raw);
        let mac_input = iso7816_4_pad(&mac_input);
        let computed = aes256_cmac_truncated(self.k_mac.as_bytes(), &mac_input);
        let authenticated = bool::from(computed.as_bytes().ct_eq(mac_bytes.as_slice()));
        if !authenticated {
            return Err(SmError::MacMismatch);
        }

        let body = match cryptogram {
            Some((tag, value, _)) => {
                let cipher_bytes = if tag == TAG_CRYPTOGRAM {
                    let (indicator, cipher) = value
                        .split_first()
                        .ok_or(SmError::Malformed("cryptogram empty"))?;
                    if *indicator != PADDING_INDICATOR {
                        return Err(SmError::Malformed("cryptogram padding indicator"));
                    }
                    cipher
                } else {
                    value
                };
                if !cipher_bytes.len().is_multiple_of(AES_BLOCK) {
                    return Err(SmError::Malformed("cryptogram not whole blocks"));
                }
                let cipher = Ciphertext::<AesCbc>::new(cipher_bytes.to_vec());
                let block_iv = aes256_ecb_encrypt_block(self.k_enc.as_bytes(), self.ssc.as_bytes());
                let plain =
                    aes256_cbc_decrypt_no_padding(self.k_enc.as_bytes(), &block_iv, &cipher)
                        .map_err(|_unaligned| SmError::Malformed("cryptogram not whole blocks"))?;
                iso7816_4_unpad(&plain).ok_or(SmError::Malformed("cryptogram padding"))?
            }
            None => Vec::new(),
        };

        let status_word = StatusWord::from_bytes(status_bytes[0], status_bytes[1]);
        Ok((body, status_word))
    }

    /// Send a wrapped response outcome back through the unwrap path.
    fn finish(&mut self, raw: TransportOutcome) -> Result<TransportOutcome, SmError<T::Error>> {
        let response = match raw {
            TransportOutcome::Response(response) => response,
            other => {
                self.poisoned = true;
                return Ok(other);
            }
        };
        // Secure messaging protects every response: each carries the
        // protected status object and the authentication object (ISO
        // 7816-4; BSI TR-03110-3 section F). A response with an empty body
        // carries neither, so there is nothing to authenticate; its status
        // word is unverified and must not pass through as a result.
        if response.body.is_empty() {
            self.poisoned = true;
            return Err(SmError::Unprotected(response.status_word()));
        }
        let (body, sw) = match self.unwrap(&response.body) {
            Ok(unwrapped) => unwrapped,
            Err(error) => {
                self.poisoned = true;
                return Err(error);
            }
        };
        let [sw1, sw2] = sw.as_u16().to_be_bytes();
        Ok(TransportOutcome::Response(ResponseApdu { body, sw1, sw2 }))
    }
}

impl<T: CardTransport, O> SmTransport<T, O> {
    /// One protected exchange: wrap, transmit, authenticate.
    fn transmit_single(&mut self, plain: &[u8]) -> Result<TransportOutcome, SmError<T::Error>> {
        let (header, body) = self.wrap(plain)?;
        let wrapped = match CommandApdu::case_4(header, &body, SM_LE_ANY) {
            Ok(command) => command,
            Err(_too_long) => {
                self.poisoned = true;
                return Err(SmError::CommandTooLong);
            }
        };
        let raw = match self.inner.transmit(&wrapped) {
            Ok(outcome) => outcome,
            Err(error) => {
                self.poisoned = true;
                return Err(SmError::Transport(error));
            }
        };
        self.finish(raw)
    }

    /// Two protected reads covering one overlong READ BINARY span.
    /// The second exchange runs only when the first returns a full
    /// fragment: a short read is end-of-file and an overlong body is
    /// the card's 61xx surplus, which the caller above consumes by its
    /// actual length, so either returns as the outcome without a
    /// second exchange that would re-read or skip bytes.
    fn transmit_fragmented_read(
        &mut self,
        first: &[u8; CASE2_COMMAND_LEN],
        second: &[u8; CASE2_COMMAND_LEN],
    ) -> Result<TransportOutcome, SmError<T::Error>> {
        let first_response = match self.transmit_single(first)? {
            TransportOutcome::Response(response) => response,
            fault => return Ok(fault),
        };
        if !first_response.is_ok()
            || first_response.body.len() != usize::from(SM_READ_BINARY_MAX_LE)
        {
            return Ok(TransportOutcome::Response(first_response));
        }
        let second_response = match self.transmit_single(second)? {
            TransportOutcome::Response(response) => response,
            fault => return Ok(fault),
        };
        let mut body = first_response.body;
        body.extend_from_slice(&second_response.body);
        Ok(TransportOutcome::Response(ResponseApdu {
            body,
            sw1: second_response.sw1,
            sw2: second_response.sw2,
        }))
    }
}

/// Two case-2 wire reads covering one overlong READ BINARY span.
type FragmentPair = ([u8; CASE2_COMMAND_LEN], [u8; CASE2_COMMAND_LEN]);

/// Split a case-2 READ BINARY whose Le exceeds
/// [`SM_READ_BINARY_MAX_LE`] into two wire reads covering the same
/// span: a full first fragment plus the remainder. Every other
/// command transmits as one exchange. An Le of zero reads all 256
/// short-form bytes as a full fragment plus a 33-byte remainder.
fn split_protected_read<E>(command: &[u8]) -> Result<Option<FragmentPair>, SmError<E>> {
    if command.len() != CASE2_COMMAND_LEN || command[INS_INDEX] != ReadBinary::INS {
        return Ok(None);
    }
    let le = command[LE_INDEX];
    let total = if le == SM_LE_ANY {
        LE_ALL_BYTES
    } else {
        usize::from(le)
    };
    let first_len = usize::from(SM_READ_BINARY_MAX_LE);
    if total <= first_len {
        return Ok(None);
    }
    let p1 = command[P1_INDEX];
    let p2 = command[P2_INDEX];
    let offset = if p1 & P1_SFI_FORM_FLAG == 0 {
        (u16::from(p1) << u8::BITS) | u16::from(p2)
    } else {
        (u16::from(p1 & P1_SFI_OFFSET_HIGH_MASK) << u8::BITS) | u16::from(p2)
    };
    let ceiling = if p1 & P1_SFI_FORM_FLAG == 0 {
        DIRECT_OFFSET_MAX
    } else {
        SFI_OFFSET_MAX
    };
    let second_offset = offset
        .checked_add(u16::from(SM_READ_BINARY_MAX_LE))
        .filter(|advanced| *advanced <= ceiling)
        .ok_or(SmError::Malformed("fragmented read offset out of form"))?;
    let second_le =
        u8::try_from(total - first_len).map_err(|_| SmError::Malformed("fragment too long"))?;
    let (second_p1, second_p2) = if p1 & P1_SFI_FORM_FLAG == 0 {
        ((second_offset >> u8::BITS) as u8, second_offset as u8)
    } else {
        (
            (p1 & !P1_SFI_OFFSET_HIGH_MASK)
                | ((second_offset >> u8::BITS) as u8 & P1_SFI_OFFSET_HIGH_MASK),
            second_offset as u8,
        )
    };
    let class = command[CLA_INDEX];
    Ok(Some((
        [class, ReadBinary::INS, p1, p2, SM_READ_BINARY_MAX_LE],
        [class, ReadBinary::INS, second_p1, second_p2, second_le],
    )))
}

impl<T: CardTransport> SmTransport<T, OpenedByPin2> {
    /// Spend the one PIN 2 presentation the handshake made on this
    /// channel; the qualified-signature key it unlocks is the only
    /// consumer.
    ///
    /// # Errors
    ///
    /// [`Pin2PresentationSpent`] when the presentation was already
    /// spent; the card then needs a fresh VERIFY PIN 2 on the channel.
    pub const fn spend_pin2_presentation(&mut self) -> Result<(), Pin2PresentationSpent> {
        self.opened_by.spend()
    }
}

/// The channel only a PACE handshake with the PUK opens: the PIN resets
/// of `refineid_auth::PukPaceChannelOps` run on it.
impl<T: CardTransport> refineid_auth::pace_channel::sealed::Sealed for SmTransport<T, OpenedByPuk> {}

impl<T: CardTransport> PukPaceChannel for SmTransport<T, OpenedByPuk> {
    fn puk_counter(&self) -> PinStatus {
        self.opened_by.counter()
    }

    fn lower_puk_counter(&mut self, answer: ManageOutcome) {
        self.opened_by.lower(answer);
    }

    fn mark_puk_counter_unanswered(&mut self) {
        self.opened_by.mark_unanswered();
    }
}

/// The channel only a PACE handshake with PIN 2 opens: the PIN 2
/// presentation and the PIN 2 change of `refineid_auth::Pin2PaceChannelOps`
/// run on it, floored on this record and never on a probe over secure
/// messaging.
impl<T: CardTransport> refineid_auth::pace_channel::sealed::Sealed
    for SmTransport<T, OpenedByPin2>
{
}

impl<T: CardTransport> Pin2PaceChannel for SmTransport<T, OpenedByPin2> {
    fn pin2_counter(&self) -> PinStatus {
        self.opened_by.counter()
    }

    fn settle_pin2_counter(&mut self, answer: VerifyOutcome) {
        self.opened_by.settle(answer);
    }

    fn lower_pin2_counter(&mut self, answer: ManageOutcome) {
        self.opened_by.lower(answer);
    }

    fn mark_pin2_counter_unanswered(&mut self) {
        self.opened_by.mark_unanswered();
    }
}

/// The channel only a PACE handshake with PIN 1 opens: the PIN 1 change
/// of `refineid_auth::Pin1PaceChannelOps` runs on it.
impl<T: CardTransport> refineid_auth::pace_channel::sealed::Sealed
    for SmTransport<T, OpenedByPin1>
{
}

impl<T: CardTransport> Pin1PaceChannel for SmTransport<T, OpenedByPin1> {
    fn pin1_counter(&self) -> PinStatus {
        self.opened_by.counter()
    }

    fn lower_pin1_counter(&mut self, answer: ManageOutcome) {
        self.opened_by.lower(answer);
    }

    fn mark_pin1_counter_unanswered(&mut self) {
        self.opened_by.mark_unanswered();
    }
}

impl<T: CardTransport, O> CardTransport for SmTransport<T, O> {
    type Error = SmError<T::Error>;

    fn transmit(&mut self, command: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
        match split_protected_read(command.as_bytes())? {
            Some((first, second)) => self.transmit_fragmented_read(&first, &second),
            None => self.transmit_single(command.as_bytes()),
        }
    }

    fn transmit_credential(
        &mut self,
        command: CredentialCommand,
    ) -> Result<TransportOutcome, Self::Error> {
        // Wrap the credential command, then assemble the protected wire
        // straight into custody storage. The wrapped wire never lands in an
        // ordinary CommandApdu or a heap copy: the protected body is held
        // in a zeroizing buffer only until it is copied into the wrapped
        // credential command.
        let (header, body) = command.expose_wire(|plain| self.wrap(plain))?;
        let body = Zeroizing::new(body);
        let wrapped_credential =
            match CredentialCommand::from_protected_parts(header, &body, SM_LE_ANY) {
                Ok(wrapped) => wrapped,
                Err(_too_long) => {
                    self.poisoned = true;
                    return Err(SmError::CommandTooLong);
                }
            };
        let raw = match self.inner.transmit_credential(wrapped_credential) {
            Ok(outcome) => outcome,
            Err(error) => {
                self.poisoned = true;
                return Err(SmError::Transport(error));
            }
        };
        self.finish(raw)
    }
}

/// ISO 7816-4 padding: append the marker, then filler to the next block
/// boundary. Padding is never empty.
pub(crate) fn iso7816_4_pad(data: &[u8]) -> Vec<u8> {
    let full_blocks = data.len().div_euclid(AES_BLOCK);
    let capacity = full_blocks.saturating_add(1).saturating_mul(AES_BLOCK);
    let mut out = Vec::with_capacity(capacity);
    out.extend_from_slice(data);
    out.push(PAD_MARKER);
    while !out.len().is_multiple_of(AES_BLOCK) {
        out.push(PAD_FILLER);
    }
    out
}

/// Inverse of [`iso7816_4_pad`]: strip trailing [`PAD_FILLER`] octets
/// and the mandatory [`PAD_MARKER`]. Returns `None` on empty input,
/// non-block length, missing marker, or padding exceeding one cipher
/// block.
pub(crate) fn iso7816_4_unpad(data: &[u8]) -> Option<Vec<u8>> {
    if data.is_empty() || !data.len().is_multiple_of(AES_BLOCK) {
        return None;
    }
    let trailing_filler = data
        .iter()
        .rev()
        .take_while(|&&byte| byte == PAD_FILLER)
        .count();
    let pad_len = trailing_filler.checked_add(1)?;
    if pad_len > AES_BLOCK {
        return None;
    }
    let marker_pos = data.len().checked_sub(pad_len)?;
    if data.get(marker_pos) != Some(&PAD_MARKER) {
        return None;
    }
    Some(data[..marker_pos].to_vec())
}

/// Decode a short-form APDU into its data field and optional
/// expected-length byte. `None` when the length does not match a
/// short-form case.
fn decode_short_apdu(apdu: &[u8]) -> Option<(&[u8], Option<u8>)> {
    let case_1_len = HEADER_LEN;
    let case_2_len = HEADER_LEN + 1;
    if apdu.len() == case_1_len {
        return Some((&[], None));
    }
    if apdu.len() == case_2_len {
        return apdu.get(HEADER_LEN).map(|&le| (&[][..], Some(le)));
    }
    let lc = usize::from(*apdu.get(HEADER_LEN)?);
    let body_start = HEADER_LEN + 1;
    let body_end = body_start.checked_add(lc)?;
    let data = apdu.get(body_start..body_end)?;
    if apdu.len() == body_end {
        Some((data, None))
    } else if apdu.len() == body_end.checked_add(1)? {
        let le = *apdu.get(body_end)?;
        Some((data, Some(le)))
    } else {
        None
    }
}

#[cfg(test)]
mod tests;
