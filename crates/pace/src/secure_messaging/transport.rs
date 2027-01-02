// Copyright Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! [`SmTransport`] implementation: command wrapping, response
//! authentication/decryption, and [`CardTransport`] implementation.

mod extended;

use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

use refineid_apdu::{
    ApduClass, CardTransport, CommandApdu, CommandHeader, CredentialCommand, ResponseApdu,
    StatusWord, TransportOutcome,
};
use refineid_ber::BerTlvIter;

use crate::crypto::container::{AesCbc, Ciphertext, CmacAesTruncated, Mac};
use crate::crypto::symmetric::{
    AES_BLOCK, Aes256Key, aes256_cbc_decrypt_no_padding, aes256_cbc_encrypt_no_padding,
    aes256_cmac_truncated, aes256_ecb_encrypt_block,
};
use crate::handshake::{PaceSession, SessionKeys, Ssc};

use super::error::{PoisonedTransport, SmError};
use super::framing::{
    CASE2_COMMAND_LEN, HEADER_LEN, INS_ODD_MASK, MAC_LEN, PADDING_INDICATOR, SM_LE_ANY,
    SM_READ_BINARY_MAX_LE, STATUS_LEN, TAG_CRYPTOGRAM, TAG_CRYPTOGRAM_ODD, TAG_MAC,
    TAG_PROTECTED_LE, TAG_PROTECTED_STATUS, decode_short_apdu, iso7816_4_pad, iso7816_4_unpad,
    split_protected_read,
};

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
    pub(super) opened_by: O,
    /// Set once an exchange fails authentication, framing, or transport
    /// after advancing the send-sequence counter. A poisoned channel
    /// refuses all further operations and refuses to hand back session
    /// keys through [`Self::into_parts`].
    poisoned: bool,
}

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
    /// sequence counter to [`Ssc::default`]. The previous [`Aes256Key`]s are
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
        self.ssc = Ssc::default();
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
    pub(super) fn wrap(
        &mut self,
        plain: &[u8],
    ) -> Result<(CommandHeader, Vec<u8>), SmError<T::Error>> {
        if self.poisoned {
            return Err(SmError::Poisoned);
        }
        let header: [u8; HEADER_LEN] = plain
            .get(..HEADER_LEN)
            .and_then(|slice| <[u8; HEADER_LEN]>::try_from(slice).ok())
            .ok_or(SmError::Malformed("command shorter than its header"))?;
        let [class, instruction, p1, p2] = header;
        let sm_class = match class {
            c if c == ApduClass::Plain.as_byte() => ApduClass::SecureMessaging,
            c if c == ApduClass::ChainedFirst.as_byte() => ApduClass::ChainedSecureMessaging,
            _ => return Err(SmError::Malformed("command class is not plain or chained")),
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
            Some(le_byte) => refineid_ber::tlv(TAG_PROTECTED_LE, &[le_byte])
                .map_err(|_too_long| SmError::CommandTooLong)?,
            None => Vec::new(),
        };

        let tag = self.command_mac(sm_header, &cryptogram, &protected_le);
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

    fn command_mac(
        &self,
        sm_header: CommandHeader,
        cryptogram: &[u8],
        protected_le: &[u8],
    ) -> Mac<CmacAesTruncated> {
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
            mac_input.extend_from_slice(cryptogram);
            mac_input.extend_from_slice(protected_le);
            iso7816_4_pad(&mac_input)
        };
        aes256_cmac_truncated(self.k_mac.as_bytes(), &mac_input)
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
                let tag_byte = u8::try_from(tag)
                    .map_err(|_overflow| SmError::Malformed("cryptogram tag overflow"))?;
                cryptogram = Some((tag_byte, tlv.value(), raw_tlv));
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
                iso7816_4_unpad(&plain)
                    .ok_or(SmError::Malformed("cryptogram padding"))?
                    .to_vec()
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
        self.transmit_wrapped(&wrapped)
    }

    fn transmit_wrapped(
        &mut self,
        wrapped: &CommandApdu,
    ) -> Result<TransportOutcome, SmError<T::Error>> {
        let raw = match self.inner.transmit(wrapped) {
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
