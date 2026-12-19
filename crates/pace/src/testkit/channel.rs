// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Card-side secure-messaging channel for the organizational PACE emulator.

use refineid_apdu::{ApduClass, ResponseApdu, StatusWord};
use refineid_ber::BerTlvIter;

use crate::crypto::container::{AesCbc, Ciphertext};
use crate::crypto::symmetric::{
    Aes256Key, KdfParam, aes256_cbc_decrypt_no_padding, aes256_cbc_encrypt_no_padding,
    aes256_cmac_truncated, aes256_ecb_encrypt_block, kdf_aes256,
};
use crate::handshake::Ssc;
use crate::secure_messaging::{
    HEADER_LEN, PADDING_INDICATOR, TAG_CRYPTOGRAM, TAG_CRYPTOGRAM_ODD, TAG_MAC, TAG_PROTECTED_LE,
    TAG_PROTECTED_STATUS, iso7816_4_pad, iso7816_4_unpad,
};

/// Width of the short-form Lc field (ISO/IEC 7816-4 section 5.1).
const LC_LEN: usize = 1;

/// Build a `90 00` success `ResponseApdu` carrying `body`.
pub(super) fn success(body: Vec<u8>) -> ResponseApdu {
    let [sw1, sw2] = StatusWord::Success.as_u16().to_be_bytes();
    ResponseApdu { body, sw1, sw2 }
}

/// The card's live secure-messaging state after the handshake.
pub(super) struct Channel {
    k_enc: Aes256Key,
    k_mac: Aes256Key,
    ssc: Ssc,
}

impl Channel {
    /// Derive session keys from a shared secret and reset the send sequence counter.
    pub(super) fn from_shared_secret(shared_secret: &[u8]) -> Self {
        Self {
            k_enc: kdf_aes256(shared_secret, KdfParam::Encryption),
            k_mac: kdf_aes256(shared_secret, KdfParam::Mac),
            ssc: Ssc::INITIAL,
        }
    }

    /// Authenticate and recover the plain command from a protected APDU.
    pub(super) fn unwrap_command(&mut self, wire: &[u8]) -> Result<Vec<u8>, String> {
        let header: [u8; HEADER_LEN] = wire
            .get(..HEADER_LEN)
            .and_then(|slice| slice.try_into().ok())
            .ok_or_else(|| "protected command shorter than its header".to_owned())?;
        let [class, instruction, p1, p2] = header;
        if class != ApduClass::SecureMessaging.as_byte() {
            return Err("command not under secure messaging".to_owned());
        }
        let lc = usize::from(
            *wire
                .get(HEADER_LEN)
                .ok_or_else(|| "protected command without Lc".to_owned())?,
        );
        let body_start = HEADER_LEN + LC_LEN;
        let body = wire
            .get(body_start..body_start + lc)
            .ok_or_else(|| "protected body truncated".to_owned())?;
        self.ssc.increment();

        /// Encrypted command data object per ISO/IEC 7816-4 section 11.3.1:
        /// even-INS commands carry `DO 87` (padding indicator + ciphertext),
        /// odd-INS commands carry `DO 85` (ciphertext directly).
        enum CommandCryptogram {
            EvenIns(Vec<u8>),
            OddIns(Vec<u8>),
        }

        let mut cryptogram = None;
        let mut protected_le = None;
        let mut mac = None;
        for parsed in BerTlvIter::new(body) {
            let tlv = parsed.map_err(|e| e.to_string())?;
            let tag = tlv.tag();
            if tag == u16::from(TAG_CRYPTOGRAM) {
                cryptogram = Some(CommandCryptogram::EvenIns(tlv.value().to_vec()));
            } else if tag == u16::from(TAG_CRYPTOGRAM_ODD) {
                cryptogram = Some(CommandCryptogram::OddIns(tlv.value().to_vec()));
            } else if tag == u16::from(TAG_PROTECTED_LE) {
                protected_le = Some(tlv.value().to_vec());
            } else if tag == u16::from(TAG_MAC) {
                mac = Some(tlv.value().to_vec());
            } else {
                return Err("unexpected protected object".to_owned());
            }
        }

        let mut mac_input = self.ssc.as_bytes().to_vec();
        mac_input.extend_from_slice(&iso7816_4_pad(&header));
        let mac_input = if cryptogram.is_none() && protected_le.is_none() {
            mac_input
        } else {
            if let Some(ref obj) = cryptogram {
                let (tag, value) = match obj {
                    CommandCryptogram::EvenIns(value) => (TAG_CRYPTOGRAM, value.as_slice()),
                    CommandCryptogram::OddIns(value) => (TAG_CRYPTOGRAM_ODD, value.as_slice()),
                };
                mac_input.extend(refineid_ber::tlv(tag, value).map_err(|e| e.to_string())?);
            }
            if let Some(value) = &protected_le {
                mac_input
                    .extend(refineid_ber::tlv(TAG_PROTECTED_LE, value).map_err(|e| e.to_string())?);
            }
            iso7816_4_pad(&mac_input)
        };
        let computed = aes256_cmac_truncated(self.k_mac.as_bytes(), &mac_input);
        if mac.as_deref() != Some(computed.as_bytes()) {
            return Err("protected command authentication failed".to_owned());
        }

        let data = match cryptogram {
            Some(obj) => {
                let cipher = match &obj {
                    CommandCryptogram::EvenIns(value) => {
                        let (indicator, cipher) = value
                            .split_first()
                            .ok_or_else(|| "empty cryptogram".to_owned())?;
                        if *indicator != PADDING_INDICATOR {
                            return Err("cryptogram padding indicator".to_owned());
                        }
                        cipher
                    }
                    CommandCryptogram::OddIns(value) => value.as_slice(),
                };
                let iv = aes256_ecb_encrypt_block(self.k_enc.as_bytes(), self.ssc.as_bytes());
                let plain = aes256_cbc_decrypt_no_padding(
                    self.k_enc.as_bytes(),
                    &iv,
                    &Ciphertext::<AesCbc>::new(cipher.to_vec()),
                )
                .map_err(|_e| "cryptogram not whole blocks".to_owned())?;
                iso7816_4_unpad(&plain)
                    .ok_or_else(|| "invalid cryptogram padding".to_owned())?
                    .to_vec()
            }
            None => Vec::new(),
        };

        let mut plain = vec![ApduClass::Plain.as_byte(), instruction, p1, p2];
        if !data.is_empty() {
            plain.push(u8::try_from(data.len()).map_err(|e| e.to_string())?);
            plain.extend_from_slice(&data);
        }
        if let Some(le) = protected_le {
            plain.extend_from_slice(&le);
        }
        Ok(plain)
    }

    /// Protect one plain answer for the terminal.
    pub(super) fn wrap_response(&mut self, answer: &ResponseApdu) -> Result<ResponseApdu, String> {
        self.ssc.increment();
        let mut objects = Vec::new();
        if !answer.body.is_empty() {
            let iv = aes256_ecb_encrypt_block(self.k_enc.as_bytes(), self.ssc.as_bytes());
            let cipher = aes256_cbc_encrypt_no_padding(
                self.k_enc.as_bytes(),
                &iv,
                &iso7816_4_pad(&answer.body),
            )
            .map_err(|_e| "padded answer not block-aligned".to_owned())?;
            let mut value = vec![PADDING_INDICATOR];
            value.extend_from_slice(cipher.as_bytes());
            objects.extend(refineid_ber::tlv(TAG_CRYPTOGRAM, &value).map_err(|e| e.to_string())?);
        }
        objects.extend(
            refineid_ber::tlv(TAG_PROTECTED_STATUS, &[answer.sw1, answer.sw2])
                .map_err(|e| e.to_string())?,
        );
        let mut mac_input = self.ssc.as_bytes().to_vec();
        mac_input.extend_from_slice(&objects);
        let tag = aes256_cmac_truncated(self.k_mac.as_bytes(), &iso7816_4_pad(&mac_input));
        objects.extend(refineid_ber::tlv(TAG_MAC, tag.as_bytes()).map_err(|e| e.to_string())?);
        Ok(success(objects))
    }
}
