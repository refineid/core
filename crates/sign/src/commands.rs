// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Typed commands for the FINEID signing chain.
//!
//! Signing is a two- or three-command choreography (FINEID S1 v4.2
//! sections 3.6 through 3.8). MANAGE SECURITY ENVIRONMENT: SET pins the
//! key and algorithm in the digital-signature template, and PERFORM
//! SECURITY OPERATION: COMPUTE DIGITAL SIGNATURE returns the signature.
//! The citizen card loads the host-computed digest with an intervening
//! PERFORM SECURITY OPERATION: HASH and signs an empty PSO:CDS; the
//! organizational card carries the digest inline in PSO:CDS and issues no
//! PSO:HASH. The card holds the private key and never reveals it; these
//! commands carry no credential material.

use refineid_apdu::{ApduClass, CommandApdu, CommandDataError, CommandHeader};
pub use refineid_digest::{
    SHA1_LEN, SHA224_LEN, SHA256_LEN, SHA384_LEN, SHA512_LEN, Sha1, Sha224, Sha256, Sha384, Sha512,
};

use crate::container::RsaCryptogram;
pub use crate::prehash::{P384_ORDER_BYTES, P384PrehashInt};

/// MANAGE SECURITY ENVIRONMENT instruction. ISO/IEC 7816-4 MANAGE SECURITY ENVIRONMENT.
pub const MSE_INS: u8 = 0x22;
/// MSE P1 selecting SET for computation and decipherment. ISO/IEC 7816-4 MANAGE SECURITY ENVIRONMENT.
const MSE_P1_SET: u8 = 0x41;
/// MSE P2 for the digital-signature template (DST). It is the only
/// template FINEID sets ahead of PERFORM SECURITY OPERATION: COMPUTE
/// DIGITAL SIGNATURE, for the authentication key and the
/// qualified-signature key alike: S1 v4.2 section 3.6.2 defines a
/// hash (AAh), a digital-signature (B6h), and a confidentiality (B8h)
/// template, and PSO:CDS runs under the digital-signature one. ISO/IEC 7816-4 MANAGE SECURITY ENVIRONMENT.
const MSE_P2_DST: u8 = 0xB6;

/// Control-reference-object tag for the algorithm reference.
const CRDO_ALG_REF: u8 = 0x80;
/// Control-reference-object tag for the key reference.
const CRDO_KEY_REF: u8 = 0x84;
/// Control-reference-object value length: the references are one byte.
const CRDO_VALUE_LEN: u8 = 0x01;

/// PERFORM SECURITY OPERATION instruction, shared by HASH and COMPUTE
/// DIGITAL SIGNATURE. FINEID S1 v4.2 sections 3.6 through 3.8, PERFORM SECURITY OPERATION.
pub const PSO_INS: u8 = 0x2A;
/// PSO:HASH P1. FINEID S1 v4.2 sections 3.6 through 3.8, PERFORM SECURITY OPERATION.
const PSO_HASH_P1: u8 = 0x90;
/// PSO:HASH P2 for the external / final hash form. FINEID S1 v4.2 sections 3.6 through 3.8, PERFORM SECURITY OPERATION.
const PSO_HASH_P2_EXTERNAL: u8 = 0xA0;
/// The hash-value object tag inside PSO:HASH.
const PSO_HASH_TAG_VALUE: u8 = 0x90;
/// Bytes preceding the digest in the hash-value object: the tag and the
/// length byte.
const HASH_VALUE_HEADER_LEN: usize = 2;

/// PSO:COMPUTE DIGITAL SIGNATURE P1. FINEID S1 v4.2 sections 3.6 through 3.8, PERFORM SECURITY OPERATION.
pub const PSO_CDS_P1: u8 = 0x9E;
/// PSO:COMPUTE DIGITAL SIGNATURE P2. FINEID S1 v4.2 sections 3.6 through 3.8, PERFORM SECURITY OPERATION.
const PSO_CDS_P2: u8 = 0x9A;
/// Expected-length byte requesting every available byte of the
/// signature; the adapter chains any 61xx response.
const PSO_CDS_LE_ANY: u8 = 0x00;

/// MSE P2 for the confidentiality template (CT), which holds the decipher
/// key (FINEID S1 v4.2 section 3.6.2).
const MSE_P2_CT: u8 = 0xB8;
/// PSO:DECIPHER P1: the decrypted value is returned in the response
/// (FINEID S1 v4.2 section 3.9).
const PSO_DECIPHER_P1: u8 = 0x80;
/// PSO:DECIPHER P2: the cryptogram is in the data field. ISO/IEC 7816-4 PERFORM SECURITY OPERATION, DECIPHER.
const PSO_DECIPHER_P2: u8 = 0x86;
/// Padding-content indicator prefixing the cryptogram (FINEID S1 v4.2
/// section 3.9): the data field is this byte followed by the encrypted
/// message.
const DECIPHER_PADDING_INDICATOR: u8 = 0x81;
/// Bytes the padding-content indicator occupies ahead of the cryptogram.
const DECIPHER_INDICATOR_LEN: usize = 1;

/// Algorithm-reference byte for the digital-signature template, per
/// FINEID S1 v4.2 section 3.6.3 Table 6. The byte packs the hash
/// function in its high nibble and the signature scheme in its low
/// nibble; the named values are the ones FINEID cards accept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignatureAlgRef {
    byte: u8,
}

impl SignatureAlgRef {
    /// SHA-256 (high nibble 4) with RSASSA-PKCS1-v1_5 (low nibble 2):
    /// the RSA FINEID signing key's reference.
    pub const SHA256_RSA_PKCS1: Self = Self { byte: 0x42 };
    /// SHA-384 (high nibble 5) with RSASSA-PKCS1-v1_5 (low nibble 2):
    /// the RSA signature reference over SHA-384.
    pub const SHA384_RSA_PKCS1: Self = Self { byte: 0x52 };
    /// SHA-512 (high nibble 6) with RSASSA-PKCS1-v1_5 (low nibble 2):
    /// the RSA signature reference over SHA-512.
    pub const SHA512_RSA_PKCS1: Self = Self { byte: 0x62 };
    /// SHA-384 (high nibble 5) with ECDSA (low nibble 4): the newer
    /// P-384 key's reference (FINEID S4-1 v4.2 section 4.2).
    pub const SHA384_ECDSA: Self = Self { byte: 0x54 };
    /// SHA-512 (high nibble 6) with ECDSA (low nibble 4): the P-384 key
    /// signing a SHA-512 digest, required by Web eID relying parties.
    pub const SHA512_ECDSA: Self = Self { byte: 0x64 };
    /// SHA-256 (high nibble 4) with ECDSA (low nibble 4): the P-384 key
    /// signing a SHA-256 digest, required by some relying parties.
    pub const SHA256_ECDSA: Self = Self { byte: 0x44 };
    /// SHA-256 (high nibble 4) with RSASSA-PSS (low nibble 5): the RSA
    /// key producing a PSS signature. FINEID cards apply the PSS padding
    /// themselves, so the choreography matches the pre-hashed RSA chain
    /// (FINEID S1 v4.2 section 3.6.3 Table 6).
    pub const SHA256_RSA_PSS: Self = Self { byte: 0x45 };
    /// SHA-384 (high nibble 5) with RSASSA-PSS (low nibble 5), using
    /// SHA-384 for MGF1 and a 48-byte salt as published in CIAInfo
    /// (FINEID S4-1 v4.2 section 8.1.3).
    pub const SHA384_RSA_PSS: Self = Self { byte: 0x55 };
    /// SHA-512 (high nibble 6) with RSASSA-PSS (low nibble 5), using
    /// SHA-512 for MGF1 and a 64-byte salt as published in CIAInfo
    /// (FINEID S4-1 v4.2 section 8.1.3).
    pub const SHA512_RSA_PSS: Self = Self { byte: 0x65 };

    /// The wire byte.
    #[must_use]
    pub const fn as_byte(self) -> u8 {
        self.byte
    }
}

/// Algorithm-reference byte for the confidentiality template, per FINEID
/// S1 v4.2 section 3.6.3 Table 7: the padding a PSO:DECIPHER expects the
/// cryptogram to carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecipherAlgRef {
    byte: u8,
}

impl DecipherAlgRef {
    /// RSAES-PKCS1-v1_5 (block type 2) padding (RFC 8017 section 7.2).
    pub const RSA_PKCS1: Self = Self { byte: 0x1A };
    /// RSAES-OAEP with SHA-256.
    pub const RSAES_OAEP_SHA256: Self = Self { byte: 0x4D };

    /// The wire byte.
    #[must_use]
    pub const fn as_byte(self) -> u8 {
        self.byte
    }
}

/// Assemble an MSE:SET control-reference body -- the algorithm and key
/// control-reference objects -- into a case-3 command under `template_p2`.
fn mse_set_apdu(template_p2: u8, alg: u8, key_ref: u8) -> Result<CommandApdu, CommandDataError> {
    let data = [
        CRDO_ALG_REF,
        CRDO_VALUE_LEN,
        alg,
        CRDO_KEY_REF,
        CRDO_VALUE_LEN,
        key_ref,
    ];
    CommandApdu::case_3(
        CommandHeader {
            class: ApduClass::Plain,
            instruction: MSE_INS,
            p1: MSE_P1_SET,
            p2: template_p2,
        },
        &data,
    )
}

/// MANAGE SECURITY ENVIRONMENT: SET for a signing key, in the
/// digital-signature template.
#[derive(Debug, Clone, Copy)]
pub struct MseSet {
    /// Algorithm reference.
    pub alg_ref: SignatureAlgRef,
    /// Private-key reference byte, already resolved for the card's
    /// numbering from [`crate::KeyRef::reference`].
    pub key_ref: u8,
}

impl MseSet {
    /// Serialise into a case-3 command APDU.
    ///
    /// # Errors
    ///
    /// [`CommandDataError`] never triggers here: the fixed six-byte
    /// control-reference body is always within the short form. The
    /// result is fallible so the caller stays fail-closed.
    pub fn into_apdu(self) -> Result<CommandApdu, CommandDataError> {
        mse_set_apdu(MSE_P2_DST, self.alg_ref.as_byte(), self.key_ref)
    }
}

/// MANAGE SECURITY ENVIRONMENT: SET for a decipher key, in the
/// confidentiality template.
#[derive(Debug, Clone, Copy)]
pub struct MseSetCt {
    /// Algorithm (padding) reference.
    pub alg_ref: DecipherAlgRef,
    /// Private-key reference byte, already resolved for the card's
    /// numbering.
    pub key_ref: u8,
}

impl MseSetCt {
    /// Serialise into a case-3 command APDU.
    ///
    /// # Errors
    ///
    /// [`CommandDataError`] never triggers here: the fixed six-byte
    /// control-reference body is always within the short form. The result
    /// is fallible so the caller stays fail-closed.
    pub fn into_apdu(self) -> Result<CommandApdu, CommandDataError> {
        mse_set_apdu(MSE_P2_CT, self.alg_ref.as_byte(), self.key_ref)
    }
}

/// A host-computed digest or fitted ECDSA prehash integer shipped to the
/// card for signing. Each variant pins its wire length (FINEID S1 v4.2
/// section 3.7.2.3; NIST FIPS 186-5 section 6.4 step 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExternalHashValue {
    /// A SHA-1 digest.
    Sha1(Sha1),
    /// A SHA-224 digest.
    Sha224(Sha224),
    /// A SHA-256 digest.
    Sha256(Sha256),
    /// A SHA-384 digest.
    Sha384(Sha384),
    /// A SHA-512 digest.
    Sha512(Sha512),
    /// An unnamed ECDSA prehash reduced to the P-384 subgroup order width
    /// (48 bytes) per NIST FIPS 186-5 section 6.4 step 3.
    P384Prehash(P384PrehashInt),
}

impl ExternalHashValue {
    /// The digest bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Sha1(value) => value.as_bytes(),
            Self::Sha224(value) => value.as_bytes(),
            Self::Sha256(value) => value.as_bytes(),
            Self::Sha384(value) => value.as_bytes(),
            Self::Sha512(value) => value.as_bytes(),
            Self::P384Prehash(value) => value.as_bytes(),
        }
    }

    /// The length byte for the hash-value object; within `u8` by
    /// construction.
    #[must_use]
    pub const fn len_byte(&self) -> u8 {
        match self {
            Self::Sha1(_) => SHA1_LEN as u8,
            Self::Sha224(_) => SHA224_LEN as u8,
            Self::Sha256(_) => SHA256_LEN as u8,
            Self::Sha384(_) => SHA384_LEN as u8,
            Self::Sha512(_) => SHA512_LEN as u8,
            Self::P384Prehash(_) => P384_ORDER_BYTES as u8,
        }
    }
}

/// PSO:HASH shipping a host-computed digest in the external-hash form.
#[derive(Debug, Clone, Copy)]
pub struct PsoHashExternal {
    /// The host-computed digest.
    pub hash: ExternalHashValue,
}

impl PsoHashExternal {
    /// Serialise into a case-3 command APDU carrying the hash-value
    /// object.
    ///
    /// # Errors
    ///
    /// [`CommandDataError`] never triggers: the largest digest object is
    /// well within the short form. Fallible so the caller stays
    /// fail-closed.
    pub fn into_apdu(self) -> Result<CommandApdu, CommandDataError> {
        let bytes = self.hash.as_bytes();
        let mut data = Vec::with_capacity(HASH_VALUE_HEADER_LEN.saturating_add(bytes.len()));
        data.push(PSO_HASH_TAG_VALUE);
        data.push(self.hash.len_byte());
        data.extend_from_slice(bytes);
        CommandApdu::case_3(
            CommandHeader {
                class: ApduClass::Plain,
                instruction: PSO_INS,
                p1: PSO_HASH_P1,
                p2: PSO_HASH_P2_EXTERNAL,
            },
            &data,
        )
    }
}

/// PSO:COMPUTE DIGITAL SIGNATURE. The empty-bodied form signs a hash the
/// card already holds; the inline form carries the digest itself.
#[derive(Debug, Clone, Copy)]
pub struct PsoComputeDigitalSignature;

/// The Le byte requesting a signature of `sig_bytes`.
///
/// A signature that fits the short form asks for its exact length, which a
/// T=0 card requires and answers directly; the ECDSA signatures take this
/// path. A signature wider than the short form -- RSA-3072 -- cannot, so it
/// uses the maximum-length encoding and the adapter chains the 61xx
/// response.
#[must_use]
pub fn expected_length_le(sig_bytes: usize) -> u8 {
    u8::try_from(sig_bytes).unwrap_or(PSO_CDS_LE_ANY)
}

impl PsoComputeDigitalSignature {
    /// Serialise the empty-bodied form into a case-2 command APDU: the
    /// card signs the hash previously loaded by [`PsoHashExternal`] and
    /// returns the signature. This ends the citizen chain (FINEID S1 v4.2
    /// section 3.8). `le` is the expected-length byte (see
    /// [`expected_length_le`]); the adapter chains any 61xx response.
    #[must_use]
    pub fn into_apdu(self, le: u8) -> CommandApdu {
        CommandApdu::case_2(
            CommandHeader {
                class: ApduClass::Plain,
                instruction: PSO_INS,
                p1: PSO_CDS_P1,
                p2: PSO_CDS_P2,
            },
            le,
        )
    }

    /// Serialise the inline-digest form into a case-4 command APDU
    /// (`00 2A 9E 9A <Lc> <digest> <Le>`): the organizational card has no
    /// external-hash PSO:HASH step, so the digest rides inline and the
    /// card signs it directly. The citizen card rejects this shape and the
    /// organizational card rejects the empty form, which is why the
    /// resolved numbering picks the chain. The digest is an
    /// [`ExternalHashValue`], so its wire length is the one its hash
    /// function fixes; `le` is the expected-length byte (see
    /// [`expected_length_le`]).
    ///
    /// # Errors
    ///
    /// [`CommandDataError`] never triggers: the largest digest is well
    /// within the short form. Fallible so the caller stays fail-closed.
    pub fn into_apdu_with_digest(
        self,
        hash: ExternalHashValue,
        le: u8,
    ) -> Result<CommandApdu, CommandDataError> {
        CommandApdu::case_4(
            CommandHeader {
                class: ApduClass::Plain,
                instruction: PSO_INS,
                p1: PSO_CDS_P1,
                p2: PSO_CDS_P2,
            },
            hash.as_bytes(),
            le,
        )
    }
}

/// PERFORM SECURITY OPERATION: DECIPHER over an RSA cryptogram.
///
/// The data field is the padding-content indicator followed by the
/// encrypted message, which is modulus-wide and so exceeds the short
/// form; the cryptogram is shipped by command chaining (FINEID S1 v4.2
/// section 3.9). The card strips the padding and returns the plaintext.
#[derive(Debug, Clone, Copy)]
pub struct PsoDecipher<'a> {
    /// The RSA cryptogram, modulus-wide by construction.
    pub cryptogram: &'a RsaCryptogram,
}

/// Largest plaintext chunk a command-chained `PSO:DECIPHER` carries so
/// every chunk still fits within a short-form ISO 7816-4 secure-messaging
/// wrapper (`DO87` + `DO97` + `DO8E` <= 255 bytes): 223 bytes of plaintext
/// pads to 224 bytes of AES-256-CBC ciphertext, giving 228 + 3 + 10 = 241
/// wrapped bytes.
const DECIPHER_CHAIN_CHUNK_MAX: usize = 223;

impl PsoDecipher<'_> {
    /// Serialise into a command-chained sequence: the caller transmits
    /// each in order, and the last returns the deciphered plaintext.
    ///
    /// # Errors
    ///
    /// [`CommandDataError`] never triggers: the data field is the
    /// padding-content indicator and a modulus-wide block. Fallible so
    /// the caller stays fail-closed.
    pub fn into_chain(self) -> Result<Vec<CommandApdu>, CommandDataError> {
        let ciphertext = self.cryptogram.as_bytes();
        let mut data = Vec::with_capacity(DECIPHER_INDICATOR_LEN + ciphertext.len());
        data.push(DECIPHER_PADDING_INDICATOR);
        data.extend_from_slice(ciphertext);
        CommandApdu::command_chain_with_max_chunk(
            CommandHeader {
                class: ApduClass::Plain,
                instruction: PSO_INS,
                p1: PSO_DECIPHER_P1,
                p2: PSO_DECIPHER_P2,
            },
            &data,
            PSO_CDS_LE_ANY,
            DECIPHER_CHAIN_CHUNK_MAX,
        )
    }
}

#[cfg(test)]
mod tests;
