// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use core::fmt;

use curve25519_dalek::{ristretto::RistrettoPoint, scalar::Scalar, traits::Identity};
use hmac::digest::{KeyInit as HmacKeyInit, Mac};
use sha2::{Digest, Sha512};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use super::{
    CPACE_CONFIRM_A_TAG_PREFIX, CPACE_CONFIRM_B_TAG_PREFIX, CPACE_CONFIRMATION_KEY_SIZE,
    CPACE_CONTEXT_DOMAIN, CPACE_HKDF_CONFIRM_A_KEY_INFO, CPACE_HKDF_CONFIRM_B_KEY_INFO,
    CPACE_HKDF_PSK_INFO, CPACE_ISK_SIZE, CPACE_KC2_SUITE, CPACE_POINT_SIZE, CPACE_PRK_SIZE,
    CPACE_PSK_SIZE, CPACE_RANDOM_SIZE, CPACE_RISTRETTO255_DSI, CPACE_RISTRETTO255_ISK_DSI,
    CPACE_TAG_SIZE, CPACE_TRANSCRIPT_HASH_SIZE, CPACE_TRANSCRIPT_PREFIX, CpaceError, HmacSha512,
    PairingSecret, SHA512_INPUT_BLOCK_SIZE, WIRE_VERSION, WireValue, encode_deterministic_cbor,
};

/// Single-byte LEB128 upper bound (draft-irtf-cfrg-cpace-21 Appendix A.1.1).
const LEB128_SINGLE_BYTE_LIMIT: usize = 128;
/// Lower 7-bit payload mask for LEB128 encoding (draft-irtf-cfrg-cpace-21 Appendix A.1.1).
const LEB128_PAYLOAD_MASK: usize = 0x7F;
/// Continuation bit for multi-byte LEB128 encoding (draft-irtf-cfrg-cpace-21 Appendix A.1.1).
const LEB128_CONTINUATION_BIT: u8 = 0x80;
/// Bit shift per LEB128 group (draft-irtf-cfrg-cpace-21 Appendix A.1.1).
const LEB128_PAYLOAD_BITS: u32 = 7;
/// Elements in the RAPP wire version triple `[year, month, day]` (RAPP v26.12.26 section 2.1).
const WIRE_VERSION_COMPONENTS: usize = 3;
/// Byte length of the SHA-256 offer hash (RAPP v26.12.26 section 4.2; FIPS 180-4 section 6.2).
const OFFER_HASH_SIZE: usize = 32;
/// Byte length of a canonical Ristretto255 scalar (RFC 9496 / draft-irtf-cfrg-cpace-21 section 8.3).
const CPACE_SCALAR_SIZE: usize = 32;
/// Byte length of a SHA-512 digest (FIPS 180-4 section 6.4).
const SHA512_DIGEST_SIZE: usize = 64;

/// LEB128 encoding of length (draft-irtf-cfrg-cpace-21 Appendix A.1.1).
#[must_use]
pub fn encode_leb128_len(mut len: usize) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        if len < LEB128_SINGLE_BYTE_LIMIT {
            out.push(len as u8);
            break;
        }
        out.push(((len & LEB128_PAYLOAD_MASK) as u8) | LEB128_CONTINUATION_BIT);
        len >>= LEB128_PAYLOAD_BITS;
    }
    out
}

/// Prepend LEB128 length to data (draft-irtf-cfrg-cpace-21 Appendix A.1.1).
#[must_use]
pub fn prepend_len(data: &[u8]) -> Vec<u8> {
    let mut out = encode_leb128_len(data.len());
    out.extend_from_slice(data);
    out
}

/// Length-value concatenation (draft-irtf-cfrg-cpace-21 Appendix A.1.3).
#[must_use]
pub fn lv_cat(slices: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for slice in slices {
        out.extend(encode_leb128_len(slice.len()));
        out.extend_from_slice(slice);
    }
    out
}

/// Generator string construction with zero padding (draft-irtf-cfrg-cpace-21 Section 8.1 & Appendix A.2).
#[must_use]
pub fn generator_string(
    dsi: &[u8],
    prs: &[u8],
    ci: &[u8],
    sid: &[u8],
    s_in_bytes: usize,
) -> Vec<u8> {
    let dsi_len = encode_leb128_len(dsi.len()).len() + dsi.len();
    let prs_len = encode_leb128_len(prs.len()).len() + prs.len();
    let used = 1 + prs_len + dsi_len;
    let len_zpad = s_in_bytes.saturating_sub(used);
    let zpad = vec![0u8; len_zpad];
    lv_cat(&[dsi, prs, &zpad, ci, sid])
}

/// Initiator-responder transcript encoding (draft-irtf-cfrg-cpace-21 Appendix A.3.4).
#[must_use]
pub fn transcript_ir(ya: &[u8], ada: &[u8], yb: &[u8], adb: &[u8]) -> Vec<u8> {
    let mut out = lv_cat(&[ya, ada]);
    out.extend(lv_cat(&[yb, adb]));
    out
}

/// Feed one length-value item (`LEB128(len) || item`) directly into `hasher`
/// without allocating an intermediate secret-bearing buffer
/// (draft-irtf-cfrg-cpace-21 Appendix A.1.3).
fn hash_lv_item(hasher: &mut Sha512, item: &[u8]) {
    /// Maximum bytes needed to LEB128-encode a 64-bit length (`ceil(64 / 7)`).
    const MAX_LEB128_BYTES: usize = 10;
    let mut len = item.len();
    let mut encoded = [0_u8; MAX_LEB128_BYTES];
    let mut count = 0;
    loop {
        if len < LEB128_SINGLE_BYTE_LIMIT {
            encoded[count] = len as u8;
            count += 1;
            break;
        }
        encoded[count] = ((len & LEB128_PAYLOAD_MASK) as u8) | LEB128_CONTINUATION_BIT;
        count += 1;
        len >>= LEB128_PAYLOAD_BITS;
    }
    hasher.update(&encoded[..count]);
    hasher.update(item);
}

/// Computes the 64-byte intermediate session key (ISK) (draft-irtf-cfrg-cpace-21 Section 7.2).
#[must_use]
pub fn calculate_isk(
    sid: &[u8],
    shared_point: &[u8; CPACE_POINT_SIZE],
    ya: &[u8],
    ada: &[u8],
    yb: &[u8],
    adb: &[u8],
) -> [u8; CPACE_ISK_SIZE] {
    let mut hasher = Sha512::new();
    for part in [
        CPACE_RISTRETTO255_ISK_DSI,
        sid,
        shared_point,
        ya,
        ada,
        yb,
        adb,
    ] {
        hash_lv_item(&mut hasher, part);
    }
    hasher.finalize().into()
}

/// Encodes a deterministic CBOR pairing context array conforming to RAPP v26.12.26 §6.1.1.
///
/// ```cddl
/// pairing-context = [
///   "rapp-pairing-context",
///   [26, 12, 26],                                                              ; wire version [Year, Month, Day]
///   "CPACE-RISTR255-SHA512-RAPP-KC2 + Noise_XXpsk3_25519_ChaChaPoly_SHA512", ; full suite literal
///   tstr,                                                                    ; transport profile of the connection
///   tstr,                                                                    ; candidate_id of its offer entry
///   bstr .size 32,                                                           ; offer_hash
///   "requester",                                                             ; initiator role A
///   "custodian"                                                              ; responder role B
/// ]
/// ```
///
/// # Errors
/// [`CpaceError::MalformedFrame`] if CBOR serialization fails.
pub fn encode_pairing_context_v2(
    wire_version: [u64; WIRE_VERSION_COMPONENTS],
    suite: &str,
    transport_profile: &str,
    candidate_id: &str,
    offer_hash: &[u8; OFFER_HASH_SIZE],
    initiator_role: &str,
    responder_role: &str,
) -> Result<Vec<u8>, CpaceError> {
    let [version_year, version_month, version_day] = wire_version;
    let wire = WireValue::Array(vec![
        WireValue::Text(CPACE_CONTEXT_DOMAIN.to_owned()),
        WireValue::Array(vec![
            WireValue::Unsigned(version_year),
            WireValue::Unsigned(version_month),
            WireValue::Unsigned(version_day),
        ]),
        WireValue::Text(suite.to_owned()),
        WireValue::Text(transport_profile.to_owned()),
        WireValue::Text(candidate_id.to_owned()),
        WireValue::Bytes(offer_hash.to_vec()),
        WireValue::Text(initiator_role.to_owned()),
        WireValue::Text(responder_role.to_owned()),
    ]);
    encode_deterministic_cbor(&wire).map_err(|_| CpaceError::MalformedFrame)
}

/// Encodes the RAPP pairing context for the offer hash, the transport profile
/// of the connection, and the candidate identifier of its offer entry
/// (RAPP v26.12.26 §6.1.1).
///
/// # Errors
/// [`CpaceError::MalformedFrame`] if CBOR serialization fails.
pub fn standard_pairing_context_v2(
    offer_hash: &[u8; OFFER_HASH_SIZE],
    transport_profile: &str,
    candidate_id: &str,
) -> Result<Vec<u8>, CpaceError> {
    encode_pairing_context_v2(
        [
            u64::from(WIRE_VERSION.0),
            u64::from(WIRE_VERSION.1),
            u64::from(WIRE_VERSION.2),
        ],
        CPACE_KC2_SUITE,
        transport_profile,
        candidate_id,
        offer_hash,
        "requester",
        "custodian",
    )
}

/// Samples a non-zero scalar using exact rejection sampling per draft-irtf-cfrg-cpace-21 Section 8.3 (Option A).
///
/// # Errors
/// [`CpaceError::InvalidScalar`] if the 32-byte representation is non-canonical or zero.
pub fn sample_scalar_canonical(bytes_32: &[u8; CPACE_SCALAR_SIZE]) -> Result<Scalar, CpaceError> {
    let scalar_opt: Option<Scalar> = Scalar::from_canonical_bytes(*bytes_32).into();
    let scalar = scalar_opt.ok_or(CpaceError::InvalidScalar)?;
    if scalar == Scalar::ZERO {
        return Err(CpaceError::InvalidScalar);
    }
    Ok(scalar)
}

/// Samples a non-zero scalar using 64-byte wide reduction modulo $q$ per RAPP KC2 profile (Option B).
///
/// # Errors
/// [`CpaceError::InvalidScalar`] if the reduced scalar is zero (probability $2^{-512}$).
pub fn sample_scalar_wide(bytes_64: &[u8; CPACE_RANDOM_SIZE]) -> Result<Scalar, CpaceError> {
    let scalar = Scalar::from_bytes_mod_order_wide(bytes_64);
    if scalar == Scalar::ZERO {
        return Err(CpaceError::InvalidScalar);
    }
    Ok(scalar)
}

/// Number of octets needed to LEB128-encode `len` without allocating.
const fn leb128_encoded_len(mut len: usize) -> usize {
    let mut count = 1;
    while len >= LEB128_SINGLE_BYTE_LIMIT {
        len >>= LEB128_PAYLOAD_BITS;
        count += 1;
    }
    count
}

/// Computes the CPace generator point $G$ according to the KC2 profile (abort on identity).
///
/// # Errors
/// [`CpaceError::IdentityGenerator`] if the mapped point is the group identity.
pub fn calculate_generator_kc2(
    prs: &[u8],
    context: &[u8],
    sid: &[u8],
) -> Result<RistrettoPoint, CpaceError> {
    const ZERO_BLOCK: [u8; SHA512_INPUT_BLOCK_SIZE] = [0_u8; SHA512_INPUT_BLOCK_SIZE];
    let dsi_len = leb128_encoded_len(CPACE_RISTRETTO255_DSI.len()) + CPACE_RISTRETTO255_DSI.len();
    let prs_len = leb128_encoded_len(prs.len()) + prs.len();
    let used = 1 + prs_len + dsi_len;
    let len_zpad = SHA512_INPUT_BLOCK_SIZE.saturating_sub(used);
    let mut hasher = Sha512::new();
    for part in [
        CPACE_RISTRETTO255_DSI,
        prs,
        &ZERO_BLOCK[..len_zpad],
        context,
        sid,
    ] {
        hash_lv_item(&mut hasher, part);
    }
    let hash: Zeroizing<[u8; SHA512_DIGEST_SIZE]> = Zeroizing::new(hasher.finalize().into());

    let point = RistrettoPoint::from_uniform_bytes(&hash);
    if point == RistrettoPoint::identity() {
        return Err(CpaceError::IdentityGenerator);
    }
    Ok(point)
}

/// Computes the 64-byte CPace KC2 transcript hash $TH$ per RAPP v26.12.26 §6.1.3:
/// `SHA-512(lv_cat(["rapp-cpace-transcript", SID, C, Y_A, Y_B]))`.
#[must_use]
pub fn calculate_transcript_hash_v2(
    sid: &[u8],
    context: &[u8],
    ya: &[u8; CPACE_POINT_SIZE],
    yb: &[u8; CPACE_POINT_SIZE],
) -> [u8; CPACE_TRANSCRIPT_HASH_SIZE] {
    let cat = lv_cat(&[CPACE_TRANSCRIPT_PREFIX, sid, context, ya, yb]);
    let mut hasher = Sha512::new();
    hasher.update(&cat);
    hasher.finalize().into()
}

/// Constructs an `HMAC-SHA-512` instance for an arbitrary-length `key`.
pub(crate) fn hmac_sha512(key: &[u8]) -> HmacSha512 {
    #[expect(
        clippy::expect_used,
        reason = "HMAC-SHA-512 accepts keys of any length; InvalidLength is uninhabited"
    )]
    HmacSha512::new_from_slice(key).expect("HMAC supports arbitrary key length")
}

/// HKDF-Extract-SHA512 per RFC 5869 Section 2.2:
/// `PRK = HMAC-SHA512(salt, IKM)`.
#[must_use]
pub fn hkdf_extract_sha512(salt: &[u8], ikm: &[u8]) -> [u8; CPACE_PRK_SIZE] {
    let mut mac = hmac_sha512(salt);
    mac.update(ikm);
    mac.finalize().into_bytes().into()
}

/// Length in bytes of a single-block HKDF-Expand-SHA512 output key.
const HKDF_EXPAND_KEY_SIZE: usize = 32;

/// HKDF-Expand-SHA512 for a single 32-byte output block (N=1) per RFC 5869 Section 2.3:
/// `OKM = HMAC-SHA512(PRK, info || counter one)[..32]`.
#[must_use]
pub fn hkdf_expand_sha512_32(
    prk: &[u8; CPACE_PRK_SIZE],
    info: &[u8],
) -> [u8; HKDF_EXPAND_KEY_SIZE] {
    let mut mac = hmac_sha512(prk);
    mac.update(info);
    mac.update(&[1u8]);
    let result = mac.finalize().into_bytes();
    core::array::from_fn(|i| result[i])
}

/// Computes a 32-byte mutual confirmation tag (FIRST32 of HMAC-SHA-512) per RAPP v26.12.26 §6.1.3:
/// `FIRST32(HMAC-SHA512(key, lv_cat([tag_prefix, TH])))`.
#[must_use]
pub fn calculate_confirmation_tag(
    key: &[u8; CPACE_CONFIRMATION_KEY_SIZE],
    tag_prefix: &[u8],
    th: &[u8; CPACE_TRANSCRIPT_HASH_SIZE],
) -> [u8; CPACE_TAG_SIZE] {
    let data = lv_cat(&[tag_prefix, th]);
    let mut mac = hmac_sha512(key);
    mac.update(&data);
    let result = mac.finalize().into_bytes();
    let mut tag = [0u8; CPACE_TAG_SIZE];
    tag.copy_from_slice(&result[..CPACE_TAG_SIZE]);
    tag
}

/// Verifies a 32-byte confirmation tag in constant time.
///
/// # Errors
/// [`CpaceError::ConfirmationTagMismatch`] if the tag does not match in constant time.
pub fn verify_tag_constant_time(
    expected: &[u8; CPACE_TAG_SIZE],
    actual: &[u8; CPACE_TAG_SIZE],
) -> Result<(), CpaceError> {
    if bool::from(expected.ct_eq(actual)) {
        Ok(())
    } else {
        Err(CpaceError::ConfirmationTagMismatch)
    }
}

/// Key material derived from CPace KC2 transcript and intermediate session key.
pub struct CpaceKc2Keys {
    prk: [u8; CPACE_PRK_SIZE],
    psk: [u8; CPACE_PSK_SIZE],
    k_a: [u8; CPACE_CONFIRMATION_KEY_SIZE],
    k_b: [u8; CPACE_CONFIRMATION_KEY_SIZE],
    tag_a: [u8; CPACE_TAG_SIZE],
    tag_b: [u8; CPACE_TAG_SIZE],
}

impl Drop for CpaceKc2Keys {
    fn drop(&mut self) {
        self.prk.zeroize();
        self.psk.zeroize();
        self.k_a.zeroize();
        self.k_b.zeroize();
    }
}

impl CpaceKc2Keys {
    /// 64-byte pseudorandom key (PRK) from HKDF-Extract.
    #[cfg(test)]
    #[must_use]
    pub(crate) const fn prk(&self) -> &[u8; CPACE_PRK_SIZE] {
        &self.prk
    }

    /// 32-byte pre-shared key (PSK) for Noise_XXpsk3.
    #[must_use]
    pub(crate) const fn psk(&self) -> &[u8; CPACE_PSK_SIZE] {
        &self.psk
    }

    /// 32-byte Initiator confirmation key ($K_A$).
    #[cfg(test)]
    #[must_use]
    pub(crate) const fn k_a(&self) -> &[u8; CPACE_CONFIRMATION_KEY_SIZE] {
        &self.k_a
    }

    /// 32-byte Responder confirmation key ($K_B$).
    #[cfg(test)]
    #[must_use]
    pub(crate) const fn k_b(&self) -> &[u8; CPACE_CONFIRMATION_KEY_SIZE] {
        &self.k_b
    }

    /// 32-byte Initiator confirmation tag ($T_A$).
    #[must_use]
    pub const fn tag_a(&self) -> &[u8; CPACE_TAG_SIZE] {
        &self.tag_a
    }

    /// 32-byte Responder confirmation tag ($T_B$).
    #[must_use]
    pub const fn tag_b(&self) -> &[u8; CPACE_TAG_SIZE] {
        &self.tag_b
    }

    /// Consume this key schedule into a [`PairingSecret`].
    #[must_use]
    pub fn into_pairing_secret(self) -> PairingSecret {
        PairingSecret::from_random_bytes(self.psk)
    }
}

impl fmt::Debug for CpaceKc2Keys {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CpaceKc2Keys([redacted])")
    }
}

/// Derives the full CPace KC2 key schedule and confirmation authenticators.
#[must_use]
pub fn derive_kc2_keys(
    isk: &[u8; CPACE_ISK_SIZE],
    th: &[u8; CPACE_TRANSCRIPT_HASH_SIZE],
) -> CpaceKc2Keys {
    let prk = hkdf_extract_sha512(th, isk);
    let psk = hkdf_expand_sha512_32(&prk, CPACE_HKDF_PSK_INFO);
    let k_a = hkdf_expand_sha512_32(&prk, CPACE_HKDF_CONFIRM_A_KEY_INFO);
    let k_b = hkdf_expand_sha512_32(&prk, CPACE_HKDF_CONFIRM_B_KEY_INFO);
    let tag_a = calculate_confirmation_tag(&k_a, CPACE_CONFIRM_A_TAG_PREFIX, th);
    let tag_b = calculate_confirmation_tag(&k_b, CPACE_CONFIRM_B_TAG_PREFIX, th);

    CpaceKc2Keys {
        prk,
        psk,
        k_a,
        k_b,
        tag_a,
        tag_b,
    }
}
