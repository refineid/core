// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Five-step PACE handshake execution (`MSE:Set AT` + four `GENERAL AUTHENTICATE` rounds).

use elliptic_curve::ff::Field as _;
use elliptic_curve::{FieldBytes, NonZeroScalar, Scalar};
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

use refineid_apdu::{CardTransport, PinRetries, ResponseApdu, StatusWord};
use refineid_auth::{FlooredCredential, PinReferenceScheme, PinSlot, PinStatus, check_retry_floor};
use refineid_ber::BerTlv;

use super::password::{initial_tries, sealed::Password};
use super::session::{Completed, PaceMidwayState, SessionKeys};
use super::{
    AUTH_TOKEN_LEN, AuthTokenOut, BSI_TR03110_ZERO_IV, DynamicAuthData, EncryptedNonce,
    KeyAgreeOut, MappingDataOut, NONCE_MAX_LEN, OCTET_RADIX, PaceError, PacePassword, PaceSession,
    SW_PASSWORD_DEACTIVATED, Ssc, TAG_ASN1_OID, TAG_AUTH_TOKEN_PCD, TAG_DYNAMIC_AUTH,
    TAG_KEY_AGREE_PCD_PUBLIC, TAG_MAP_PCD_PUBLIC, TAG_MSE_DOMAIN, TAG_MSE_MECHANISM,
    TAG_MSE_PASSWORD, TAG_PUBLIC_KEY_POINT, TAG_PUBLIC_KEY_TEMPLATE,
};
use crate::card_access::{CardAccess, PaceDomain, PaceInfo};
use crate::commands::{GeneralAuthenticate, MseSetAt};
use crate::crypto::container::{AesCbc, Ciphertext};
use crate::crypto::curve::{PaceCurve, Point};
use crate::crypto::symmetric::{
    AES_BLOCK, KdfParam, aes256_cbc_decrypt_no_padding, aes256_cmac_truncated, kdf_aes256,
};
use crate::rng;

/// The source of the terminal's ephemeral scalars: fills a buffer with
/// random bytes, or fails.
pub(crate) type ScalarSource<'a> = &'a mut dyn FnMut(&mut [u8]) -> Result<(), rng::Failure>;

/// Run the PACE handshake.
///
/// Picks the generic-mapping suite from `card_access` (read it with
/// [`crate::read_card_access`]) and authenticates the channel with
/// `password`. The card must be at master-file level; a FINEID card
/// refuses the opening command from an application context, so select
/// the master file first when the prior state is unknown. On success,
/// wrap the same transport in the secure-messaging layer and run the
/// protected command chain through it. The session's type names the
/// password that opened it: a session PIN 2 opened is a
/// `PaceSession<OpenedByPin2>`, which no other password produces.
///
/// A wrong Card Access Number spends no counter and surfaces as a
/// status-word or token-mismatch failure. A PIN or PUK password is
/// checked against the retry floor before the first `GENERAL
/// AUTHENTICATE`: at one try left, or a deactivated credential,
/// nothing further is sent; at no tries left the handshake goes on and
/// the card answers for itself. A wrong PIN surfaces
/// as [`PaceError::WrongPin`] and a wrong PUK as [`PaceError::WrongPuk`],
/// each with the tries the card reports left. A session the PUK opened is
/// a `PaceSession<OpenedByPuk>`, the channel the PIN resets of
/// `refineid_auth::PukPaceChannelOps` run on.
///
/// # Errors
///
/// Any EF.CardAccess, retry-floor, transport, BER, status-word,
/// off-curve-point, or token-mismatch failure encountered during the
/// handshake; see [`PaceError`].
pub fn run_pace<T: CardTransport, P: PacePassword>(
    transport: &mut T,
    card_access: &CardAccess,
    password: &P,
) -> Result<PaceSession<P::OpenedBy>, PaceError<T::Error>> {
    let completed = run_pace_drawing(transport, card_access, &password.password(), &mut rng::fill)?;
    Ok(PaceSession {
        keys: completed.keys,
        opened_by: password.opened_by(completed.counter),
    })
}

/// Check the targeted organization PIN before a recovery PUK is spent.
/// A blocked target admits recovery. An unblocked target requires a configured sibling.
///
/// # Errors
/// Returns the refused password state, missing suite, or transport failure.
pub fn check_org_recovery<T: CardTransport>(
    transport: &mut T,
    card_access: &CardAccess,
    target: PinSlot,
) -> Result<(), PaceError<T::Error>> {
    let suite = card_access
        .generic_mapping_suite()
        .ok_or(PaceError::NoSupportedSuite)?;
    let other = match target {
        PinSlot::Pin1 => PinSlot::Pin2,
        PinSlot::Pin2 => PinSlot::Pin1,
    };
    for slot in [target, other] {
        let reference = PinReferenceScheme::Organizational.reference(slot);
        let status = template_response(transport, suite, reference)?.status_word();
        let blocked = status == StatusWord::AuthenticationBlocked
            || matches!(status, StatusWord::PinIncorrect { retries } if retries.is_exhausted());
        if blocked && slot == target {
            return Ok(());
        }
        match status {
            StatusWord::Success => {}
            StatusWord::PinIncorrect { retries }
                if !blocked && retries.get() <= initial_tries(FlooredCredential::Pin1) => {}
            _ => return Err(PaceError::Status("PIN recovery target", status)),
        }
    }
    Ok(())
}

/// [`run_pace`] with the terminal's scalars drawn from `draw`.
pub(crate) fn run_pace_drawing<T: CardTransport>(
    transport: &mut T,
    card_access: &CardAccess,
    password: &Password<'_>,
    draw: ScalarSource<'_>,
) -> Result<Completed, PaceError<T::Error>> {
    let suite = card_access
        .generic_mapping_suite()
        .ok_or(PaceError::NoSupportedSuite)?;
    match suite.domain() {
        PaceDomain::NistP256 => handshake::<p256::NistP256, T>(transport, suite, password, draw),
        PaceDomain::NistP384 => handshake::<p384::NistP384, T>(transport, suite, password, draw),
        PaceDomain::BrainpoolP384r1 => {
            handshake::<bp384::BrainpoolP384r1, T>(transport, suite, password, draw)
        }
    }
}

/// The handshake over the curve the suite's domain parameter names.
fn handshake<C: PaceCurve, T: CardTransport>(
    transport: &mut T,
    suite: PaceInfo,
    password: &Password<'_>,
    draw: ScalarSource<'_>,
) -> Result<Completed, PaceError<T::Error>> {
    let counter = set_authentication_template(transport, suite, password)?;
    // Draw both terminal scalars before GA-1 so a local RNG failure
    // cannot abort the handshake after the card has started a credential
    // try.
    let x_pcd = random_scalar_mod_n::<C, T::Error>(draw)?;
    let u_pcd = random_scalar_mod_n::<C, T::Error>(draw)?;
    // The mapping nonce lives in a scrubbed buffer for its whole lifetime.
    let nonce = get_encrypted_nonce(transport, password)?;
    let state = map_nonce_and_key_agreement::<C, T>(transport, password, &nonce, &x_pcd, &u_pcd)?;
    let keys = run_mutual_authentication(transport, suite, password, state)?;
    Ok(Completed { keys, counter })
}

/// Transmit a replay-safe command and demand a real response.
fn transmit<T: CardTransport>(
    transport: &mut T,
    command: &refineid_apdu::CommandApdu,
) -> Result<ResponseApdu, PaceError<T::Error>> {
    transport
        .transmit(command)
        .map_err(PaceError::Transport)?
        .into_response()
        .map_err(PaceError::Outcome)
}

/// Transmit one `GENERAL AUTHENTICATE` round and demand success. With a
/// PIN or PUK password, a counter answer names a wrong credential (BSI
/// TR-03110-3 section B.14.2).
fn exchange_round<T: CardTransport>(
    transport: &mut T,
    password: &Password<'_>,
    command: &refineid_apdu::CommandApdu,
    stage: &'static str,
) -> Result<ResponseApdu, PaceError<T::Error>> {
    let response = transmit(transport, command)?;
    if response.is_ok() {
        return Ok(response);
    }
    match (password.floored_credential(), response.status_word()) {
        (Some(FlooredCredential::Puk), StatusWord::PinIncorrect { retries }) => {
            Err(PaceError::WrongPuk {
                retries_left: retries,
            })
        }
        (
            Some(FlooredCredential::Pin1 | FlooredCredential::Pin2),
            StatusWord::PinIncorrect { retries },
        ) => Err(PaceError::WrongPin {
            retries_left: retries,
        }),
        (_, status) => Err(PaceError::Status(stage, status)),
    }
}

/// Step one: announce the mechanism, password reference, and domain,
/// then, for a PIN or the PUK, read the answer as the credential's tries
/// left and apply the retry floor. Returns the state the floor served,
/// `None` for the Card Access Number.
fn set_authentication_template<T: CardTransport>(
    transport: &mut T,
    suite: PaceInfo,
    password: &Password<'_>,
) -> Result<Option<PinStatus>, PaceError<T::Error>> {
    // The organization profile ships with both PINs blocked. MSE:Set AT
    // reports their state before the first retry-consuming GA. Select the
    // intended password last so that it owns the handshake.
    let other = match password.floored_credential() {
        Some(FlooredCredential::Pin1) => Some(PinSlot::Pin2),
        Some(FlooredCredential::Pin2) => Some(PinSlot::Pin1),
        Some(FlooredCredential::Puk) | None => None,
    };
    if let Some(slot) = other {
        let reference = PinReferenceScheme::Organizational.reference(slot);
        match template_response(transport, suite, reference)?.status_word() {
            StatusWord::Success => {}
            StatusWord::PinIncorrect { retries }
                if !retries.is_exhausted()
                    && retries.get() <= initial_tries(FlooredCredential::Pin1) => {}
            status => return Err(PaceError::Status("other PIN activation", status)),
        }
    }
    let response = template_response(transport, suite, password.reference())?;
    let status = response.status_word();
    let Some(credential) = password.floored_credential() else {
        return if response.is_ok() {
            Ok(None)
        } else {
            Err(PaceError::Status("MSE:Set AT", status))
        };
    };
    let pin_status = match status {
        StatusWord::Success => PinRetries::from_nibble(initial_tries(credential))
            .map_or(PinStatus::NoInfo, PinStatus::Remaining),
        StatusWord::PinIncorrect { retries } if retries.is_exhausted() => PinStatus::Locked,
        StatusWord::PinIncorrect { retries } => PinStatus::Remaining(retries),
        StatusWord::Other(SW_PASSWORD_DEACTIVATED) => return Err(PaceError::PasswordDeactivated),
        other => return Err(PaceError::Status("MSE:Set AT", other)),
    };
    if credential != FlooredCredential::Puk && pin_status == PinStatus::Locked {
        return Err(PaceError::Status("MSE:Set AT", status));
    }
    check_retry_floor(credential, pin_status).map_err(PaceError::RetryFloor)?;
    Ok(Some(pin_status))
}

fn template_response<T: CardTransport>(
    transport: &mut T,
    suite: PaceInfo,
    reference: u8,
) -> Result<ResponseApdu, PaceError<T::Error>> {
    let mechanism = suite.protocol_oid();
    let mut encoder = refineid_ber::BerEncoder::with_capacity(mechanism.len());
    encoder.push_tlv(TAG_MSE_MECHANISM, mechanism)?;
    encoder.push_tlv(TAG_MSE_PASSWORD, &[reference])?;
    encoder.push_tlv(TAG_MSE_DOMAIN, &[suite.domain().parameter_id()])?;
    let command = MseSetAt {
        data: encoder.finish(),
    }
    .into_apdu()?;
    transmit(transport, &command)
}

/// Step two: fetch and decrypt the card's nonce: a non-zero multiple of
/// the AES block, up to [`NONCE_MAX_LEN`], decrypted in CBC mode with
/// the all-zero IV over every block (ICAO Doc 9303 Part 11 section
/// 4.4.3.3).
fn get_encrypted_nonce<T: CardTransport>(
    transport: &mut T,
    password: &Password<'_>,
) -> Result<Zeroizing<Vec<u8>>, PaceError<T::Error>> {
    let request = refineid_ber::tlv(TAG_DYNAMIC_AUTH, &[])?;
    let command = GeneralAuthenticate {
        chain: true,
        payload: request,
    }
    .into_apdu()?;
    let response = exchange_round(transport, password, &command, "GA-1 encrypted nonce")?;

    let outer = BerTlv::<DynamicAuthData>::parse_exact(&response.body)?;
    let inner = BerTlv::<EncryptedNonce>::parse_exact(outer.value())?;
    let length = inner.value().len();
    if length == 0 || length % AES_BLOCK != 0 || length > NONCE_MAX_LEN {
        return Err(PaceError::UnexpectedResponse(
            "encrypted nonce wrong length",
        ));
    }

    let k_pi = password.key();
    let ciphertext = Ciphertext::<AesCbc>::new(inner.value().to_vec());
    // The decrypted nonce is the PACE mapping secret; the buffer that
    // carries it is erased on drop.
    let nonce = aes256_cbc_decrypt_no_padding(k_pi.as_bytes(), &BSI_TR03110_ZERO_IV, &ciphertext)
        .map_err(|_unaligned| {
        PaceError::UnexpectedResponse("encrypted nonce not block-aligned")
    })?;
    if nonce.len() != length {
        return Err(PaceError::UnexpectedResponse(
            "decrypted nonce wrong length",
        ));
    }
    Ok(nonce)
}

/// Steps three and four: map the nonce to a session generator by the
/// generic mapping, `G' = s * G + H` with `H` the anonymous
/// Diffie-Hellman point (ICAO Doc 9303 Part 11 section 4.4.3.3.1), then
/// run the ephemeral ECDH on it.
fn map_nonce_and_key_agreement<C: PaceCurve, T: CardTransport>(
    transport: &mut T,
    password: &Password<'_>,
    nonce: &[u8],
    x_pcd: &NonZeroScalar<C>,
    u_pcd: &NonZeroScalar<C>,
) -> Result<PaceMidwayState<C>, PaceError<T::Error>> {
    let x_pcd_public = Point::<C>::generator().scalar_mul(x_pcd);
    let x_pcd_bytes = x_pcd_public
        .encode_uncompressed()
        .ok_or(PaceError::InvalidPoint)?;
    let payload = refineid_ber::tlv(
        TAG_DYNAMIC_AUTH,
        &refineid_ber::tlv(TAG_MAP_PCD_PUBLIC, x_pcd_bytes.as_bytes())?,
    )?;
    let command = GeneralAuthenticate {
        chain: true,
        payload,
    }
    .into_apdu()?;
    let response = exchange_round(transport, password, &command, "GA-2 map nonce")?;
    let outer = BerTlv::<DynamicAuthData>::parse_exact(&response.body)?;
    let card_y = BerTlv::<MappingDataOut>::parse_exact(outer.value())?;
    let y_picc = Point::<C>::decode_uncompressed(card_y.value()).ok_or(PaceError::InvalidPoint)?;
    reject_reflection(&x_pcd_public, &y_picc)?;

    // The mapped generator and everything it is built from depend on
    // the nonce and the private scalar; each lives in a scrubbed owner.
    let h = Zeroizing::new(y_picc.scalar_mul(x_pcd));
    let s_scalar = scalar_from_nonce::<C>(nonce);
    let s_g = Zeroizing::new(Point::<C>::generator().scalar_mul(&s_scalar));
    let mapped_g = Zeroizing::new(s_g.add(&h));

    let u_pcd_public = mapped_g.scalar_mul(u_pcd);
    let u_pcd_bytes = u_pcd_public
        .encode_uncompressed()
        .ok_or(PaceError::InvalidPoint)?;
    let payload = refineid_ber::tlv(
        TAG_DYNAMIC_AUTH,
        &refineid_ber::tlv(TAG_KEY_AGREE_PCD_PUBLIC, u_pcd_bytes.as_bytes())?,
    )?;
    let command = GeneralAuthenticate {
        chain: true,
        payload,
    }
    .into_apdu()?;
    let response = exchange_round(transport, password, &command, "GA-3 key agreement")?;
    let outer = BerTlv::<DynamicAuthData>::parse_exact(&response.body)?;
    let card_v = BerTlv::<KeyAgreeOut>::parse_exact(outer.value())?;
    let v_picc = Point::<C>::decode_uncompressed(card_v.value()).ok_or(PaceError::InvalidPoint)?;
    reject_reflection(&u_pcd_public, &v_picc)?;

    Ok(PaceMidwayState {
        v_picc,
        u_pcd: *u_pcd,
        u_pcd_public,
    })
}

/// Step five: exchange and verify the mutual-authentication tokens, then
/// derive the session keys.
pub(crate) fn run_mutual_authentication<C: PaceCurve, T: CardTransport>(
    transport: &mut T,
    suite: PaceInfo,
    password: &Password<'_>,
    state: PaceMidwayState<C>,
) -> Result<SessionKeys, PaceError<T::Error>> {
    let shared = Zeroizing::new(state.v_picc.scalar_mul(&state.u_pcd));
    let shared_x_bytes = shared.x_coordinate().ok_or(PaceError::InvalidPoint)?;

    let k_enc = kdf_aes256(shared_x_bytes.as_slice(), KdfParam::Encryption);
    let k_mac = kdf_aes256(shared_x_bytes.as_slice(), KdfParam::Mac);

    let token_for_card = encode_auth_token(suite, &state.v_picc).ok_or(PaceError::InvalidPoint)?;
    let t_pcd = aes256_cmac_truncated(k_mac.as_bytes(), &token_for_card);

    let payload = refineid_ber::tlv(
        TAG_DYNAMIC_AUTH,
        &refineid_ber::tlv(TAG_AUTH_TOKEN_PCD, t_pcd.as_bytes())?,
    )?;
    let command = GeneralAuthenticate {
        chain: false,
        payload,
    }
    .into_apdu()?;
    let response = exchange_round(transport, password, &command, "GA-4 mutual authentication")?;

    let outer = BerTlv::<DynamicAuthData>::parse_exact(&response.body)?;
    let card_tag = BerTlv::<AuthTokenOut>::parse_exact(outer.value())?;
    if card_tag.value().len() != AUTH_TOKEN_LEN {
        return Err(PaceError::UnexpectedResponse("card token wrong length"));
    }

    let token_for_us =
        encode_auth_token(suite, &state.u_pcd_public).ok_or(PaceError::InvalidPoint)?;
    let expected = aes256_cmac_truncated(k_mac.as_bytes(), &token_for_us);
    let tokens_match = expected.as_bytes().ct_eq(card_tag.value()).unwrap_u8() == 1;
    if !tokens_match {
        return Err(PaceError::AuthMismatch);
    }

    Ok(SessionKeys {
        k_enc,
        k_mac,
        ssc: Ssc::INITIAL,
    })
}

/// Build the authentication-token message-authentication input over a
/// public point with the suite's protocol identifier (BSI TR-03110-3
/// section A.2.4). `None` for the point at infinity, a degenerate input.
pub(crate) fn encode_auth_token<C: PaceCurve>(
    suite: PaceInfo,
    point: &Point<C>,
) -> Option<Vec<u8>> {
    let mechanism = suite.protocol_oid();
    let point_bytes = point.encode_uncompressed()?;
    let mut inner = refineid_ber::BerEncoder::with_capacity(mechanism.len());
    inner.push_tlv(TAG_ASN1_OID, mechanism).ok()?;
    inner
        .push_tlv(TAG_PUBLIC_KEY_POINT, point_bytes.as_bytes())
        .ok()?;
    refineid_ber::tlv2(TAG_PUBLIC_KEY_TEMPLATE, &inner.finish()).ok()
}

/// Refuse a card point equal to the terminal's own point for the same
/// step. ICAO Doc 9303 Part 11 section 4.4.1, step 4 d, has both parties
/// check that the two key-agreement public keys differ; the mapping
/// exchange gets the same check. Both run before anything derived from
/// the card's point is computed or sent.
pub(super) fn reject_reflection<C: PaceCurve, E>(
    ours: &Point<C>,
    theirs: &Point<C>,
) -> Result<(), PaceError<E>> {
    if bool::from(ours.ct_eq(theirs)) {
        return Err(PaceError::ReflectedKey);
    }
    Ok(())
}

/// Maximum rejection-sampling attempts before concluding the randomness
/// source is broken rather than spinning forever.
pub(super) const MAX_SCALAR_DRAW_ATTEMPTS: usize = 64;

/// Draw a random scalar in the range one up to the subgroup order minus
/// one, by bounded rejection sampling: a draw is kept only when its
/// big-endian value is a canonical, nonzero scalar. The draw buffer and
/// the scalar are both scrubbed owners: the scalar is a private key for
/// the rest of the handshake.
pub(crate) fn random_scalar_mod_n<C: PaceCurve, E>(
    draw: ScalarSource<'_>,
) -> Result<Zeroizing<NonZeroScalar<C>>, PaceError<E>> {
    for _ in 0..MAX_SCALAR_DRAW_ATTEMPTS {
        let mut buffer = Zeroizing::new(FieldBytes::<C>::default());
        draw(buffer.as_mut_slice()).map_err(PaceError::Random)?;
        if let Some(scalar) = NonZeroScalar::<C>::from_repr(*buffer).into_option() {
            return Ok(Zeroizing::new(scalar));
        }
    }
    Err(PaceError::Random(rng::Failure::UNEXPECTED))
}

/// Lift a nonce to the mapping scalar: the nonce read as a big-endian
/// integer, reduced modulo the subgroup order. The generic mapping
/// multiplies the generator by `s` (ICAO Doc 9303 Part 11 section
/// 4.4.3.3.1), and `s * G` equals `(s mod n) * G`, so a nonce wider than
/// the order maps the same as its reduction. The reduction is Horner's
/// rule in the library's scalar field, one octet at a time. The scalar
/// is the password-protected mapping secret, so it is a scrubbed owner.
pub(crate) fn scalar_from_nonce<C: PaceCurve>(nonce: &[u8]) -> Zeroizing<Scalar<C>> {
    let radix = Scalar::<C>::from(OCTET_RADIX);
    let mut scalar = Zeroizing::new(Scalar::<C>::ZERO);
    for &octet in nonce {
        let shifted: Scalar<C> = *scalar * radix;
        let digit = Scalar::<C>::from(u64::from(octet));
        *scalar = shifted + digit;
    }
    scalar
}
