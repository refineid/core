// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use elliptic_curve::PrimeField;

use super::helpers::{
    NONCE_LEN, OID_BODY_END, OID_BODY_START, SCALAR_HIGH_ZEROS, TEMPLATE_TAG_HIGH,
    TEMPLATE_TAG_LEN, TEMPLATE_TAG_LOW, access, can, generic, mutual_auth_state,
    mutual_auth_transport,
};
use super::{
    AUTH_TOKEN_LEN, BerTlv, DynamicAuthData, KdfParam, PACE_ECDH_GM_AES_256_OID, PaceDomain,
    PaceError, PaceMidwayState, Password, Point, Ssc, TAG_DYNAMIC_AUTH, citizen_card_access,
    encode_auth_token, kdf_aes256, organizational_card_access, random_scalar_mod_n,
    scalar_from_nonce,
};

#[test]
fn nonce_lifts_to_a_zero_padded_scalar() {
    let nonce: [u8; NONCE_LEN] = core::array::from_fn(|i| u8::try_from(i + 1).unwrap_or(0));
    let scalar = scalar_from_nonce::<p384::NistP384>(&nonce);
    let padded = scalar_from_nonce::<p384::NistP384>(&[[0_u8; NONCE_LEN], nonce].concat());
    assert_eq!(*scalar, *padded);
    let bytes = scalar.to_repr();
    assert!(bytes[..SCALAR_HIGH_ZEROS].iter().all(|&b| b == 0));
    assert_eq!(&bytes[SCALAR_HIGH_ZEROS..], &nonce[..]);
}

#[test]
fn midway_state_is_zeroize_on_drop() {
    fn require_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    require_zeroize_on_drop::<PaceMidwayState<p256::NistP256>>();
    require_zeroize_on_drop::<PaceMidwayState<p384::NistP384>>();
    require_zeroize_on_drop::<PaceMidwayState<bp384::BrainpoolP384r1>>();
}

#[test]
fn auth_token_wraps_the_oid_and_point() {
    let suite = generic(PaceDomain::NistP384, &access(organizational_card_access()));
    let token =
        encode_auth_token(suite, &Point::<p384::NistP384>::generator()).expect("generator encodes");
    // The two-byte public-key template tag, then a short-form length.
    assert_eq!(
        &token[..TEMPLATE_TAG_LEN],
        &[TEMPLATE_TAG_HIGH, TEMPLATE_TAG_LOW]
    );
    assert_eq!(
        &token[OID_BODY_START..OID_BODY_END],
        &PACE_ECDH_GM_AES_256_OID
    );
}

#[test]
fn mutual_authentication_round_trips_against_a_peer() {
    let suite = generic(PaceDomain::BrainpoolP384r1, &access(citizen_card_access()));
    let (state, shared_x) = mutual_auth_state();
    let mut transport = mutual_auth_transport(suite, &state, &shared_x, None);
    let can = can();
    let session = super::super::run_mutual_authentication(
        &mut transport,
        suite,
        &Password::Can(can.password_bytes()),
        state,
    )
    .expect("round succeeds");
    assert!(transport.called);
    assert_eq!(session.ssc, Ssc::INITIAL);
    assert_eq!(
        session.k_mac.as_bytes(),
        kdf_aes256(&shared_x, KdfParam::Mac).as_bytes()
    );
}

#[test]
fn mutual_authentication_rejects_a_tampered_token() {
    let suite = generic(PaceDomain::BrainpoolP384r1, &access(citizen_card_access()));
    let (state, shared_x) = mutual_auth_state();
    let mut bad_token = [0_u8; AUTH_TOKEN_LEN];
    bad_token[0] = u8::MAX;
    let mut transport = mutual_auth_transport(suite, &state, &shared_x, Some(bad_token));
    let can = can();
    let error = super::super::run_mutual_authentication(
        &mut transport,
        suite,
        &Password::Can(can.password_bytes()),
        state,
    )
    .expect_err("a tampered token fails the check");
    assert!(matches!(error, PaceError::AuthMismatch));
}

#[test]
fn mutual_authentication_rejects_trailing_bytes_on_outer_and_inner_tlv() {
    const TRAILING_OCTET: u8 = 0x00;

    let suite = generic(PaceDomain::BrainpoolP384r1, &access(citizen_card_access()));
    let can = can();

    let (state, shared_x) = mutual_auth_state();
    let mut transport = mutual_auth_transport(suite, &state, &shared_x, None);
    transport.response.body.push(TRAILING_OCTET);
    let error = super::super::run_mutual_authentication(
        &mut transport,
        suite,
        &Password::Can(can.password_bytes()),
        state,
    )
    .expect_err("trailing byte after outer DynamicAuthData must fail");
    assert!(matches!(
        error,
        PaceError::Ber(refineid_ber::BerError::TrailingBytes)
    ));

    let (state, shared_x) = mutual_auth_state();
    let mut transport = mutual_auth_transport(suite, &state, &shared_x, None);
    let outer =
        BerTlv::<DynamicAuthData>::parse_exact(&transport.response.body).expect("valid outer");
    let mut inner_with_trailing = outer.value().to_vec();
    inner_with_trailing.push(TRAILING_OCTET);
    transport.response.body =
        refineid_ber::tlv(TAG_DYNAMIC_AUTH, inner_with_trailing).expect("encodes");
    let error = super::super::run_mutual_authentication(
        &mut transport,
        suite,
        &Password::Can(can.password_bytes()),
        state,
    )
    .expect_err("trailing byte inside DynamicAuthData must fail");
    assert!(matches!(
        error,
        PaceError::Ber(refineid_ber::BerError::TrailingBytes)
    ));
}

#[test]
fn random_scalar_rejection_sampling_fails_after_bounded_attempts() {
    let mut draws = 0_usize;
    let error = random_scalar_mod_n::<p256::NistP256, ()>(&mut |buf| {
        draws += 1;
        buf.fill(0);
        Ok(())
    })
    .expect_err("all-zero RNG must fail instead of looping forever");
    assert!(matches!(error, PaceError::Random(_)));
    assert_eq!(draws, super::super::MAX_SCALAR_DRAW_ATTEMPTS);
}
