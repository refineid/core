// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    APDU_HEADER_LEN, AUTH_TOKEN_LEN, ApduClass, BerTag, BerTlv, Can, CardAccess, CommandApdu,
    Deterministic, DynamicAuthData, GeneralAuthenticate, HonestCard, KdfParam, KeyAgreePcdPublic,
    MSE_INS, MSE_P1_SET_AT, MSE_P2_AUTH_TEMPLATE, MapPcdPublic, MutualCurve, NonZeroScalar,
    PACE_ECDH_GM_AES_256_OID, PACE_INFO_VERSION, PUK_REFERENCE_ORGANIZATIONAL, PaceCurve,
    PaceDomain, PaceError, PaceInfo, PaceMidwayState, Password, Pin1, Pin2, PinReferenceScheme,
    PinRetries, PinSlot, Point, Puk, Reflect, ReflectingPeer, ResponseApdu, Scalar, StatusWord,
    StepFiveMock, TAG_AUTH_TOKEN_PCD, TAG_DYNAMIC_AUTH, TAG_MSE_DOMAIN, TAG_MSE_MECHANISM,
    TAG_MSE_PASSWORD, TransportOutcome, UnvalidatedCan, UnvalidatedCardAccess, UnvalidatedSecret,
    aes256_cmac_truncated, card_access_file, citizen_card_access, encode_auth_token, kdf_aes256,
    organizational_card_access, pace_info, run_pace_drawing, scalar_from_nonce,
};

/// The card-response authentication-token tag as a one-byte value.
pub(super) const TAG_AUTH_TOKEN_PICC: u8 = 0x86;

/// The card-response encrypted-nonce tag as a one-byte value.
pub(super) const TAG_ENCRYPTED_NONCE: u8 = 0x80;

/// The card-response mapping-data tag as a one-byte value.
pub(super) const TAG_MAPPING_PICC: u8 = 0x82;

/// The card-response key-agreement tag as a one-byte value.
pub(super) const TAG_KEY_AGREE_PICC: u8 = 0x84;

/// Nonce byte count for the lift test.
pub(super) const NONCE_LEN: usize = 16;

/// High-half byte count of the lifted P-384 scalar.
pub(super) const SCALAR_HIGH_ZEROS: usize = 32;

/// Rounds of the random-scalar range check.
pub(super) const SCALAR_ROUNDS: u8 = 8;

/// Length of the two-byte public-key template tag.
pub(super) const TEMPLATE_TAG_LEN: usize = 2;

/// High byte of the public-key template tag.
pub(super) const TEMPLATE_TAG_HIGH: u8 = 0x7F;

/// Low byte of the public-key template tag.
pub(super) const TEMPLATE_TAG_LOW: u8 = 0x49;

/// Start of the object-identifier body inside the encoded token.
pub(super) const OID_BODY_START: usize = 5;

/// End of the object-identifier body inside the encoded token.
pub(super) const OID_BODY_END: usize = 15;

/// A synthetic card-side mapping private scalar.
pub(super) const CARD_SCALAR: u64 = 0x0123_4567;

/// A synthetic terminal-side private scalar.
pub(super) const TERMINAL_SCALAR: u64 = 0x0FED_CBA9;

/// A synthetic card-side key-agreement private scalar.
pub(super) const CARD_KEY_AGREEMENT_SCALAR: u64 = 7_654_321;

/// Width of the short-form Lc field (ISO/IEC 7816-4 section 5.1).
pub(super) const LC_LEN: usize = 1;

/// Width of the short-form Le field (ISO/IEC 7816-4 section 5.1).
pub(super) const LE_LEN: usize = 1;

/// Offset of the data field in a short command (ISO/IEC 7816-4
/// section 5.1): the header, then Lc.
pub(super) const DATA_OFFSET: usize = APDU_HEADER_LEN + LC_LEN;

/// A synthetic password: six ASCII digits, valid as a CAN and as a
/// PIN.
pub(super) const PASSWORD_TEXT: &str = "123456";

/// A synthetic PUK: eight ASCII digits, the PUK's shortest length.
pub(super) const PUK_TEXT: &[u8] = b"20481632";

/// A synthetic nonce, one AES block of ASCII.
// codeql[rust/hard-coded-cryptographic-value]: Deterministic unit-test nonce fixture.
pub(super) const SYNTHETIC_NONCE: &[u8; NONCE_LEN] = b"synthetic nonce.";

/// A synthetic nonce, two AES blocks of ASCII, as the organizational
/// card sends.
// codeql[rust/hard-coded-cryptographic-value]: Deterministic unit-test nonce fixture.
pub(super) const TWO_BLOCK_NONCE: &[u8; NONCE_LEN + NONCE_LEN] =
    b"a two-block synthetic nonce here";

/// A nonce length that is not a whole number of AES blocks.
pub(super) const PART_BLOCK_NONCE_LEN: usize = 24;

/// Exchanges up to and including GA-1: MSE:Set AT and GA-1.
pub(super) const EXCHANGES_THROUGH_NONCE: usize = 2;

/// Exchanges up to and including the mapping round: MSE:Set AT,
/// GA-1 and GA-2.
pub(super) const EXCHANGES_THROUGH_MAPPING: usize = 3;

/// Exchanges up to and including the key-agreement round.
pub(super) const EXCHANGES_THROUGH_KEY_AGREEMENT: usize = 4;

/// Exchanges of a complete handshake, the token round included.
pub(super) const EXCHANGES_THROUGH_TOKENS: usize = 5;

/// Exchanges when the handshake stops at MSE:Set AT.
pub(super) const EXCHANGES_THROUGH_MSE: usize = 1;

/// Tries left the floor serves at its lowest.
pub(super) const TRIES_AT_FLOOR: u8 = 2;

/// Tries left when the PIN is suspended / at its last try (BSI
/// TR-03110-3 section B.14.1), refused by the retry floor.
pub(super) const TRIES_SUSPENDED: u8 = 1;

/// Tries left after one wrong attempt.
pub(super) const TRIES_AFTER_ONE_WRONG: u8 = 4;

/// The first byte the deterministic scalar source writes, for the
/// first draw; each later draw starts one higher.
pub(super) const DETERMINISTIC_SEED: u8 = 0x21;

/// The length octet of a one-octet BER-TLV value.
pub(super) const ONE_OCTET_VALUE: u8 = 1;

/// Exchange index of the opening MSE:Set AT.
pub(super) const EXCHANGE_MSE: usize = 0;

/// Exchange index of GA-1.
pub(super) const EXCHANGE_NONCE: usize = 1;

/// Exchange index of GA-2.
pub(super) const EXCHANGE_MAPPING: usize = 2;

/// Exchange index of GA-3.
pub(super) const EXCHANGE_KEY_AGREEMENT: usize = 3;

/// Exchange index of GA-4.
pub(super) const EXCHANGE_TOKENS: usize = 4;

pub(super) fn can() -> Can {
    Can::reconstruct(UnvalidatedCan::from_owned_text(PASSWORD_TEXT.to_owned()))
        .expect("fixture is a valid CAN")
}

pub(super) fn pin1() -> Pin1 {
    Pin1::reconstruct(UnvalidatedSecret::from_owned_bytes(
        PASSWORD_TEXT.as_bytes().to_vec(),
    ))
    .expect("fixture is a valid PIN 1")
}

pub(super) fn pin2() -> Pin2 {
    Pin2::reconstruct(UnvalidatedSecret::from_owned_bytes(
        PASSWORD_TEXT.as_bytes().to_vec(),
    ))
    .expect("fixture is a valid PIN 2")
}

pub(super) fn puk() -> Puk {
    Puk::reconstruct(UnvalidatedSecret::from_owned_bytes(PUK_TEXT.to_vec()))
        .expect("fixture is a valid PUK")
}

pub(super) fn access(bytes: Vec<u8>) -> CardAccess {
    CardAccess::parse(UnvalidatedCardAccess::from_card_bytes(bytes)).expect("parses")
}

/// EF.CardAccess listing generic mapping over NIST P-256 only.
pub(super) fn p256_only_access() -> CardAccess {
    access(card_access_file(&[pace_info(
        &PACE_ECDH_GM_AES_256_OID,
        PACE_INFO_VERSION,
        Some(PaceDomain::NistP256.parameter_id()),
    )]))
}

pub(super) fn generic(domain: PaceDomain, card_access: &CardAccess) -> PaceInfo {
    let suite = card_access
        .generic_mapping_suite()
        .expect("a generic suite");
    assert_eq!(suite.domain(), domain);
    suite
}

pub(super) fn response(body: Vec<u8>, status: StatusWord) -> ResponseApdu {
    let [sw1, sw2] = status.as_u16().to_be_bytes();
    ResponseApdu { body, sw1, sw2 }
}

pub(super) fn success_response(body: Vec<u8>) -> ResponseApdu {
    response(body, StatusWord::Success)
}

pub(super) fn counter(tries: u8) -> StatusWord {
    StatusWord::PinIncorrect {
        retries: PinRetries::from_nibble(tries).expect("a nibble"),
    }
}

/// The expected MSE:Set AT wire for a suite and password reference,
/// assembled from the named header, tag and value constants: header,
/// Lc, then the mechanism, password and domain objects.
pub(super) fn expected_mse_wire(suite: PaceInfo, password_ref: u8) -> Vec<u8> {
    let mechanism = suite.protocol_oid();
    let mut data = vec![
        TAG_MSE_MECHANISM,
        u8::try_from(mechanism.len()).expect("short"),
    ];
    data.extend_from_slice(mechanism);
    data.extend_from_slice(&[TAG_MSE_PASSWORD, ONE_OCTET_VALUE, password_ref]);
    data.extend_from_slice(&[
        TAG_MSE_DOMAIN,
        ONE_OCTET_VALUE,
        suite.domain().parameter_id(),
    ]);
    let mut wire = vec![
        ApduClass::Plain.as_byte(),
        MSE_INS,
        MSE_P1_SET_AT,
        MSE_P2_AUTH_TEMPLATE,
        u8::try_from(data.len()).expect("short"),
    ];
    wire.extend_from_slice(&data);
    wire
}

/// The value of the `T` object inside a General Authenticate
/// command's dynamic-authentication-data template.
pub(super) fn terminal_object<T: BerTag>(command: &CommandApdu) -> Vec<u8> {
    let bytes = command.as_bytes();
    let data = &bytes[DATA_OFFSET..bytes.len() - LE_LEN];
    let outer = BerTlv::<DynamicAuthData>::parse(data).expect("dynamic auth data");
    BerTlv::<T>::parse(outer.value())
        .expect("terminal object")
        .value()
        .to_vec()
}

/// A General Authenticate answer carrying one `tag` object.
pub(super) fn card_answer(tag: u8, value: &[u8]) -> TransportOutcome {
    let body = refineid_ber::tlv(
        TAG_DYNAMIC_AUTH,
        refineid_ber::tlv(tag, value).expect("encodes"),
    )
    .expect("encodes");
    TransportOutcome::Response(success_response(body))
}

pub(super) fn run<C: PaceCurve>(
    card: &mut HonestCard<C>,
    card_access: &CardAccess,
    password: &Password<'_>,
) -> Result<super::super::SessionKeys, PaceError<String>> {
    run_counted(card, card_access, password).map(|completed| completed.keys)
}

pub(super) fn run_counted<C: PaceCurve>(
    card: &mut HonestCard<C>,
    card_access: &CardAccess,
    password: &Password<'_>,
) -> Result<super::super::Completed, PaceError<String>> {
    run_pace_drawing(card, card_access, password, &mut super::super::rng::fill)
}

pub(super) fn pin1_ref() -> u8 {
    PinReferenceScheme::Organizational.reference(PinSlot::Pin1)
}

pub(super) fn pin2_ref() -> u8 {
    PinReferenceScheme::Organizational.reference(PinSlot::Pin2)
}

/// The full generic-mapping run on the organizational card's suite,
/// NIST P-384 with PIN 1, with the terminal's scalars from a
/// deterministic source: every terminal point on the wire is
/// recomputed from the known scalars and the card's answers.
pub(super) fn pin1_over_p384_deterministically(nonce: &[u8]) {
    type C = p384::NistP384;
    let card_access = access(organizational_card_access());
    let suite = generic(PaceDomain::NistP384, &card_access);
    let mut card = HonestCard::<C>::new(suite, pin1_ref());
    card.nonce = nonce.to_vec();
    let pin = pin1();
    let mut source = Deterministic { draws: 0 };
    let session = run_pace_drawing(
        &mut card,
        &card_access,
        &Password::Pin1(&pin),
        &mut |buffer| {
            source.fill(buffer);
            Ok(())
        },
    )
    .expect("succeeds");
    assert_eq!(card.exchanges, EXCHANGES_THROUGH_TOKENS);

    let x_pcd = Deterministic::scalar::<C>(0);
    let u_pcd = Deterministic::scalar::<C>(1);
    let g = Point::<C>::generator();

    // GA-2 carries x * G.
    let expected_map = g.scalar_mul(&x_pcd);
    let map_command = &card.commands[EXCHANGE_MAPPING];
    let map_data = &map_command[DATA_OFFSET..map_command.len() - LE_LEN];
    let map_object = BerTlv::<MapPcdPublic>::parse(
        BerTlv::<DynamicAuthData>::parse(map_data)
            .expect("template")
            .value(),
    )
    .expect("object")
    .value()
    .to_vec();
    assert_eq!(
        map_object,
        expected_map
            .encode_uncompressed()
            .expect("finite")
            .as_bytes()
    );

    // GA-3 carries u * (s * G + x * Y_card).
    let card_mapping_public = g.scalar_mul(&Scalar::<C>::from(CARD_SCALAR));
    let mapped = g
        .scalar_mul(&scalar_from_nonce::<C>(nonce))
        .add(&card_mapping_public.scalar_mul(&x_pcd));
    let expected_agree = mapped.scalar_mul(&u_pcd);
    let agree_command = &card.commands[EXCHANGE_KEY_AGREEMENT];
    let agree_data = &agree_command[DATA_OFFSET..agree_command.len() - LE_LEN];
    let agree_object = BerTlv::<KeyAgreePcdPublic>::parse(
        BerTlv::<DynamicAuthData>::parse(agree_data)
            .expect("template")
            .value(),
    )
    .expect("object")
    .value()
    .to_vec();
    assert_eq!(
        agree_object,
        expected_agree
            .encode_uncompressed()
            .expect("finite")
            .as_bytes()
    );

    // Both sides hold the same session keys.
    let card_agreement_public = mapped.scalar_mul(&Scalar::<C>::from(CARD_KEY_AGREEMENT_SCALAR));
    let shared_x = card_agreement_public
        .scalar_mul(&u_pcd)
        .x_coordinate()
        .expect("finite");
    assert_eq!(
        session.keys.k_enc.as_bytes(),
        kdf_aes256(shared_x.as_slice(), KdfParam::Encryption).as_bytes()
    );
    assert_eq!(
        session.keys.k_mac.as_bytes(),
        card.k_mac.expect("key agreement ran").as_bytes()
    );
}

/// A card answering GA-1 with an encrypted nonce of `length` bytes.
pub(super) fn nonce_length_run(length: usize) -> (usize, Result<(), PaceError<String>>) {
    let card_access = access(organizational_card_access());
    let suite = generic(PaceDomain::NistP384, &card_access);
    let mut card = HonestCard::<p384::NistP384>::new(suite, pin1_ref());
    card.nonce_reply = Some(vec![u8::MAX; length]);
    let pin = pin1();
    let result = run(&mut card, &card_access, &Password::Pin1(&pin)).map(|_session| ());
    (card.exchanges, result)
}

pub(super) fn pin1_run_with_mse_status(
    status: StatusWord,
) -> (usize, Result<(), PaceError<String>>) {
    let card_access = access(organizational_card_access());
    let suite = generic(PaceDomain::NistP384, &card_access);
    let mut card = HonestCard::<p384::NistP384>::new(suite, pin1_ref());
    card.mse_status = status;
    let pin = pin1();
    let result = run(&mut card, &card_access, &Password::Pin1(&pin)).map(|_session| ());
    (card.exchanges, result)
}

/// A PUK handshake on the organizational suite, NIST P-384 with the
/// card's two-block nonce, whose card answers `MSE:Set AT` with
/// `mse_status`.
pub(super) fn puk_run_with_mse_status(
    mse_status: StatusWord,
) -> (
    HonestCard<p384::NistP384>,
    Result<super::super::Completed, PaceError<String>>,
) {
    let card_access = access(organizational_card_access());
    let suite = generic(PaceDomain::NistP384, &card_access);
    let mut card = HonestCard::<p384::NistP384>::new(suite, PUK_REFERENCE_ORGANIZATIONAL);
    card.password = PUK_TEXT;
    card.nonce = TWO_BLOCK_NONCE.to_vec();
    card.mse_status = mse_status;
    let puk = puk();
    let result = run_counted(&mut card, &card_access, &Password::Puk(&puk));
    (card, result)
}

pub(super) fn run_reflecting(reflect: Reflect) -> (usize, Result<(), PaceError<String>>) {
    let mut peer = ReflectingPeer {
        reflect,
        exchanges: 0,
    };
    let can = can();
    let result = run_pace_drawing(
        &mut peer,
        &access(citizen_card_access()),
        &Password::Can(can.password_bytes()),
        &mut super::super::rng::fill,
    )
    .map(|_session| ());
    (peer.exchanges, result)
}

pub(super) fn mutual_auth_state() -> (PaceMidwayState<MutualCurve>, Vec<u8>) {
    // A card-side scalar and a terminal-side scalar; the resulting
    // shared point is the same from either side by ECDH, so the
    // derived keys and the exchanged tokens agree.
    let v_scalar = Scalar::<MutualCurve>::from(CARD_SCALAR);
    let u_scalar = Scalar::<MutualCurve>::from(TERMINAL_SCALAR);
    let g = Point::<MutualCurve>::generator();
    let v_picc = g.scalar_mul(&v_scalar);
    let u_pcd_public = g.scalar_mul(&u_scalar);
    let shared = u_pcd_public.scalar_mul(&v_scalar);
    let shared_x = shared.x_coordinate().expect("shared point is finite");
    (
        PaceMidwayState {
            v_picc,
            u_pcd: NonZeroScalar::new(u_scalar).expect("fixture scalar is nonzero"),
            u_pcd_public,
        },
        shared_x.as_slice().to_vec(),
    )
}

pub(super) fn mutual_auth_transport(
    suite: PaceInfo,
    state: &PaceMidwayState<MutualCurve>,
    shared_x: &[u8],
    card_token: Option<[u8; AUTH_TOKEN_LEN]>,
) -> StepFiveMock {
    let k_mac = kdf_aes256(shared_x, KdfParam::Mac);
    let token_for_card = encode_auth_token(suite, &state.v_picc).expect("card point encodes");
    let t_pcd = aes256_cmac_truncated(k_mac.as_bytes(), &token_for_card);
    let request_payload = refineid_ber::tlv(
        TAG_DYNAMIC_AUTH,
        refineid_ber::tlv(TAG_AUTH_TOKEN_PCD, t_pcd.as_bytes()).expect("encodes"),
    )
    .expect("encodes");
    let expected = GeneralAuthenticate {
        chain: false,
        payload: request_payload,
    }
    .into_apdu()
    .expect("command encodes");
    let token_for_us =
        encode_auth_token(suite, &state.u_pcd_public).expect("terminal point encodes");
    let t_picc = aes256_cmac_truncated(k_mac.as_bytes(), &token_for_us);
    let token = card_token.map_or_else(|| t_picc.as_bytes().to_vec(), |bad| bad.to_vec());
    let response_body = refineid_ber::tlv(
        TAG_DYNAMIC_AUTH,
        refineid_ber::tlv(TAG_AUTH_TOKEN_PICC, token).expect("encodes"),
    )
    .expect("encodes");
    StepFiveMock {
        expected: expected.as_bytes().to_vec(),
        response: success_response(response_body),
        called: false,
    }
}
