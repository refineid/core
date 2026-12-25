// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    CREDENTIAL_BODY_MAX, PIN_STORED_LENGTH, PinPadByte, PinReferenceScheme, write_credential_blocks,
};

/// The PIN1 fixture these tests assemble into a block; a test value,
/// not a credential.
const TEST_PIN1: &[u8] = b"1234";

#[test]
fn the_estonian_profile_pads_with_zero() {
    assert_eq!(
        PinPadByte::ESTONIAN_EID.octet(),
        super::ESTONIAN_EID_PAD_OCTET
    );
}

#[test]
fn an_estonian_block_pads_with_its_profile_byte() {
    let mut body = [PinPadByte::FINEID.octet(); CREDENTIAL_BODY_MAX];
    let total = write_credential_blocks(
        PinReferenceScheme::Estonian,
        &[TEST_PIN1],
        PinPadByte::ESTONIAN_EID,
        &mut body,
    )
    .expect("valid Estonian block");
    assert_eq!(total, PIN_STORED_LENGTH);
    assert_eq!(&body[..TEST_PIN1.len()], TEST_PIN1);
    assert!(
        body[TEST_PIN1.len()..PIN_STORED_LENGTH]
            .iter()
            .all(|&byte| byte == PinPadByte::ESTONIAN_EID.octet())
    );
}

#[test]
fn card_pin_parameters_enforce_aod_padding_and_drive_custom_wire_encoding() {
    use refineid_apdu::{
        ApduClass, CardTransport, CommandApdu, CredentialCommand, PinRetries, ResponseApdu,
        StatusWord, TransportOutcome,
    };
    use refineid_ber::{BerEncoder, BerTag, BitString, Integer, OctetString, Sequence, tlv};
    use refineid_pkcs15::AuthenticationObjects;

    use super::{
        AodPinParametersError, CardPinParameters, Pin1Role, PinBlockEncoding, PinOps, PukRole,
        VERIFY_INS, VERIFY_P1, VerifyOutcome,
    };
    use crate::credentials::{Pin1, UnvalidatedSecret};

    const ENUMERATED_TAG: u8 = 0x0A;
    const TYPE_ATTRIBUTES_TAG: u8 = 0xA1;
    const PWD_REFERENCE_TAG: u8 = 0x80;
    const ASCII_NUMERIC: u8 = 1;
    const NEEDS_PADDING_FLAGS: &[u8] = &[0x04, 0xCC, 0x10];
    const BARE_FLAGS: &[u8] = &[0x00, 0x00];
    const CUSTOM_REF: u8 = 0x84;
    const CUSTOM_MIN: u8 = 5;
    const CUSTOM_STORED: u8 = 8;
    const CUSTOM_PAD: u8 = 0xFF;
    const OVERSIZED_STORED: u8 = 16;
    const THREE_TRIES: u8 = 3;
    const HEADER_AND_LC_LEN: usize = 5;
    const FIVE_DIGITS: &[u8] = b"54321";
    const FOUR_DIGITS: &[u8] = b"1234";
    const UNSIGNED_PREFIX: u8 = 0x00;

    let build_aod = |flags: &[u8], min: u8, stored: u8, pad: Option<u8>| {
        let mut attrs = BerEncoder::default();
        attrs
            .push_tlv(
                u8::try_from(<BitString as BerTag>::TAG).expect("fits"),
                flags,
            )
            .expect("encodes");
        attrs
            .push_tlv(ENUMERATED_TAG, &[ASCII_NUMERIC])
            .expect("encodes");
        attrs
            .push_tlv(
                u8::try_from(<Integer as BerTag>::TAG).expect("fits"),
                &[min],
            )
            .expect("encodes");
        attrs
            .push_tlv(
                u8::try_from(<Integer as BerTag>::TAG).expect("fits"),
                &[stored],
            )
            .expect("encodes");
        attrs
            .push_tlv(PWD_REFERENCE_TAG, &[UNSIGNED_PREFIX, CUSTOM_REF])
            .expect("encodes");
        if let Some(byte) = pad {
            attrs
                .push_tlv(
                    u8::try_from(<OctetString as BerTag>::TAG).expect("fits"),
                    &[byte],
                )
                .expect("encodes");
        }
        let seq_tag = u8::try_from(<Sequence as BerTag>::TAG).expect("fits");
        let typed = tlv(
            TYPE_ATTRIBUTES_TAG,
            &tlv(seq_tag, &attrs.finish()).expect("encodes"),
        )
        .expect("encodes");
        let raw = tlv(seq_tag, &typed).expect("encodes");
        AuthenticationObjects::parse(&raw).expect("AOD parses")
    };

    // needs-padding without padChar must fail closed.
    let missing_pad = build_aod(NEEDS_PADDING_FLAGS, CUSTOM_MIN, CUSTOM_STORED, None);
    assert_eq!(
        CardPinParameters::<Pin1Role>::from_aod(
            PinReferenceScheme::Estonian,
            &missing_pad.passwords()[0]
        ),
        Err(AodPinParametersError::MissingPadChar)
    );

    // needs-padding clear with padChar present must fail closed.
    let conflicting = build_aod(BARE_FLAGS, CUSTOM_MIN, CUSTOM_STORED, Some(CUSTOM_PAD));
    assert_eq!(
        CardPinParameters::<Pin1Role>::from_aod(
            PinReferenceScheme::Estonian,
            &conflicting.passwords()[0]
        ),
        Err(AodPinParametersError::ConflictingPaddingFlags)
    );

    // storedLength exceeding credential block capacity must fail closed.
    let oversized = build_aod(
        NEEDS_PADDING_FLAGS,
        CUSTOM_MIN,
        OVERSIZED_STORED,
        Some(CUSTOM_PAD),
    );
    assert_eq!(
        CardPinParameters::<Pin1Role>::from_aod(
            PinReferenceScheme::Estonian,
            &oversized.passwords()[0]
        ),
        Err(AodPinParametersError::InvalidStoredLength {
            stored_length: OVERSIZED_STORED,
        })
    );

    // Bare (unpadded) EF.AOD object produces Bare encoding.
    let bare = build_aod(BARE_FLAGS, CUSTOM_MIN, CUSTOM_STORED, None);
    for scheme in [
        PinReferenceScheme::Citizen,
        PinReferenceScheme::Organizational,
    ] {
        assert!(matches!(
            CardPinParameters::<Pin1Role>::from_aod(scheme, &bare.passwords()[0]),
            Err(AodPinParametersError::WrongRole { .. })
        ));
    }
    let bare_params =
        CardPinParameters::<Pin1Role>::from_aod(PinReferenceScheme::Estonian, &bare.passwords()[0])
            .expect("bare AOD object builds parameters");
    assert_eq!(bare_params.encoding(), PinBlockEncoding::Bare);

    // Custom stored length (8) + custom padChar (FF) + custom reference (84).
    let custom = build_aod(
        NEEDS_PADDING_FLAGS,
        CUSTOM_MIN,
        CUSTOM_STORED,
        Some(CUSTOM_PAD),
    );
    let params = CardPinParameters::<Pin1Role>::from_aod(
        PinReferenceScheme::Estonian,
        &custom.passwords()[0],
    )
    .expect("valid padded AOD object builds parameters");

    // Role mismatch: a PUK object (unblockingPassword bit set)
    // must fail Pin1Role and succeed PukRole; a PIN object must fail PukRole.
    const UNBLOCKING_BARE_FLAGS: &[u8] = &[0x00, 0x02];
    let puk_aod = build_aod(UNBLOCKING_BARE_FLAGS, CUSTOM_MIN, CUSTOM_STORED, None);
    assert_eq!(
        CardPinParameters::<Pin1Role>::from_aod(
            PinReferenceScheme::Organizational,
            &puk_aod.passwords()[0],
        ),
        Err(AodPinParametersError::WrongRole {
            expected: crate::credentials::CredentialRole::Pin1,
        })
    );
    assert!(
        CardPinParameters::<PukRole>::from_aod(
            PinReferenceScheme::Organizational,
            &puk_aod.passwords()[0],
        )
        .is_ok()
    );
    assert_eq!(
        CardPinParameters::<PukRole>::from_aod(
            PinReferenceScheme::Organizational,
            &bare.passwords()[0],
        ),
        Err(AodPinParametersError::WrongRole {
            expected: crate::credentials::CredentialRole::Puk,
        })
    );

    struct Recorder {
        plain: Option<Vec<u8>>,
        credential: Option<Vec<u8>>,
    }
    impl CardTransport for Recorder {
        type Error = &'static str;

        fn transmit(&mut self, command: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
            self.plain = Some(command.as_bytes().to_vec());
            let sw = StatusWord::PinIncorrect {
                retries: PinRetries::from_nibble(THREE_TRIES).expect("fits"),
            };
            let [sw1, sw2] = sw.as_u16().to_be_bytes();
            Ok(TransportOutcome::Response(ResponseApdu {
                body: Vec::new(),
                sw1,
                sw2,
            }))
        }

        fn transmit_credential(
            &mut self,
            command: CredentialCommand,
        ) -> Result<TransportOutcome, Self::Error> {
            self.credential = Some(command.expose_wire(<[u8]>::to_vec));
            let [sw1, sw2] = StatusWord::Success.as_u16().to_be_bytes();
            Ok(TransportOutcome::Response(ResponseApdu {
                body: Vec::new(),
                sw1,
                sw2,
            }))
        }
    }

    // A 4-digit PIN below the card's EF.AOD minLength (5) is refused with zero APDUs.
    let mut short_card = Recorder {
        plain: None,
        credential: None,
    };
    let short_pin = Pin1::reconstruct(UnvalidatedSecret::from_owned_bytes(FOUR_DIGITS.to_vec()))
        .expect("valid Pin1");
    assert!(matches!(
        short_card.verify_pin1_with_parameters(&params, short_pin),
        Err(super::AuthError::PinLength(_))
    ));
    assert!(short_card.plain.is_none());
    assert!(short_card.credential.is_none());

    // A 5-digit PIN transmits P2=84 with an 8-byte FF-padded body.
    let mut card = Recorder {
        plain: None,
        credential: None,
    };
    let pin = Pin1::reconstruct(UnvalidatedSecret::from_owned_bytes(FIVE_DIGITS.to_vec()))
        .expect("valid Pin1");
    assert_eq!(
        card.verify_pin1_with_parameters(&params, pin)
            .expect("verify succeeds"),
        VerifyOutcome::Ok
    );
    assert_eq!(
        card.plain,
        Some(vec![
            ApduClass::Plain.as_byte(),
            VERIFY_INS,
            VERIFY_P1,
            CUSTOM_REF
        ])
    );
    let wire = card.credential.expect("credential transmitted");
    assert_eq!(wire.len(), HEADER_AND_LC_LEN + usize::from(CUSTOM_STORED));
    assert_eq!(
        &wire[..HEADER_AND_LC_LEN],
        &[
            ApduClass::Plain.as_byte(),
            VERIFY_INS,
            VERIFY_P1,
            CUSTOM_REF,
            CUSTOM_STORED
        ]
    );
    assert_eq!(
        &wire[HEADER_AND_LC_LEN..HEADER_AND_LC_LEN + FIVE_DIGITS.len()],
        FIVE_DIGITS
    );
    assert!(
        wire[HEADER_AND_LC_LEN + FIVE_DIGITS.len()..]
            .iter()
            .all(|&byte| byte == CUSTOM_PAD)
    );
}
