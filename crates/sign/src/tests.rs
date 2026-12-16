// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use refineid_apdu::{
    CardTransport, CommandApdu, CredentialCommand, ResponseApdu, StatusWord, TransportOutcome,
};
use refineid_pkcs15::{FileContent, FileEnd, PrivateKeyDirectory, PrivateKeyDirectoryRead};

use super::{
    ECDSA_P384_SIG_BYTES, KeyRef, KeyTarget, QualifiedSignSession, SHA384_LEN, SignOps, SignScheme,
    SigningKey,
};
use crate::commands::{MseSet, SignatureAlgRef};

const REKEYED_AUTH_KEY_REF: u8 = 0x03;
/// DER-encoded PKCS#15 PrivateECKey (`[0]` constructed) entry:
/// empty CommonObjectAttributes, CommonKeyAttributes with
/// `id = [11]`, `usage = sign | derive`, `keyReference = 03`,
/// and empty typeAttributes path.
const REKEYED_PRKDF_DER: &[u8] = &[
    0xA0,
    0x17,
    0x30,
    0x00,
    0x30,
    0x0B,
    0x04,
    0x01,
    0x11,
    0x03,
    0x03,
    0x07,
    0x20,
    0x80,
    0x02,
    0x01,
    REKEYED_AUTH_KEY_REF,
    0xA1,
    0x06,
    0x30,
    0x04,
    0x30,
    0x02,
    0x04,
    0x00,
];
const SIG_FILL: u8 = 0x5A;

#[derive(Clone, Copy)]
struct NeverTransmitting;

impl CardTransport for NeverTransmitting {
    type Error = &'static str;

    fn transmit(&mut self, _command: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
        Err("unexpected plain APDU")
    }

    fn transmit_credential(
        &mut self,
        _command: CredentialCommand,
    ) -> Result<TransportOutcome, Self::Error> {
        Err("unexpected credential APDU")
    }
}

struct RecordingSignCard {
    commands: Vec<Vec<u8>>,
    signature: Vec<u8>,
}

impl CardTransport for RecordingSignCard {
    type Error = &'static str;

    fn transmit(&mut self, command: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
        self.commands.push(command.as_bytes().to_vec());
        let [sw1, sw2] = StatusWord::Success.as_u16().to_be_bytes();
        let body = if self.commands.len() == THREE_COMMANDS {
            self.signature.clone()
        } else {
            Vec::new()
        };
        Ok(TransportOutcome::Response(ResponseApdu { body, sw1, sw2 }))
    }

    fn transmit_credential(
        &mut self,
        _command: CredentialCommand,
    ) -> Result<TransportOutcome, Self::Error> {
        Err("unexpected credential APDU")
    }
}

const THREE_COMMANDS: usize = 3;

#[test]
fn drive_chain_drives_estonian_qualified_key_with_default_reference() {
    let mut card = RecordingSignCard {
        commands: Vec::new(),
        signature: vec![SIG_FILL; ECDSA_P384_SIG_BYTES],
    };
    let key = SigningKey {
        transport: &mut card,
        scheme: SignScheme::Estonian,
        key: KeyTarget::Fixed(KeyRef::Sign),
    };
    let sig = key
        .sign_prehashed_sha384_ecdsa([SIG_FILL; SHA384_LEN])
        .expect("EstEID 2025 qualified key signs over PSO:HASH and PSO:CDS");
    assert_eq!(sig.as_bytes().len(), ECDSA_P384_SIG_BYTES);
    assert_eq!(card.commands.len(), THREE_COMMANDS);
    let expected_mse = MseSet {
        alg_ref: SignatureAlgRef::SHA384_ECDSA,
        key_ref: super::ESTONIAN_QUALIFIED_KEY_REF,
    }
    .into_apdu()
    .expect("MSE encodes");
    assert_eq!(card.commands[0], expected_mse.as_bytes());
}

#[test]
fn authentication_key_with_reference_passes_discovered_key_reference_to_mse_set() {
    let prkdf = match PrivateKeyDirectory::of(FileContent::from_read(
        REKEYED_PRKDF_DER.to_vec(),
        FileEnd::Confirmed,
    )) {
        PrivateKeyDirectoryRead::Parsed(prkdf) => Some(prkdf),
        PrivateKeyDirectoryRead::Incomplete | PrivateKeyDirectoryRead::Malformed => None,
    }
    .expect("PrKDF fixture must parse");
    let discovered = prkdf.entries()[0]
        .authentication_key_reference()
        .expect("PrKDF fixture carries authentication key reference");
    assert_eq!(discovered.as_u8(), REKEYED_AUTH_KEY_REF);

    let mut card = RecordingSignCard {
        commands: Vec::new(),
        signature: vec![SIG_FILL; ECDSA_P384_SIG_BYTES],
    };
    let sig = card
        .authentication_key_with_reference(SignScheme::Estonian, discovered)
        .sign_prehashed_sha384_ecdsa([SIG_FILL; SHA384_LEN])
        .expect("re-keyed Estonian signing succeeds");
    assert_eq!(sig.as_bytes().len(), ECDSA_P384_SIG_BYTES);
    assert_eq!(card.commands.len(), THREE_COMMANDS);
    let expected_mse = MseSet {
        alg_ref: SignatureAlgRef::SHA384_ECDSA,
        key_ref: REKEYED_AUTH_KEY_REF,
    }
    .into_apdu()
    .expect("MSE encodes");
    assert_eq!(card.commands[0], expected_mse.as_bytes());
}

#[test]
fn qualified_sign_session_is_neither_clone_nor_copy_nor_card_transport() {
    trait AmbiguousIfImplemented<Disambiguator, Marker> {
        fn marker() {}
    }

    impl<T: ?Sized, Marker> AmbiguousIfImplemented<(), Marker> for T {}

    struct CloneMarker;
    impl<T: Clone> AmbiguousIfImplemented<bool, CloneMarker> for T {}

    struct CopyMarker;
    impl<T: Copy> AmbiguousIfImplemented<bool, CopyMarker> for T {}

    struct TransportMarker;
    impl<T: CardTransport> AmbiguousIfImplemented<bool, TransportMarker> for T {}

    let _ =
        <QualifiedSignSession<NeverTransmitting> as AmbiguousIfImplemented<_, CloneMarker>>::marker;
    let _ =
        <QualifiedSignSession<NeverTransmitting> as AmbiguousIfImplemented<_, CopyMarker>>::marker;
    let _ = <QualifiedSignSession<NeverTransmitting> as AmbiguousIfImplemented<
        _,
        TransportMarker,
    >>::marker;
}
