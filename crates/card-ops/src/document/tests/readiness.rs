// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{CARD_A, CARD_B, FIRST, Inventory, SWAPPED, auth_for_key, occupied, ready};
use crate::document::{AuthenticationReadiness, Discovery, LocalDocumentReader};
use refineid_cms::testkit::{TestCurve, TestKey};
use std::cell::RefCell;

#[test]
fn a_mute_final_observation_withdraws_only_that_source() {
    let a = occupied("Contact", FIRST);
    let b = occupied("Other", FIRST);
    let mut reader =
        LocalDocumentReader::new(Inventory(RefCell::new(Some(vec![a.clone(), b.clone()]))));
    let registry = reader
        .refresh_with(|backend, _| {
            let mut mute = a.clone();
            mute.card_mute = true;
            *backend.0.borrow_mut() = Some(vec![mute, b.clone()]);
            Some(ready(CARD_A))
        })
        .expect("discovery");
    let sources = registry.documents()[0].sources();
    let first = sources[0].insertion().clone();
    assert!(registry.eligible_authentication(&first).is_none());
    assert!(
        registry
            .eligible_authentication(sources[1].insertion())
            .is_some()
    );
    *reader.backend.0.borrow_mut() = Some(vec![a, b]);
    let registry = reader.refresh_with(|_, _| None).expect("same insertion");
    assert!(registry.eligible_authentication(&first).is_some());
}

#[test]
fn the_leaf_determines_capabilities_even_before_activation() {
    use crate::document::AuthenticationKey;
    use refineid_cms::x509::EcCurve;
    let card = occupied("Contact", FIRST);
    let mut reader = LocalDocumentReader::new(Inventory(RefCell::new(Some(vec![card]))));
    let registry = reader
        .refresh_with(|_, _| {
            let mut auth = ready(CARD_A);
            auth.readiness = AuthenticationReadiness::AwaitingActivation;
            auth.certificate = super::super::AuthenticationLeaf::from_certificate(auth_for_key(
                CARD_A,
                &TestKey::derive(TestCurve::P256, b"setup-key"),
            ));
            Some(auth)
        })
        .expect("discovery");
    let document = &registry.documents()[0];
    assert!(
        matches!(document.capabilities().authentication_key(), Some(AuthenticationKey::Ec(key)) if key.curve() == EcCurve::Secp256r1)
    );
    let setup = document.sources()[0].insertion().clone();
    assert!(registry.eligible_authentication(&setup).is_none());
    *reader.backend.0.borrow_mut() = Some(vec![occupied("Contact", SWAPPED)]);
    let registry = reader
        .refresh_with(|_, _| {
            let mut auth = ready(CARD_B);
            auth.certificate = super::super::AuthenticationLeaf::from_certificate(auth_for_key(
                CARD_B,
                &TestKey::rsa_2048(),
            ));
            Some(auth)
        })
        .expect("replacement");
    assert!(registry.resolve(&setup).is_none());
    const TEST_RSA_BITS: usize = 2048;
    assert!(
        matches!(registry.documents()[0].capabilities().authentication_key(), Some(AuthenticationKey::Rsa(key)) if key.modulus.bit_length() == TEST_RSA_BITS)
    );
}

#[test]
fn interrupted_readiness_retires_the_bundle_until_issuer_discovery() {
    use refineid_apdu::{
        CardTransport, CommandApdu, CredentialCommand, ResponseApdu, StatusWord, TransportOutcome,
    };
    struct NoIssuers {
        credential_sent: bool,
    }
    impl CardTransport for NoIssuers {
        type Error = &'static str;
        fn transmit(&mut self, _: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
            let [sw1, sw2] = StatusWord::FileNotFound.as_u16().to_be_bytes();
            Ok(TransportOutcome::Response(ResponseApdu {
                body: Vec::new(),
                sw1,
                sw2,
            }))
        }
        fn transmit_credential(
            &mut self,
            _: CredentialCommand,
        ) -> Result<TransportOutcome, Self::Error> {
            self.credential_sent = true;
            Err("unexpected credential")
        }
    }
    let card = occupied("Contact", FIRST);
    let mut reader = LocalDocumentReader::new(Inventory(RefCell::new(Some(vec![card]))));
    let registry = reader
        .refresh_observations(
            |_, _| {
                let offer = ready(CARD_A).into_offer()?;
                let mut card = NoIssuers {
                    credential_sent: false,
                };
                let bundle = offer
                    .into_bundle(&mut card, &[])
                    .expect("missing issuer directory is non-fatal");
                assert!(!card.credential_sent);
                Some(Discovery::Ready(
                    crate::document::DocumentKind::FinnishCitizenV40,
                    bundle,
                ))
            },
            |_, _, _| None,
        )
        .expect("discovery");
    let source = registry.documents()[0].sources()[0].insertion().clone();
    assert!(registry.eligible_bundle(&source).is_some());
    let registry = reader.refresh_with(|_, _| None).expect("ready");
    assert!(registry.eligible_bundle(&source).is_some());
    let registry = reader
        .refresh_observations(|_, _| None, |_, _, _| None)
        .expect("interrupted");
    assert!(registry.eligible_bundle(&source).is_none());
    let registry = reader.refresh_with(|_, _| None).expect("ready again");
    assert!(registry.eligible_authentication(&source).is_some());
    assert!(registry.eligible_bundle(&source).is_none());
}
