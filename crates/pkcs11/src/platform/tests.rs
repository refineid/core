// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    Atr, Can, CitizenNfc, OwnedCert, PlatformCard, PlatformDigest, PlatformKey, PlatformProvider,
    ProviderError, ck,
};
fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("test-certs")
            .join(name),
    )
    .expect("public test vector")
}
use refineid_pcsc::{ReaderId, ReaderInfo, SmartCardAdapter};
use std::sync::atomic::{AtomicUsize, Ordering};

struct Fake {
    calls: AtomicUsize,
    result: Result<(), ProviderError>,
}
impl PlatformProvider for Fake {
    fn handles(&self, _: &Atr, _: PlatformCard, _: &OwnedCert) -> bool {
        true
    }
    fn access_number(&self, _: CitizenNfc) -> Option<Can> {
        None
    }
    fn sign(
        &self,
        key: &PlatformKey,
        input: &PlatformDigest,
        output: &mut [u8],
    ) -> Result<(), ProviderError> {
        assert_eq!(key.insertion().reader().as_str(), "Synthetic");
        assert_eq!(key.card(), PlatformCard::CitizenNfc);
        assert!(matches!(input, PlatformDigest::RsaPssSha256(_)));
        self.calls.fetch_add(1, Ordering::Relaxed);
        self.result?;
        output.copy_from_slice(&fixture("pss-sha256.sig")[..]);
        Ok(())
    }
}

#[test]
fn native_signature_or_error_is_terminal() {
    let mut adapter = SmartCardAdapter::default();
    let slot = ReaderInfo {
        id: ReaderId::new("Synthetic".to_owned()),
        card_present: true,
        card_mute: false,
        card_events: 1,
    };
    adapter.observe(std::slice::from_ref(&slot));
    let key = PlatformKey {
        insertion: adapter.insertion(&slot.id).expect("present").clone(),
        card: PlatformCard::CitizenNfc,
        certificate: OwnedCert::from_der(&fixture("synthetic-rsa3072.der"))
            .expect("public fixture"),
    };
    let request = PlatformDigest::RsaPssSha256(refineid_digest::Sha256::of(
        b"RefineID synthetic TLS prehash test",
    ));
    for (result, status) in [
        (Err(ProviderError::Cancelled), ck::CKR_FUNCTION_CANCELED),
        (Err(ProviderError::Removed), ck::CKR_DEVICE_REMOVED),
        (Err(ProviderError::Incorrect), ck::CKR_PIN_INCORRECT),
        (Err(ProviderError::Locked), ck::CKR_PIN_LOCKED),
        (Err(ProviderError::Failed), ck::CKR_DEVICE_ERROR),
        (Ok(()), ck::CKR_OK),
    ] {
        let provider = Fake {
            calls: AtomicUsize::new(0),
            result,
        };
        let reply = key.dispatch(&provider, &request);
        assert_eq!(provider.calls.load(Ordering::Relaxed), 1);
        match reply {
            Ok(signature) => {
                assert_eq!(status, ck::CKR_OK);
                assert_eq!(signature.as_bytes(), &fixture("pss-sha256.sig")[..]);
            }
            Err(error) => assert_eq!(error, status),
        }
    }
}
