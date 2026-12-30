// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Host-owned local authentication. Each operation is bound to an admitted
//! leaf and insertion by the document registry. No host PIN enters this API.

use crate::ck::{self, CkRv};
use crate::sign::{
    AuthenticationSignature, CardSignInput, ECDSA_P384_SIGNATURE_BYTES, RSA3072_SIGNATURE_BYTES,
};
use refineid_atr::{Atr, fineid::CitizenNfc};
use refineid_cms::x509::OwnedCert;
use refineid_pace::Can;
use refineid_pcsc::CardInsertion;
use refineid_sign::Signature;
use std::sync::OnceLock;

pub use crate::sign::PlatformDigest;

/// Source of a local authentication container.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlatformCard {
    /// FINEID authentication by contact.
    Fineid,
    /// FINEID citizen authentication through PACE.
    CitizenNfc,
    /// Directory-discovered eID authentication.
    Directory,
}

/// A caller cannot mint an operation from an arbitrary public certificate.
pub struct PlatformKey {
    pub(crate) insertion: CardInsertion,
    pub(crate) card: PlatformCard,
    pub(crate) certificate: OwnedCert,
}

impl PlatformKey {
    /// Container family established by discovery.
    #[must_use]
    pub const fn card(&self) -> PlatformCard {
        self.card
    }
    /// Physical selection that must stay current across the native prompt.
    #[must_use]
    pub const fn insertion(&self) -> &CardInsertion {
        &self.insertion
    }
    /// Match this identity before requesting any PIN.
    #[must_use]
    pub const fn certificate(&self) -> &OwnedCert {
        &self.certificate
    }
}

/// A terminal result. Never fall back to collecting a PIN after a failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProviderError {
    /// User dismissed the native dialog.
    Cancelled,
    /// The key or card is no longer the selected one.
    Removed,
    /// The provider refused the credential.
    Incorrect,
    /// The card blocked its authentication PIN.
    Locked,
    /// The OS operation could not complete.
    Failed,
}

impl ProviderError {
    const fn status(self) -> CkRv {
        match self {
            Self::Cancelled => ck::CKR_FUNCTION_CANCELED,
            Self::Removed => ck::CKR_DEVICE_REMOVED,
            Self::Incorrect => ck::CKR_PIN_INCORRECT,
            Self::Locked => ck::CKR_PIN_LOCKED,
            Self::Failed => ck::CKR_DEVICE_ERROR,
        }
    }
}

/// Installed once by the host before exporting the PKCS#11 function table.
pub trait PlatformProvider: Sync {
    /// Claim local insertions at discovery, never after login.
    /// Both discovery callbacks must be local, noninteractive and must
    /// never wait for the module or another PKCS#11 call.
    fn handles(&self, atr: &Atr, card: PlatformCard, leaf: &OwnedCert) -> bool;
    /// Read local enrollment only for a recognized citizen presentation.
    fn access_number(&self, profile: CitizenNfc) -> Option<Can>;
    /// Sign once with platform UI outside the module lock.
    ///
    /// # Errors
    /// Return failure unless the entire mechanism-sized output was filled.
    fn sign(
        &self,
        key: &PlatformKey,
        input: &PlatformDigest,
        output: &mut [u8],
    ) -> Result<(), ProviderError>;
}

static PROVIDER: OnceLock<&'static dyn PlatformProvider> = OnceLock::new();

/// Install the host's immutable local provider. Repeated entry point
/// lookups leave the original binding intact.
pub fn install(provider: &'static dyn PlatformProvider) {
    let _ = PROVIDER.set(provider);
}

pub(crate) fn installed() -> Option<&'static dyn PlatformProvider> {
    PROVIDER.get().copied()
}

pub(crate) struct PlatformReader(pub(crate) PlatformKey);
impl refineid_card_ops::document::DocumentReader for PlatformReader {
    type Request = CardSignInput;
    type Output = AuthenticationSignature;
    type Error = CkRv;

    fn execute(&mut self, request: CardSignInput) -> Result<AuthenticationSignature, CkRv> {
        let provider = installed().ok_or(ck::CKR_DEVICE_REMOVED)?;
        self.0.dispatch(provider, request.digest())
    }
}

pub(crate) fn access_number(profile: CitizenNfc) -> Option<Can> {
    discover(|p| p.access_number(profile)).flatten()
}

pub(crate) fn citizen_pad(atr: &Atr) -> bool {
    installed().is_some() && CitizenNfc::from_atr(atr).is_some()
}

// The module serializes discovery. Only the owning thread must reject
// synchronous re-entry. Never hold this mutex while invoking host code.
static DISCOVERING: std::sync::Mutex<Option<std::thread::ThreadId>> = std::sync::Mutex::new(None);

pub(crate) fn in_discovery() -> bool {
    installed().is_some()
        && DISCOVERING
            .lock()
            .is_ok_and(|owner| *owner == Some(std::thread::current().id()))
}

fn discover<T>(call: impl FnOnce(&dyn PlatformProvider) -> T) -> Option<T> {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            if let Ok(mut owner) = DISCOVERING.lock() {
                *owner = None;
            }
        }
    }
    let provider = installed()?;
    {
        let mut owner = DISCOVERING.lock().ok()?;
        if owner.is_some() {
            return None;
        }
        *owner = Some(std::thread::current().id());
    }
    let _reset = Reset;
    Some(call(provider))
}

pub(crate) fn handles(atr: &Atr, card: PlatformCard, leaf: &OwnedCert) -> bool {
    discover(|provider| provider.handles(atr, card, leaf)).unwrap_or(false)
}

impl PlatformKey {
    fn dispatch(
        &self,
        provider: &dyn PlatformProvider,
        input: &PlatformDigest,
    ) -> Result<AuthenticationSignature, CkRv> {
        let len = match input {
            PlatformDigest::EcdsaP384(_) => ECDSA_P384_SIGNATURE_BYTES,
            PlatformDigest::RsaSha256(_) | PlatformDigest::RsaPssSha256(_) => {
                RSA3072_SIGNATURE_BYTES
            }
        };
        let mut output = vec![0; len];
        provider
            .sign(self, input, &mut output)
            .map_err(ProviderError::status)?;
        match input {
            PlatformDigest::EcdsaP384(_) => {
                Signature::from_card_bytes(output).map(AuthenticationSignature::EcdsaP384)
            }
            PlatformDigest::RsaSha256(_) => {
                Signature::from_card_bytes(output).map(AuthenticationSignature::RsaSha256)
            }
            PlatformDigest::RsaPssSha256(_) => {
                Signature::from_card_bytes(output).map(AuthenticationSignature::RsaPssSha256)
            }
        }
        .map_err(|_| ck::CKR_DEVICE_ERROR)
    }
}

#[cfg(test)]
mod tests;
