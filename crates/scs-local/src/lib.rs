// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Local document signing for one SCS exchange. The registry selects the
//! insertion. No PC/SC lock is held while the holder considers the request.

mod credential;
use credential::{Credential, read_credential};

use std::sync::{Mutex, OnceLock};
use std::time::SystemTime;

use refineid_apdu::{CardTransport, CommandApdu, CredentialCommand, PinRetries, TransportOutcome};
use refineid_auth::{
    AuthError, Pin1, Pin2, PinOps as _, RetryFloorRefusal, UnvalidatedSecret, VerifyOutcome,
};
use refineid_card_ops::document::{DocumentKind, IssuerPath, LocalDocumentReader, PublishedSource};
use refineid_cms::x509::{EcCurve, OwnedCert, PublicKeyAlgorithm, UnvalidatedSignature};
use refineid_digest::Digest;
use refineid_pcsc::{
    CardInsertion, DocumentSession as _, PcscBackend, PcscError, ReaderAccessCap,
    ReaderBackend as _,
};
use refineid_scs::{
    BackendFailure, SignOperation, SignPurpose, SignRequest, SigningBackend, TransactionManager,
    VerifiedReply, http,
};
use refineid_sign::dispatch::{Padding, PrehashedRequest, SigningKeyProfile};
use refineid_sign::{QualifiedUnlockError, SignOps as _, SignScheme};

/// Local feedback only. Never return retry counters to the HTTP caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinFailure {
    /// PIN syntax rejected before contacting the card.
    Invalid,
    /// Card rejected the credential and reported attempts left.
    Wrong(PinRetries),
    /// Card reported a blocked or exhausted credential.
    Blocked,
    /// Core protected the last attempt without submitting a PIN.
    Protected(PinRetries),
    /// Verification status is unknown. Never retry automatically.
    Unavailable,
}

impl PinFailure {
    const fn card(outcome: VerifyOutcome) -> Self {
        match outcome {
            VerifyOutcome::WrongPin { retries_left } if !retries_left.is_exhausted() => {
                Self::Wrong(retries_left)
            }
            VerifyOutcome::WrongPin { .. } | VerifyOutcome::Locked => Self::Blocked,
            _ => Self::Unavailable,
        }
    }

    const fn verification<E>(error: &AuthError<E>) -> Self {
        match error {
            AuthError::RetryFloor(RetryFloorRefusal::TriesBelowFloor { remaining, .. }) => {
                Self::Protected(*remaining)
            }
            _ => Self::Unavailable,
        }
    }
}

// Recheck at the APDU boundary, including after Core's retry counter probe.
// Never interrupt or replay a command that the transport has already accepted.
struct Authorized<'a, T, C> {
    card: T,
    active: &'a C,
}

impl<T: CardTransport<Error = PcscError>, C: Fn() -> bool> CardTransport for Authorized<'_, T, C> {
    type Error = PcscError;

    fn transmit(&mut self, command: &CommandApdu) -> Result<TransportOutcome, PcscError> {
        if !(self.active)() {
            return Err(PcscError::Transport("SCS request cancelled".into()));
        }
        self.card.transmit(command)
    }

    fn transmit_credential(
        &mut self,
        command: CredentialCommand,
    ) -> Result<TransportOutcome, PcscError> {
        if !(self.active)() {
            return Err(PcscError::Transport("SCS request cancelled".into()));
        }
        self.card.transmit_credential(command)
    }
}

/// Host reader removals also invalidate PC/SC counters that repeat on reattachment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReaderGeneration(u64);

impl ReaderGeneration {
    /// Take a snapshot of the device removal count for this listener.
    #[must_use]
    pub const fn observed(count: u64) -> Self {
        Self(count)
    }
}

/// Only the selected insertion can supply either key. The authentication
/// leaf identifies the document even on a qualified signing request.
#[derive(Clone)]
struct Selection {
    insertion: CardInsertion,
    source: PublishedSource,
    identity: OwnedCert,
    purpose: SignPurpose,
    kind: DocumentKind,
    credential: Credential,
    leaf: OwnedCert,
}

impl Selection {
    fn discover(
        reader: &mut LocalDocumentReader<PcscBackend>,
        purpose: SignPurpose,
        active: &impl Fn() -> bool,
        feedback: &OnceLock<PinFailure>,
    ) -> Option<(Self, IssuerPath)> {
        if !active() {
            return None;
        }
        let registry = reader.refresh().ok()?;
        let [document] = registry.documents() else {
            return None;
        };
        if !matches!(document.sources(), [_])
            || !registry.unresolved().is_empty()
            || !registry.passports().is_empty()
            || registry.has_ambiguous_slots()
        {
            return None;
        }
        let kind = document.kind();
        let source = registry.authenticate(document)?.publication();
        let insertion = source.insertion()?;
        let identity = registry.eligible_authentication(insertion)?;
        let card = PcscBackend
            .open_session(insertion.reader(), ReaderAccessCap::Read)
            .ok()?;
        let (leaf, credential, issuers) = card
            .read_document(|card| {
                let mut tx = Authorized { card, active };
                let (leaf, credential) =
                    read_credential(&mut tx, kind, identity, purpose, feedback)?;
                let issuers = credential.issuers(&mut tx, &leaf, purpose)?;
                Some((leaf, credential, issuers))
            })
            .ok()??;
        if !insertion.events_unchanged(&PcscBackend).ok()? {
            return None;
        }
        Some((
            Self {
                insertion: insertion.clone(),
                source,
                identity: identity.clone(),
                kind,
                credential,
                purpose,
                leaf,
            },
            issuers,
        ))
    }

    fn current(&self) -> bool {
        matches!(self.insertion.events_unchanged(&PcscBackend), Ok(true))
    }
}

fn unavailable() -> BackendFailure {
    BackendFailure::SigningUnavailable("Local card unavailable".into())
}

fn refused() -> BackendFailure {
    BackendFailure::CredentialRefused("Request declined".into())
}

fn operation(request: &SignRequest<'_>) -> Option<PrehashedRequest> {
    let key = match request.expected_leaf().view().spki.algorithm() {
        PublicKeyAlgorithm::Rsa { .. } => SigningKeyProfile::Rsa { allow_pss: false },
        PublicKeyAlgorithm::Ec(EcCurve::Secp384r1) => SigningKeyProfile::EcP384,
        _ => return None,
    };
    // For CMS the card signs the attributes, which bind the document digest.
    let digest = match request.hash().digest(request.message().as_bytes()) {
        Digest::Sha256(hash) => hash.into(),
        Digest::Sha384(hash) => hash.into(),
        Digest::Sha512(hash) => hash.into(),
        Digest::Sha1(_) => return None,
    };
    PrehashedRequest::select(key, Padding::Default, digest)
}

/// Core serializes signing flights. Keep the same registry across the two
/// halves of a JWT transaction so reinsertion cannot renew consent.
#[derive(Default)]
pub struct LocalService {
    transactions: TransactionManager,
    pending: Mutex<Option<(ReaderGeneration, Selection)>>,
}

impl core::fmt::Debug for LocalService {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        out.debug_struct("LocalService").finish_non_exhaustive()
    }
}

impl LocalService {
    /// Serve one exchange. A JSON signature stands alone. In the transaction
    /// flow only a signed handshake can establish the physical insertion.
    /// `active` must check cancellation and the current host generation against
    /// `generation` without re-entering the reader. Inventory is read-only.
    /// Check before every credential and signing APDU.
    pub fn dispatch(
        &self,
        exchange: &http::Exchange,
        generation: ReaderGeneration,
        prompt: impl Fn(&SignRequest<'_>) -> Option<UnvalidatedSecret> + Send + Sync,
        active: impl Fn() -> bool + Send + Sync,
    ) -> (Vec<u8>, Option<PinFailure>) {
        let direct = exchange
            .request
            .content_type
            .as_deref()
            .and_then(|value| value.split(';').next())
            .is_some_and(|media| media.trim().eq_ignore_ascii_case("application/json"));
        let backend = LocalSigner {
            service: self,
            generation,
            direct,
            selected: OnceLock::new(),
            failure: OnceLock::new(),
            prompt,
            active,
        };
        let response = refineid_scs::dispatch(
            &exchange.request,
            &exchange.body,
            SystemTime::now(),
            &backend,
            &self.transactions,
        );
        (response, backend.failure.into_inner())
    }

    fn resume(&self, selected: &Selection, generation: ReaderGeneration) -> bool {
        let Some((previous, initial)) = take_pending(&self.pending) else {
            return false;
        };
        previous == generation
            && initial.insertion == selected.insertion
            && initial.purpose == selected.purpose
            && initial.credential == selected.credential
            && initial.leaf == selected.leaf
            && LocalDocumentReader::with_workstation(|reader| {
                reader
                    .registry()
                    .authenticate_published(&initial.source, &initial.identity)
                    .is_some()
            })
    }
}

impl Selection {
    fn recheck(&self, reader: &mut LocalDocumentReader<PcscBackend>) -> bool {
        let Ok(registry) = reader.refresh() else {
            return false;
        };
        registry.unresolved().is_empty()
            && registry.passports().is_empty()
            && !registry.has_ambiguous_slots()
            && matches!(registry.documents(), [document] if matches!(document.sources(), [_]))
            && registry
                .authenticate_published(&self.source, &self.identity)
                .is_some()
    }
}

fn take_pending<T>(slot: &Mutex<Option<T>>) -> Option<T> {
    slot.lock().ok()?.take()
}

struct LocalSigner<'s, P, C> {
    service: &'s LocalService,
    generation: ReaderGeneration,
    direct: bool,
    selected: OnceLock<Selection>,
    failure: OnceLock<PinFailure>,
    prompt: P,
    active: C,
}

impl<P, C> SigningBackend for LocalSigner<'_, P, C>
where
    P: Fn(&SignRequest<'_>) -> Option<UnvalidatedSecret> + Send + Sync,
    C: Fn() -> bool + Send + Sync,
{
    fn certificate_chain(&self, purpose: SignPurpose) -> Vec<OwnedCert> {
        if !(self.active)() {
            return Vec::new();
        }
        let Some((selected, issuers)) = LocalDocumentReader::with_workstation(|reader| {
            Selection::discover(reader, purpose, &self.active, &self.failure)
        }) else {
            return Vec::new();
        };
        let mut chain = vec![selected.leaf.clone()];
        chain.extend_from_slice(issuers.intermediates());
        if self.selected.set(selected).is_err() {
            return Vec::new();
        }
        chain
    }

    fn sign<'a>(&self, request: &'a SignRequest<'a>) -> Result<VerifiedReply<'a>, BackendFailure> {
        let selected = self.selected.get().ok_or_else(unavailable)?;
        if selected.purpose != request.purpose()
            || request.expected_leaf() != &selected.leaf
            || !selected.current()
            || !(self.active)()
        {
            return Err(unavailable());
        }
        let begin = request.operation() == SignOperation::BeginHandshake;
        if !begin && !self.direct && !self.service.resume(selected, self.generation) {
            return Err(unavailable());
        }
        let operation = operation(request).ok_or_else(unavailable)?;
        let secret = (self.prompt)(request).ok_or_else(refused)?;
        // No prompt or network work inside this scope. Serialize the final
        // publication check and card transaction against host inventory changes.
        LocalDocumentReader::with_workstation(|reader| {
            if !(self.active)() || !selected.current() || !selected.recheck(reader) {
                return Err(refused());
            }
            let card = PcscBackend
                .open_session(selected.insertion.reader(), ReaderAccessCap::PinSequence)
                .map_err(|_| unavailable())?;
            let signature = card
                .pin_sequence(|card| {
                    let mut tx = Authorized {
                        card,
                        active: &self.active,
                    };
                    let (live, credential) = read_credential(
                        &mut tx,
                        selected.kind,
                        &selected.identity,
                        selected.purpose,
                        &self.failure,
                    )
                    .ok_or_else(unavailable)?;
                    if &live != request.expected_leaf()
                        || credential != selected.credential
                        || !selected.current()
                    {
                        return Err(unavailable());
                    }
                    let scheme = credential.scheme();
                    let profile = SignScheme::from(scheme);
                    if !(self.active)() {
                        return Err(refused());
                    }
                    let decline = |reason| {
                        let _ = self.failure.set(reason);
                        refused()
                    };
                    let key = match selected.purpose {
                        SignPurpose::Authentication => {
                            let pin = Pin1::reconstruct(secret)
                                .map_err(|_| decline(PinFailure::Invalid))?;
                            let verified = match &credential {
                                Credential::Authentication { pin: binding, .. } => {
                                    binding
                                        .parameters()
                                        .check_length(
                                            refineid_auth::CredentialRole::Pin1,
                                            pin.digit_count(),
                                        )
                                        .map_err(|_| decline(PinFailure::Invalid))?;
                                    tx.verify_pin1_with_parameters(&binding.parameters(), pin)
                                }
                                Credential::Fineid(_) => tx.verify_pin1_with_scheme(scheme, pin),
                                Credential::Qualified { .. } => return Err(unavailable()),
                            };
                            match verified {
                                Ok(VerifyOutcome::Ok) => {}
                                Ok(other) => return Err(decline(PinFailure::card(other))),
                                Err(error) => {
                                    return Err(decline(PinFailure::verification(&error)));
                                }
                            }
                            match credential {
                                Credential::Authentication { key, .. } => {
                                    tx.authentication_key_with_reference(profile, key)
                                }
                                Credential::Fineid(_) => tx.authentication_key(profile),
                                Credential::Qualified { .. } => return Err(unavailable()),
                            }
                        }
                        SignPurpose::Qualified => {
                            let pin = Pin2::reconstruct(secret)
                                .map_err(|_| decline(PinFailure::Invalid))?;
                            match credential {
                                Credential::Qualified {
                                    directory,
                                    pin: params,
                                } => {
                                    params
                                        .check_length(
                                            refineid_auth::CredentialRole::Pin2,
                                            pin.digit_count(),
                                        )
                                        .map_err(|_| decline(PinFailure::Invalid))?;
                                    tx.unlock_qualified_key_with_reference(
                                        profile,
                                        directory.sign_key_reference(),
                                        pin,
                                    )
                                }
                                Credential::Fineid(_) => tx.unlock_qualified_key(profile, pin),
                                Credential::Authentication { .. } => return Err(unavailable()),
                            }
                            .map_err(|error| {
                                decline(match error {
                                    QualifiedUnlockError::PinRefused(outcome) => {
                                        PinFailure::card(outcome)
                                    }
                                    QualifiedUnlockError::Verify(error) => {
                                        PinFailure::verification(&error)
                                    }
                                    _ => PinFailure::Unavailable,
                                })
                            })?
                        }
                    };
                    if !(self.active)() {
                        return Err(refused());
                    }
                    operation.execute(key).map_err(|_| unavailable())
                })
                .map_err(|_| unavailable())??;
            if !(self.active)() || !selected.current() {
                return Err(unavailable());
            }
            let reply = request.verify(UnvalidatedSignature::new(&signature.into_bytes()))?;
            if begin {
                *self.service.pending.lock().map_err(|_| unavailable())? =
                    Some((self.generation, selected.clone()));
            }
            Ok(reply)
        })
    }
}

#[cfg(test)]
mod tests;
