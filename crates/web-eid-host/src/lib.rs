// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! One Web eID browser login. The desktop supplies its origin consent
//! surface, native key provider and paired-phone transport. Core owns the
//! authentication request, selection, proof verification and wire format.
//! No caller-supplied digest, signing certificate, PIN or generic sign API.

mod binding;
mod messaging;
use binding::Proof;
pub use messaging::serve;

use refineid_atr::fineid::CitizenNfc;
use refineid_card_ops::document::{
    DocumentKind, DocumentRegistry, LocalDocumentReader, PublishedSource, RemoteOffer, RemoteSource,
};
use refineid_cms::x509::{OwnedCert, UnvalidatedSignature};
use refineid_digest::{Sha256, Sha384};
use refineid_pace::Can;
use refineid_pcsc::{CardInsertion, PcscBackend, ReaderBackend};
use refineid_rapp::CardOperation;
use refineid_web_eid::{Challenge, Origin};

/// A finite set of outcomes. Never forward provider or parser diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Failure {
    /// Browser request outside the authentication protocol.
    Invalid,
    /// Holder declined or the browser disconnected.
    Cancelled,
    /// No single current credential, or provider/proof failure.
    Unavailable,
    /// Another interactive request is already in progress.
    Busy,
}

/// The exact Web eID authentication operation selected by Core.
#[derive(Clone, Copy)]
pub enum LoginDigest {
    /// RS256, PKCS#1 v1.5.
    Rs256(Sha256),
    /// ES256, native raw r || s.
    Es256(Sha256),
    /// ES384, native raw r || s.
    Es384(Sha384),
}

/// Platform I/O for a single request. Only the original source may sign.
/// Never repeat an interactive call or try another provider on failure.
pub trait Platform {
    /// Check the browser pipe and operation lifetime.
    fn active(&self) -> bool;

    /// A locally stored access number, for citizen NFC only.
    fn access_number(&self, profile: CitizenNfc) -> Option<Can>;

    /// Read the current confirmed offer without dialing. Core checks the
    /// original offer again before releasing a phone response.
    fn phone(&self) -> Option<RemoteOffer>;

    /// Show the exact site and obtain approval for this login. The provider
    /// can do both in its own PIN prompt. A cached PIN is not approval.
    ///
    /// # Errors
    /// Refuse a changed key or insertion, cancellation and short output.
    fn sign_local(&self, login: LocalLogin<'_>, signature: &mut [u8]) -> Result<(), Failure>;

    /// Deliver only a WebEidAuthenticate request to the selected phone.
    /// The phone owns the approval dialog and the card credentials.
    ///
    /// # Errors
    /// Refuse a changed offer, incomplete response or lost session.
    fn sign_phone(
        &self,
        source: &RemoteSource,
        operation: CardOperation,
        signature: &mut [u8],
    ) -> Result<(), Failure>;
}

struct Request<'a> {
    origin: Origin<'a>,
    challenge: Challenge<'a>,
}

struct Login<'a> {
    source: PublishedSource,
    leaf: OwnedCert,
    kind: DocumentKind,
    proof: Proof,
    origin: Origin<'a>,
}

impl<'a> Request<'a> {
    fn select(self, registry: &DocumentRegistry) -> Result<Login<'a>, Failure> {
        if registry.has_ambiguous_slots() {
            return Err(Failure::Unavailable);
        }
        let [document] = registry.documents() else {
            return Err(Failure::Unavailable);
        };
        let source = registry
            .authenticate(document)
            .ok_or(Failure::Unavailable)?;
        let key = document
            .capabilities()
            .authentication_key()
            .ok_or(Failure::Unavailable)?;
        Ok(Login {
            source: source.publication(),
            leaf: document.authentication_certificate().clone(),
            kind: document.kind(),
            proof: Proof::bind(key, self.origin, self.challenge)?,
            origin: self.origin,
        })
    }

    fn authenticate(self, platform: &impl Platform) -> Result<messaging::Token, Failure> {
        active(platform)?;
        let mut reader = LocalDocumentReader::authentication_snapshot(PcscBackend, |profile| {
            platform.access_number(profile)
        })
        .map_err(|_| Failure::Unavailable)?;
        self.complete(&mut reader, platform)
    }

    fn complete<B: ReaderBackend>(
        self,
        reader: &mut LocalDocumentReader<B>,
        platform: &impl Platform,
    ) -> Result<messaging::Token, Failure> {
        active(platform)?;
        if let Some(scan) = reader.begin_remote() {
            let offer = platform.phone().ok_or(Failure::Unavailable)?;
            if !reader
                .finish_remote(scan, Some(&offer))
                .map_err(|_| Failure::Unavailable)?
            {
                return Err(Failure::Unavailable);
            }
        }
        let login = self.select(reader.registry())?;
        active(platform)?;
        let mut signature = vec![0; login.proof.width()];
        let route = login
            .current(reader, platform)?
            .bind(Route::Local, Route::Phone);
        route.sign(&login, platform, &mut signature)?;
        if let Route::Phone(source) = route {
            active(platform)?;
            let scan = reader.begin_remote().ok_or(Failure::Unavailable)?;
            let live = platform.phone();
            if !reader
                .confirm_remote(scan, &source, live.as_ref())
                .map_err(|_| Failure::Unavailable)?
            {
                return Err(Failure::Unavailable);
            }
        }
        let _still_selected = login.current(reader, platform)?;
        let verified = login.verified(&signature)?;
        active(platform)?;
        Ok(verified)
    }
}

fn active(platform: &impl Platform) -> Result<(), Failure> {
    if platform.active() {
        Ok(())
    } else {
        Err(Failure::Cancelled)
    }
}

/// A single, already selected local login. The displayed origin and the
/// digest come from the same challenge binding. Only Core constructs it.
pub struct LocalLogin<'a> {
    card: &'a CardInsertion,
    login: &'a Login<'a>,
}

impl LocalLogin<'_> {
    /// Current insertion selected by the registry.
    #[must_use]
    pub const fn insertion(&self) -> &CardInsertion {
        self.card
    }

    /// Profile used to select the native key provider.
    #[must_use]
    pub const fn kind(&self) -> DocumentKind {
        self.login.kind
    }

    /// Expected authentication certificate.
    #[must_use]
    pub const fn certificate(&self) -> &OwnedCert {
        &self.login.leaf
    }

    /// Canonical site to show to the holder.
    #[must_use]
    pub const fn origin(&self) -> Origin<'_> {
        self.login.origin
    }

    /// Only the origin- and challenge-bound digest.
    #[must_use]
    pub fn digest(&self) -> LoginDigest {
        self.login.proof.digest()
    }
}

enum Route {
    Local(CardInsertion),
    Phone(RemoteSource),
}

impl Route {
    fn sign(
        &self,
        login: &Login<'_>,
        platform: &impl Platform,
        signature: &mut [u8],
    ) -> Result<(), Failure> {
        match self {
            Self::Local(card) => platform.sign_local(LocalLogin { card, login }, signature),
            Self::Phone(source) => platform.sign_phone(
                source,
                login.proof.operation(login.origin, &login.leaf)?,
                signature,
            ),
        }
    }
}

impl Login<'_> {
    fn current(
        &self,
        reader: &mut LocalDocumentReader<impl ReaderBackend>,
        platform: &impl Platform,
    ) -> Result<refineid_card_ops::document::AuthenticationOperation, Failure> {
        reader.inventory().map_err(|_| Failure::Unavailable)?;
        active(platform)?;
        reader
            .registry()
            .authenticate_published(&self.source, &self.leaf)
            .ok_or(Failure::Unavailable)
    }

    fn verified(self, signature: &[u8]) -> Result<messaging::Token, Failure> {
        self.leaf
            .view()
            .spki
            .verify_digest_signature(self.proof.verifier(), UnvalidatedSignature::new(signature))
            .map_err(|_| Failure::Unavailable)?;
        Ok(messaging::Token::verified(
            &self.leaf,
            self.proof.jose(),
            signature,
        ))
    }
}
