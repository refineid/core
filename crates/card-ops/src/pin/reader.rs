// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Local maintenance binds a command to the original insertion. A phone
//! offer is never a maintenance source, even for the same certificate.

use super::{
    ActivationCardContext, CardPinError, PinManagementCardContext, contactless::ContactlessSource,
    prompt::Prompt, re_verify_session,
};
use crate::backend::{CardOpsBackend, PinSequenceTransport};
use core::fmt::{Debug, Display};
use refineid_apdu::TransportErrorExt;
use refineid_pcsc::{CardInsertion, DocumentSession, ReaderAccessCap};
use refineid_remote::DocumentReader;

pub(super) fn confirm<B: CardOpsBackend>(
    backend: &B,
    insertion: &CardInsertion,
) -> Result<(), CardPinError> {
    if insertion.events_unchanged(backend).map_err(B::map_error)? {
        Ok(())
    } else {
        Err(CardPinError::CardSessionRevoked {
            reason: "card insertion changed".to_owned(),
        })
    }
}

pub(super) trait Selected {
    fn source(&self) -> &CardInsertion;
    fn prompt(&self) -> &Prompt;
}

impl Selected for PinManagementCardContext {
    fn source(&self) -> &CardInsertion {
        self.insertion()
    }
    fn prompt(&self) -> &Prompt {
        &self.session.prompt
    }
}

impl Selected for ActivationCardContext {
    fn source(&self) -> &CardInsertion {
        self.insertion()
    }
    fn prompt(&self) -> &Prompt {
        &self.session.prompt
    }
}

impl Selected for ContactlessSource {
    fn prompt(&self) -> &Prompt {
        &self.prompt
    }
    fn source(&self) -> &CardInsertion {
        &self.insertion
    }
}

pub(super) trait Maintenance: Sized {
    type Selection: Selected;
    type Output;
    fn confirmed_activation(
        _result: &Result<Self::Output, CardPinError>,
    ) -> Option<super::ActivationTarget> {
        None
    }
    fn apply<E: Debug + Display + TransportErrorExt>(
        self,
        ctx: &Self::Selection,
        tx: &mut PinSequenceTransport<'_, E>,
        recheck: impl Fn() -> Result<(), CardPinError>,
    ) -> Result<Self::Output, CardPinError>;
}

struct MaintenanceReader<'a, B: CardOpsBackend, M: Maintenance> {
    channel: Option<B::Transport>,
    backend: &'a B,
    selected: &'a M::Selection,
}

impl<B: CardOpsBackend, M: Maintenance> DocumentReader for MaintenanceReader<'_, B, M> {
    type Request = M;
    type Output = M::Output;
    type Error = CardPinError;

    fn execute(&mut self, command: M) -> Result<Self::Output, Self::Error> {
        let insertion = self.selected.source();
        let _dispatch = self.selected.prompt().dispatch()?;
        let channel = self
            .channel
            .take()
            .ok_or_else(|| CardPinError::CardSessionRevoked {
                reason: "connection already consumed".to_owned(),
            })?;
        // The transaction must withhold its result on a failed reset.
        // Preserve only which activation writes the card acknowledged.
        let mut confirmed = None;
        self.backend
            .run_pin_sequence(channel, |tx| {
                // Check after acquiring the exclusive transaction. Never retry
                // or turn a completed mutation into a stale-selection error.
                confirm(self.backend, insertion)?;
                let result = command.apply(self.selected, tx, || confirm(self.backend, insertion));
                confirmed = M::confirmed_activation(&result);
                result
            })
            .map_err(|error| {
                let cause = B::map_error(error);
                match confirmed {
                    Some(slots) => CardPinError::ActivationCleanup {
                        confirmed: slots,
                        cause: Box::new(cause),
                    },
                    None => cause,
                }
            })?
    }
}

pub(super) fn perform<B: CardOpsBackend, M: Maintenance>(
    backend: &B,
    selected: &M::Selection,
    command: M,
) -> Result<M::Output, CardPinError> {
    selected.prompt().check()?;
    let channel = backend
        .open_exclusive(selected.source().reader(), ReaderAccessCap::PinSequence)
        .map_err(B::map_error)?;
    perform_on(backend, channel, selected, command)
}

pub(super) fn perform_on<B: CardOpsBackend, M: Maintenance>(
    backend: &B,
    channel: B::Transport,
    selected: &M::Selection,
    command: M,
) -> Result<M::Output, CardPinError> {
    MaintenanceReader::<B, M> {
        backend,
        selected,
        channel: Some(channel),
    }
    .bind(command)
    .run()
}

// A read-only probe returns evidence for prompting. It cannot grant a write.
struct Gate<'a, B, F> {
    backend: &'a B,
    session: &'a super::BoundCardSession,
    read: F,
}

impl<B, F, R> DocumentReader for Gate<'_, B, F>
where
    B: CardOpsBackend,
    F: Fn(<B::Transport as DocumentSession>::Channel<'_>) -> Result<R, CardPinError>,
{
    type Request = ();
    type Output = R;
    type Error = CardPinError;

    fn execute(&mut self, _: Self::Request) -> Result<R, Self::Error> {
        let session = self.session;
        let source = session.insertion();
        session.prompt.check()?;
        confirm(self.backend, source)?;
        let card = self
            .backend
            .open_session(source.reader(), ReaderAccessCap::Read)
            .map_err(B::map_error)?;
        let result = card
            .read_document(|mut tx| {
                re_verify_session(&mut tx, &session.token)?;
                session.prompt.check()?;
                (self.read)(tx)
            })
            .map_err(B::map_error)??;
        confirm(self.backend, source)?;
        session.prompt.check()?;
        Ok(result)
    }
}

pub(super) fn read_gate<B: CardOpsBackend, R>(
    backend: &B,
    session: &super::BoundCardSession,
    read: impl Fn(<B::Transport as DocumentSession>::Channel<'_>) -> Result<R, CardPinError>,
) -> Result<R, CardPinError> {
    Gate {
        backend,
        session,
        read,
    }
    .bind(())
    .run()
}
