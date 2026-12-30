// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Keep one PC/SC connection and one accepted control code across initial
//! inspection, guarded change and readback. A hot-plug invalidates the
//! handle. Never reconnect midway through an operation.

use super::{Error, Interface, ReaderControl, Setting, State};
use crate::backend::try_escape_codes;
use crate::{PcscError, ReaderId, establish_context};
use alloc::ffi::CString;
use pcsc::{Disposition, Protocols, ShareMode};

#[derive(Debug, Eq, PartialEq)]
enum TransportError {
    NoControlRoute,
    Device(pcsc::Error),
}

struct Link<'a> {
    card: &'a pcsc::Card,
    interface: Interface,
    route: Option<pcsc::ffi::DWORD>,
}

impl ReaderControl for Link<'_> {
    type Error = TransportError;
    fn exchange(
        &mut self,
        interface: Interface,
        request: &[u8],
        reply: &mut [u8],
    ) -> Result<usize, Self::Error> {
        if self.interface != interface {
            return Err(TransportError::Device(pcsc::Error::InvalidParameter));
        }
        transfer(&mut self.route, |code| {
            self.card
                .control(code, request, reply)
                .map(|response| response.len())
        })
    }
}

// Only the first status read can select a route. Once accepted, control
// errors on that handle are final, including "unsupported" on a SET.
fn transfer(
    route: &mut Option<pcsc::ffi::DWORD>,
    mut send: impl FnMut(pcsc::ffi::DWORD) -> Result<usize, pcsc::Error>,
) -> Result<usize, TransportError> {
    if let Some(code) = *route {
        return send(code).map_err(TransportError::Device);
    }
    let (code, used) = try_escape_codes(|code| send(code).map(|used| (code, used)))
        .map_err(TransportError::Device)?
        .ok_or(TransportError::NoControlRoute)?;
    *route = Some(code);
    Ok(used)
}

impl Setting {
    /// Inspect or change the mode of a selected PC/SC endpoint on Unix.
    /// Use the platform adapter directly on stacks with extra permissions.
    ///
    /// # Errors
    /// The reader must match this model and setting and positively confirm
    /// a change. A transport failure after a write is never retried.
    pub fn configure(
        self,
        reader: &ReaderId,
        desired: Option<State>,
    ) -> Result<State, Error<PcscError>> {
        if Interface::from_reader(reader.as_str()) != Some(self.interface()) {
            return Err(Error::Changed);
        }
        let name = CString::new(reader.as_str()).map_err(|_| Error::Changed)?;
        let ctx = establish_context().map_err(Error::Read)?;
        let mut card = ctx
            .connect(&name, ShareMode::Direct, Protocols::UNDEFINED)
            .map_err(|error| Error::Read(error.into()))?;
        let result = with_shared_fallback(
            &mut card,
            |card| self.on_connection(card, desired),
            |card| {
                card.reconnect(ShareMode::Shared, Protocols::ANY, Disposition::LeaveCard)
                    .map_err(|error| Error::Read(error.into()))
            },
        );
        let _ = card.disconnect(Disposition::LeaveCard);
        result
    }

    fn on_connection(
        self,
        card: &pcsc::Card,
        desired: Option<State>,
    ) -> Result<Option<State>, Error<PcscError>> {
        let mut link = Link {
            card,
            interface: self.interface(),
            route: None,
        };
        let result = self.read(&mut link).and_then(|current| match desired {
            Some(state) if state != current.state() => current.change(&mut link, state),
            _ => Ok(current),
        });
        match result {
            Ok(mode) => Ok(Some(mode.state())),
            Err(Error::Read(TransportError::NoControlRoute)) => Ok(None),
            Err(Error::Read(TransportError::Device(error))) => Err(Error::Read(error.into())),
            Err(Error::InvalidReport) => Err(Error::InvalidReport),
            Err(Error::Changed) => Err(Error::Changed),
            Err(Error::Unconfirmed) => Err(Error::Unconfirmed),
        }
    }
}

// Some stacks accept reader controls only on a shared handle. Switch
// modes on this handle only after the driver rejected every GET route.
// A new connection by reader name could silently target a replacement.
fn with_shared_fallback<C>(
    card: &mut C,
    probe: impl Fn(&C) -> Result<Option<State>, Error<PcscError>>,
    switch: impl FnOnce(&mut C) -> Result<(), Error<PcscError>>,
) -> Result<State, Error<PcscError>> {
    if let Some(state) = probe(card)? {
        return Ok(state);
    }
    switch(card)?;
    probe(card)?
        .ok_or_else(|| Error::Read(PcscError::Transport("reader control unavailable".into())))
}

#[cfg(test)]
mod tests;
