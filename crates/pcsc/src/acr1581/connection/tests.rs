// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{Error, PcscError, TransportError, transfer, with_shared_fallback};
use std::cell::Cell;

#[test]
fn rejected_write_does_not_change_routes_or_connections() {
    let calls = Cell::new(0);
    let mut link = ();
    let result = with_shared_fallback(
        &mut link,
        |()| {
            let mut channel = None;
            let accepted = Cell::new(None);
            transfer(&mut channel, |code| {
                accepted.set(Some(code));
                Ok(0)
            })
            .map_err(|_| Error::Changed)?;
            assert_eq!(
                transfer(&mut channel, |code| {
                    assert_eq!(Some(code), accepted.get());
                    calls.set(calls.get() + 1);
                    Err(pcsc::Error::UnsupportedFeature)
                }),
                Err(TransportError::Device(pcsc::Error::UnsupportedFeature))
            );
            Err(Error::Unconfirmed)
        },
        |()| panic!("attempted to change the connection after a write"),
    );
    assert!(matches!(result, Err(Error::Unconfirmed)));
    assert_eq!(calls.get(), 1);
}

#[test]
fn loss_of_the_original_handle_never_selects_a_same_name_replacement() {
    let probes = Cell::new(0);
    let result = with_shared_fallback(
        &mut (),
        |()| {
            probes.set(probes.get() + 1);
            Ok(None)
        },
        |()| Err(Error::Read(pcsc::Error::ReaderUnavailable.into())),
    );
    assert!(matches!(
        result,
        Err(Error::Read(PcscError::Pcsc(pcsc::Error::ReaderUnavailable)))
    ));
    assert_eq!(probes.get(), 1);
}
