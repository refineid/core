// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use core::fmt::Display;

use serde::{Serialize, de::DeserializeOwned};
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::{
    Can, OpenedByCan, OpenedByPin1, OpenedByPin2, OpenedByPuk, PaceSession, Ssc, UnvalidatedCan,
};
use crate::crypto::curve::Point;
use crate::crypto::symmetric::Aes256Key;

trait AmbiguousIfImplemented<Disambiguator, Marker> {
    fn marker() {}
}

impl<T: ?Sized, Marker> AmbiguousIfImplemented<(), Marker> for T {}

struct CloneMarker;
impl<T: Clone> AmbiguousIfImplemented<bool, CloneMarker> for T {}

struct CopyMarker;
impl<T: Copy> AmbiguousIfImplemented<bool, CopyMarker> for T {}

struct ZeroizeMarker;
impl<T: ?Sized + Zeroize> AmbiguousIfImplemented<bool, ZeroizeMarker> for T {}

struct SerializeMarker;
impl<T: ?Sized + Serialize> AmbiguousIfImplemented<bool, SerializeMarker> for T {}

struct DeserializeMarker;
impl<T: DeserializeOwned> AmbiguousIfImplemented<bool, DeserializeMarker> for T {}

struct DisplayMarker;
impl<T: ?Sized + Display> AmbiguousIfImplemented<bool, DisplayMarker> for T {}

fn require_zeroize_on_drop<T: ZeroizeOnDrop>() {}

fn require_zeroizable_boundary<T: Zeroize + ZeroizeOnDrop>() {}

fn require_zeroize<T: Zeroize>() {}

#[test]
fn sensitive_public_types_preserve_ownership_contracts() {
    require_zeroize_on_drop::<Can>();
    require_zeroizable_boundary::<UnvalidatedCan>();

    let _ = <Can as AmbiguousIfImplemented<_, CloneMarker>>::marker;
    let _ = <Can as AmbiguousIfImplemented<_, CopyMarker>>::marker;
    let _ = <Can as AmbiguousIfImplemented<_, ZeroizeMarker>>::marker;
    let _ = <Can as AmbiguousIfImplemented<_, SerializeMarker>>::marker;
    let _ = <Can as AmbiguousIfImplemented<_, DeserializeMarker>>::marker;
    let _ = <Can as AmbiguousIfImplemented<_, DisplayMarker>>::marker;

    let _ = <UnvalidatedCan as AmbiguousIfImplemented<_, CloneMarker>>::marker;
    let _ = <UnvalidatedCan as AmbiguousIfImplemented<_, CopyMarker>>::marker;
    let _ = <UnvalidatedCan as AmbiguousIfImplemented<_, SerializeMarker>>::marker;
    let _ = <UnvalidatedCan as AmbiguousIfImplemented<_, DeserializeMarker>>::marker;
    let _ = <UnvalidatedCan as AmbiguousIfImplemented<_, DisplayMarker>>::marker;

    // A duplicated session reuses the send-sequence counter, which
    // voids the CBC/CMAC integrity of every message under the key.
    // The session must therefore be unique by construction: no Clone,
    // no Copy, and no serialisation that would let it be revived.
    let _ = <PaceSession<OpenedByPin2> as AmbiguousIfImplemented<_, CloneMarker>>::marker;
    let _ = <PaceSession<OpenedByPin2> as AmbiguousIfImplemented<_, CopyMarker>>::marker;
    let _ = <PaceSession<OpenedByPin2> as AmbiguousIfImplemented<_, SerializeMarker>>::marker;
    let _ = <PaceSession<OpenedByPin2> as AmbiguousIfImplemented<_, DeserializeMarker>>::marker;

    // The password proofs are minted only by the handshake: a copy of
    // a PIN 2 proof would be a second, unspent PIN 2 presentation.
    let _ = <OpenedByCan as AmbiguousIfImplemented<_, CloneMarker>>::marker;
    let _ = <OpenedByPin1 as AmbiguousIfImplemented<_, CloneMarker>>::marker;
    let _ = <OpenedByPin2 as AmbiguousIfImplemented<_, CloneMarker>>::marker;
    let _ = <OpenedByPin2 as AmbiguousIfImplemented<_, CopyMarker>>::marker;
    let _ = <OpenedByPuk as AmbiguousIfImplemented<_, CloneMarker>>::marker;
    let _ = <OpenedByPuk as AmbiguousIfImplemented<_, CopyMarker>>::marker;
    let _ = <OpenedByPin1 as AmbiguousIfImplemented<_, CopyMarker>>::marker;

    // The session key is custody, not data: it erases on drop and can
    // neither be copied nor serialised out of the crate.
    require_zeroize_on_drop::<Aes256Key>();
    let _ = <Aes256Key as AmbiguousIfImplemented<_, CloneMarker>>::marker;
    let _ = <Aes256Key as AmbiguousIfImplemented<_, CopyMarker>>::marker;
    let _ = <Aes256Key as AmbiguousIfImplemented<_, SerializeMarker>>::marker;
    let _ = <Aes256Key as AmbiguousIfImplemented<_, DeserializeMarker>>::marker;

    // The send sequence counter has one owner that advances with the
    // card; a copy could advance independently and reuse a counter
    // value, so it is neither Copy nor Clone.
    let _ = <Ssc as AmbiguousIfImplemented<_, CloneMarker>>::marker;
    let _ = <Ssc as AmbiguousIfImplemented<_, CopyMarker>>::marker;

    // A curve point computed from a private scalar is duplicated only
    // by an explicit clone and can be wiped on request, so the
    // handshake's secret-dependent points never spread by implicit
    // copy and die with their zeroizing owner.
    require_zeroize::<Point<p384::NistP384>>();
    let _ = <Point<p384::NistP384> as AmbiguousIfImplemented<_, CopyMarker>>::marker;
}
