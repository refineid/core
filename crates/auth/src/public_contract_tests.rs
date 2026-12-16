// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use core::fmt::Display;

use serde::{Serialize, de::DeserializeOwned};
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::{ActivationCode, PacePasswordKey, Pin1, Pin2, Puk, UnvalidatedSecret};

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

#[test]
fn sensitive_public_types_preserve_ownership_contracts() {
    require_zeroize_on_drop::<Pin1>();
    require_zeroize_on_drop::<Pin2>();
    require_zeroize_on_drop::<Puk>();
    require_zeroize_on_drop::<ActivationCode>();
    require_zeroize_on_drop::<PacePasswordKey>();
    require_zeroizable_boundary::<UnvalidatedSecret>();

    let _ = <ActivationCode as AmbiguousIfImplemented<_, CloneMarker>>::marker;
    let _ = <ActivationCode as AmbiguousIfImplemented<_, CopyMarker>>::marker;
    let _ = <ActivationCode as AmbiguousIfImplemented<_, ZeroizeMarker>>::marker;
    let _ = <ActivationCode as AmbiguousIfImplemented<_, SerializeMarker>>::marker;
    let _ = <ActivationCode as AmbiguousIfImplemented<_, DeserializeMarker>>::marker;
    let _ = <ActivationCode as AmbiguousIfImplemented<_, DisplayMarker>>::marker;

    let _ = <PacePasswordKey as AmbiguousIfImplemented<_, CloneMarker>>::marker;
    let _ = <PacePasswordKey as AmbiguousIfImplemented<_, CopyMarker>>::marker;
    let _ = <PacePasswordKey as AmbiguousIfImplemented<_, ZeroizeMarker>>::marker;
    let _ = <PacePasswordKey as AmbiguousIfImplemented<_, SerializeMarker>>::marker;
    let _ = <PacePasswordKey as AmbiguousIfImplemented<_, DeserializeMarker>>::marker;
    let _ = <PacePasswordKey as AmbiguousIfImplemented<_, DisplayMarker>>::marker;

    let _ = <Pin1 as AmbiguousIfImplemented<_, CloneMarker>>::marker;
    let _ = <Pin1 as AmbiguousIfImplemented<_, CopyMarker>>::marker;
    let _ = <Pin1 as AmbiguousIfImplemented<_, ZeroizeMarker>>::marker;
    let _ = <Pin1 as AmbiguousIfImplemented<_, SerializeMarker>>::marker;
    let _ = <Pin1 as AmbiguousIfImplemented<_, DeserializeMarker>>::marker;
    let _ = <Pin1 as AmbiguousIfImplemented<_, DisplayMarker>>::marker;

    let _ = <Pin2 as AmbiguousIfImplemented<_, CloneMarker>>::marker;
    let _ = <Pin2 as AmbiguousIfImplemented<_, CopyMarker>>::marker;
    let _ = <Pin2 as AmbiguousIfImplemented<_, ZeroizeMarker>>::marker;
    let _ = <Pin2 as AmbiguousIfImplemented<_, SerializeMarker>>::marker;
    let _ = <Pin2 as AmbiguousIfImplemented<_, DeserializeMarker>>::marker;
    let _ = <Pin2 as AmbiguousIfImplemented<_, DisplayMarker>>::marker;

    let _ = <Puk as AmbiguousIfImplemented<_, CloneMarker>>::marker;
    let _ = <Puk as AmbiguousIfImplemented<_, CopyMarker>>::marker;
    let _ = <Puk as AmbiguousIfImplemented<_, ZeroizeMarker>>::marker;
    let _ = <Puk as AmbiguousIfImplemented<_, SerializeMarker>>::marker;
    let _ = <Puk as AmbiguousIfImplemented<_, DeserializeMarker>>::marker;
    let _ = <Puk as AmbiguousIfImplemented<_, DisplayMarker>>::marker;

    let _ = <UnvalidatedSecret as AmbiguousIfImplemented<_, CloneMarker>>::marker;
    let _ = <UnvalidatedSecret as AmbiguousIfImplemented<_, CopyMarker>>::marker;
    let _ = <UnvalidatedSecret as AmbiguousIfImplemented<_, SerializeMarker>>::marker;
    let _ = <UnvalidatedSecret as AmbiguousIfImplemented<_, DeserializeMarker>>::marker;
    let _ = <UnvalidatedSecret as AmbiguousIfImplemented<_, DisplayMarker>>::marker;
}
