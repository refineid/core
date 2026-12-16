// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use core::fmt::{Debug, Display};

use serde::{Serialize, de::DeserializeOwned};
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::{CommandApdu, CredentialBody, CredentialCommand, UnvalidatedCredentialBlock};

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

fn require_debug<T: Debug>() {}

#[test]
fn credential_types_preserve_ownership_contracts() {
    require_zeroize_on_drop::<CredentialBody>();
    require_zeroize_on_drop::<CredentialCommand>();

    let _ = <CredentialBody as AmbiguousIfImplemented<_, CloneMarker>>::marker;
    let _ = <CredentialBody as AmbiguousIfImplemented<_, CopyMarker>>::marker;
    let _ = <CredentialBody as AmbiguousIfImplemented<_, ZeroizeMarker>>::marker;
    let _ = <CredentialBody as AmbiguousIfImplemented<_, SerializeMarker>>::marker;
    let _ = <CredentialBody as AmbiguousIfImplemented<_, DeserializeMarker>>::marker;
    let _ = <CredentialBody as AmbiguousIfImplemented<_, DisplayMarker>>::marker;

    let _ = <CredentialCommand as AmbiguousIfImplemented<_, CloneMarker>>::marker;
    let _ = <CredentialCommand as AmbiguousIfImplemented<_, CopyMarker>>::marker;
    let _ = <CredentialCommand as AmbiguousIfImplemented<_, ZeroizeMarker>>::marker;
    let _ = <CredentialCommand as AmbiguousIfImplemented<_, SerializeMarker>>::marker;
    let _ = <CredentialCommand as AmbiguousIfImplemented<_, DeserializeMarker>>::marker;
    let _ = <CredentialCommand as AmbiguousIfImplemented<_, DisplayMarker>>::marker;

    // The unvalidated border owns raw credential octets before the body
    // takes custody, so it must erase on drop and never be duplicated,
    // serialised, or rendered raw.
    require_zeroize_on_drop::<UnvalidatedCredentialBlock>();
    let _ = <UnvalidatedCredentialBlock as AmbiguousIfImplemented<_, CloneMarker>>::marker;
    let _ = <UnvalidatedCredentialBlock as AmbiguousIfImplemented<_, CopyMarker>>::marker;
    let _ = <UnvalidatedCredentialBlock as AmbiguousIfImplemented<_, ZeroizeMarker>>::marker;
    let _ = <UnvalidatedCredentialBlock as AmbiguousIfImplemented<_, SerializeMarker>>::marker;
    let _ = <UnvalidatedCredentialBlock as AmbiguousIfImplemented<_, DeserializeMarker>>::marker;
    let _ = <UnvalidatedCredentialBlock as AmbiguousIfImplemented<_, DisplayMarker>>::marker;
}

#[test]
fn public_commands_are_debuggable_but_never_clonable() {
    require_debug::<CommandApdu>();

    let _ = <CommandApdu as AmbiguousIfImplemented<_, CloneMarker>>::marker;
    let _ = <CommandApdu as AmbiguousIfImplemented<_, CopyMarker>>::marker;
    let _ = <CommandApdu as AmbiguousIfImplemented<_, SerializeMarker>>::marker;
    let _ = <CommandApdu as AmbiguousIfImplemented<_, DeserializeMarker>>::marker;
    let _ = <CommandApdu as AmbiguousIfImplemented<_, DisplayMarker>>::marker;
}
