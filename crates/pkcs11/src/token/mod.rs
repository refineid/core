// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Slot / token / object model over PC/SC.
//!
//! A FINEID or Estonian eID token exposes one profile object
//! ([`ObjectKind::Profile`],
//! handle [`OBJ_PROFILE`]) declaring that its certificates are readable
//! without a login, the authentication certificate
//! ([`ObjectKind::Certificate`], handle [`OBJ_CERTIFICATE`]), its
//! public key ([`ObjectKind::PublicKey`], handle [`OBJ_PUBLIC_KEY`],
//! for consumers such as p11tool / libp11 that enumerate public
//! keys), its auth private key ([`ObjectKind::PrivateKey`], handle
//! [`OBJ_PRIVATE_KEY`]), dynamic CA certificates in the leaf's chain
//! sourced from the verified EU Trusted List cache and optional
//! in-memory on-card CA slots ([`ObjectKind::Ca`], handles starting at
//! [`OBJ_CA_BASE`]), and for each CA certificate an NSS trust record
//! ([`ObjectKind::Trust`], the handle range after the CA certificates).
//! Only a CA certificate matching an active, unexpired `CA/QC` anchor
//! in the cryptographically verified EU Trusted List cache receives
//! `TrustedDelegator` for client authentication and email; every other
//! CA certificate is exposed strictly for chain building with
//! `MustVerifyTrust` across all four purposes. The profile object
//! is what lets NSS search the certificates and trust records as soon
//! as the card is present rather than after a login.
//! All authentication objects carry the same [`crate::ck::CKA_ID`] so NSS
//! pairs them.
//!
//! The card is opened only for the moment it takes to read the
//! certificate or run a signature, then dropped -- this module never
//! holds a PC/SC handle across PKCS#11 calls, so the desktop CLI
//! shares the reader.

mod attributes;
mod ca;
mod card_build;
mod card_login;
#[cfg(feature = "pin-change")]
mod card_pin_change;
mod card_session;
mod card_sign;
mod der;
mod handles;
mod objects;
mod personal_code;
mod remote;
mod trust;
mod verify;

pub use attributes::AttrValue;
#[cfg_attr(
    not(test),
    expect(
        unused_imports,
        reason = "re-exported to preserve token module surface across submodule split"
    )
)]
pub use ca::{CaObject, RefinedTrustStore};
pub use handles::ObjectKind;
#[cfg_attr(
    not(test),
    expect(
        unused_imports,
        reason = "re-exported to preserve token module surface across submodule split"
    )
)]
pub use handles::{OBJ_CA_BASE, OBJ_CERTIFICATE, OBJ_PRIVATE_KEY, OBJ_PROFILE, OBJ_PUBLIC_KEY};
#[expect(
    unused_imports,
    reason = "re-exported to preserve token module surface across submodule split"
)]
pub use objects::TokenKeyMaterial;
pub use objects::{KeyGate, TokenObjects};
#[cfg_attr(
    not(test),
    expect(
        unused_imports,
        reason = "re-exported to preserve token module surface across submodule split"
    )
)]
pub use remote::RemoteKey;

#[cfg(unix)]
pub(crate) use card_session::CARD_LANES;
pub(crate) use card_session::{CardSessionProfile, clear_card_lanes};

#[expect(
    clippy::redundant_pub_crate,
    reason = "private root module helpers are used by sibling api and state modules; plain pub would widen the crate's public surface"
)]
pub(super) use card_build::{build_token_objects, check_chip};
#[expect(
    clippy::redundant_pub_crate,
    reason = "private root module helpers are used by sibling api and state modules; plain pub would widen the crate's public surface"
)]
pub(super) use card_login::card_login_with_profile;
#[cfg(feature = "pin-change")]
#[expect(
    clippy::redundant_pub_crate,
    reason = "private root module helpers are used by sibling api and state modules; plain pub would widen the crate's public surface"
)]
pub(super) use card_pin_change::card_change_pin1_with_profile;
#[expect(
    clippy::redundant_pub_crate,
    reason = "private root module helpers are used by sibling api and state modules; plain pub would widen the crate's public surface"
)]
pub(super) use card_session::card_pin1_status_with_profile;
#[expect(
    clippy::redundant_pub_crate,
    reason = "private root module helpers are used by sibling api and state modules; plain pub would widen the crate's public surface"
)]
pub(super) use card_sign::card_sign_with_profile;
#[expect(
    clippy::redundant_pub_crate,
    reason = "private root module helpers are used by sibling api and state modules; plain pub would widen the crate's public surface"
)]
pub(super) use remote::{remote_card_sign, remote_token_objects};

#[cfg(test)]
use crate::pin_cache::PinSafetyCache;
#[cfg(test)]
use crate::sign::ECDSA_P384_SIGNATURE_BYTES;
#[cfg(test)]
use crate::slot_kind::{RemoteSlotId, SlotKind};
#[cfg(test)]
use attributes::{bool_attr, non_empty, ulong_attr};
#[cfg(test)]
use card_build::build_token_objects_from_card;
#[cfg(test)]
use card_login::{card_login, run_card_login, run_card_login_with_profile, settle_login};
#[cfg(all(test, feature = "pin-change"))]
use card_pin_change::run_card_change_pin1_with_profile;
#[cfg(test)]
use card_session::{DirectoryAuthProfile, card_pin1_status, clear_positive, pin1_verify_guard};
#[cfg(test)]
use card_sign::{card_sign, run_card_sign, run_card_sign_with_profile};
#[cfg(test)]
use der::{
    DER_LONG_FORM_ONE_OCTET, DER_TAG_INTEGER, DER_TAG_OCTET_STRING, der_integer, der_octet_string,
    push_der_len,
};
#[cfg(test)]
use handles::{CA_AND_TRUST_HANDLE_OFFSETS, MAX_CA_OBJECTS, handle_offset};
#[cfg(test)]
use personal_code::PersonalCode;
#[cfg(test)]
use refineid_apdu::CardTransport;
#[cfg(test)]
use refineid_auth::{PinStatus, VerifyOutcome};
#[cfg(test)]
use refineid_cms::x509::OwnedCert;
#[cfg(test)]
use refineid_pkcs15::ChipSerial;
#[cfg(test)]
use remote::{remote_signature_request, remote_token_objects_with_eu_cas};
#[cfg(test)]
use trust::{
    ca_chain_for_leaf, is_ca_cert, is_cert_valid, is_cert_valid_at, load_eu_trusted_list_cas_from,
};

#[cfg(test)]
mod personal_code_tests;

#[cfg(test)]
#[expect(
    clippy::indexing_slicing,
    reason = "unit tests assert on fixed offsets of compile-time-known byte fixtures; production code stays panic-free."
)]
mod tests;
