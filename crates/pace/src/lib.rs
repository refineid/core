// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! The PACE secure channel for FINEID cards.
//!
//! The Card Access Number input type is the trust boundary for the
//! citizen cards' password, and the PIN and PUK types of `refineid-auth`
//! for the organizational cards'. EF.CardAccess is parsed into the PACE suites
//! the card publishes; the handshake drives
//! `id-PACE-ECDH-GM-AES-CBC-CMAC-256` over the domain parameter it
//! picks there -- NIST P-384, brainpoolP384r1 or NIST P-256 -- and hands
//! its session keys to the secure-messaging layer, which is itself a
//! card transport so the layers above it stay unaware of the protection. Values crossing a
//! trust boundary are deconstructed, validated once, and reconstructed
//! as types whose constructors preserve their invariants.

pub mod can;
pub mod card_access;
#[cfg(test)]
mod channel_tests;
pub mod chip_auth;
pub mod commands;
pub(crate) mod crypto;
pub mod handshake;
pub mod mrz;
pub mod rng;
pub mod secure_messaging;
#[cfg(any(test, feature = "testkit"))]
pub mod testkit;

pub use can::{
    CAN_DIGITS, Can, CanCardType, CanError, Organisation, Personal, UnknownCan, UnvalidatedCan,
};
pub use card_access::{
    CardAccess, CardAccessError, EF_CARD_ACCESS_FID, PaceDomain, PaceInfo, PaceMapping,
    UnvalidatedCardAccess, read_card_access,
};
pub use handshake::{
    OpenedByCan, OpenedByMrz, OpenedByPin1, OpenedByPin2, OpenedByPuk, OrganizationalPasswordSlot,
    PASSWORD_REF_CAN, PASSWORD_REF_MRZ, PaceError, PacePassword, PaceSession,
    Pin2PresentationSpent, Ssc, check_org_recovery, classify_contactless_card,
    probe_organizational_password_status, run_pace,
};
pub use mrz::{
    MRZ_DATE_LEN, MRZ_DOC_NUMBER_MAX_LEN, MRZ_DOC_NUMBER_MIN_PADDED_LEN, MRZ_INFO_MAX_LEN,
    MRZ_INFO_MIN_LEN, MrzKey, MrzKeyError, UnvalidatedMrzKey,
};
pub use secure_messaging::{PoisonedTransport, SmError, SmTransport};

#[cfg(test)]
mod public_contract_tests;
