// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

mod revocation;
mod routing_and_discovery;
mod session_lifecycle;
mod travel;

use std::sync::{Arc, Mutex};

use super::{RappPairRecord, RappPairVault, RappSessionBridge, RappVaultError};
use crate::operation_bridge::{RappBridgeAction, RappBridgeActionKind, RappOperationBridge};
use crate::{
    DisplayName, EndpointRole, GRANTS_HASH_SIZE, GrantsHash, PAIR_ID_SIZE, PairId, PairRecord,
    ProfileName, STREAM_PROFILE, X25519_KEY_SIZE, noise::x25519_public_key,
};

const CUSTODIAN_BYTE: u8 = 0x11;
const REQUESTER_BYTE: u8 = 0x22;
/// The name the custodian sends for itself.
const CUSTODIAN_NAME: &str = "iPhone 16";
/// The name the requester sends for itself.
const REQUESTER_NAME: &str = "macOS - example-host";
const PAIR_BYTE: u8 = 0x33;
const GRANTS_BYTE: u8 = 0x66;
const CREATED_AT_MS: u64 = 1;

/// Monotonic instant the sessions start at.
const NOW_MS: u64 = 1_000;
const MAXIMUM_LIFETIME_MS: u64 = 300_000;
const LIFETIME_MS: u64 = 60_000;
// codeql[rust/hard-coded-cryptographic-value]: Deterministic unit-test nonce fixture.
const NONCE_BYTE: u8 = 0x5a;
const OPERATION_BYTE: u8 = 0x71;
const DIGEST_BYTE: u8 = 0xcc;
const SHA256_DIGEST_SIZE: usize = 32;
const OPERATION_ID_SIZE: usize = 16;
const SESSION_READY_NONCE_SIZE: usize = 32;

/// The name a record of `role` keeps for its peer.
fn peer_name(role: EndpointRole) -> DisplayName {
    let name = match role {
        EndpointRole::Requester => CUSTODIAN_NAME,
        EndpointRole::Proxy => REQUESTER_NAME,
    };
    DisplayName::parse(name.to_owned()).expect("a valid name")
}

fn record(own: u8, peer: u8, pair: u8, role: EndpointRole) -> Arc<RappPairRecord> {
    record_serving(own, peer, pair, role, vec![ProfileName::Authentication])
}

fn record_serving(
    own: u8,
    peer: u8,
    pair: u8,
    role: EndpointRole,
    profiles: Vec<ProfileName>,
) -> Arc<RappPairRecord> {
    let own_private = [own; X25519_KEY_SIZE];
    let record = PairRecord::new(
        PairId::from_array([pair; PAIR_ID_SIZE]),
        role,
        own_private,
        x25519_public_key(&own_private),
        x25519_public_key(&[peer; X25519_KEY_SIZE]),
        GrantsHash::from_array([GRANTS_BYTE; GRANTS_HASH_SIZE]),
        profiles,
        peer_name(role),
        CREATED_AT_MS,
    )
    .expect("record");
    Arc::new(RappPairRecord {
        record: Mutex::new(Some(record)),
        cached_routing_key: Mutex::new(None),
    })
}

/// A vault holding one encoded record.
struct StoringVault {
    bytes: Vec<u8>,
    revoked: Mutex<bool>,
}

impl RappPairVault for StoringVault {
    fn insert_device_only(&self, _: Vec<u8>, _: Vec<u8>) -> Result<(), RappVaultError> {
        Err(RappVaultError::IdentifierAlreadyUsed)
    }

    fn load_device_only(&self, _: Vec<u8>) -> Result<Option<Vec<u8>>, RappVaultError> {
        Ok(Some(self.bytes.clone()))
    }

    fn replace_device_only(&self, _: Vec<u8>, _: Vec<u8>) -> Result<(), RappVaultError> {
        Ok(())
    }

    fn revoke_device_only(&self, _: Vec<u8>, _: u64) -> Result<(), RappVaultError> {
        *self.revoked.lock().expect("lock") = true;
        Ok(())
    }

    fn is_revoked(&self, _: Vec<u8>) -> Result<bool, RappVaultError> {
        Ok(*self.revoked.lock().expect("lock"))
    }
}

fn requester() -> Arc<RappPairRecord> {
    record(
        REQUESTER_BYTE,
        CUSTODIAN_BYTE,
        PAIR_BYTE,
        EndpointRole::Requester,
    )
}

fn custodian(pair: u8) -> Arc<RappPairRecord> {
    record(CUSTODIAN_BYTE, REQUESTER_BYTE, pair, EndpointRole::Proxy)
}

fn vault() -> Arc<dyn RappPairVault> {
    Arc::new(StoringVault {
        bytes: Vec::new(),
        revoked: Mutex::new(false),
    })
}

fn requester_record() -> Arc<RappPairRecord> {
    requester()
}

fn custodian_record() -> Arc<RappPairRecord> {
    custodian(PAIR_BYTE)
}

/// A requester record granted every profile.
fn granted_requester_record() -> Arc<RappPairRecord> {
    record_serving(
        REQUESTER_BYTE,
        CUSTODIAN_BYTE,
        PAIR_BYTE,
        EndpointRole::Requester,
        ProfileName::ALL.to_vec(),
    )
}

/// A custodian record granted every profile.
fn granted_custodian_record() -> Arc<RappPairRecord> {
    record_serving(
        CUSTODIAN_BYTE,
        REQUESTER_BYTE,
        PAIR_BYTE,
        EndpointRole::Proxy,
        ProfileName::ALL.to_vec(),
    )
}

/// Both ends after the Noise KK handshake, awaiting `session.ready`.
fn authenticating(
    requester: &Arc<RappPairRecord>,
    custodian: &Arc<RappPairRecord>,
) -> (Arc<RappSessionBridge>, Arc<RappSessionBridge>) {
    let requester = RappSessionBridge::begin_requester(
        Arc::clone(requester),
        vault(),
        STREAM_PROFILE.to_owned(),
    )
    .expect("requester session starts");
    let custodian =
        RappSessionBridge::begin_proxy(Arc::clone(custodian), vault(), STREAM_PROFILE.to_owned())
            .expect("custodian session starts");
    custodian
        .read_handshake_frame(requester.write_handshake_frame().expect("message one"))
        .expect("custodian reads message one");
    requester
        .read_handshake_frame(custodian.write_handshake_frame().expect("message two"))
        .expect("requester reads message two");
    requester
        .enter_authentication()
        .expect("requester authenticates");
    custodian
        .enter_authentication()
        .expect("custodian authenticates");
    (requester, custodian)
}

fn nonce() -> Vec<u8> {
    vec![NONCE_BYTE; SESSION_READY_NONCE_SIZE]
}

/// Both ends healthy, with their operation bridges.
fn established() -> (Arc<RappOperationBridge>, Arc<RappOperationBridge>) {
    established_with(&requester_record(), &custodian_record())
}

/// Both ends of the given records healthy, with their operation
/// bridges.
fn established_with(
    requester: &Arc<RappPairRecord>,
    custodian: &Arc<RappPairRecord>,
) -> (Arc<RappOperationBridge>, Arc<RappOperationBridge>) {
    let (requester, custodian) = authenticating(requester, custodian);
    let ready = custodian
        .send_ready(nonce(), CUSTODIAN_NAME.to_owned())
        .expect("custodian sends ready");
    custodian.enter_established().expect("custodian is healthy");
    let verified = requester
        .receive_ready(ready, NOW_MS, REQUESTER_NAME.to_owned())
        .expect("requester reads ready");
    assert!(!verified.close_session_after_send);
    assert_eq!(verified.display_name.as_deref(), Some(CUSTODIAN_NAME));
    let hello = frame(verified);
    requester.enter_established().expect("requester is healthy");
    let requester = RappOperationBridge::begin_requester(requester, MAXIMUM_LIFETIME_MS, NOW_MS)
        .expect("requester operations");
    let custodian = RappOperationBridge::begin_proxy(custodian, MAXIMUM_LIFETIME_MS, NOW_MS)
        .expect("custodian operations");
    let named = custodian
        .receive_frame(hello, NOW_MS)
        .expect("custodian reads the hello");
    assert_eq!(named.kind, RappBridgeActionKind::PeerNamed);
    assert_eq!(named.display_name.as_deref(), Some(REQUESTER_NAME));
    (requester, custodian)
}

/// A received close was answered with its echo: deliver it and drop
/// the link, waiting for nothing (RAPP section 7.1 item 7).
fn assert_echoed(action: &RappBridgeAction) {
    assert_eq!(action.kind, RappBridgeActionKind::SendFrame, "{action:?}");
    assert!(action.frame.is_some(), "the echo is sealed");
    assert!(action.close_session_after_send);
    assert!(!action.awaits_close_echo, "an echo is never answered");
}

fn frame(action: RappBridgeAction) -> Vec<u8> {
    // codeql[rust/cleartext-logging]: Unit-test assertion on a non-secret protocol action.
    assert_eq!(action.kind, RappBridgeActionKind::SendFrame, "{action:?}");
    action.frame.expect("a frame to send")
}

fn operation_id() -> Vec<u8> {
    vec![OPERATION_BYTE; OPERATION_ID_SIZE]
}
