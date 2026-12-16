// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Tests of the trusted-list reader over synthetic lists: a list of
//! the lists in the shape the Commission publishes, pointing at a
//! national list with a qualified certificate service and a qualified
//! time-stamping service, every signer a testkit key.

pub(super) use super::{
    CachedList, LOTL_LOCATION, ListBound, ListFailure, ListType, MAX_HISTORY, SERVICE_TYPE_CA_QC,
    SERVICE_TYPE_TSA_QTST, STATUS_PREFIX, ServiceStatus, ServiceType, StatusEntry,
    TRANSFORM_ENVELOPED_SIGNATURE, TSL_TYPE_EU_GENERIC, TSL_TYPE_EU_LIST_OF_THE_LISTS,
    TrustAnchors, TrustService, TrustedList, TrustedListError, TrustedLists, directive_regime_end,
    lotl_signers,
};

mod anchoring;
mod fixture;
mod reading;
mod signatures;
mod xml;
