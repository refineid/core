// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Tests of the trusted-list store over synthetic lists: cache layout,
//! refresh policy, offline/failed fetches, reported sources, and events.

mod events_and_gaps;
mod fixture;
mod refresh;
mod rollback_and_prefetch;
mod security;
mod storage;
mod xml;
