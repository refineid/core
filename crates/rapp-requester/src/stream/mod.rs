// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! The `fi.refineid.stream` transport tier (RAPP v26.11.8 section 2.2.2;
//! RAPP transport and discovery hierarchy, sections 3.2 and 4).
//!
//! The custodian (the phone) listens on an ephemeral TCP port and advertises
//! `_refineid-stream._tcp.local.` under a fresh random instance name, with a
//! TXT record naming its mode: `mode=pairing` during a pairing ceremony,
//! `mode=session` while it serves stored pairings, and briefly
//! `mode=withdrawn` when its holder stops serving. The requester browses by
//! those attributes, dials, and opens every connection with one plaintext
//! routing preamble. A session preamble carries a fresh routing value keyed
//! by the pairing's static agreement, so no stable pairing identifier
//! crosses the wire. An anomaly closes the connection without touching
//! stored state (specification section 10.1, class 1).

mod browse;
mod connection;
mod mdns;
mod service;

pub use refineid_rapp::{
    MAX_ROUTING_PREAMBLE_FRAME, RoutingPreamble, STREAM_CANDIDATE_ID, STREAM_PROFILE,
};

pub use browse::{browse, browse_stream_services, browse_stream_services_until};
pub use connection::{StreamAccept, StreamError, StreamListener, dial};
pub use service::{DiscoveryMode, HintMatch, STREAM_SERVICE_TYPE, StreamService};

#[cfg(test)]
use browse::{BrowseSockets, browse_query, browse_responders};
#[cfg(test)]
use mdns::{
    BROWSE_QUESTIONS, DNS_CLASS_IN, DNS_COUNT_BYTES, DNS_HEADER_BYTES, DNS_QUESTION_COUNT_OFFSET,
    DNS_UNICAST_RESPONSE, MAX_MDNS_ENTRIES, MDNS_ENTRY_TTL, MDNS_POLL, MDNS_RESPONSE_BYTES,
    MdnsRecords, RR_TYPE_A, RR_TYPE_PTR, RR_TYPE_SRV, RR_TYPE_TXT, parse_mdns_response,
};

#[cfg(test)]
mod tests;
