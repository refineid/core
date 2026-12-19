// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! mDNS browsing sockets, query construction, and custodian discovery loop.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::time::{Duration, Instant};

use socket2::{Domain, Protocol, SockAddr, Socket, Type};

use super::mdns::{
    BROWSE_QUESTIONS, DNS_CLASS_IN, DNS_COUNT_BYTES, DNS_HEADER_BYTES, DNS_QUESTION_COUNT_OFFSET,
    DNS_UNICAST_RESPONSE, MDNS_GROUP, MDNS_GROUP_ADDRESS, MDNS_POLL, MDNS_PORT,
    MDNS_RESPONSE_BYTES, MdnsRecords, RR_TYPE_PTR, parse_mdns_response,
};
use super::service::{DiscoveryMode, STREAM_SERVICE_TYPE, StreamService};

/// Browses `_refineid-stream._tcp.local.` for `timeout` and returns every
/// advertised custodian, with the TXT entries it published.
///
/// The question goes to the mDNS multicast group and, directly, to each of
/// `remembered` (previously paired custodian addresses). A wireless network
/// can deliver multicast to a phone unreliably, so querying remembered peer
/// addresses helps reconnect without scanning unrelated LAN neighbors.
#[must_use]
pub fn browse_stream_services(timeout: Duration, remembered: &[Ipv4Addr]) -> Vec<StreamService> {
    browse_stream_services_with_withdrawal(timeout, remembered, None)
}

/// As [`browse_stream_services`], stopping promptly when `withdrawal` is raised.
#[must_use]
pub fn browse_stream_services_until(
    timeout: Duration,
    remembered: &[Ipv4Addr],
    withdrawal: &crate::engine::Withdrawal,
) -> Vec<StreamService> {
    browse_stream_services_with_withdrawal(timeout, remembered, Some(withdrawal))
}

fn browse_stream_services_with_withdrawal(
    timeout: Duration,
    remembered: &[Ipv4Addr],
    withdrawal: Option<&crate::engine::Withdrawal>,
) -> Vec<StreamService> {
    let responders: Vec<SocketAddrV4> = remembered
        .iter()
        .map(|address| SocketAddrV4::new(*address, MDNS_PORT))
        .collect();
    browse_responders(timeout, &responders, withdrawal)
}

/// The sockets one browse asks on.
///
/// A responder answers a question by multicast unless the question asks
/// for a unicast answer and the record was multicast within a quarter of
/// its TTL (RFC 6762 section 5.4); only a socket bound to the mDNS port and
/// joined to the group hears a multicast answer, and that port is shared
/// with the system responder. A legacy question from an ephemeral port
/// (section 6.7) is answered by unicast, reaches responders asked directly,
/// and still works where the mDNS port cannot be shared.
pub(super) struct BrowseSockets {
    pub(super) group: Option<UdpSocket>,
    pub(super) legacy: UdpSocket,
    pub(super) group_turn: core::cell::Cell<bool>,
}

impl BrowseSockets {
    fn open() -> Option<Self> {
        let legacy = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
        legacy.set_read_timeout(Some(MDNS_POLL)).ok()?;
        Some(Self {
            group: Self::group_socket(),
            legacy,
            group_turn: core::cell::Cell::new(true),
        })
    }

    /// Binds the shared mDNS port and joins the group on the default
    /// interface; `None` where the platform refuses either.
    fn group_socket() -> Option<UdpSocket> {
        let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).ok()?;
        socket.set_reuse_address(true).ok()?;
        #[cfg(unix)]
        socket.set_reuse_port(true).ok()?;
        let port = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, MDNS_PORT);
        socket.bind(&SockAddr::from(port)).ok()?;
        socket
            .join_multicast_v4(&MDNS_GROUP_ADDRESS, &Ipv4Addr::UNSPECIFIED)
            .ok()?;
        socket.set_read_timeout(Some(MDNS_POLL)).ok()?;
        Some(socket.into())
    }

    /// Asks the group an ordinary question from the group socket, and the
    /// group and `responders` a legacy one; false when nothing went out.
    fn ask(&self, responders: &[SocketAddrV4]) -> bool {
        let Some(normal) = browse_query(false) else {
            return false;
        };
        let Some(legacy) = browse_query(true) else {
            return false;
        };
        let mut asked = self
            .group
            .as_ref()
            .is_some_and(|socket| socket.send_to(&normal, MDNS_GROUP).is_ok());
        for responder in core::iter::once(&MDNS_GROUP).chain(responders) {
            asked |= self.legacy.send_to(&legacy, responder).is_ok();
        }
        asked
    }

    /// Reads at most one datagram, from the group and legacy sockets in
    /// turn, waiting up to one poll; steady traffic on the shared port
    /// therefore never keeps the legacy socket unread.
    pub(super) fn receive(&self, buffer: &mut [u8]) -> Option<(usize, SocketAddr)> {
        let group_turn = self.group_turn.replace(!self.group_turn.get());
        match &self.group {
            Some(group) if group_turn => group.recv_from(buffer).ok(),
            _ => self.legacy.recv_from(buffer).ok(),
        }
    }
}

/// [`browse_stream_services`], asking the mDNS group and `responders`.
pub(super) fn browse_responders(
    timeout: Duration,
    responders: &[SocketAddrV4],
    withdrawal: Option<&crate::engine::Withdrawal>,
) -> Vec<StreamService> {
    if withdrawal.is_some_and(crate::engine::Withdrawal::raised) {
        return Vec::new();
    }
    let Some(sockets) = BrowseSockets::open() else {
        return Vec::new();
    };
    if !sockets.ask(responders) {
        return Vec::new();
    }

    let start = Instant::now();
    let mut records = MdnsRecords::default();
    let mut buffer = [0u8; MDNS_RESPONSE_BYTES];
    while start.elapsed() < timeout {
        if withdrawal.is_some_and(crate::engine::Withdrawal::raised) {
            break;
        }
        let Some((read, peer)) = sockets.receive(&mut buffer) else {
            continue;
        };
        let responder = match peer {
            SocketAddr::V4(v4) => Some(*v4.ip()),
            SocketAddr::V6(_) => None,
        };
        parse_mdns_response(&buffer[..read], responder, &mut records);
    }
    records.into_services()
}

/// One PTR question for the stream service type, class IN, with the
/// unicast-response bit when `unicast_response` is set. Returns `None` if
/// any label exceeds the RFC 1035 section 2.3.4 63-octet limit.
pub(super) fn browse_query(unicast_response: bool) -> Option<Vec<u8>> {
    /// Maximum label length in octets (RFC 1035 section 2.3.4).
    const MAX_LABEL_LEN: usize = 63;
    /// Trailing NSCOUNT and ARCOUNT fields (and ANCOUNT) in a query header (RFC 1035 section 4.1.1).
    const QUERY_TRAILING_HEADER_BYTES: usize =
        DNS_HEADER_BYTES - DNS_QUESTION_COUNT_OFFSET - DNS_COUNT_BYTES;

    let mut query = Vec::with_capacity(DNS_HEADER_BYTES);
    query.extend_from_slice(&[0u8; DNS_QUESTION_COUNT_OFFSET]);
    query.extend_from_slice(&BROWSE_QUESTIONS.to_be_bytes());
    query.extend_from_slice(&[0u8; QUERY_TRAILING_HEADER_BYTES]);
    for label in STREAM_SERVICE_TYPE.split('.') {
        if label.len() > MAX_LABEL_LEN {
            return None;
        }
        let len = u8::try_from(label.len()).ok()?;
        query.push(len);
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0);
    query.extend_from_slice(&RR_TYPE_PTR.to_be_bytes());
    let class = if unicast_response {
        DNS_CLASS_IN | DNS_UNICAST_RESPONSE
    } else {
        DNS_CLASS_IN
    };
    query.extend_from_slice(&class.to_be_bytes());
    Some(query)
}

/// Browses for custodians advertising `mode`, each with at least one
/// endpoint.
#[must_use]
pub fn browse(mode: DiscoveryMode, timeout: Duration) -> Vec<StreamService> {
    browse_stream_services(timeout, &[])
        .into_iter()
        .filter(|service| service.advertises(mode))
        .collect()
}
