// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! SSRF destination and redirect guards for HTTP requests.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use super::error::HttpError;
use super::transport::HttpTransport;
use crate::uri::{Scheme, Uri};

/// An IPv4 prefix: network address and prefix length in bits.
pub(super) struct V4Prefix {
    pub(super) network: Ipv4Addr,
    bits: u32,
}

impl V4Prefix {
    fn contains(&self, ip: Ipv4Addr) -> bool {
        let mask = u32::MAX.checked_shl(u32::BITS - self.bits).unwrap_or(0);
        u32::from(ip) & mask == u32::from(self.network) & mask
    }
}

/// An IPv6 prefix: network address and prefix length in bits.
pub(super) struct V6Prefix {
    pub(super) network: Ipv6Addr,
    bits: u32,
}

impl V6Prefix {
    fn contains(&self, ip: Ipv6Addr) -> bool {
        let mask = u128::MAX.checked_shl(u128::BITS - self.bits).unwrap_or(0);
        u128::from(ip) & mask == u128::from(self.network) & mask
    }
}

/// "This network", 0.0.0.0/8 (RFC 6890 section 2.2.2).
pub(super) const THIS_NETWORK: V4Prefix = V4Prefix {
    network: Ipv4Addr::UNSPECIFIED,
    bits: 8,
};
/// Shared address space, 100.64.0.0/10 (RFC 6598; RFC 6890 section
/// 2.2.2).
const SHARED_ADDRESS_SPACE: V4Prefix = V4Prefix {
    network: Ipv4Addr::new(100, 64, 0, 0),
    bits: 10,
};
/// Benchmarking, 198.18.0.0/15 (RFC 2544; RFC 6890 section 2.2.2).
pub(super) const BENCHMARKING: V4Prefix = V4Prefix {
    network: Ipv4Addr::new(198, 18, 0, 0),
    bits: 15,
};
/// Reserved for future use, 240.0.0.0/4, which holds the limited
/// broadcast address (RFC 6890 section 2.2.2).
pub(super) const RESERVED_V4: V4Prefix = V4Prefix {
    network: Ipv4Addr::new(240, 0, 0, 0),
    bits: 4,
};
/// Discard-only address block, 100::/64 (RFC 6666).
const DISCARD_ONLY_V6: V6Prefix = V6Prefix {
    network: Ipv6Addr::new(0x0100, 0, 0, 0, 0, 0, 0, 0),
    bits: 64,
};
/// Well-known NAT64 prefix, 64:ff9b::/96 (RFC 6052).
const WELL_KNOWN_NAT64_V6: V6Prefix = V6Prefix {
    network: Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, 0, 0),
    bits: 96,
};
/// Local-use NAT64 prefix, 64:ff9b:1::/48 (RFC 8215).
const LOCAL_USE_NAT64_V6: V6Prefix = V6Prefix {
    network: Ipv6Addr::new(0x0064, 0xff9b, 1, 0, 0, 0, 0, 0),
    bits: 48,
};
/// IETF protocol assignments, 2001::/23 (RFC 6890 section 2.2.3).
const IETF_PROTOCOL_ASSIGNMENTS_V6: V6Prefix = V6Prefix {
    network: Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0),
    bits: 23,
};
/// IPv6 documentation prefix, 2001:db8::/32 (RFC 3849).
pub(super) const DOCUMENTATION_V6: V6Prefix = V6Prefix {
    network: Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0),
    bits: 32,
};
/// 6to4 prefix, 2002::/16 (RFC 3056; RFC 7526).
const SIX_TO_FOUR_V6: V6Prefix = V6Prefix {
    network: Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0),
    bits: 16,
};
/// Twenty-bit IPv6 documentation prefix, 3fff::/20 (RFC 9637).
const DOCUMENTATION_V6_TWENTY_BIT: V6Prefix = V6Prefix {
    network: Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 0),
    bits: 20,
};
/// Global unicast address space, 2000::/3 (RFC 4291 section 2.4).
const GLOBAL_UNICAST_V6: V6Prefix = V6Prefix {
    network: Ipv6Addr::new(0x2000, 0, 0, 0, 0, 0, 0, 0),
    bits: 3,
};

/// Extracts any IPv4 address embedded within recognized translation or
/// transition IPv6 formats.
fn embedded_ipv4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    if let Some(v4) = v6.to_ipv4_mapped() {
        return Some(v4);
    }
    let octets = v6.octets();
    // SIIT translated: ::ffff:0:0:0/96 (RFC 2765).
    if octets[0..8] == [0; 8] && octets[8..10] == [0xff, 0xff] && octets[10..12] == [0, 0] {
        return Some(Ipv4Addr::new(
            octets[12], octets[13], octets[14], octets[15],
        ));
    }
    // IPv4-compatible: ::/96 (RFC 4291; excluding ::0 and ::1).
    if octets[0..12] == [0; 12] && !v6.is_unspecified() && !v6.is_loopback() {
        return Some(Ipv4Addr::new(
            octets[12], octets[13], octets[14], octets[15],
        ));
    }
    // Well-known NAT64 prefix: 64:ff9b::/96 (RFC 6052).
    if WELL_KNOWN_NAT64_V6.contains(v6) {
        return Some(Ipv4Addr::new(
            octets[12], octets[13], octets[14], octets[15],
        ));
    }
    // 6to4: 2002::/16 (RFC 3056).
    if SIX_TO_FOUR_V6.contains(v6) {
        return Some(Ipv4Addr::new(octets[2], octets[3], octets[4], octets[5]));
    }
    None
}

/// Whether `ip` is anything but a public unicast address. IPv6 addresses
/// embedding IPv4 destinations (IPv4-mapped, SIIT translated, IPv4-compatible,
/// well-known NAT64, and 6to4) are judged as the IPv4 address they reach.
pub(super) fn is_non_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_non_public_v4(v4),
        IpAddr::V6(v6) => is_non_public_v6(v6),
    }
}

/// Whether `v4` lies in a range that is not public unicast; the RFC 5737
/// documentation ranges come from [`Ipv4Addr::is_documentation`].
fn is_non_public_v4(v4: Ipv4Addr) -> bool {
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_multicast()
        || v4.is_documentation()
        || [
            THIS_NETWORK,
            SHARED_ADDRESS_SPACE,
            BENCHMARKING,
            RESERVED_V4,
        ]
        .iter()
        .any(|prefix| prefix.contains(v4))
}

fn is_non_public_v6(v6: Ipv6Addr) -> bool {
    if let Some(v4) = embedded_ipv4(v6) {
        return is_non_public_v4(v4);
    }
    v6.is_loopback()
        || v6.is_unspecified()
        || v6.is_multicast()
        || v6.is_unique_local()
        || v6.is_unicast_link_local()
        || DISCARD_ONLY_V6.contains(v6)
        || LOCAL_USE_NAT64_V6.contains(v6)
        || IETF_PROTOCOL_ASSIGNMENTS_V6.contains(v6)
        || DOCUMENTATION_V6.contains(v6)
        || DOCUMENTATION_V6_TWENTY_BIT.contains(v6)
        || !GLOBAL_UNICAST_V6.contains(v6)
}

/// SSRF guard for certificate-published URLs: resolve the host through
/// `transport` and refuse any answer that is not a public unicast
/// address.
///
/// Returns the vetted socket addresses, so the transport connects to
/// exactly what was checked rather than resolving the name again.
/// Explicitly configured authority URLs do not pass through here: a
/// test timestamp authority may live on a private network.
///
/// # Errors
/// The transport's resolver failure; [`HttpError::UnsafeDestination`]
/// when the host resolves to nothing, or any answer is non-public.
pub fn guard_destination(
    transport: &dyn HttpTransport,
    url: &Uri,
) -> Result<Vec<SocketAddr>, HttpError> {
    let host = url.host().to_string();
    let answers = transport.resolve(&host, url.port())?;
    if answers.is_empty() {
        return Err(HttpError::UnsafeDestination(format!(
            "{host} resolved to no addresses"
        )));
    }
    if let Some(answer) = answers.iter().find(|answer| is_non_public(answer.ip())) {
        return Err(HttpError::UnsafeDestination(format!(
            "{host} resolves to non-public {}",
            answer.ip()
        )));
    }
    Ok(answers)
}

/// Authority redirects stay on the same origin, with a same-host
/// HTTP-to-HTTPS upgrade allowed.
pub fn authority_redirect_ok(from: &Uri, to: &Uri) -> bool {
    if from.host() != to.host() || from.port() != to.port() {
        return false;
    }
    to.scheme() == from.scheme() || (from.scheme() == Scheme::Http && to.scheme() == Scheme::Https)
}
