// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    BENCHMARKING, DOCUMENTATION_V6, DefaultHttpTransport, HttpError, HttpTransport, RESERVED_V4,
    SocketAddr, THIS_NETWORK, Uri, clear_http_transport, get, guard_destination, is_non_public,
    post, set_http_transport,
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

/// Body cap passed by the tests; no body is ever read.
const TEST_MAX_BYTES: usize = 1;
/// A public unicast address (Quad9 resolver), for the positive case.
const PUBLIC_V4: Ipv4Addr = Ipv4Addr::new(9, 9, 9, 9);
/// An address in the RFC 6598 shared address space.
const SHARED_V4: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 1);
/// An address in the RFC 5737 documentation range TEST-NET-1.
const DOCUMENTATION_V4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
/// The last address of the RFC 2544 benchmarking range.
const BENCHMARKING_LAST_V4: Ipv4Addr = Ipv4Addr::new(198, 19, 255, 255);
/// The first address above the benchmarking range.
const ABOVE_BENCHMARKING_V4: Ipv4Addr = Ipv4Addr::new(198, 20, 0, 0);
/// A non-zero address in "this network".
const THIS_NETWORK_HOST_V4: Ipv4Addr = Ipv4Addr::new(0, 1, 2, 3);
/// An address in the RFC 3849 IPv6 documentation prefix.
const DOCUMENTATION_HOST_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1);
/// A public IPv6 address just above the documentation prefix.
const ABOVE_DOCUMENTATION_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0x0db9, 0, 0, 0, 0, 0, 1);
/// Content type passed by the post test; no body is ever sent.
const TEST_CONTENT_TYPE: &str = "application/octet-stream";

/// A name a resolver answers with the loopback address.
const LOOPBACK_NAME: &str = "localhost";
/// A name a resolver answers with a public address.
const PUBLIC_NAME: &str = "public.example";
/// A name a resolver answers with a public and a loopback address.
const MIXED_NAME: &str = "mixed.example";
/// A name a resolver answers with nothing.
const EMPTY_NAME: &str = "empty.example";

fn uri(text: &str) -> Uri {
    Uri::parse(text.to_owned()).expect("test URL parses")
}

/// A transport whose resolver reads address literals and knows the
/// names above; it serves nothing.
struct ScriptedResolver;

impl HttpTransport for ScriptedResolver {
    fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, HttpError> {
        let at = |ip: IpAddr| SocketAddr::new(ip, port);
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![at(ip)]);
        }
        match host {
            LOOPBACK_NAME => Ok(vec![at(IpAddr::V4(Ipv4Addr::LOCALHOST))]),
            PUBLIC_NAME => Ok(vec![at(IpAddr::V4(PUBLIC_V4))]),
            MIXED_NAME => Ok(vec![
                at(IpAddr::V4(PUBLIC_V4)),
                at(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            ]),
            EMPTY_NAME => Ok(Vec::new()),
            _ => Err(HttpError::Io(std::io::Error::from(
                std::io::ErrorKind::NotFound,
            ))),
        }
    }

    fn get(
        &self,
        _url: &Uri,
        _addresses: &[SocketAddr],
        _max_bytes: usize,
    ) -> Result<Vec<u8>, HttpError> {
        Ok(Vec::new())
    }

    fn post(
        &self,
        _url: &Uri,
        _addresses: &[SocketAddr],
        _content_type: &str,
        _body: &[u8],
        _max_bytes: usize,
    ) -> Result<Vec<u8>, HttpError> {
        Ok(Vec::new())
    }

    fn post_authority(
        &self,
        _url: &Uri,
        _content_type: &str,
        _body: &[u8],
        _max_bytes: usize,
        _auth_header: Option<&str>,
    ) -> Result<Vec<u8>, HttpError> {
        Ok(Vec::new())
    }
}

fn guarded(url: &str) -> Result<Vec<SocketAddr>, HttpError> {
    guard_destination(&ScriptedResolver, &uri(url))
}

#[test]
fn loopback_name_is_refused() {
    assert!(matches!(
        guarded("http://localhost/"),
        Err(HttpError::UnsafeDestination(_))
    ));
}

#[test]
fn loopback_literal_is_refused() {
    assert!(matches!(
        guarded("http://127.0.0.1/"),
        Err(HttpError::UnsafeDestination(_))
    ));
}

#[test]
fn the_guard_checks_every_answer_the_transport_resolves() {
    let public = uri("http://public.example/");
    let vetted = guard_destination(&ScriptedResolver, &public).expect("a public name passes");
    assert_eq!(
        vetted,
        vec![SocketAddr::new(IpAddr::V4(PUBLIC_V4), public.port())]
    );
    assert!(matches!(
        guarded("http://mixed.example/"),
        Err(HttpError::UnsafeDestination(_))
    ));
    assert!(matches!(
        guarded("http://empty.example/"),
        Err(HttpError::UnsafeDestination(_))
    ));
    assert!(matches!(
        guarded("http://unknown.example/"),
        Err(HttpError::Io(_))
    ));
}

#[test]
fn without_a_transport_nothing_resolves() {
    assert!(matches!(
        guard_destination(&DefaultHttpTransport, &uri("http://9.9.9.9/")),
        Err(HttpError::Io(_))
    ));
}

#[test]
fn ipv4_mapped_loopback_is_refused() {
    let mapped = Ipv4Addr::LOCALHOST.to_ipv6_mapped();
    assert!(is_non_public(IpAddr::V6(mapped)));
    assert!(is_non_public(IpAddr::V6(Ipv6Addr::LOCALHOST)));
}

#[test]
fn shared_and_documentation_ranges_are_refused() {
    assert!(is_non_public(IpAddr::V4(SHARED_V4)));
    assert!(is_non_public(IpAddr::V4(DOCUMENTATION_V4)));
    assert!(is_non_public(IpAddr::V4(Ipv4Addr::BROADCAST)));
    assert!(is_non_public(IpAddr::V6(SHARED_V4.to_ipv6_mapped())));
}

#[test]
fn reserved_and_special_purpose_ranges_are_refused() {
    for v4 in [
        THIS_NETWORK.network,
        THIS_NETWORK_HOST_V4,
        BENCHMARKING.network,
        BENCHMARKING_LAST_V4,
        RESERVED_V4.network,
        Ipv4Addr::BROADCAST,
    ] {
        assert!(is_non_public(IpAddr::V4(v4)), "{v4}");
        assert!(is_non_public(IpAddr::V6(v4.to_ipv6_mapped())), "{v4}");
    }
    assert!(is_non_public(IpAddr::V6(DOCUMENTATION_V6.network)));
    assert!(is_non_public(IpAddr::V6(DOCUMENTATION_HOST_V6)));
}

#[test]
fn neighbours_of_the_special_ranges_pass() {
    assert!(!is_non_public(IpAddr::V4(ABOVE_BENCHMARKING_V4)));
    assert!(!is_non_public(IpAddr::V6(ABOVE_DOCUMENTATION_V6)));
}

#[test]
fn ipv6_special_purpose_and_embedded_v4_ranges_are_refused() {
    for literal in [
        "64:ff9b::7f00:1",
        "64:ff9b::a00:1",
        "64:ff9b:1::a00:1",
        "2002:7f00:1::1",
        "2001::1",
        "2001:2::1",
        "100::1",
        "::ffff:0:127.0.0.1",
        "::127.0.0.1",
        "3fff::1",
        "fc00::1",
        "fe80::1",
        "ff02::1",
        "::",
    ] {
        let v6: Ipv6Addr = literal.parse().expect("valid IPv6 literal");
        assert!(
            is_non_public(IpAddr::V6(v6)),
            "expected {literal} to be non-public"
        );
    }
}

#[test]
fn ipv6_embedded_public_v4_and_global_unicast_pass() {
    for literal in [
        "64:ff9b::9.9.9.9",
        "2002:0909:0909::1",
        "::ffff:0:9.9.9.9",
        "::9.9.9.9",
        "3fff:1000::1",
        "2606:4700:4700::1111",
    ] {
        let v6: Ipv6Addr = literal.parse().expect("valid IPv6 literal");
        assert!(
            !is_non_public(IpAddr::V6(v6)),
            "expected {literal} to be public"
        );
    }
}

#[test]
fn a_public_address_passes() {
    assert!(!is_non_public(IpAddr::V4(PUBLIC_V4)));
    assert!(!is_non_public(IpAddr::V6(PUBLIC_V4.to_ipv6_mapped())));
    let vetted = guarded("http://9.9.9.9/").expect("a public literal passes");
    assert!(
        vetted
            .iter()
            .all(|address| address.ip() == IpAddr::V4(PUBLIC_V4))
    );
}

static TRANSPORT_CALLED: AtomicBool = AtomicBool::new(false);
static TRANSPORT_TEST_LOCK: Mutex<()> = Mutex::new(());

/// Serialises tests that swap the process-global HTTP transport and
/// restores the default on drop.
struct ScopedTransport<'a> {
    _guard: std::sync::MutexGuard<'a, ()>,
}

impl ScopedTransport<'_> {
    fn install(transport: Box<dyn HttpTransport>) -> Self {
        let guard = TRANSPORT_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        TRANSPORT_CALLED.store(false, Ordering::SeqCst);
        set_http_transport(transport);
        Self { _guard: guard }
    }
}

impl Drop for ScopedTransport<'_> {
    fn drop(&mut self) {
        clear_http_transport();
    }
}

/// Records whether any certificate-URL method was reached.
struct RecordingTransport;

impl HttpTransport for RecordingTransport {
    fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, HttpError> {
        ScriptedResolver.resolve(host, port)
    }

    fn get(
        &self,
        _url: &Uri,
        _addresses: &[SocketAddr],
        _max_bytes: usize,
    ) -> Result<Vec<u8>, HttpError> {
        TRANSPORT_CALLED.store(true, Ordering::SeqCst);
        Ok(Vec::new())
    }

    fn post(
        &self,
        _url: &Uri,
        _addresses: &[SocketAddr],
        _content_type: &str,
        _body: &[u8],
        _max_bytes: usize,
    ) -> Result<Vec<u8>, HttpError> {
        TRANSPORT_CALLED.store(true, Ordering::SeqCst);
        Ok(Vec::new())
    }

    fn post_authority(
        &self,
        _url: &Uri,
        _content_type: &str,
        _body: &[u8],
        _max_bytes: usize,
        _auth_header: Option<&str>,
    ) -> Result<Vec<u8>, HttpError> {
        TRANSPORT_CALLED.store(true, Ordering::SeqCst);
        Ok(Vec::new())
    }
}

#[test]
fn get_consults_guard_before_transport() {
    let _transport = ScopedTransport::install(Box::new(RecordingTransport));
    let result = get(&uri("http://127.0.0.1/"), TEST_MAX_BYTES);
    assert!(matches!(result, Err(HttpError::UnsafeDestination(_))));
    assert!(!TRANSPORT_CALLED.load(Ordering::SeqCst));
}

#[test]
fn post_consults_guard_before_transport() {
    let _transport = ScopedTransport::install(Box::new(RecordingTransport));
    let result = post(
        &uri("http://127.0.0.1/"),
        TEST_CONTENT_TYPE,
        &[],
        TEST_MAX_BYTES,
    );
    assert!(matches!(result, Err(HttpError::UnsafeDestination(_))));
    assert!(!TRANSPORT_CALLED.load(Ordering::SeqCst));
}
