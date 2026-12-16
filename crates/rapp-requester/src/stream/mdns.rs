// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! DNS/mDNS wire parsing and bounded record accumulation for stream discovery.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::{Duration, Instant};

use super::service::{STREAM_SERVICE_TYPE, StreamService};

/// RFC 1035 section 4.1.4 compression-pointer tag bits (top two bits set).
const DNS_POINTER_MASK: usize = 0xC0;
/// Lower six bits of the first byte of a DNS compression pointer.
const DNS_POINTER_OFFSET_MASK: usize = 0x3F;
/// Bit shift combining the two bytes of a 14-bit DNS compression pointer.
const DNS_POINTER_HIGH_SHIFT: u32 = 8;
/// Byte width of one DNS compression pointer.
const DNS_POINTER_BYTES: usize = 2;
/// Maximum pointer hops tolerated when decoding a DNS name.
const DNS_MAX_POINTER_JUMPS: usize = 10;
/// RFC 1035 header offsets for answer, authority, and additional RR counts.
const DNS_ANSWER_COUNT_OFFSET: usize = 6;
const DNS_AUTHORITY_COUNT_OFFSET: usize = 8;
const DNS_ADDITIONAL_COUNT_OFFSET: usize = 10;
/// Byte width of a DNS header counter field (`u16`).
pub(super) const DNS_COUNT_BYTES: usize = 2;
/// Trailing QTYPE + QCLASS bytes after a DNS question name.
const DNS_QUESTION_TRAILER_BYTES: usize = 4;
/// Offset of RDLENGTH inside the fixed 10-byte RR header (after TYPE, CLASS, TTL).
const RR_RDLENGTH_OFFSET: usize = 8;
/// Offset of the port field inside an RFC 2782 SRV record (after priority and weight).
const SRV_PORT_OFFSET: usize = 4;
/// Byte length of an IPv4 address (`A` record RDATA).
const IPV4_ADDRESS_BYTES: usize = 4;
/// Byte index of the third octet of an IPv4 address.
const IPV4_OCTET_2: usize = 2;
/// Byte index of the fourth octet of an IPv4 address.
const IPV4_OCTET_3: usize = 3;

/// DNS resource-record types the browser reads (RFC 1035, RFC 2782).
pub(super) const RR_TYPE_A: u16 = 1;
pub(super) const RR_TYPE_PTR: u16 = 12;
pub(super) const RR_TYPE_TXT: u16 = 16;
pub(super) const RR_TYPE_SRV: u16 = 33;
/// DNS message header length in bytes.
pub(super) const DNS_HEADER_BYTES: usize = 12;
/// Offset of the question count in the DNS header (RFC 1035 section 4.1.1).
pub(super) const DNS_QUESTION_COUNT_OFFSET: usize = 4;
/// Questions in one browse query.
pub(super) const BROWSE_QUESTIONS: u16 = 1;
/// Fixed bytes after a resource record's name: type, class, TTL, length.
const RR_FIXED_BYTES: usize = 10;
/// SRV rdata bytes before the target name: priority, weight, port.
const SRV_FIXED_BYTES: usize = 6;
/// Largest mDNS response the browser reads.
pub(super) const MDNS_RESPONSE_BYTES: usize = 4096;
/// DNS class IN (RFC 1035 section 3.2.4).
pub(super) const DNS_CLASS_IN: u16 = 1;
/// The unicast-response bit of an mDNS question's class (RFC 6762 section 5.4).
pub(super) const DNS_UNICAST_RESPONSE: u16 = 1 << 15;
/// The mDNS port (RFC 6762 section 3).
pub(super) const MDNS_PORT: u16 = 5353;
/// The mDNS IPv4 group address (RFC 6762 section 3).
pub(super) const MDNS_GROUP_ADDRESS: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
/// The mDNS IPv4 group and port.
pub(super) const MDNS_GROUP: SocketAddrV4 = SocketAddrV4::new(MDNS_GROUP_ADDRESS, MDNS_PORT);
/// Read timeout of each browse socket while waiting for answers.
pub(super) const MDNS_POLL: Duration = Duration::from_millis(125);
/// Hard cap on distinct mDNS instances/records retained per browse so
/// unauthenticated LAN multicast traffic cannot grow memory without bound.
pub(super) const MAX_MDNS_ENTRIES: usize = 64;
/// Maximum TXT `key=value` entries accepted per mDNS record.
const MAX_TXT_ENTRIES: usize = 32;
/// Maximum age of an observed mDNS record before eviction.
pub(super) const MDNS_ENTRY_TTL: Duration = Duration::from_secs(120);

fn parse_dns_name(buf: &[u8], mut offset: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut jumped = false;
    let mut next_offset = 0;
    let mut jumps = 0;

    while offset < buf.len() {
        let len = *buf.get(offset)? as usize;
        if len == 0 {
            if !jumped {
                next_offset = offset + 1;
            }
            break;
        }
        if (len & DNS_POINTER_MASK) == DNS_POINTER_MASK {
            if jumps > DNS_MAX_POINTER_JUMPS {
                return None;
            }
            let b2 = *buf.get(offset + 1)? as usize;
            let ptr = ((len & DNS_POINTER_OFFSET_MASK) << DNS_POINTER_HIGH_SHIFT) | b2;
            if !jumped {
                next_offset = offset + DNS_POINTER_BYTES;
                jumped = true;
            }
            offset = ptr;
            jumps += 1;
            continue;
        }
        offset += 1;
        let end = offset.checked_add(len)?;
        if end > buf.len() {
            return None;
        }
        let label = std::str::from_utf8(buf.get(offset..end)?).ok()?;
        labels.push(label.to_ascii_lowercase());
        offset = end;
    }
    Some((labels.join("."), next_offset))
}

/// One mDNS SRV record value: port, target host, and responder address.
type MdnsServiceTarget = (u16, String, Option<Ipv4Addr>);

/// Records gathered from mDNS answers before they are joined per instance,
/// bounded in count and lifetime so attacker-controlled multicast cannot
/// grow state without limit.
#[derive(Debug, Default)]
pub(super) struct MdnsRecords {
    pub(super) instances: Vec<(String, Instant)>,
    pub(super) services: BTreeMap<String, (MdnsServiceTarget, Instant)>,
    pub(super) texts: BTreeMap<String, (Vec<(String, String)>, Instant)>,
    pub(super) addresses: BTreeMap<String, (Ipv4Addr, Instant)>,
}

impl MdnsRecords {
    pub(super) fn evict_expired(&mut self, now: Instant) {
        let fresh = |seen: Instant| now.saturating_duration_since(seen) <= MDNS_ENTRY_TTL;
        self.instances.retain(|(_, seen)| fresh(*seen));
        self.services.retain(|_, (_, seen)| fresh(*seen));
        self.texts.retain(|_, (_, seen)| fresh(*seen));
        self.addresses.retain(|_, (_, seen)| fresh(*seen));
    }

    pub(super) fn record_instance(&mut self, instance: String, now: Instant) {
        self.evict_expired(now);
        if let Some((_, seen)) = self
            .instances
            .iter_mut()
            .find(|(existing, _)| *existing == instance)
        {
            *seen = now;
            return;
        }
        if self.instances.len() >= MAX_MDNS_ENTRIES {
            let oldest_idx = self
                .instances
                .iter()
                .enumerate()
                .min_by_key(|(_, (_, seen))| *seen)
                .map(|(idx, _)| idx);
            if let Some(idx) = oldest_idx {
                let (evicted, _) = self.instances.remove(idx);
                self.services.remove(&evicted);
                self.texts.remove(&evicted);
            }
        }
        self.instances.push((instance, now));
    }

    pub(super) fn insert_bounded<V>(
        map: &mut BTreeMap<String, (V, Instant)>,
        key: String,
        value: V,
        now: Instant,
    ) {
        if !map.contains_key(&key)
            && map.len() >= MAX_MDNS_ENTRIES
            && let Some(oldest_key) = map
                .iter()
                .min_by_key(|(_, (_, seen))| *seen)
                .map(|(k, _)| k.clone())
        {
            map.remove(&oldest_key);
        }
        map.insert(key, (value, now));
    }

    pub(super) fn into_services(mut self) -> Vec<StreamService> {
        self.evict_expired(Instant::now());
        let mut found = Vec::new();
        for (instance, _) in self.instances {
            let Some(((port, host, responder), _)) = self.services.get(&instance) else {
                continue;
            };
            let mut endpoints = Vec::new();
            if let Some((ip, _)) = self.addresses.get(host) {
                endpoints.push(format!("{ip}:{port}"));
            }
            if let Some(ip) = responder
                && !endpoints.contains(&format!("{ip}:{port}"))
            {
                endpoints.push(format!("{ip}:{port}"));
            }
            if endpoints.is_empty() {
                continue;
            }
            let label = instance
                .strip_suffix(&format!(".{STREAM_SERVICE_TYPE}"))
                .unwrap_or(&instance)
                .to_owned();
            found.push(StreamService {
                instance: label,
                endpoints,
                txt: self
                    .texts
                    .get(&instance)
                    .map(|(txt, _)| txt.clone())
                    .unwrap_or_default(),
            });
        }
        found
    }
}

/// Parses one mDNS response into `records`; malformed input is ignored.
pub(super) fn parse_mdns_response(
    data: &[u8],
    responder: Option<Ipv4Addr>,
    records: &mut MdnsRecords,
) {
    parse_mdns_response_at(data, responder, records, Instant::now());
}

fn parse_mdns_response_at(
    data: &[u8],
    responder: Option<Ipv4Addr>,
    records: &mut MdnsRecords,
    now: Instant,
) {
    if data.len() < DNS_HEADER_BYTES {
        return;
    }
    let count = |index: usize| usize::from(u16::from_be_bytes([data[index], data[index + 1]]));
    let questions = count(DNS_QUESTION_COUNT_OFFSET);
    let resources = count(DNS_ANSWER_COUNT_OFFSET)
        + count(DNS_AUTHORITY_COUNT_OFFSET)
        + count(DNS_ADDITIONAL_COUNT_OFFSET);
    let mut offset = DNS_HEADER_BYTES;
    for _ in 0..questions {
        let Some((_, next)) = parse_dns_name(data, offset) else {
            return;
        };
        offset = next + DNS_QUESTION_TRAILER_BYTES;
    }
    for _ in 0..resources {
        let Some((name, after_name)) = parse_dns_name(data, offset) else {
            return;
        };
        if after_name + RR_FIXED_BYTES > data.len() {
            return;
        }
        let rtype = u16::from_be_bytes([data[after_name], data[after_name + 1]]);
        let length = usize::from(u16::from_be_bytes([
            data[after_name + RR_RDLENGTH_OFFSET],
            data[after_name + RR_RDLENGTH_OFFSET + 1],
        ]));
        let start = after_name + RR_FIXED_BYTES;
        let end = start + length;
        if end > data.len() {
            return;
        }
        let rdata = &data[start..end];
        match rtype {
            RR_TYPE_PTR if name == STREAM_SERVICE_TYPE => {
                if let Some((instance, _)) = parse_dns_name(data, start) {
                    records.record_instance(instance, now);
                }
            }
            RR_TYPE_SRV if rdata.len() >= SRV_FIXED_BYTES => {
                let port = u16::from_be_bytes([rdata[SRV_PORT_OFFSET], rdata[SRV_PORT_OFFSET + 1]]);
                if let Some((host, _)) = parse_dns_name(data, start + SRV_FIXED_BYTES) {
                    records.evict_expired(now);
                    MdnsRecords::insert_bounded(
                        &mut records.services,
                        name,
                        (port, host, responder),
                        now,
                    );
                }
            }
            RR_TYPE_TXT => {
                records.evict_expired(now);
                MdnsRecords::insert_bounded(&mut records.texts, name, parse_txt(rdata), now);
            }
            RR_TYPE_A if rdata.len() == IPV4_ADDRESS_BYTES => {
                records.evict_expired(now);
                MdnsRecords::insert_bounded(
                    &mut records.addresses,
                    name,
                    Ipv4Addr::new(rdata[0], rdata[1], rdata[IPV4_OCTET_2], rdata[IPV4_OCTET_3]),
                    now,
                );
            }
            _ => {}
        }
        offset = end;
    }
}

/// Reads TXT rdata: length-prefixed `key=value` strings (RFC 6763 section
/// 6), kept in order and as published. Keys compare case-insensitively
/// where they are read, and a repeated key makes the record malformed
/// there; neither is decided here.
fn parse_txt(rdata: &[u8]) -> Vec<(String, String)> {
    let mut entries = Vec::new();
    let mut offset = 0;
    while offset < rdata.len() && entries.len() < MAX_TXT_ENTRIES {
        let length = usize::from(rdata[offset]);
        let end = offset + 1 + length;
        let Some(entry) = rdata.get(offset + 1..end) else {
            break;
        };
        if let Ok(text) = core::str::from_utf8(entry)
            && let Some((key, value)) = text.split_once('=')
        {
            entries.push((key.to_owned(), value.to_owned()));
        }
        offset = end;
    }
    entries
}
