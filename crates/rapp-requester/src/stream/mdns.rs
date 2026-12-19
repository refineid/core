// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! DNS/mDNS wire parsing and bounded record accumulation for stream discovery.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::{Duration, Instant};

use super::service::{STREAM_SERVICE_TYPE, StreamService};

/// RFC 1035 section 4.1.4 compression-pointer tag bits (top two bits set).
const DNS_POINTER_MASK: usize = 0xC0;
/// Lower six bits of the first byte of a DNS compression pointer (RFC 1035 section 4.1.4).
const DNS_POINTER_OFFSET_MASK: usize = 0x3F;
/// Bit shift combining the two bytes of a 14-bit DNS compression pointer (RFC 1035 section 4.1.4).
const DNS_POINTER_HIGH_SHIFT: u32 = 8;
/// Byte width of one DNS compression pointer (RFC 1035 section 4.1.4).
const DNS_POINTER_BYTES: usize = 2;
/// Maximum pointer hops tolerated when decoding a DNS name (local DoS bound).
const DNS_MAX_POINTER_JUMPS: usize = 10;
/// Maximum DNS label length in octets (RFC 1035 section 2.3.4).
const DNS_MAX_LABEL_BYTES: usize = 63;
/// Maximum expanded DNS wire-name length in octets, including length bytes
/// and terminating zero octet (RFC 1035 section 2.3.4).
const DNS_MAX_NAME_BYTES: usize = 255;
/// RFC 1035 section 4.1.1 header offsets for answer, authority, and additional RR counts.
const DNS_ANSWER_COUNT_OFFSET: usize = 6;
const DNS_AUTHORITY_COUNT_OFFSET: usize = 8;
const DNS_ADDITIONAL_COUNT_OFFSET: usize = 10;
/// Byte width of a DNS header counter field (`u16`, RFC 1035 section 4.1.1).
pub(super) const DNS_COUNT_BYTES: usize = 2;
/// Trailing QTYPE + QCLASS bytes after a DNS question name (RFC 1035 section 4.1.2).
const DNS_QUESTION_TRAILER_BYTES: usize = 4;
/// Offset of RDLENGTH inside the fixed 10-byte RR header (RFC 1035 section 4.1.3).
const RR_RDLENGTH_OFFSET: usize = 8;
/// Offset of the port field inside an RFC 2782 SRV record (after priority and weight).
const SRV_PORT_OFFSET: usize = 4;
/// Byte length of an IPv4 address (`A` record RDATA, RFC 1035 section 3.4.1).
const IPV4_ADDRESS_BYTES: usize = 4;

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
    let mut expanded_len: usize = 0;
    let mut jumped = false;
    let mut next_offset = 0;
    let mut jumps = 0;

    while offset < buf.len() {
        let len = usize::from(*buf.get(offset)?);
        if len == 0 {
            expanded_len = expanded_len.checked_add(1)?;
            if expanded_len > DNS_MAX_NAME_BYTES {
                return None;
            }
            if !jumped {
                next_offset = offset.checked_add(1)?;
            }
            return Some((labels.join("."), next_offset));
        }
        if (len & DNS_POINTER_MASK) == DNS_POINTER_MASK {
            if jumps >= DNS_MAX_POINTER_JUMPS {
                return None;
            }
            let b2 = usize::from(*buf.get(offset.checked_add(1)?)?);
            let ptr = ((len & DNS_POINTER_OFFSET_MASK) << DNS_POINTER_HIGH_SHIFT) | b2;
            // Reject self and forward pointers per RFC 1035 section 4.1.4.
            if ptr >= offset {
                return None;
            }
            if !jumped {
                next_offset = offset.checked_add(DNS_POINTER_BYTES)?;
                jumped = true;
            }
            offset = ptr;
            jumps += 1;
            continue;
        }
        if len > DNS_MAX_LABEL_BYTES {
            return None;
        }
        expanded_len = expanded_len.checked_add(1)?.checked_add(len)?;
        if expanded_len > DNS_MAX_NAME_BYTES {
            return None;
        }
        let label_start = offset.checked_add(1)?;
        let end = label_start.checked_add(len)?;
        let raw_label = buf.get(label_start..end)?;
        let label = std::str::from_utf8(raw_label).ok()?;
        if label.bytes().any(|b| b.is_ascii_control()) {
            return None;
        }
        labels.push(escape_dns_label(&label.to_ascii_lowercase()));
        offset = end;
    }
    // Truncated name without a terminating zero-length label or pointer.
    None
}

/// Escape presentation-form separators inside a single DNS label (RFC 4343 /
/// RFC 6763 section 4.1.1) so literal dots cannot impersonate label breaks.
fn escape_dns_label(label: &str) -> String {
    let mut out = String::with_capacity(label.len());
    for ch in label.chars() {
        if ch == '.' || ch == '\\' {
            out.push('\\');
        }
        out.push(ch);
    }
    out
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

fn read_be_u16(data: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(DNS_COUNT_BYTES)?;
    let pair: [u8; DNS_COUNT_BYTES] = data.get(offset..end)?.try_into().ok()?;
    Some(u16::from_be_bytes(pair))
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
    let Some(questions) = read_be_u16(data, DNS_QUESTION_COUNT_OFFSET).map(usize::from) else {
        return;
    };
    let (Some(answers), Some(authorities), Some(additionals)) = (
        read_be_u16(data, DNS_ANSWER_COUNT_OFFSET).map(usize::from),
        read_be_u16(data, DNS_AUTHORITY_COUNT_OFFSET).map(usize::from),
        read_be_u16(data, DNS_ADDITIONAL_COUNT_OFFSET).map(usize::from),
    ) else {
        return;
    };
    let Some(resources) = answers
        .checked_add(authorities)
        .and_then(|sum| sum.checked_add(additionals))
    else {
        return;
    };
    let mut staged = MdnsRecords::default();
    let mut offset = DNS_HEADER_BYTES;
    for _ in 0..questions {
        let Some((_, next)) = parse_dns_name(data, offset) else {
            return;
        };
        let Some(after_question) = next.checked_add(DNS_QUESTION_TRAILER_BYTES) else {
            return;
        };
        if after_question > data.len() {
            return;
        }
        offset = after_question;
    }
    for _ in 0..resources {
        let Some((name, after_name)) = parse_dns_name(data, offset) else {
            return;
        };
        let Some(start) = after_name.checked_add(RR_FIXED_BYTES) else {
            return;
        };
        let Some(rtype) = read_be_u16(data, after_name) else {
            return;
        };
        let Some(rdlen_offset) = after_name.checked_add(RR_RDLENGTH_OFFSET) else {
            return;
        };
        let Some(length) = read_be_u16(data, rdlen_offset).map(usize::from) else {
            return;
        };
        let Some(end) = start.checked_add(length) else {
            return;
        };
        let Some(rdata) = data.get(start..end) else {
            return;
        };
        match rtype {
            RR_TYPE_PTR if name == STREAM_SERVICE_TYPE => {
                let Some((instance, name_end)) = parse_dns_name(data, start) else {
                    return;
                };
                if name_end != end {
                    return;
                }
                staged.record_instance(instance, now);
            }
            RR_TYPE_SRV => {
                if rdata.len() < SRV_FIXED_BYTES {
                    return;
                }
                let Some(port) = read_be_u16(rdata, SRV_PORT_OFFSET) else {
                    return;
                };
                let Some(target_offset) = start.checked_add(SRV_FIXED_BYTES) else {
                    return;
                };
                let Some((host, name_end)) = parse_dns_name(data, target_offset) else {
                    return;
                };
                if name_end != end {
                    return;
                }
                staged.evict_expired(now);
                MdnsRecords::insert_bounded(
                    &mut staged.services,
                    name,
                    (port, host, responder),
                    now,
                );
            }
            RR_TYPE_TXT => {
                let Some(txt) = parse_txt(rdata) else {
                    return;
                };
                staged.evict_expired(now);
                MdnsRecords::insert_bounded(&mut staged.texts, name, txt, now);
            }
            RR_TYPE_A => {
                let Ok([a, b, c, d]) = <[u8; IPV4_ADDRESS_BYTES]>::try_from(rdata) else {
                    return;
                };
                staged.evict_expired(now);
                MdnsRecords::insert_bounded(
                    &mut staged.addresses,
                    name,
                    Ipv4Addr::new(a, b, c, d),
                    now,
                );
            }
            _ => {}
        }
        offset = end;
    }
    // Commit parsed records only after every declared section validates cleanly.
    for (instance, seen) in staged.instances {
        records.record_instance(instance, seen);
    }
    for (name, (target, seen)) in staged.services {
        records.evict_expired(seen);
        MdnsRecords::insert_bounded(&mut records.services, name, target, seen);
    }
    for (name, (txt, seen)) in staged.texts {
        records.evict_expired(seen);
        MdnsRecords::insert_bounded(&mut records.texts, name, txt, seen);
    }
    for (name, (ip, seen)) in staged.addresses {
        records.evict_expired(seen);
        MdnsRecords::insert_bounded(&mut records.addresses, name, ip, seen);
    }
}

/// Reads TXT rdata: length-prefixed `key=value` strings (RFC 6763 section
/// 6), kept in order and as published. Keys compare case-insensitively
/// where they are read, and a repeated key makes the record malformed
/// there; neither is decided here. Returns `None` on truncated rdata or
/// more than [`MAX_TXT_ENTRIES`] entries so trailing duplicates are never
/// silently dropped.
fn parse_txt(rdata: &[u8]) -> Option<Vec<(String, String)>> {
    let mut entries = Vec::new();
    let mut string_count: usize = 0;
    let mut offset = 0;
    while offset < rdata.len() {
        if string_count >= MAX_TXT_ENTRIES {
            return None;
        }
        string_count += 1;
        let length = usize::from(*rdata.get(offset)?);
        let value_start = offset.checked_add(1)?;
        let end = value_start.checked_add(length)?;
        let entry = rdata.get(value_start..end)?;
        if let Ok(text) = core::str::from_utf8(entry)
            && let Some((key, value)) = text.split_once('=')
        {
            entries.push((key.to_owned(), value.to_owned()));
        }
        offset = end;
    }
    Some(entries)
}
