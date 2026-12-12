// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! FINEID, Estonian eID, and contactless (PACE-first) reader selection over
//! [`refineid_pcsc`].

use core::fmt;

use refineid_cms::identity::SubjectIdentity;
use refineid_cms::x509::Certificate;
use refineid_pace::read_card_access;
use refineid_pcsc::{
    ReaderAccessCap, ReaderBackend, ReaderFilter, ReaderId, ReaderInfo, ReaderPickError,
};
use refineid_pkcs15::{
    CertSlot as CoreCertSlot, Pkcs15Ops as _, PrintedSerial, derive_printed_serial,
    render_chip_serial,
};

/// Cardholder subject identity paired with the card's printed serial number.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CredentialIdentity {
    /// Subject attributes extracted from the authentication certificate.
    pub subject: SubjectIdentity,
    /// Printed card serial derived from `EF.TokenInfo`, when available.
    pub printed_serial: Option<PrintedSerial>,
}

impl CredentialIdentity {
    /// Constructs an empty identity.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Constructs an identity from certificate subject attributes.
    #[must_use]
    pub const fn from_subject(subject: SubjectIdentity) -> Self {
        Self {
            subject,
            printed_serial: None,
        }
    }

    /// Attaches the card's printed serial and returns `self`.
    #[must_use]
    pub fn with_printed_serial(mut self, serial: PrintedSerial) -> Self {
        self.printed_serial = Some(serial);
        self
    }

    /// Best available serial for human-facing render paths.
    #[must_use]
    pub fn best_serial(&self) -> Option<&str> {
        self.printed_serial.as_deref()
    }

    /// Surname and given names, space-separated.
    #[must_use]
    pub fn person_string(&self) -> String {
        self.subject.person_string()
    }

    /// Holder line for window display: person name followed by organization
    /// when present.
    #[must_use]
    pub fn holder_line(&self) -> String {
        self.subject.holder_line()
    }
}

impl fmt::Display for CredentialIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let subject = self.subject.to_string();
        match (subject.is_empty(), self.best_serial()) {
            (false, Some(serial)) if !serial.is_empty() => write!(f, "{subject} {serial}"),
            (false, _) => f.write_str(&subject),
            (true, Some(serial)) => f.write_str(serial),
            (true, None) => Ok(()),
        }
    }
}

/// Output of [`pick_fineid_reader`]: a matched reader plus the best-effort
/// identity of the card currently inserted in it.
#[derive(Debug, Clone)]
pub struct FineidReaderPick {
    /// PC/SC reader id of the matched reader.
    pub reader_id: ReaderId,
    /// Credential identity captured at pick time.
    pub identity: CredentialIdentity,
}

/// Extracts a [`CredentialIdentity`] from a parsed X.509 certificate's subject.
#[must_use]
pub fn identity_from_certificate(certificate: &Certificate<'_>) -> CredentialIdentity {
    CredentialIdentity::from_subject(certificate.subject.subject_identity())
}

/// Picks exactly one FINEID or Estonian eID contact reader, enforcing
/// multi-card safety.
///
/// Probes every card-present reader with `SELECT PKCS#15` + `EF.TokenInfo` so
/// non-PKCS#15 tokens (such as CCID security keys) are skipped before
/// ambiguity checks.
///
/// # Errors
/// Returns [`ReaderPickError`] when no readers, no cards, no FINEID/EstEID
/// cards, or ambiguous / unmatched readers are found.
pub fn pick_fineid_reader<B: ReaderBackend>(
    backend: &B,
    filter: Option<&ReaderFilter>,
) -> Result<FineidReaderPick, ReaderPickError>
where
    B::Error: fmt::Display,
{
    let readers = backend
        .enumerate()
        .map_err(|_backend_err| ReaderPickError::NoReaders)?;
    if readers.is_empty() {
        return Err(ReaderPickError::NoReaders);
    }
    let present: Vec<ReaderInfo> = readers.into_iter().filter(|r| r.card_present).collect();
    if present.is_empty() {
        return Err(ReaderPickError::NoCardPresent);
    }

    let mut all_names: Vec<String> = Vec::with_capacity(present.len());
    let mut probed: Vec<(ReaderInfo, CredentialIdentity)> = Vec::with_capacity(present.len());
    for info in &present {
        all_names.push(info.id.as_str().to_owned());
        if let Some(identity) = probe_fineid_identity(backend, &info.id) {
            probed.push((info.clone(), identity));
        }
    }

    if probed.is_empty() {
        return Err(ReaderPickError::NoFineidCard {
            available: all_names,
        });
    }

    let matched: Vec<&(ReaderInfo, CredentialIdentity)> = filter.map_or_else(
        || probed.iter().collect(),
        |f| {
            let needle = f.as_str();
            probed
                .iter()
                .filter(|(r, _)| r.id.as_str().contains(needle))
                .collect()
        },
    );

    let winner = match (filter, matched.as_slice()) {
        (_, [single]) => *single,
        (Some(f), []) => {
            return Err(ReaderPickError::NoMatchingReader {
                filter: f.as_str().to_owned(),
                available: probed
                    .iter()
                    .map(|(r, _)| r.id.as_str().to_owned())
                    .collect(),
            });
        }
        (Some(f), many) => {
            return Err(ReaderPickError::AmbiguousFilter {
                filter: f.as_str().to_owned(),
                matched: many.iter().map(|(r, _)| r.id.as_str().to_owned()).collect(),
            });
        }
        (None, many) => {
            return Err(ReaderPickError::MultipleReadersNoFilter {
                available: many.iter().map(|(r, _)| r.id.as_str().to_owned()).collect(),
            });
        }
    };

    Ok(FineidReaderPick {
        reader_id: winner.0.id.clone(),
        identity: winner.1.clone(),
    })
}

/// Enumerates every card-present contact reader carrying a FINEID or Estonian
/// eID PKCS#15 application, paired with its best-effort [`CredentialIdentity`].
///
/// Non-PKCS#15 tokens (such as CCID security keys) are skipped. When `filter`
/// is given, only matching reader names are returned.
///
/// # Errors
/// Returns [`ReaderPickError`] when no readers, no cards, no FINEID/EstEID
/// cards, or no readers matching `filter` are found.
pub fn enumerate_fineid_readers<B: ReaderBackend>(
    backend: &B,
    filter: Option<&ReaderFilter>,
) -> Result<Vec<FineidReaderPick>, ReaderPickError>
where
    B::Error: fmt::Display,
{
    let readers = backend
        .enumerate()
        .map_err(|_backend_err| ReaderPickError::NoReaders)?;
    if readers.is_empty() {
        return Err(ReaderPickError::NoReaders);
    }
    let present: Vec<ReaderInfo> = readers.into_iter().filter(|r| r.card_present).collect();
    if present.is_empty() {
        return Err(ReaderPickError::NoCardPresent);
    }

    let mut all_names: Vec<String> = Vec::with_capacity(present.len());
    let mut probed: Vec<FineidReaderPick> = Vec::with_capacity(present.len());
    for info in &present {
        all_names.push(info.id.as_str().to_owned());
        if let Some(identity) = probe_fineid_identity(backend, &info.id) {
            probed.push(FineidReaderPick {
                reader_id: info.id.clone(),
                identity,
            });
        }
    }
    if probed.is_empty() {
        return Err(ReaderPickError::NoFineidCard {
            available: all_names,
        });
    }

    let Some(f) = filter else {
        return Ok(probed);
    };
    let needle = f.as_str();
    let matched: Vec<FineidReaderPick> = probed
        .iter()
        .filter(|pick| pick.reader_id.as_str().contains(needle))
        .cloned()
        .collect();
    if matched.is_empty() {
        return Err(ReaderPickError::NoMatchingReader {
            filter: needle.to_owned(),
            available: probed
                .into_iter()
                .map(|pick| pick.reader_id.as_str().to_owned())
                .collect(),
        });
    }
    Ok(matched)
}

/// Enumerates every card-present contactless reader serving `EF.CardAccess`
/// pre-PACE.
///
/// # Errors
/// Returns [`ReaderPickError`] when no readers, no cards, no `EF.CardAccess`
/// cards, or no readers matching `filter` are found.
pub fn enumerate_contactless_readers<B: ReaderBackend>(
    backend: &B,
    filter: Option<&ReaderFilter>,
) -> Result<Vec<ReaderId>, ReaderPickError>
where
    B::Error: fmt::Display,
{
    let readers = backend
        .enumerate()
        .map_err(|_backend_err| ReaderPickError::NoReaders)?;
    if readers.is_empty() {
        return Err(ReaderPickError::NoReaders);
    }
    let present: Vec<ReaderInfo> = readers.into_iter().filter(|r| r.card_present).collect();
    if present.is_empty() {
        return Err(ReaderPickError::NoCardPresent);
    }

    let mut all_names: Vec<String> = Vec::with_capacity(present.len());
    let mut candidates: Vec<ReaderId> = Vec::with_capacity(present.len());
    for info in &present {
        all_names.push(info.id.as_str().to_owned());
        if probe_card_access(backend, &info.id) {
            candidates.push(info.id.clone());
        }
    }
    if candidates.is_empty() {
        return Err(ReaderPickError::NoFineidCard {
            available: all_names,
        });
    }

    let Some(f) = filter else {
        return Ok(candidates);
    };
    let needle = f.as_str();
    let matched: Vec<ReaderId> = candidates
        .iter()
        .filter(|id| id.as_str().contains(needle))
        .cloned()
        .collect();
    if matched.is_empty() {
        return Err(ReaderPickError::NoMatchingReader {
            filter: needle.to_owned(),
            available: candidates
                .into_iter()
                .map(|id| id.as_str().to_owned())
                .collect(),
        });
    }
    Ok(matched)
}

/// Probes one reader by opening a read session, reading `EF.TokenInfo`, and
/// reading the authentication certificate on a best-effort basis.
fn probe_fineid_identity<B: ReaderBackend>(
    backend: &B,
    reader_id: &ReaderId,
) -> Option<CredentialIdentity>
where
    B::Error: fmt::Display,
{
    let mut transport = backend
        .open_exclusive(reader_id, ReaderAccessCap::Read)
        .ok()?;
    let token = transport.read_token_info().ok()?;
    let serial_hex = token.serial_number_hex()?.clone();
    let chip_serial = render_chip_serial(serial_hex);
    let printed_serial = derive_printed_serial(&chip_serial);

    let auth_cert: Option<Vec<u8>> = transport
        .read_certificate(CoreCertSlot::Authentication)
        .map_or_else(
            |_| {
                transport
                    .discover_estonian_authentication_profile()
                    .ok()
                    .and_then(|profile| {
                        transport
                            .read_certificate_at(profile.auth_cert_path())
                            .ok()
                            .map(|cert| cert.as_bytes().to_vec())
                    })
            },
            |der| Some(der.as_bytes().to_vec()),
        );
    let mut identity = auth_cert
        .and_then(|der| {
            Certificate::from_der(&der)
                .ok()
                .map(|cert| identity_from_certificate(&cert))
        })
        .unwrap_or_default();
    if let Some(serial) = printed_serial {
        identity = identity.with_printed_serial(serial);
    }
    Some(identity)
}

/// Probes a single reader for a contactless card serving `EF.CardAccess`
/// pre-PACE.
fn probe_card_access<B: ReaderBackend>(backend: &B, reader_id: &ReaderId) -> bool
where
    B::Error: fmt::Display,
{
    let Ok(mut transport) = backend.open_exclusive(reader_id, ReaderAccessCap::Read) else {
        return false;
    };
    let _master_file = transport.select_mf();
    read_card_access(&mut transport).is_ok()
}

/// Picks exactly one contactless (PACE-capable) reader serving
/// `EF.CardAccess`.
///
/// # Errors
/// Returns [`ReaderPickError`] when no readers, no cards, no `EF.CardAccess`
/// cards, or ambiguous / unmatched readers are found.
pub fn pick_contactless_reader<B: ReaderBackend>(
    backend: &B,
    filter: Option<&ReaderFilter>,
) -> Result<ReaderId, ReaderPickError>
where
    B::Error: fmt::Display,
{
    let readers = backend
        .enumerate()
        .map_err(|_backend_err| ReaderPickError::NoReaders)?;
    if readers.is_empty() {
        return Err(ReaderPickError::NoReaders);
    }
    let present: Vec<ReaderInfo> = readers.into_iter().filter(|r| r.card_present).collect();
    if present.is_empty() {
        return Err(ReaderPickError::NoCardPresent);
    }

    let mut all_names: Vec<String> = Vec::with_capacity(present.len());
    let mut candidates: Vec<&ReaderInfo> = Vec::with_capacity(present.len());
    for info in &present {
        all_names.push(info.id.as_str().to_owned());
        if probe_card_access(backend, &info.id) {
            candidates.push(info);
        }
    }
    if candidates.is_empty() {
        return Err(ReaderPickError::NoFineidCard {
            available: all_names,
        });
    }

    let matched: Vec<&ReaderInfo> = filter.map_or_else(
        || candidates.clone(),
        |f| {
            let needle = f.as_str();
            candidates
                .iter()
                .copied()
                .filter(|r| r.id.as_str().contains(needle))
                .collect()
        },
    );

    match (filter, matched.as_slice()) {
        (_, [single]) => Ok(single.id.clone()),
        (Some(f), []) => Err(ReaderPickError::NoMatchingReader {
            filter: f.as_str().to_owned(),
            available: candidates
                .iter()
                .map(|r| r.id.as_str().to_owned())
                .collect(),
        }),
        (Some(f), many) => Err(ReaderPickError::AmbiguousFilter {
            filter: f.as_str().to_owned(),
            matched: many.iter().map(|r| r.id.as_str().to_owned()).collect(),
        }),
        (None, many) => Err(ReaderPickError::MultipleReadersNoFilter {
            available: many.iter().map(|r| r.id.as_str().to_owned()).collect(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use const_oid::ObjectIdentifier;
    use refineid_apdu::iso7816::{
        ReadBinary, SelectByAidNoFci, SelectEfNoFci, SelectFile, SelectFileResponseMode,
        SelectFileTarget,
    };
    use refineid_apdu::{
        Aid, ApduClass, CardTransport, CommandApdu, CredentialCommand, FileId, ResponseApdu,
        StatusWord, TransportOutcome,
    };
    use refineid_ber::{BerEncoder, BerTag, Integer, OctetString, Oid, Sequence, Set};
    use refineid_pace::{EF_CARD_ACCESS_FID, PaceDomain};
    use refineid_pcsc::{
        ReaderAccessCap, ReaderBackend, ReaderFilter, ReaderId, ReaderInfo, ReaderPickError,
    };
    use refineid_pkcs15::{EF_AUTH_CERT_FID, EF_TOKEN_INFO_FID, PKCS15_AID};

    use super::{pick_contactless_reader, pick_fineid_reader};

    /// `id-PACE-ECDH-GM-AES-CBC-CMAC-256` (BSI TR-03110-3 section A.1.1.1).
    const PACE_ECDH_GM_AES_256_OID: ObjectIdentifier =
        ObjectIdentifier::new_unwrap("0.4.0.127.0.7.2.2.4.2.4");
    /// `PACEInfo` protocol version 2 (BSI TR-03110-3 section A.1.1.1).
    const PACE_INFO_VERSION_TWO: u8 = 2;
    /// Synthetic PKCS#15 `TokenInfo.version` (`0`).
    const TOKEN_INFO_VERSION: u8 = 0;
    /// Synthetic token serial bytes for `EF.TokenInfo`.
    const TEST_TOKEN_SERIAL_BYTES: &[u8] = b"1234567890";
    /// Initial card-event counter in synthetic `ReaderInfo` entries.
    const INITIAL_CARD_EVENTS: u32 = 0;
    /// Offset of the INS byte in a command APDU.
    const INS_INDEX: usize = 1;
    /// Expected number of matched readers in the ambiguity test.
    const TWO_READERS: usize = 2;

    #[derive(Clone, Copy)]
    enum ScriptedKind {
        Fineid,
        Contactless,
        OtherToken,
    }

    struct MockTransport {
        kind: ScriptedKind,
        selected_token_info: bool,
        selected_card_access: bool,
    }

    impl MockTransport {
        const fn new(kind: ScriptedKind) -> Self {
            Self {
                kind,
                selected_token_info: false,
                selected_card_access: false,
            }
        }
    }

    fn ok_response(body: Vec<u8>) -> TransportOutcome {
        let [sw1, sw2] = StatusWord::Success.as_u16().to_be_bytes();
        TransportOutcome::Response(ResponseApdu { body, sw1, sw2 })
    }

    fn status_response(sw: StatusWord) -> TransportOutcome {
        let [sw1, sw2] = sw.as_u16().to_be_bytes();
        TransportOutcome::Response(ResponseApdu {
            body: Vec::new(),
            sw1,
            sw2,
        })
    }

    fn encode_token_info() -> Vec<u8> {
        let mut inner = BerEncoder::default();
        let int_tag = u8::try_from(Integer::TAG).expect("universal tag fits in u8");
        let oct_tag = u8::try_from(OctetString::TAG).expect("universal tag fits in u8");
        let seq_tag = u8::try_from(Sequence::TAG).expect("universal tag fits in u8");
        inner
            .push_tlv(int_tag, [TOKEN_INFO_VERSION])
            .expect("version");
        inner
            .push_tlv(oct_tag, TEST_TOKEN_SERIAL_BYTES)
            .expect("serial");
        refineid_ber::tlv(seq_tag, inner.finish()).expect("sequence")
    }

    fn encode_card_access() -> Vec<u8> {
        let mut fields = BerEncoder::default();
        let oid_tag = u8::try_from(Oid::TAG).expect("universal tag fits in u8");
        let int_tag = u8::try_from(Integer::TAG).expect("universal tag fits in u8");
        let seq_tag = u8::try_from(Sequence::TAG).expect("universal tag fits in u8");
        let set_tag = u8::try_from(Set::TAG).expect("universal tag fits in u8");
        fields
            .push_tlv(oid_tag, PACE_ECDH_GM_AES_256_OID.as_bytes())
            .expect("oid");
        fields
            .push_tlv(int_tag, [PACE_INFO_VERSION_TWO])
            .expect("version");
        fields
            .push_tlv(int_tag, [PaceDomain::NistP384.parameter_id()])
            .expect("domain");
        let info = refineid_ber::tlv(seq_tag, fields.finish()).expect("info");
        refineid_ber::tlv(set_tag, info).expect("set")
    }

    impl CardTransport for MockTransport {
        type Error = String;

        fn transmit(&mut self, apdu: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
            let select_pkcs15 = SelectByAidNoFci {
                aid: Aid::from_slice(PKCS15_AID).expect("aid"),
            }
            .into_apdu();
            let select_mf = SelectFile {
                class: ApduClass::Plain,
                target: SelectFileTarget::AnyByFileId(Some(FileId::MF)),
                response_mode: SelectFileResponseMode::None,
            }
            .into_apdu();
            let select_mf_empty = SelectFile {
                class: ApduClass::Plain,
                target: SelectFileTarget::AnyByFileId(None),
                response_mode: SelectFileResponseMode::None,
            }
            .into_apdu();
            let select_token_info = SelectEfNoFci {
                fid: EF_TOKEN_INFO_FID,
            }
            .into_apdu();
            let select_auth_cert = SelectEfNoFci {
                fid: EF_AUTH_CERT_FID,
            }
            .into_apdu();
            let select_card_access = SelectEfNoFci {
                fid: FileId::new(EF_CARD_ACCESS_FID.to_be_bytes()),
            }
            .into_apdu();

            let bytes = apdu.as_bytes();
            let read_binary_ins = ReadBinary::INS;

            match self.kind {
                ScriptedKind::OtherToken => Ok(status_response(StatusWord::FileNotFound)),
                ScriptedKind::Fineid => {
                    if bytes == select_pkcs15.as_bytes() {
                        self.selected_token_info = false;
                        Ok(ok_response(Vec::new()))
                    } else if bytes == select_token_info.as_bytes() {
                        self.selected_token_info = true;
                        Ok(ok_response(Vec::new()))
                    } else if bytes == select_auth_cert.as_bytes() {
                        self.selected_token_info = false;
                        Ok(status_response(StatusWord::FileNotFound))
                    } else if bytes.get(INS_INDEX) == Some(&read_binary_ins)
                        && self.selected_token_info
                    {
                        self.selected_token_info = false;
                        Ok(ok_response(encode_token_info()))
                    } else {
                        Ok(status_response(StatusWord::FileNotFound))
                    }
                }
                ScriptedKind::Contactless => {
                    if bytes == select_mf.as_bytes() || bytes == select_mf_empty.as_bytes() {
                        self.selected_card_access = false;
                        Ok(ok_response(Vec::new()))
                    } else if bytes == select_card_access.as_bytes() {
                        self.selected_card_access = true;
                        Ok(ok_response(Vec::new()))
                    } else if bytes.get(INS_INDEX) == Some(&read_binary_ins)
                        && self.selected_card_access
                    {
                        self.selected_card_access = false;
                        Ok(ok_response(encode_card_access()))
                    } else {
                        Ok(status_response(StatusWord::FileNotFound))
                    }
                }
            }
        }

        fn transmit_credential(
            &mut self,
            _command: CredentialCommand,
        ) -> Result<TransportOutcome, Self::Error> {
            Err("credential command forbidden during reader probing".to_owned())
        }
    }

    struct MockBackend {
        readers: Vec<(String, bool, ScriptedKind)>,
    }

    impl ReaderBackend for MockBackend {
        type Transport = MockTransport;
        type Error = String;

        fn enumerate(&self) -> Result<Vec<ReaderInfo>, Self::Error> {
            Ok(self
                .readers
                .iter()
                .map(|(name, present, _)| ReaderInfo {
                    id: ReaderId::new(name.clone()),
                    card_present: *present,
                    card_events: INITIAL_CARD_EVENTS,
                })
                .collect())
        }

        fn card_events(&self, _reader: &ReaderId) -> Result<u32, Self::Error> {
            Ok(INITIAL_CARD_EVENTS)
        }

        fn open_exclusive(
            &self,
            reader: &ReaderId,
            _access: ReaderAccessCap,
        ) -> Result<Self::Transport, Self::Error> {
            let entry = self
                .readers
                .iter()
                .find(|(name, _, _)| name == reader.as_str())
                .ok_or_else(|| "unknown reader".to_owned())?;
            Ok(MockTransport::new(entry.2))
        }
    }

    #[test]
    fn picks_only_fineid_reader_and_skips_other_tokens() {
        let backend = MockBackend {
            readers: vec![
                ("YubiKey CCID".to_owned(), true, ScriptedKind::OtherToken),
                ("ACR39U Contact".to_owned(), true, ScriptedKind::Fineid),
                ("Empty Slot".to_owned(), false, ScriptedKind::Fineid),
            ],
        };
        let picked = pick_fineid_reader(&backend, None).expect("single FINEID card picked");
        assert_eq!(picked.reader_id.as_str(), "ACR39U Contact");
    }

    #[test]
    fn multiple_fineid_readers_require_disambiguating_filter() {
        let backend = MockBackend {
            readers: vec![
                ("Reader A".to_owned(), true, ScriptedKind::Fineid),
                ("Reader B".to_owned(), true, ScriptedKind::Fineid),
            ],
        };
        let err = pick_fineid_reader(&backend, None).expect_err("ambiguous without filter");
        assert!(matches!(
            err,
            ReaderPickError::MultipleReadersNoFilter { ref available }
                if available.len() == TWO_READERS
        ));

        let filter = ReaderFilter::new("Reader B");
        let picked = pick_fineid_reader(&backend, Some(&filter)).expect("filtered pick");
        assert_eq!(picked.reader_id.as_str(), "Reader B");
    }

    #[test]
    fn picks_contactless_reader_serving_card_access() {
        let backend = MockBackend {
            readers: vec![
                ("ACR39U Contact".to_owned(), true, ScriptedKind::Fineid),
                (
                    "ACS ACR1252U PICC".to_owned(),
                    true,
                    ScriptedKind::Contactless,
                ),
            ],
        };
        let picked = pick_contactless_reader(&backend, None).expect("contactless reader picked");
        assert_eq!(picked.as_str(), "ACS ACR1252U PICC");
    }
}
