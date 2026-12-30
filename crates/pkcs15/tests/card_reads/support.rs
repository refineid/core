// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Shared scripted-transport harness and APDU/BER fixture helpers.

use refineid_apdu::iso7816::{
    AbsolutePath, DirectOffset15, ReadBinary, ReadBinaryOffset, SelectByAidNoFci, SelectEfNoFci,
    SelectFile, SelectFileResponseMode, SelectFileTarget,
};
use refineid_apdu::{
    Aid, ApduClass, CardTransport, CommandApdu, CommandHeader, CredentialCommand, FileId,
    ResponseApdu, StatusWord, TransportOutcome,
};
use refineid_ber::{BerTag, Sequence, tlv};
use refineid_pkcs15::{ESIGN_AID, PKCS15_AID};

/// Chunk size the read loops request, mirroring the implementation; a
/// change there must fail these scripts loudly.
pub(super) const READ_CHUNK_LEN: u8 = 0xDF;
/// `Le = 0`, the full 256-byte short-response window used when a card
/// answers a shorter first read with end-of-file.
pub(super) const READ_LE_256_LEN: u8 = 0x00;
/// The reader's 16 KiB object budget (crates/pkcs15/src/fs/types.rs).
/// Filling that budget with content alone makes the enclosing DER too large.
/// This fixture must remain independent of the production limit.
pub(super) const OVERSIZED_CONTENT_LEN: usize = 16_384;
/// Content length that fits one chunk.
pub(super) const ONE_CHUNK_CONTENT_LEN: usize = 60;
/// Filler byte for certificate bodies.
pub(super) const FILLER: u8 = 0x5A;
/// P1 selecting a child DF, mirroring the implementation's fallback
/// variant per FINEID S1 v4.2 section 3.2.2.
const P1_SELECT_CHILD_DF: u8 = 0x01;
/// ASN.1 universal ENUMERATED tag for `pwdType` in EF.AOD fixtures.
pub(super) const ENUMERATED_TAG: u8 = 0x0A;
/// PKCS#15 `typeAttributes [1]` constructed tag for EF.AOD fixtures.
pub(super) const TYPE_ATTRIBUTES_TAG: u8 = 0xA1;
/// PKCS#15 `pwdReference [0]` tag for EF.AOD fixtures.
pub(super) const PWD_REFERENCE_TAG: u8 = 0x80;
/// `pwdType` `ascii-numeric(1)` for EF.AOD fixtures.
pub(super) const PASSWORD_TYPE_ASCII_NUMERIC: u8 = 1;
/// Leading zero octet for DER positive INTEGER encoding with high bit set.
pub(super) const DER_ZERO_PREFIX: u8 = 0x00;
/// Wire length of a status-word pair. ISO/IEC 7816-4 response trailer (SW1 and SW2).
const SW_LEN: usize = 2;

pub(super) fn success() -> [u8; SW_LEN] {
    StatusWord::Success.as_u16().to_be_bytes()
}

pub(super) fn response(body: &[u8], sw: StatusWord) -> ResponseApdu {
    let [sw1, sw2] = sw.as_u16().to_be_bytes();
    ResponseApdu {
        body: body.to_vec(),
        sw1,
        sw2,
    }
}

pub(super) fn ok_response(body: &[u8]) -> ResponseApdu {
    let [sw1, sw2] = success();
    ResponseApdu {
        body: body.to_vec(),
        sw1,
        sw2,
    }
}

pub(super) enum ScriptReply {
    Response(ResponseApdu),
    Outcome(TransportOutcome),
    Error(&'static str),
}

impl From<ResponseApdu> for ScriptReply {
    fn from(response: ResponseApdu) -> Self {
        Self::Response(response)
    }
}

pub(super) struct ScriptedTransport {
    script: Vec<(Vec<u8>, ScriptReply)>,
    cursor: usize,
}

impl ScriptedTransport {
    pub(super) fn new(script: Vec<(Vec<u8>, ResponseApdu)>) -> Self {
        Self {
            script: script
                .into_iter()
                .map(|(cmd, resp)| (cmd, ScriptReply::Response(resp)))
                .collect(),
            cursor: 0,
        }
    }

    pub(super) fn with_replies(script: Vec<(Vec<u8>, ScriptReply)>) -> Self {
        Self { script, cursor: 0 }
    }

    pub(super) fn assert_drained(&self) {
        assert_eq!(
            self.cursor,
            self.script.len(),
            "the flow must consume the whole script"
        );
    }
}

impl CardTransport for ScriptedTransport {
    type Error = String;

    fn transmit(&mut self, command: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
        let (expected, scripted) = self
            .script
            .get(self.cursor)
            .ok_or_else(|| format!("script exhausted at step {}", self.cursor))?;
        assert_eq!(
            expected,
            command.as_bytes(),
            // codeql[rust/cleartext-logging]: Integration-test assertion on a non-credential plain APDU.
            "unexpected command at step {}",
            self.cursor
        );
        self.cursor += 1;
        match scripted {
            ScriptReply::Response(response) => Ok(TransportOutcome::Response(response.clone())),
            ScriptReply::Outcome(outcome) => match outcome {
                TransportOutcome::NoCard => Ok(TransportOutcome::NoCard),
                TransportOutcome::CardReset => Ok(TransportOutcome::CardReset),
                TransportOutcome::ReaderRemoved => Ok(TransportOutcome::ReaderRemoved),
                TransportOutcome::TimeoutUnknownState => Ok(TransportOutcome::TimeoutUnknownState),
                TransportOutcome::ProtocolDesync => Ok(TransportOutcome::ProtocolDesync),
                TransportOutcome::Response(response) => {
                    Ok(TransportOutcome::Response(response.clone()))
                }
            },
            ScriptReply::Error(message) => Err((*message).to_owned()),
        }
    }

    fn transmit_credential(
        &mut self,
        _command: CredentialCommand,
    ) -> Result<TransportOutcome, Self::Error> {
        Err("the PKCS#15 read flows never issue a credential command".to_owned())
    }
}

fn pkcs15_aid() -> Aid {
    Aid::from_slice(PKCS15_AID).expect("published AID length is valid")
}

fn esign_aid() -> Aid {
    Aid::from_slice(ESIGN_AID).expect("published E.SIGN AID length is valid")
}

pub(super) fn select_app_wire() -> Vec<u8> {
    SelectByAidNoFci { aid: pkcs15_aid() }
        .into_apdu()
        .as_bytes()
        .to_vec()
}

pub(super) fn select_esign_wire() -> Vec<u8> {
    SelectByAidNoFci { aid: esign_aid() }
        .into_apdu()
        .as_bytes()
        .to_vec()
}

pub(super) fn select_ef_wire(fid: FileId) -> Vec<u8> {
    SelectEfNoFci { fid }.into_apdu().as_bytes().to_vec()
}

pub(super) fn select_path_wire(path: &[FileId]) -> Vec<u8> {
    let absolute = AbsolutePath::new(path.to_vec()).expect("valid test path");
    let wire = SelectFile {
        class: ApduClass::Plain,
        target: SelectFileTarget::AbsolutePath(absolute.clone()),
        response_mode: SelectFileResponseMode::Fcp,
    }
    .into_apdu()
    .as_bytes()
    .to_vec();
    let mut expected = vec![
        ApduClass::Plain.as_byte(),
        SelectFile::INS,
        SelectFileTarget::AbsolutePath(absolute).as_p1(),
        SelectFileResponseMode::Fcp.as_p2(),
        u8::try_from(path.len().saturating_mul(FileId::LENGTH)).expect("test path fits short Lc"),
    ];
    for fid in path {
        expected.extend_from_slice(fid.as_bytes());
    }
    expected.push(SelectFile::LE_ANY);
    assert_eq!(wire, expected, "select_path wire must be Case 4 with FCP");
    wire
}

pub(super) fn select_any_by_fid_wire(fid: FileId) -> Vec<u8> {
    SelectFile {
        class: ApduClass::Plain,
        target: SelectFileTarget::AnyByFileId(Some(fid)),
        response_mode: SelectFileResponseMode::None,
    }
    .into_apdu()
    .as_bytes()
    .to_vec()
}

pub(super) fn select_child_df_wire(fid: FileId) -> Vec<u8> {
    CommandApdu::case_3(
        CommandHeader {
            class: ApduClass::Plain,
            instruction: SelectFile::INS,
            p1: P1_SELECT_CHILD_DF,
            p2: SelectFileResponseMode::None.as_p2(),
        },
        fid.as_bytes(),
    )
    .expect("file identifiers fit a data field")
    .as_bytes()
    .to_vec()
}

pub(super) fn read_wire(offset: usize, le: u8) -> Vec<u8> {
    let offset_wire = u16::try_from(offset).expect("test offsets fit the direct form");
    ReadBinary {
        class: ApduClass::Plain,
        offset: ReadBinaryOffset::Direct(
            DirectOffset15::try_new(offset_wire).expect("test offsets fit the direct form"),
        ),
        le,
    }
    .into_apdu()
    .as_bytes()
    .to_vec()
}

pub(super) fn sequence_tag() -> u8 {
    u8::try_from(<Sequence as BerTag>::TAG).expect("universal tags fit one byte")
}

pub(super) fn certificate_fixture(content_len: usize) -> Vec<u8> {
    tlv(sequence_tag(), &vec![FILLER; content_len]).expect("fixture encodes")
}
