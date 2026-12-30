// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{StatusWord, apdu_response};
pub(super) struct FileCard {
    pub(super) directory: bool,
    pub(super) info: Vec<u8>,
    pub(super) auth_cert: Vec<u8>,
    pub(super) issuing_ca: Vec<u8>,
    pub(super) root_ca: Vec<u8>,
    pub(super) selected_fid: Option<u16>,
    pub(super) ca_slot_reads: usize,
    pub(super) leaf_selections: usize,
    pub(super) changed: bool,
}

impl refineid_apdu::CardTransport for FileCard {
    type Error = String;

    fn transmit(
        &mut self,
        command: &refineid_apdu::CommandApdu,
    ) -> Result<refineid_apdu::TransportOutcome, Self::Error> {
        /// ISO/IEC 7816-4 SELECT FILE.
        const INS_SELECT: u8 = 0xA4;
        /// ISO/IEC 7816-4 READ BINARY.
        const INS_READ_BINARY: u8 = 0xB0;
        /// ISO/IEC 7816-4 SELECT FILE.
        const P1_SELECT_BY_NAME: u8 = 0x04;
        const FID_MF: u16 = 0x3F00;
        const FID_PKCS15_DF: u16 = 0x5015;
        // ISO 7816-15 EF.TokenInfo, FINEID PKCS#15 application.
        const FID_TOKEN_INFO: u16 = 0x5032;
        const FID_AUTH: u16 = 0x4331;
        const FID_ODF: u16 = 0x5031;
        const FID_CDF: u16 = 0x5035;
        const FID_DIRECTORY_ISSUER: u16 = 0x4333;
        // TrustedCertificates → CDF, inside the PKCS#15 application.
        const ODF: &[u8] = &[0xa5, 6, 0x30, 4, 4, 2, 0x50, 0x35];
        // Two issuers and a misleading entry pointing back to the leaf.
        const CDF: &[u8] = &[
            0x30, 0x13, 0x30, 0, 0x30, 3, 4, 1, 1, 0xa1, 0x0a, 0x30, 8, 0x30, 6, 4, 4, 0x3f, 0,
            0x43, 0x33, 0x30, 0x13, 0x30, 0, 0x30, 3, 4, 1, 2, 0xa1, 0x0a, 0x30, 8, 0x30, 6, 4, 4,
            0x3f, 0, 0x43, 0x34, 0x30, 0x13, 0x30, 0, 0x30, 3, 4, 1, 3, 0xa1, 0x0a, 0x30, 8, 0x30,
            6, 4, 4, 0x3f, 0, 0x43, 0x31,
        ];
        const FID_ISSUING_CA: u16 = 0x4336;
        const FID_ROOT_CA: u16 = 0x4334;
        const CHUNK_LIMIT: usize = 256;
        /// ISO/IEC 7816-4 response status bytes SW1 and SW2.
        const SW_INS_NOT_SUPPORTED: u16 = 0x6D00;
        /// ISO/IEC 7816-4 command header (CLA, INS, P1, P2).
        const APDU_P1_INDEX: usize = 2;
        /// ISO/IEC 7816-4 command header (CLA, INS, P1, P2).
        const APDU_P2_INDEX: usize = 3;
        const APDU_LC_OR_LE_INDEX: usize = 4;
        const APDU_DATA_START: usize = 5;
        const FID_BYTE_LEN: usize = 2;

        let raw = command.as_bytes();
        let ins = raw.get(1).copied().unwrap_or(0);
        let p1 = raw.get(APDU_P1_INDEX).copied().unwrap_or(0);
        let p2 = raw.get(APDU_P2_INDEX).copied().unwrap_or(0);

        /// ISO/IEC 7816-4 VERIFY.
        const INS_VERIFY: u8 = 0x20;
        /// ISO/IEC 7816-4 GET DATA.
        const GET_DATA: u8 = 0xCB;
        const CHANGED_FLAG: &[u8] = &[0xDF, 0x2F, 0x01];
        if ins == GET_DATA {
            let mut record = CHANGED_FLAG.to_vec();
            record.push(u8::from(self.changed));
            return Ok(refineid_apdu::TransportOutcome::Response(apdu_response(
                &record,
                StatusWord::Success,
            )));
        }
        if ins == INS_VERIFY {
            assert!(raw.len() <= APDU_DATA_START);
            return Ok(refineid_apdu::TransportOutcome::Response(apdu_response(
                &[],
                StatusWord::Success,
            )));
        }
        if ins == INS_SELECT {
            if p1 == P1_SELECT_BY_NAME {
                self.selected_fid = None;
                return Ok(refineid_apdu::TransportOutcome::Response(apdu_response(
                    &[],
                    StatusWord::Success,
                )));
            }
            let lc = usize::from(raw.get(APDU_LC_OR_LE_INDEX).copied().unwrap_or(0));
            let data = raw
                .get(APDU_DATA_START..APDU_DATA_START + lc)
                .unwrap_or(&[]);
            if data.len() == FID_BYTE_LEN {
                let fid = u16::from_be_bytes([data[0], data[1]]);
                if fid == FID_AUTH {
                    self.leaf_selections = self.leaf_selections.saturating_add(1);
                }
                if matches!(
                    fid,
                    FID_ISSUING_CA | FID_ROOT_CA | FID_ODF | FID_CDF | FID_DIRECTORY_ISSUER
                ) {
                    self.ca_slot_reads = self.ca_slot_reads.saturating_add(1);
                }
                if matches!(fid, FID_MF | FID_PKCS15_DF) {
                    self.selected_fid = None;
                    return Ok(refineid_apdu::TransportOutcome::Response(apdu_response(
                        &[],
                        StatusWord::Success,
                    )));
                }
                if matches!(fid, FID_AUTH | FID_ROOT_CA | FID_TOKEN_INFO)
                    || if self.directory {
                        matches!(fid, FID_ODF | FID_CDF | FID_DIRECTORY_ISSUER)
                    } else {
                        fid == FID_ISSUING_CA
                    }
                {
                    self.selected_fid = Some(fid);
                    return Ok(refineid_apdu::TransportOutcome::Response(apdu_response(
                        &[],
                        StatusWord::Success,
                    )));
                }
            }
            self.selected_fid = None;
            return Ok(refineid_apdu::TransportOutcome::Response(apdu_response(
                &[],
                StatusWord::FileNotFound,
            )));
        }
        if ins == INS_READ_BINARY {
            let file: &[u8] = match self.selected_fid {
                Some(FID_TOKEN_INFO) => &self.info,
                Some(FID_AUTH) => &self.auth_cert,
                Some(FID_CDF) => CDF,
                Some(FID_ODF) => ODF,
                Some(FID_ISSUING_CA | FID_DIRECTORY_ISSUER) => &self.issuing_ca,
                Some(FID_ROOT_CA) => &self.root_ca,
                _ => {
                    return Ok(refineid_apdu::TransportOutcome::Response(apdu_response(
                        &[],
                        StatusWord::FileNotFound,
                    )));
                }
            };
            let offset = usize::from(u16::from_be_bytes([p1, p2]));
            if offset >= file.len() {
                return Ok(refineid_apdu::TransportOutcome::Response(apdu_response(
                    &[],
                    StatusWord::EndOfFile,
                )));
            }
            let le_byte = raw.get(APDU_LC_OR_LE_INDEX).copied().unwrap_or(0);
            let wanted = if le_byte == 0 {
                CHUNK_LIMIT
            } else {
                usize::from(le_byte)
            };
            let end = offset.saturating_add(wanted).min(file.len());
            let sw = if end == file.len() {
                StatusWord::EndOfFile
            } else {
                StatusWord::Success
            };
            return Ok(refineid_apdu::TransportOutcome::Response(apdu_response(
                &file[offset..end],
                sw,
            )));
        }
        Ok(refineid_apdu::TransportOutcome::Response(apdu_response(
            &[],
            StatusWord::Other(SW_INS_NOT_SUPPORTED),
        )))
    }

    fn transmit_credential(
        &mut self,
        _command: refineid_apdu::CredentialCommand,
    ) -> Result<refineid_apdu::TransportOutcome, Self::Error> {
        Err("credentials not used in token discovery test".to_owned())
    }
}

pub(crate) fn admitted_token(
    cert: refineid_cms::x509::OwnedCert,
) -> Result<crate::token::TokenObjects, crate::ck::CkRv> {
    use crate::token::objects::{KeyGate, TokenLeaf};
    use refineid_card_ops::document::{AuthenticationFile, LocalAuthentication};
    let mut card = FileCard {
        info: super::super::helpers::token_info_der_fixture(),
        directory: true,
        auth_cert: cert.to_der(),
        issuing_ca: Vec::new(),
        root_ca: Vec::new(),
        selected_fid: None,
        ca_slot_reads: 0,
        leaf_selections: 0,
        changed: true,
    };
    let offer = LocalAuthentication::read(&mut card, AuthenticationFile::Primary)
        .ok()
        .and_then(LocalAuthentication::into_offer)
        .ok_or(crate::ck::CKR_DEVICE_ERROR)?;
    crate::token::TokenObjects::from_leaf(TokenLeaf::Eager(offer), KeyGate::Login)
}

pub(super) fn assert_only_local_offers_can_bind(cert: &super::OwnedCert) {
    use crate::token::{KeyGate, TokenObjects, objects::TokenLeaf};
    use refineid_card_ops::document::{DocumentKind, SessionCertificate};
    let mut resolved = TokenObjects::from_cert(cert.clone(), KeyGate::Login).expect("resolved");
    let mut phone = TokenObjects::from_leaf(
        TokenLeaf::Phone(SessionCertificate::from_certificate(cert.clone())),
        KeyGate::Device,
    )
    .expect("phone");
    let mut discovered = resolved.clone();
    discovered.set_directory_profile(super::super::directory_fixture::parameters());
    for token in [&mut resolved, &mut phone, &mut discovered] {
        let prior = token.session_profile().clone();
        token.bind_fineid_kind(DocumentKind::FinnishCitizenV31);
        assert_eq!(token.session_profile(), &prior);
    }
}
