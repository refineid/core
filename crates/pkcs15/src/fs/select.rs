// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! ISO/IEC 7816-4 SELECT builders and card-generation fallback chains.

use refineid_apdu::iso7816::{
    AbsolutePath, SelectByAidNoFci, SelectEfNoFci, SelectFile, SelectFileResponseMode,
    SelectFileTarget,
};
use refineid_apdu::{
    Aid, ApduClass, CardTransport, CommandApdu, CommandDataError, CommandHeader, FileId, StatusWord,
};

use crate::directory::Pkcs15Path;

use super::types::{DF_ESIGN_FID, ESIGN_AID, PKCS15_AID, Pkcs15Error, exchange};

/// P1: select a child DF under the current DF, a FINEID S1 v4.2
/// section 3.2.2 mode the typed SELECT builder does not model.
const P1_SELECT_CHILD_DF: u8 = 0x01;
/// P1: select a DF or MF by name; some FINEID variants accept the MF
/// identifier through this mode.
const P1_SELECT_BY_NAME: u8 = 0x04;
/// P1: select by relative path from the current DF (ISO/IEC 7816-4
/// table 39).
const P1_SELECT_PATH_FROM_CURRENT_DF: u8 = 0x09;
/// P2: return no response data, shared with the typed SELECT builder.
const P2_NO_RESPONSE_DATA: u8 = SelectFileResponseMode::None.as_p2();

/// Whether a SELECT status word signals a security-channel refusal
/// that must propagate immediately instead of triggering a fallback
/// SELECT variant.
const fn stops_select_fallback(sw: StatusWord) -> bool {
    matches!(
        sw,
        StatusWord::SecurityNotSatisfied | StatusWord::SmDataObjectsIncorrect
    )
}

/// Issue each SELECT variant in order until one succeeds; FINEID card
/// generations disagree on which variants they accept.
fn select_with_variants<T: CardTransport + ?Sized, I>(
    transport: &mut T,
    variants: I,
) -> Result<(), Pkcs15Error<T::Error>>
where
    I: IntoIterator<Item = CommandApdu>,
{
    let mut last = StatusWord::Other(0);
    for command in variants {
        let response = exchange(transport, &command)?;
        if response.is_ok() {
            return Ok(());
        }
        last = response.status_word();
        if stops_select_fallback(last) {
            return Err(Pkcs15Error::Status(last));
        }
    }
    Err(Pkcs15Error::Status(last))
}

/// Build the relative-path SELECT variant from the current DF, with no
/// response data.
fn select_relative_path_variant<E>(steps: &[FileId]) -> Result<CommandApdu, Pkcs15Error<E>> {
    let mut data = Vec::with_capacity(steps.len().saturating_mul(FileId::LENGTH));
    for fid in steps {
        data.extend_from_slice(fid.as_bytes());
    }
    CommandApdu::case_3(
        CommandHeader {
            class: ApduClass::Plain,
            instruction: SelectFile::INS,
            p1: P1_SELECT_PATH_FROM_CURRENT_DF,
            p2: P2_NO_RESPONSE_DATA,
        },
        &data,
    )
    .map_err(Pkcs15Error::Command)
}

/// Build the absolute-path SELECT variant without response data
/// (ISO/IEC 7816-4 P1=08, P2=0C).
fn select_path_no_fci_variant(path: &AbsolutePath) -> CommandApdu {
    SelectFile {
        class: ApduClass::Plain,
        target: SelectFileTarget::AbsolutePath(path.clone()),
        response_mode: SelectFileResponseMode::None,
    }
    .into_apdu()
}

/// Build the child-DF SELECT variant.
fn select_child_df_variant<E>(fid: FileId) -> Result<CommandApdu, Pkcs15Error<E>> {
    CommandApdu::case_3(
        CommandHeader {
            class: ApduClass::Plain,
            instruction: SelectFile::INS,
            p1: P1_SELECT_CHILD_DF,
            p2: P2_NO_RESPONSE_DATA,
        },
        fid.as_bytes(),
    )
    .map_err(Pkcs15Error::Command)
}

/// Build the full-path SELECT variant: every file identifier in
/// `path` is one step from the MF, sent in a single Case 4 command
/// requesting the FCP template.
fn select_path_variant(path: &AbsolutePath) -> CommandApdu {
    SelectFile {
        class: ApduClass::Plain,
        target: SelectFileTarget::AbsolutePath(path.clone()),
        response_mode: SelectFileResponseMode::Fcp,
    }
    .into_apdu()
}

/// Build the any-file-by-identifier SELECT variant.
fn select_any_by_fid_variant(fid: FileId) -> CommandApdu {
    SelectFile {
        class: ApduClass::Plain,
        target: SelectFileTarget::AnyByFileId(Some(fid)),
        response_mode: SelectFileResponseMode::None,
    }
    .into_apdu()
}

/// SELECT any application by AID, with no response data.
pub(super) fn select_application<T: CardTransport + ?Sized>(
    transport: &mut T,
    aid: &Aid,
) -> Result<(), Pkcs15Error<T::Error>> {
    let command = SelectByAidNoFci { aid: aid.clone() }.into_apdu();
    let response = exchange(transport, &command)?;
    if !response.is_ok() {
        return Err(Pkcs15Error::Status(response.status_word()));
    }
    Ok(())
}

/// SELECT the standard PKCS#15 application by [`PKCS15_AID`], with
/// no response data.
pub(super) fn select_pkcs15_application<T: CardTransport + ?Sized>(
    transport: &mut T,
) -> Result<(), Pkcs15Error<T::Error>> {
    let aid = Aid::from_slice(PKCS15_AID).map_err(Pkcs15Error::Aid)?;
    select_application(transport, &aid)
}

/// Select only a direct child of the current application. A registered
/// card must not be rediscovered by trying another selection on failure.
pub(super) fn select_child_ef<T: CardTransport + ?Sized>(
    transport: &mut T,
    fid: FileId,
) -> Result<(), Pkcs15Error<T::Error>> {
    select_with_variants(transport, [SelectEfNoFci { fid }.into_apdu()])
}

/// SELECT an EF by file identifier, trying the EF-under-current-DF
/// shape first, then the any-file shape.
pub(super) fn select_ef<T: CardTransport + ?Sized>(
    transport: &mut T,
    fid: FileId,
) -> Result<(), Pkcs15Error<T::Error>> {
    let variants = [
        SelectEfNoFci { fid }.into_apdu(),
        select_any_by_fid_variant(fid),
    ];
    select_with_variants(transport, variants)
}

/// One MF command by identifier and one by name.
const MF_SELECT_COUNT: usize = 2;

/// The two public MF selections in discovery order. Windows also uses
/// these exact commands to distinguish a cold start from a later refusal.
///
/// # Errors
/// Returns the APDU builder error if the MF identifier cannot be encoded.
pub fn master_file_selects() -> Result<[CommandApdu; MF_SELECT_COUNT], CommandDataError> {
    let by_name = CommandApdu::case_3(
        CommandHeader {
            class: ApduClass::Plain,
            instruction: SelectFile::INS,
            p1: P1_SELECT_BY_NAME,
            p2: P2_NO_RESPONSE_DATA,
        },
        FileId::MF.as_bytes(),
    )?;
    Ok([select_any_by_fid_variant(FileId::MF), by_name])
}

/// SELECT the MF, trying the by-identifier shape then the by-name
/// shape some variants require after a deep DF selection.
pub(super) fn select_mf<T: CardTransport + ?Sized>(
    transport: &mut T,
) -> Result<(), Pkcs15Error<T::Error>> {
    select_with_variants(
        transport,
        master_file_selects().map_err(Pkcs15Error::Command)?,
    )
}

/// SELECT a child DF under the current DF.
pub(super) fn select_child_df<T: CardTransport + ?Sized>(
    transport: &mut T,
    fid: FileId,
) -> Result<(), Pkcs15Error<T::Error>> {
    let variants = [
        select_child_df_variant(fid)?,
        select_any_by_fid_variant(fid),
    ];
    select_with_variants(transport, variants)
}

/// SELECT a file by its full path from the MF in a single command,
/// discarding the returned FCP.
pub(super) fn select_path<T: CardTransport + ?Sized>(
    transport: &mut T,
    path: &AbsolutePath,
) -> Result<(), Pkcs15Error<T::Error>> {
    let command = select_path_variant(path);
    let response = exchange(transport, &command)?;
    if response.is_ok() {
        Ok(())
    } else {
        Err(Pkcs15Error::Status(response.status_word()))
    }
}

/// SELECT the signature directory beneath the MF.
///
/// Organizational cards publish the directory by the [`ESIGN_AID`]
/// name. Citizen cards accept the [`DF_ESIGN_FID`] file identifier
/// instead. The name is tried first because an organizational card can
/// acknowledge a file-identifier SELECT without making DF.ESIGN
/// current.
pub(super) fn select_esign_directory<T: CardTransport + ?Sized>(
    transport: &mut T,
) -> Result<(), Pkcs15Error<T::Error>> {
    select_mf(transport)?;
    let aid = Aid::from_slice(ESIGN_AID).map_err(Pkcs15Error::Aid)?;
    let variants = [
        SelectByAidNoFci { aid }.into_apdu(),
        select_child_df_variant(DF_ESIGN_FID)?,
        select_any_by_fid_variant(DF_ESIGN_FID),
    ];
    select_with_variants(transport, variants)
}

/// SELECT a file addressed by a parsed [`Pkcs15Path`].
///
/// For an MF-rooted path (`3F00/...`), tries ISO/IEC 7816-4
/// absolute-path SELECT (`P1=08`, no-FCI then FCP) before falling
/// back to step-by-step MF -> child-DF -> EF selection for cards that
/// do not implement `P1=08`. For a relative path, selects a direct child
/// EF or tries relative-path SELECT (`P1=09`) with step-by-step
/// fallback.
pub(super) fn select_pkcs15_path<T: CardTransport + ?Sized>(
    transport: &mut T,
    path: &Pkcs15Path,
) -> Result<(), Pkcs15Error<T::Error>> {
    if path.is_absolute_from_mf() {
        let tail = path
            .steps()
            .get(1..)
            .filter(|steps| !steps.is_empty())
            .ok_or(Pkcs15Error::InvalidData("PKCS#15 path"))?;
        let absolute = AbsolutePath::new(tail.to_vec())
            .map_err(|_path_err| Pkcs15Error::InvalidData("PKCS#15 path"))?;
        let mut last_status = None;
        for command in [
            select_path_no_fci_variant(&absolute),
            select_path_variant(&absolute),
        ] {
            let response = exchange(transport, &command)?;
            if response.is_ok() {
                return Ok(());
            }
            let sw = response.status_word();
            if stops_select_fallback(sw) {
                return Err(Pkcs15Error::Status(sw));
            }
            last_status = Some(sw);
        }
        if let Some((file, parents)) = tail.split_last() {
            select_mf(transport)?;
            for &df in parents {
                select_child_df(transport, df)?;
            }
            return select_ef(transport, *file);
        }
        return Err(Pkcs15Error::Status(
            last_status.unwrap_or(StatusWord::FileNotFound),
        ));
    }

    if path.parents().is_empty() {
        return select_ef(transport, path.file());
    }
    let command = select_relative_path_variant(path.steps())?;
    let response = exchange(transport, &command)?;
    if response.is_ok() {
        return Ok(());
    }
    let sw = response.status_word();
    if stops_select_fallback(sw) {
        return Err(Pkcs15Error::Status(sw));
    }
    for &df in path.parents() {
        select_child_df(transport, df)?;
    }
    select_ef(transport, path.file())
}
