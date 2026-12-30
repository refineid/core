// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Explicit, bounded travel read over an established secure channel.
//! ICAO Doc 9303 Part 10 defines the data groups and EF.SOD inventory.

mod details;
mod foreground;
mod image;

pub use foreground::{ForegroundDocument, read_foreground_document, read_local_identity};

use refineid_apdu::CardTransport;

use crate::reader::{ProbedFile, finish, probe};
use crate::{
    DataGroupNumber, DocumentImage, EfSod, EmrtdError, LdsSecurityObject, ParsedMrz, SFI_EF_DG1,
    SFI_EF_DG2, SFI_EF_DG7, SFI_EF_SOD, extract_dg1_mrz_string, read_emrtd_file,
    select_emrtd_application, verify_sod_hashes,
};

/// Local selection of optional files. DG1 and EF.SOD are mandatory.
/// Disclosure of individual MRZ fields is a separate caller decision.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TravelSelection {
    /// Read DG2.
    pub portrait: bool,
    /// Read DG7 when provisioned.
    pub signature: bool,
}

/// Distinct accepted bytes of the fixed EF.SOD and selected DG set.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TravelProgress {
    accepted: usize,
    total: usize,
}

impl TravelProgress {
    /// Bytes retained, including all probes and the inventory.
    #[must_use]
    pub const fn accepted(self) -> usize {
        self.accepted
    }

    /// Sum of encoded file lengths, constant for one operation.
    #[must_use]
    pub const fn total(self) -> usize {
        self.total
    }
}

/// Locally checked document. Hash consistency alone establishes neither
/// the trust of a signer nor possession of a chip authentication key.
pub struct TravelDocument {
    mrz: ParsedMrz,
    portrait: Option<DocumentImage>,
    signature: Option<DocumentImage>,
    verified_bytes: usize,
    signature_listed: bool,
}

impl TravelDocument {
    /// DG1, including its validated check digits.
    #[must_use]
    pub const fn mrz(&self) -> &ParsedMrz {
        &self.mrz
    }

    /// First facial image, if selected.
    #[must_use]
    pub const fn portrait(&self) -> Option<&DocumentImage> {
        self.portrait.as_ref()
    }

    /// First displayed signature, if selected and present.
    #[must_use]
    pub const fn signature(&self) -> Option<&DocumentImage> {
        self.signature.as_ref()
    }

    /// Encoded EF.SOD and DG1 sizes plus the complete encoded sizes of
    /// images retained after both the hash and image-format checks.
    #[must_use]
    pub const fn verified_bytes(&self) -> usize {
        self.verified_bytes
    }

    /// Whether this document's EF.SOD contains DG7. A listed signature
    /// can still be unavailable when unselected or invalid.
    #[must_use]
    pub const fn signature_listed(&self) -> bool {
        self.signature_listed
    }
}

/// Select the travel application, check its inventory and read on the
/// same channel used for any required live identity check. Report progress
/// once all lengths are known. Returning false stops the operation.
///
/// # Errors
/// Returns an error on card faults, cancellation, invalid MRZ, missing
/// required files, malformed inventory or any read group hash mismatch.
pub fn read_travel_document<T: CardTransport + ?Sized>(
    transport: &mut T,
    selection: TravelSelection,
    mut progress: impl FnMut(TravelProgress) -> bool,
) -> Result<TravelDocument, EmrtdError<T::Error>> {
    select_emrtd_application(transport)?;
    let (sod, mrz_header) = if selection.portrait || selection.signature {
        // The inventory decides which optional files exist.
        (read_emrtd_file(transport, SFI_EF_SOD)?, None)
    } else {
        let (sod, header) = basic_inventory(transport, &mut progress)?;
        (sod, Some(header))
    };
    checked_document(transport, selection, &sod, mrz_header, progress).map(|(document, _)| document)
}

/// Retain the checked inventory for other groups in this same channel.
fn checked_document<'a, T: CardTransport + ?Sized>(
    transport: &mut T,
    selection: TravelSelection,
    sod: &'a [u8],
    mrz_header: Option<ProbedFile>,
    progress: impl FnMut(TravelProgress) -> bool,
) -> Result<(TravelDocument, LdsSecurityObject<'a>), EmrtdError<T::Error>> {
    let lds = EfSod::parse(sod)
        .ok()
        .and_then(|sod| sod.econtent_der)
        .and_then(|content| LdsSecurityObject::parse(content).ok())
        .ok_or(EmrtdError::MalformedData)?;
    let groups = selected_groups(transport, selection, &lds, sod.len(), mrz_header, progress)?;
    let read: Vec<_> = groups
        .iter()
        .map(|(dg, bytes)| (*dg, bytes.as_slice()))
        .collect();
    let verification = verify_sod_hashes(&lds, &read);
    if !verification.all_read_matched() || verification.matched_count() != read.len() {
        return Err(EmrtdError::MalformedData);
    }
    let file = |group| {
        read.iter()
            .find(|(dg, _)| *dg == group)
            .map(|(_, bytes)| *bytes)
    };
    let mrz = file(DataGroupNumber::Dg1)
        .and_then(extract_dg1_mrz_string)
        .and_then(|text| ParsedMrz::parse_dg1_mrz(&text).ok())
        .ok_or(EmrtdError::MalformedData)?;
    let document = TravelDocument {
        mrz,
        verified_bytes: sod.len() + read.iter().map(|(_, bytes)| bytes.len()).sum::<usize>(),
        signature_listed: lds
            .data_group_hashes
            .iter()
            .any(|(dg, _)| *dg == DataGroupNumber::Dg7),
        portrait: file(DataGroupNumber::Dg2)
            .map(|bytes| image::portrait(bytes).ok_or(EmrtdError::MalformedData))
            .transpose()?,
        signature: file(DataGroupNumber::Dg7)
            .map(|bytes| image::signature(bytes).ok_or(EmrtdError::MalformedData))
            .transpose()?,
    };
    Ok((document, lds))
}

type Groups = Vec<(DataGroupNumber, Vec<u8>)>;

/// DG1 and EF.SOD are both mandatory. Probe DG1 first so the denominator
/// is fixed before transferring EF.SOD, often most of a basic read.
/// Resume DG1 by SFI only after checking the inventory. Neither header
/// is fetched twice and no optional data group is opened.
fn basic_inventory<T: CardTransport + ?Sized>(
    transport: &mut T,
    mut progress: impl FnMut(TravelProgress) -> bool,
) -> Result<(Vec<u8>, ProbedFile), EmrtdError<T::Error>> {
    let mrz = probe(transport, SFI_EF_DG1)?;
    let inventory = probe(transport, SFI_EF_SOD)?;
    let mut counts = TravelProgress {
        accepted: mrz.prefix.len() + inventory.prefix.len(),
        total: mrz.total + inventory.total,
    };
    if !progress(counts) {
        return Err(EmrtdError::Cancelled);
    }
    let sod = finish(transport, inventory, false, |added| {
        counts.accepted += added;
        progress(counts)
    })?;
    Ok((sod, mrz))
}

fn selected_groups<T: CardTransport + ?Sized>(
    transport: &mut T,
    selection: TravelSelection,
    lds: &LdsSecurityObject<'_>,
    inventory_len: usize,
    mrz_header: Option<ProbedFile>,
    mut progress: impl FnMut(TravelProgress) -> bool,
) -> Result<Groups, EmrtdError<T::Error>> {
    let listed = |group| lds.data_group_hashes.iter().any(|(dg, _)| *dg == group);
    if !listed(DataGroupNumber::Dg1) || (selection.portrait && !listed(DataGroupNumber::Dg2)) {
        return Err(EmrtdError::MalformedData);
    }
    let resumed = mrz_header.is_some();
    let mrz = match mrz_header {
        Some(header) => header,
        None => probe(transport, SFI_EF_DG1)?,
    };
    let mut files = vec![(DataGroupNumber::Dg1, mrz)];
    if selection.portrait {
        files.push((DataGroupNumber::Dg2, probe(transport, SFI_EF_DG2)?));
    }
    if selection.signature && listed(DataGroupNumber::Dg7) {
        files.push((DataGroupNumber::Dg7, probe(transport, SFI_EF_DG7)?));
    }
    // At most four files, each bounded by MAX_EMRTD_FILE_BYTES.
    let mut counts = TravelProgress {
        accepted: inventory_len
            + files
                .iter()
                .map(|(_, file)| file.prefix.len())
                .sum::<usize>(),
        total: inventory_len + files.iter().map(|(_, file)| file.total).sum::<usize>(),
    };
    if !resumed && !progress(counts) {
        return Err(EmrtdError::Cancelled);
    }
    let reselect = resumed || files.len() > 1;
    files
        .into_iter()
        .map(|(group, file)| {
            let bytes = finish(transport, file, reselect, |added| {
                counts.accepted += added;
                progress(counts)
            })?;
            Ok((group, bytes))
        })
        .collect()
}

#[cfg(test)]
mod tests;
