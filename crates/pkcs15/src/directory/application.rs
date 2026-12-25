// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! EF.DIR application directory parser (ISO/IEC 7816-4 section 8.2.1.2,
//! table 100).

use core::fmt;

use refineid_apdu::{Aid, FileId};
use refineid_ber::BerTlvAny;

use super::ber::{
    END_OF_CONTENTS_OCTET, PADDING_FF_OCTET, TAG_APPLICATION_IDENTIFIER, TAG_APPLICATION_LABEL,
    TAG_APPLICATION_PATH, TAG_APPLICATION_TEMPLATE, tlvs,
};
use super::file::{FileContent, Pkcs15Path, pkcs15_path_from_octets};

/// EF.DIR, the ISO/IEC 7816-4 section 8.2.1.2 application directory
/// directly under the MF.
pub const EF_DIR_FID: FileId = FileId::from_u16(0x2F00);

/// Application label published in EF.DIR tag 50 by Estonian eID cards
/// (GED24035).
pub const ESTONIAN_EID_APPLICATION_LABEL: &str = "Estonian eID";

/// A non-empty application label carried in EF.DIR tag 50.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplicationLabel(String);

/// Construction error when an application label string is empty.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EmptyApplicationLabel;

impl fmt::Display for EmptyApplicationLabel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("application label cannot be empty")
    }
}

impl core::error::Error for EmptyApplicationLabel {}

impl ApplicationLabel {
    /// The label text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<&str> for ApplicationLabel {
    type Error = EmptyApplicationLabel;

    fn try_from(label: &str) -> Result<Self, Self::Error> {
        label.parse()
    }
}

impl core::str::FromStr for ApplicationLabel {
    type Err = EmptyApplicationLabel;

    fn from_str(label: &str) -> Result<Self, Self::Err> {
        if label.is_empty() {
            Err(EmptyApplicationLabel)
        } else {
            Ok(Self(label.to_owned()))
        }
    }
}

/// One parsed application template from EF.DIR (ISO/IEC 7816-4 section
/// 8.2.1.2, table 100).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplicationDirectoryEntry {
    label: Option<ApplicationLabel>,
    identifier: Aid,
    path: Option<Pkcs15Path>,
}

impl ApplicationDirectoryEntry {
    /// The display label (tag 50), when published.
    #[must_use]
    pub const fn label(&self) -> Option<&ApplicationLabel> {
        self.label.as_ref()
    }

    /// The application identifier (tag 4F), validated to ISO/IEC 7816-5
    /// bounds.
    #[must_use]
    pub const fn identifier(&self) -> &Aid {
        &self.identifier
    }

    /// The optional path (tag 51) published by the template.
    #[must_use]
    pub const fn path(&self) -> Option<&Pkcs15Path> {
        self.path.as_ref()
    }
}

/// Outcome of parsing an EF.DIR file read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApplicationDirectoryRead {
    /// Confirmed EOF and every application template framed and
    /// validated.
    Parsed(ApplicationDirectory),
    /// The read stopped before the card confirmed end of file.
    Incomplete,
    /// The octets did not frame as valid EF.DIR application templates
    /// or carried an invalid AID, label, or path.
    Malformed,
}

/// Outcome of looking up an application label in EF.DIR.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DirectoryLookup {
    /// No entry carries the requested label.
    Absent,
    /// More than one entry carries the requested label.
    Ambiguous,
    /// Exactly one entry carries the requested label and names this
    /// AID.
    Identified(Aid),
}

/// EF.DIR: the card's application directory, parsed and validated at
/// construction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplicationDirectory {
    entries: Vec<ApplicationDirectoryEntry>,
}

impl ApplicationDirectory {
    /// Validate a confirmed EF.DIR read.
    #[must_use]
    pub fn of(content: FileContent) -> ApplicationDirectoryRead {
        if !content.is_confirmed() {
            return ApplicationDirectoryRead::Incomplete;
        }
        parse_application_directory(content.as_bytes())
            .map_or(ApplicationDirectoryRead::Malformed, |entries| {
                ApplicationDirectoryRead::Parsed(Self { entries })
            })
    }

    /// Every application template published by the card, in file order.
    #[must_use]
    pub fn entries(&self) -> &[ApplicationDirectoryEntry] {
        &self.entries
    }

    /// Look up the AID published under `label`. Multiple matching
    /// entries answer [`DirectoryLookup::Ambiguous`] instead of picking
    /// the first.
    #[must_use]
    pub fn identifier_labelled(&self, label: &ApplicationLabel) -> DirectoryLookup {
        let mut matching = self
            .entries
            .iter()
            .filter(|entry| entry.label.as_ref() == Some(label));
        let Some(first) = matching.next() else {
            return DirectoryLookup::Absent;
        };
        if matching.next().is_some() {
            return DirectoryLookup::Ambiguous;
        }
        DirectoryLookup::Identified(first.identifier.clone())
    }
}

/// Parse an EF.DIR body as tag 61 application templates, skipping 00
/// and FF padding octets between or after templates (ISO/IEC 7816-4
/// section 5.2.2.1).
fn parse_application_directory(bytes: &[u8]) -> Option<Vec<ApplicationDirectoryEntry>> {
    let mut entries = Vec::new();
    let mut rest = bytes;
    while let Some(&first) = rest.first() {
        if first == END_OF_CONTENTS_OCTET || first == PADDING_FF_OCTET {
            rest = rest.get(1..)?;
            continue;
        }
        let template = BerTlvAny::parse(rest).ok()?;
        if template.tag() != TAG_APPLICATION_TEMPLATE {
            return None;
        }
        entries.push(parse_application_template(template.value())?);
        rest = rest.get(template.size()..)?;
    }
    Some(entries)
}

/// Parse one tag 61 application template. Demands exactly one valid 4F
/// AID, at most one valid UTF-8 50 label, and at most one valid 51
/// path.
fn parse_application_template(template: &[u8]) -> Option<ApplicationDirectoryEntry> {
    let children = tlvs(template)?;
    let mut identifier: Option<Aid> = None;
    let mut label: Option<ApplicationLabel> = None;
    let mut path: Option<Pkcs15Path> = None;
    let mut saw_label = false;
    let mut saw_path = false;
    for child in children {
        if child.tag() == TAG_APPLICATION_IDENTIFIER {
            if identifier.is_some() {
                return None;
            }
            identifier = Some(Aid::from_slice(child.value()).ok()?);
        } else if child.tag() == TAG_APPLICATION_LABEL {
            if saw_label {
                return None;
            }
            saw_label = true;
            if !child.value().is_empty() {
                let text = core::str::from_utf8(child.value()).ok()?;
                label = Some(text.parse::<ApplicationLabel>().ok()?);
            }
        } else if child.tag() == TAG_APPLICATION_PATH {
            if saw_path {
                return None;
            }
            saw_path = true;
            if !child.value().is_empty() {
                path = Some(pkcs15_path_from_octets(child.value(), None)?);
            }
        }
    }
    Some(ApplicationDirectoryEntry {
        label,
        identifier: identifier?,
        path,
    })
}
