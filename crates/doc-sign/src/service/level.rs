// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Signing build policy and baseline signature levels.

use core::fmt;
use std::path::{Path, PathBuf};

use crate::document::Format;

/// Which build is signing, fixed when the program is compiled.
///
/// The rule, for every platform: a development build may make a
/// document below the long-term archival level, and a release build
/// makes only `B-LTA` documents. The switch is
/// `debug_assertions`, the build profile's and never a runtime
/// setting: [`Self::THIS`] is [`Self::Development`] in a build with
/// debug assertions and [`Self::Release`] in one without, and
/// [`Self::Development`] does not exist without them, so a release
/// build cannot name it. A shell passes [`Self::THIS`] in every
/// [`super::DocumentRequest`] it builds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SigningBuild {
    /// A signature whose requested level cannot be reached is refused
    /// with the reason, and nothing is saved.
    #[default]
    Release,
    /// A signature whose requested level cannot be reached is saved at
    /// the highest level reached, under a name that says so
    /// ([`BelowRequestedLevel::file_suffix`]), and the report says why
    /// ([`super::SignReport::below_requested_level`]).
    #[cfg(debug_assertions)]
    Development,
}

impl SigningBuild {
    /// This build's kind: [`Self::Development`] with debug assertions.
    #[cfg(debug_assertions)]
    pub const THIS: Self = Self::Development;
    /// This build's kind: [`Self::Release`] without debug assertions.
    #[cfg(not(debug_assertions))]
    pub const THIS: Self = Self::Release;
}

/// The baseline level a signature reaches, as the baseline profiles
/// name them: `PAdES` (ETSI EN 319 142-1 clause 6), `CAdES` (EN 319
/// 122-1 clause 6) and `XAdES` (EN 319 132-1 clause 6), which an
/// `ASiC-E` container's signature carries (EN 319 162-1 clause 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum BaselineLevel {
    /// `B-B`: the signature, its time the signer's word.
    B,
    /// `B-T`: with an attested time.
    T,
    /// `B-LT`: with the validation material embedded.
    Lt,
    /// `B-LTA`: with an archive timestamp over that material.
    Lta,
}

impl BaselineLevel {
    /// The level's name: `B-B`, `B-T`, `B-LT` or `B-LTA`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::B => "B-B",
            Self::T => "B-T",
            Self::Lt => "B-LT",
            Self::Lta => "B-LTA",
        }
    }

    /// The next level down, `None` below `B-B`.
    #[cfg(debug_assertions)]
    pub(super) const fn lower(self) -> Option<Self> {
        match self {
            Self::B => None,
            Self::T => Some(Self::B),
            Self::Lt => Some(Self::T),
            Self::Lta => Some(Self::Lt),
        }
    }
}

impl fmt::Display for BaselineLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// The word that marks a development-build document's file name.
const DEVELOPMENT_LABEL: &str = "dev";

/// A development build's document saved below the level its request
/// asked for: which level it reached and why it reached no higher.
///
/// Only a [`SigningBuild::Development`] signing produces one; a
/// release build refuses instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BelowRequestedLevel {
    /// The document's format.
    pub format: Format,
    /// The level the request asked for.
    pub requested: BaselineLevel,
    /// The level the saved document has.
    pub reached: BaselineLevel,
    /// Why each higher level failed, highest first, as the refusal a
    /// release build would have given.
    pub reasons: Vec<String>,
}

impl BelowRequestedLevel {
    /// What the file name carries before its extension, so the
    /// document cannot pass for a release build's: `-dev-B-T`.
    #[must_use]
    pub fn file_suffix(&self) -> String {
        format!(
            "{NAME_SEPARATOR}{DEVELOPMENT_LABEL}{NAME_SEPARATOR}{}",
            self.reached
        )
    }

    /// `path` with [`Self::file_suffix`] before its extension.
    #[must_use]
    pub fn mark(&self, path: &Path) -> PathBuf {
        let mut name = path.file_stem().unwrap_or_default().to_os_string();
        name.push(self.file_suffix());
        if let Some(extension) = path.extension() {
            name.push(".");
            name.push(extension);
        }
        path.with_file_name(name)
    }
}

/// What joins a file stem and [`BelowRequestedLevel::file_suffix`]'s
/// parts.
const NAME_SEPARATOR: &str = "-";

impl fmt::Display for BelowRequestedLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let missing = match (self.reached, self.requested) {
            (BaselineLevel::B, BaselineLevel::T) => "without a timestamp",
            (BaselineLevel::B, _) => "without a timestamp or long-term validation material",
            (BaselineLevel::Lt | BaselineLevel::Lta, _) => "without an archive timestamp",
            (BaselineLevel::T, _) => "without long-term validation material",
        };
        write!(
            f,
            "development build: saved as {} {}, {missing}, not the {} a release build requires: {}",
            format_family(self.format),
            self.reached,
            self.requested,
            self.reasons.join("; ")
        )
    }
}

/// The signature family a format's level is named in.
pub(super) const fn format_family(format: Format) -> &'static str {
    match format {
        Format::Pades => "PAdES",
        Format::Cades | Format::CadesDetached => "CAdES",
        Format::AsicECades => "ASiC-E CAdES",
        Format::AsicEXades => "ASiC-E XAdES",
    }
}
