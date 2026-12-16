// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! The document-signing service: what a signature request is, how a
//! signed document is finished and how the signing is reported,
//! independent of the device that holds the private key.
//!
//! Two devices sign. A card in this computer's reader is driven by
//! `reader`, behind the `pcsc` feature; the paired phone's card by
//! [`crate::remote`]. Both plan the document around the signing
//! certificate (`document_signer`, `load_data_objects`), verify the
//! device's signature against that certificate
//! (`verify_against_certificate`) and finish on one path
//! (`finish_document`): the timestamps, the long-term material, the
//! archive timestamp and the output file. A platform with its own card
//! session builds without `pcsc` and brings its signature to that same
//! finish.
//!
//! [`SignErrorKind`] names the failures of this shared part; a device's
//! own failures live in its module.

use core::fmt;
use std::path::{Path, PathBuf};

use crate::asic::DataObject;
use crate::cades::{DigestAlgorithm, SignatureAlgorithm, SignerParameters, SigningTime};
use crate::digest::Sha256;
use crate::document::{DocumentError, DocumentPlan, Format};
use crate::identity::CommonName;
use crate::pades::SignatureMetadata;
use crate::pin::PinRole;
use crate::remote::{DocumentName, PhoneCertificateError, PhoneRefusal};
use crate::rng;
use crate::signed_name::{BestSignatureTime, PendingSignedName};
use crate::timestamp::{self, TimestampError, VerifiedTimestampToken};
use crate::uri::{Scheme, Uri};
use crate::validation::ValidationMaterial;
use refineid_cms::x509::{
    Certificate, DateTime, EcCurve, MessageSignatureAlgorithm, OwnedCert, PublicKeyAlgorithm,
};
use zeroize::Zeroizing;

use crate::material::{ChainAnchor, ChainStart, MaterialError, NoncePolicy, now_date_time};

#[cfg(feature = "pcsc")]
pub mod reader;

/// Maximum tolerated difference between this host and a live TSA.
///
/// A nonce proves that a response belongs to this request, but does not
/// make an authority's asserted time sensible. A newly requested token
/// outside this window must not choose the certificate-validation instant.
const MAX_TIMESTAMP_CLOCK_SKEW: core::time::Duration = core::time::Duration::from_mins(5);

// A timestamp authority meters tokens and holds concurrent requests
// (HTTP 429), so finishing stays sequential and bounded.

/// Initial wait after a transient timestamp-authority failure.
const TIMESTAMP_RETRY_INITIAL_DELAY: core::time::Duration = core::time::Duration::from_secs(1);
/// Ceiling for repeated timestamp-authority retries.
const TIMESTAMP_RETRY_MAX_DELAY: core::time::Duration = core::time::Duration::from_mins(1);
/// Most attempts made against one authority before giving up.
///
/// With the doubling schedule above this spends a little over two
/// minutes waiting; an authority still down after that is reported
/// rather than waited on, because the reader session stays open for
/// the whole wait.
const TIMESTAMP_RETRY_MAX_ATTEMPTS: u32 = 8;
/// Most time spent waiting on one authority across all attempts.
///
/// Same allowance as `MAX_TIMESTAMP_CLOCK_SKEW`: a holder with a card
/// in the reader waits no longer than that for an attested time.
const TIMESTAMP_RETRY_TOTAL_BUDGET: core::time::Duration = core::time::Duration::from_mins(5);

/// Candidate EU-qualified timestamp endpoints used by first-party clients.
///
/// Whoever configures an authority answers for it: every returned
/// token is cryptographically verified against the request digest and
/// nonce, and nothing beyond that is checked about the operator.
pub const EU_QUALIFIED_TIMESTAMP_AUTHORITIES: &[&str] = &[DEFAULT_TIMESTAMP_AUTHORITY];

/// The timestamp authority used when the operator configures none.
///
/// The Sectigo qualified endpoint, shared by every first-party
/// `RefineID` client and documented at
/// <https://www.sectigo.com/resource-library/time-stamping-server>.
pub const DEFAULT_TIMESTAMP_AUTHORITY: &str = "http://timestamp.sectigo.com/qualified";

/// HTTP Basic credentials for one explicitly configured timestamp authority.
///
/// Both fields and the derived authorization header are zeroized on drop. The
/// custom [`Debug`] implementation deliberately exposes neither field.
#[derive(Clone)]
pub struct TimestampCredentials {
    username: Zeroizing<String>,
    password: Zeroizing<String>,
}

impl TimestampCredentials {
    /// Construct credentials supplied by an interactive caller.
    ///
    /// # Errors
    /// An empty username or a username containing the Basic-auth separator is
    /// rejected before any network request is attempted.
    pub fn new(username: String, password: String) -> Result<Self, &'static str> {
        let username = Zeroizing::new(username);
        let password = Zeroizing::new(password);
        if username.is_empty() {
            return Err("timestamp username is empty");
        }
        if username.contains(':') {
            return Err("timestamp username cannot contain ':'");
        }
        Ok(Self { username, password })
    }

    fn authorization_header(&self) -> Zeroizing<String> {
        let mut plain = Zeroizing::new(Vec::with_capacity(
            self.username.len() + 1 + self.password.len(),
        ));
        plain.extend_from_slice(self.username.as_bytes());
        plain.push(b':');
        plain.extend_from_slice(self.password.as_bytes());
        let encoded = Zeroizing::new(crate::base64::encode(&plain));
        let mut header = Zeroizing::new(String::with_capacity(6 + encoded.len()));
        header.push_str("Basic ");
        header.push_str(&encoded);
        header
    }

    fn with_authorization_header<T>(&self, operation: impl FnOnce(&str) -> T) -> T {
        let header = self.authorization_header();
        operation(header.as_str())
    }
}

impl fmt::Debug for TimestampCredentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("TimestampCredentials(REDACTED)")
    }
}

/// Which on-card key signs (FINEID S1 v4.2 §3.5): the key, the PIN
/// that gates it, and the certificate its public key pairs with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignSlot {
    /// The authentication key: key reference `KeyRef::Auth`, gated by
    /// PIN 1, certificate EF.4331.
    Authentication,
    /// The qualified-signature key: key reference `KeyRef::Sign`, gated
    /// by PIN 2, certificate EF.4332.
    Qualified,
}

impl SignSlot {
    /// The PIN the key's VERIFY presents.
    #[must_use]
    pub const fn pin_role(self) -> PinRole {
        match self {
            Self::Authentication => PinRole::Pin1,
            Self::Qualified => PinRole::Pin2,
        }
    }

    /// The PIN's name as the activation letter prints it.
    #[must_use]
    pub const fn pin_label(self) -> &'static str {
        match self {
            Self::Authentication => "PIN1",
            Self::Qualified => "PIN2",
        }
    }

    /// The key's name in reports and errors.
    #[must_use]
    pub const fn key_label(self) -> &'static str {
        match self {
            Self::Authentication => "authentication",
            Self::Qualified => "qualified-signature",
        }
    }
}

/// A document signature rather than a bare one: the format and level
/// asked for, and what the signature records.
///
/// Carried by the reader path's options when the operator asked for a
/// format rather than raw signature bytes, and by every document the
/// phone signs ([`crate::remote::PhoneSignOptions`]). The difference
/// reaches all the way into the card session: a document signature
/// covers a structure that names the signing certificate, so it cannot
/// be built until the certificate has been read off the card.
#[derive(Debug, Clone)]
pub struct DocumentRequest {
    /// Which format to produce.
    pub format: Format,
    /// Files beyond the primary input. Only the container formats
    /// accept any; the rest refuse a set rather than sign the first.
    pub additional_inputs: Vec<PathBuf>,
    /// Claimed signing time, supplied by the caller.
    ///
    /// Read from the clock in the CLI layer rather than here, so this
    /// module stays deterministic and the claim stays the caller's to
    /// make.
    pub signing_time: SigningTime,
    /// What to record in the signature. Used by `PAdES` only.
    pub metadata: SignatureMetadata,
    /// Add an archive timestamp over the finished signature and its
    /// validation material, raising it to level LTA.
    ///
    /// This implies [`Self::long_term`] even when a direct API caller
    /// leaves that field false: an archive timestamp is added only
    /// after complete LT material has been collected and embedded.
    ///
    /// Every format archives: `PAdES` with a document timestamp,
    /// `ASiC-E` with `CAdES` with an `ASiCArchiveManifest` and its
    /// token, `ASiC-E` with `XAdES` with an `ArchiveTimeStamp`, and
    /// `CAdES` with an `archive-time-stamp-v3`.
    ///
    /// A release build signs only at LTA and refuses a request that
    /// leaves this false ([`SignErrorKind::BelowArchivalLevel`]).
    pub archive: bool,
    /// Collect and embed the chain and revocation answers, raising the
    /// signature to level LT.
    ///
    /// Costs a handful of network round trips at signing time and buys
    /// a signature that still checks when the responder is gone.
    /// [`Self::archive`] always enables this operation too, and both
    /// need [`Self::signer_anchors`].
    pub long_term: bool,
    /// The DER certificates the signer's path may end at when
    /// long-term material is collected: the certificate-issuing anchors
    /// the EU trusted lists name
    /// (`verification::TrustAnchors::from_trusted_lists`). The core
    /// ships no root to fall back on, so a request for long-term
    /// material with no anchor here is refused before the reader is
    /// opened ([`MaterialError::NoTrustAnchor`]).
    pub signer_anchors: Vec<Vec<u8>>,
    /// The DER certificates a timestamp authority's path may end at
    /// when long-term material is collected: the timestamping anchors
    /// the EU trusted lists name
    /// (`verification::TrustAnchors::from_trusted_lists`). The core
    /// never anchors a timestamp token on certificates the token itself
    /// embeds, so a request for long-term material with no timestamp
    /// anchor here is refused before the reader is opened
    /// ([`MaterialError::NoTrustAnchor`]).
    pub timestamp_anchors: Vec<Vec<u8>>,
    /// URLs of RFC 3161 Time Stamp Authorities, when the signature is
    /// to carry an attested time rather than a claimed one.
    ///
    /// Empty leaves the signature at baseline level `B`: the time in it
    /// is the signer's word. More than one is allowed and they are
    /// alternatives, not a sequence -- each attests the same signature,
    /// so the signature keeps a proven time for as long as any one of
    /// them is still trusted.
    pub timestamp_authorities: Vec<String>,
    /// Optional credentials for the sole configured timestamp authority.
    ///
    /// Credentials are deliberately limited to one authority so they can
    /// never be replayed to a fallback host.
    pub timestamp_credentials: Option<TimestampCredentials>,
    /// Which build is signing: what happens when the requested level
    /// cannot be reached. A shell passes [`SigningBuild::THIS`].
    pub build: SigningBuild,
}

impl DocumentRequest {
    /// Whether this request must collect and embed complete LT material.
    ///
    /// Kept at the API boundary rather than only in CLI argument
    /// normalization: callers may construct this public type directly,
    /// and LTA without the preceding LT evidence is not a valid level.
    const fn requires_long_term_material(&self) -> bool {
        self.long_term || self.archive
    }

    /// Reject an impossible requested level before opening a reader or
    /// asking for a PIN. Archive still normalizes to LT through
    /// [`Self::requires_long_term_material`]; this only catches missing
    /// authorities, missing signer anchors and formats whose archive
    /// construction is absent.
    pub(crate) fn validate_signing_policy(&self) -> Result<(), SignErrorKind> {
        if self.requires_long_term_material() && self.timestamp_authorities.is_empty() {
            return Err(SignErrorKind::Timestamp(
                "LT and LTA signatures need at least one timestamp authority".to_owned(),
            ));
        }
        if self.build == SigningBuild::Release
            && self.requires_long_term_material()
            && self.signer_anchors.is_empty()
        {
            return Err(SignErrorKind::Material {
                path: MaterialPath::Signer,
                error: MaterialError::NoTrustAnchor,
            });
        }
        if self.build == SigningBuild::Release
            && self.requires_long_term_material()
            && self.timestamp_anchors.is_empty()
        {
            return Err(SignErrorKind::Material {
                path: MaterialPath::SignatureTimestamp {
                    authority: self
                        .timestamp_authorities
                        .first()
                        .cloned()
                        .unwrap_or_default(),
                },
                error: MaterialError::NoTrustAnchor,
            });
        }
        if self.timestamp_credentials.is_some() {
            if self.timestamp_authorities.len() != 1 {
                return Err(SignErrorKind::Timestamp(
                    "timestamp credentials require exactly one authority".to_owned(),
                ));
            }
            let authority = Uri::parse(self.timestamp_authorities[0].clone())
                .map_err(|error| SignErrorKind::Timestamp(error.to_string()))?;
            if authority.scheme() != Scheme::Https {
                return Err(SignErrorKind::Timestamp(
                    "timestamp credentials require HTTPS".to_owned(),
                ));
            }
        }
        if self.build == SigningBuild::Release && !self.archive {
            return Err(SignErrorKind::BelowArchivalLevel {
                format: self.format,
                requested: self.requested_level(),
            });
        }
        Ok(())
    }

    /// The baseline level this request asks for.
    #[must_use]
    pub const fn requested_level(&self) -> BaselineLevel {
        if self.archive {
            BaselineLevel::Lta
        } else if self.long_term {
            BaselineLevel::Lt
        } else if self.timestamp_authorities.is_empty() {
            BaselineLevel::B
        } else {
            BaselineLevel::T
        }
    }

    /// This request lowered to `level`: the same document, asking for
    /// no more than `level` adds.
    #[cfg(debug_assertions)]
    fn lowered_to(&self, level: BaselineLevel) -> Self {
        let mut lowered = self.clone();
        lowered.archive = self.archive && level >= BaselineLevel::Lta;
        lowered.long_term = self.requires_long_term_material() && level >= BaselineLevel::Lt;
        if level == BaselineLevel::B {
            lowered.timestamp_authorities.clear();
            lowered.timestamp_credentials = None;
        }
        lowered
    }

    /// Refuse, before the private-key operation and so before any PIN
    /// prompt, a release-build request for long-term material whose
    /// signer path, at the claimed signing time, can never reach one of
    /// its anchors ([`crate::material::check_path_reachable`]): the issuer is
    /// neither among the anchors nor reachable through a CA Issuers
    /// address. Without it the material could not be collected after
    /// signing, and a release build saves nothing below the requested
    /// level. A development build lets the signing go on and saves the
    /// level it reaches.
    ///
    /// # Errors
    /// [`SignErrorKind::Material`] on the signer path.
    pub(crate) fn check_signer_path(&self, leaf_der: &[u8]) -> Result<(), SignErrorKind> {
        if self.build != SigningBuild::Release || !self.requires_long_term_material() {
            return Ok(());
        }
        let signer_path = |error| SignErrorKind::Material {
            path: MaterialPath::Signer,
            error,
        };
        let time = self.signing_time;
        let signing_time = DateTime::new(
            time.year,
            time.month,
            time.day,
            time.hour,
            time.minute,
            time.second,
        )
        .map_err(|error| {
            signer_path(MaterialError::Certificate(format!("signing time: {error}")))
        })?;
        let anchors: Vec<&[u8]> = self.signer_anchors.iter().map(Vec::as_slice).collect();
        crate::material::check_path_reachable(leaf_der, signing_time, &anchors).map_err(signer_path)
    }
}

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
/// [`DocumentRequest`] it builds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SigningBuild {
    /// A signature whose requested level cannot be reached is refused
    /// with the reason, and nothing is saved.
    #[default]
    Release,
    /// A signature whose requested level cannot be reached is saved at
    /// the highest level reached, under a name that says so
    /// ([`BelowRequestedLevel::file_suffix`]), and the report says why
    /// ([`SignReport::below_requested_level`]).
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
    const fn lower(self) -> Option<Self> {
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
const fn format_family(format: Format) -> &'static str {
    match format {
        Format::Pades => "PAdES",
        Format::Cades | Format::CadesDetached => "CAdES",
        Format::AsicECades => "ASiC-E CAdES",
        Format::AsicEXades => "ASiC-E XAdES",
    }
}

/// Where a signing writes its result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignOutput {
    /// This path, created or replaced.
    At(PathBuf),
    /// The default signed-document name, carrying the signature's
    /// best-signature-time once the signature exists. Created new: it
    /// never replaces an existing file.
    SignedName(PendingSignedName),
}

impl SignOutput {
    /// The path, given the signature's best-signature-time.
    #[must_use]
    pub fn path(&self, best: Option<BestSignatureTime>) -> PathBuf {
        match self {
            Self::At(path) => path.clone(),
            Self::SignedName(pending) => pending.path(best),
        }
    }

    /// Write `bytes` to [`Self::path`], marked by `below` when a
    /// development build saves a document below the requested level
    /// ([`BelowRequestedLevel::mark`]), and return that path.
    pub(crate) fn write(
        &self,
        best: Option<BestSignatureTime>,
        below: Option<&BelowRequestedLevel>,
        bytes: &[u8],
    ) -> Result<PathBuf, SignErrorKind> {
        use std::io::Write as _;
        let path = self.path(best);
        let path = match below {
            Some(below) => below.mark(&path),
            None => path,
        };
        let written = match self {
            Self::At(_) => std::fs::write(&path, bytes),
            Self::SignedName(_) => std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
                .and_then(|mut file| file.write_all(bytes)),
        };
        match written {
            Ok(()) => Ok(path),
            Err(source) => Err(SignErrorKind::SignatureWrite { path, source }),
        }
    }
}

/// Where the private-key operation ran.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SigningDevice {
    /// A card in this computer's reader, named as PC/SC names the
    /// reader.
    Reader(String),
    /// The card held by the paired phone, reached over RAPP.
    PairedPhone,
}

impl fmt::Display for SigningDevice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Reader(name) => write!(f, "reader: {name}"),
            Self::PairedPhone => f.write_str("signed on: the paired phone"),
        }
    }
}

/// One document's or one bare signature's worth of sign output.
#[derive(Debug, Clone)]
pub struct SignReport {
    /// Where the private-key operation ran.
    pub device: SigningDevice,
    /// Which key signed.
    pub slot: SignSlot,
    /// Length of the input file in bytes.
    pub input_len: u64,
    /// SHA-256 of the input.
    pub input_sha256: Sha256,
    /// Where the signature was written.
    pub signature_path: PathBuf,
    /// Where the cert DER was written, when `save_cert` was set.
    pub cert_path: Option<PathBuf>,
    /// Signature length in bytes (384 for RSA-3072, 96 for P-384).
    pub signature_len: usize,
    /// How many timestamp tokens were actually obtained.
    ///
    /// This includes the outer archive timestamp for an LTA document,
    /// in addition to the signature timestamps. It is a token count,
    /// not a count of distinct authorities: one authority may issue
    /// both kinds of token.
    pub timestamps: usize,
    /// The earliest `genTime` of the validated signature timestamps,
    /// the signature's best-signature-time (ETSI EN 319 102-1 clause
    /// 5.5); `None` without one, when a default name carries the clock.
    pub best_signature_time: Option<BestSignatureTime>,
    /// Size of the file that was written.
    ///
    /// Equal to `signature_len` for a bare sign, and the size of the
    /// finished document otherwise -- which is the number an operator
    /// looking at `--out` expects to see.
    pub output_len: usize,
    /// Subject CN of the on-card cert, when we could parse it.
    pub cert_subject_cn: Option<CommonName>,
    /// PIN retries reported by the card when VERIFY succeeded
    /// without an explicit retry counter. `None` means the card
    /// returned plain `0x9000` (no count surfaced).
    pub pin_retries_after: Option<u8>,
    /// Local-verify outcome.
    ///
    /// Whether refineid re-verified the card-produced signature
    /// against the on-card cert's public key before returning.
    /// Distinguishes "verified ok", "verified failed", and
    /// "skipped" (e.g. ECDSA local verify not yet wired) so the
    /// CLI exit-status and the human report don't conflate the
    /// three.
    pub local_verify: LocalVerifyOutcome,
    /// Set only by a development build that saved the document below
    /// the requested level: the level reached and why. The holder is
    /// to be shown it; `None` for a document at the requested level and
    /// for a bare signature.
    pub below_requested_level: Option<BelowRequestedLevel>,
    /// Non-fatal timestamp authority refusals recorded when another
    /// configured authority succeeded.
    pub timestamp_warnings: Vec<String>,
}

/// Whether refineid re-verified the on-card signature against
/// the cert's public key before reporting success.
#[derive(Debug, Clone)]
pub enum LocalVerifyOutcome {
    /// `verify_pkcs1v15_sha256(pubkey, input, signature)` (RSA
    /// path) or the equivalent ECDSA verify returned `Ok(())`.
    Ok,
    /// Local verify ran and rejected the signature. The carried
    /// string is the diagnostic from the lower-level verifier.
    Failed(String),
    /// Local verify was not performed for this signature. Used
    /// today for the ECDSA-P384 chain (the raw-r||s -> DER
    /// conversion + pub exposure of the verify primitives are
    /// the follow-on commit). Tier 0 `&'static str`; describes
    /// why the skip happened.
    Skipped(&'static str),
}

impl LocalVerifyOutcome {
    /// `true` iff the variant is [`LocalVerifyOutcome::Ok`].
    /// Used by the CLI to map the verify result onto an exit
    /// status without losing the distinction between Failed and
    /// Skipped (both are not-Ok, but only Failed is a sign-flow
    /// failure).
    #[must_use]
    pub const fn is_ok(&self) -> bool {
        matches!(self, Self::Ok)
    }

    /// `true` iff the variant is [`LocalVerifyOutcome::Failed`].
    /// Distinguishes the "verify rejected the signature" case
    /// from [`LocalVerifyOutcome::Skipped`] (verify not run).
    #[must_use]
    pub const fn is_failed(&self) -> bool {
        matches!(self, Self::Failed(_))
    }
}

impl fmt::Display for LocalVerifyOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ok => write!(f, "ok"),
            Self::Failed(s) => write!(f, "FAILED: {s}"),
            Self::Skipped(reason) => write!(f, "skipped ({reason})"),
        }
    }
}

/// Why a document was not signed, whichever device holds the key.
///
/// The failures of the service's shared part: the request, the
/// document's format and its pairing with the signing certificate, the
/// timestamps and the long-term material, the input and output files,
/// and the paired phone's answers. A device's own failures -- the
/// reader, the card, the PIN -- belong to the device's module;
/// `reader::ReaderSignError` carries this type in its `Document`
/// variant.
#[derive(Debug)]
pub enum SignErrorKind {
    /// The requested document format could not be built. Raised
    /// before the card signs anything, except for the PDF
    /// "signature did not fit" case, which is only knowable after.
    Document(DocumentError),
    /// A visible signature was asked of a format other than `PAdES`;
    /// refused before PIN verification.
    VisibleSignatureFormat,
    /// The slot's certificate uses a key this crate can build a
    /// document signature with, but whose digest pairing is not one
    /// the formats name.
    UnsupportedDocumentKey(SignSlot),
    /// The chain or revocation answers for one certificate path could
    /// not be collected, or a verified answer says a certificate on it
    /// is revoked ([`MaterialError::Revoked`]).
    ///
    /// Raised rather than falling back to a shorter-lived signature: a
    /// caller who asked for LT and silently got T would not be able to
    /// tell from the output.
    Material {
        /// Whose certificate path the material was collected for.
        path: MaterialPath,
        /// What went wrong while collecting.
        error: MaterialError,
    },
    /// The Time Stamp Authority could not be reached or refused.
    ///
    /// Raised rather than silently dropping the token: a caller who
    /// asked for an attested time and got a claimed one would not be
    /// able to tell from the output.
    Timestamp(String),
    /// Input file I/O failure (`NotFound`, `PermissionDenied`, ...).
    InputRead {
        /// Filesystem path the read was attempted against.
        path: PathBuf,
        /// Underlying `std::io::Error`.
        source: std::io::Error,
    },
    /// Signature output I/O failure.
    SignatureWrite {
        /// Filesystem path the write was attempted against.
        path: PathBuf,
        /// Underlying `std::io::Error`.
        source: std::io::Error,
    },
    /// The paired phone answered the signing or the certificate read
    /// with a refusal; nothing was written.
    Phone(PhoneRefusal),
    /// The certificate the paired phone returned is not a
    /// qualified-signature certificate this flow can sign with;
    /// refused before any digest went to the phone.
    PhoneCertificate(PhoneCertificateError),
    /// The paired phone returned a different number of signatures than
    /// the batch had documents; nothing was written.
    PhoneSignatureCount {
        /// Documents in the batch.
        expected: usize,
        /// Signatures the phone returned.
        got: usize,
    },
    /// A signature the paired phone returned does not verify against
    /// the phone's certificate over that document's signed octets;
    /// nothing was written.
    PhoneSignatureInvalid {
        /// The document whose signature failed.
        document: DocumentName,
        /// The verifier's diagnostic.
        detail: String,
    },
    /// A document's name, or the name of a file a package holds, as
    /// the phone would show it to the holder, is empty or longer than
    /// RAPP v26.11.8 section 9.3 allows; refused before any digest went
    /// to the phone.
    DocumentNameLength,
    /// A package was offered to the phone together with other documents.
    /// A package is signed with its own `sign_document`; a batch holds
    /// single documents only (RAPP v26.11.8 section 9.3). Refused before
    /// any digest went to the phone.
    PackageInBatch,
    /// The phone path was given no document to sign.
    NoDocuments,
    /// A release build was asked for a level below `B-LTA`; refused
    /// before the card or the phone is asked to sign.
    BelowArchivalLevel {
        /// The format asked for.
        format: Format,
        /// The level asked for.
        requested: BaselineLevel,
    },
}

impl fmt::Display for SignErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Document(e) => write!(f, "{e}"),
            Self::VisibleSignatureFormat => {
                f.write_str("visible signature: supported only for PAdES")
            }
            Self::UnsupportedDocumentKey(slot) => write!(
                f,
                "the {} certificate's key type cannot produce a document signature",
                slot.key_label()
            ),
            Self::Material { path, error } => match path {
                MaterialPath::Signer => write!(f, "validation material: signer path: {error}"),
                MaterialPath::SignatureTimestamp { authority } => write!(
                    f,
                    "timestamp: {NO_SIGNATURE_TIMESTAMP} -- {authority}: {SIGNATURE_TIMESTAMP_WITHOUT_EVIDENCE}: {error}"
                ),
                MaterialPath::ArchiveTimestamp { authority } => write!(
                    f,
                    "timestamp: {NO_ARCHIVE_TIMESTAMP} -- {authority} {ARCHIVE_TIMESTAMP_WITHOUT_EVIDENCE} ({error}), trying the next"
                ),
            },
            Self::Timestamp(detail) => write!(f, "timestamp: {detail}"),
            Self::InputRead { path, source } => {
                write!(f, "read input {}: {source}", path.display())
            }
            Self::SignatureWrite { path, source } => {
                write!(f, "write signature {}: {source}", path.display())
            }
            Self::Phone(refusal) => write!(f, "phone: {refusal}"),
            Self::PhoneCertificate(error) => write!(f, "phone certificate: {error}"),
            Self::PhoneSignatureCount { expected, got } => write!(
                f,
                "the phone returned {got} signatures for {expected} documents"
            ),
            Self::PhoneSignatureInvalid { document, detail } => write!(
                f,
                "the phone's signature of {} does not verify: {detail}",
                document.as_str()
            ),
            Self::DocumentNameLength => write!(
                f,
                "the document name does not fit the phone's consent display"
            ),
            Self::PackageInBatch => f.write_str("a package is signed on its own, not in a batch"),
            Self::NoDocuments => f.write_str("no document to sign"),
            Self::BelowArchivalLevel { format, requested } => write!(
                f,
                "a release build signs only at {}, not {} {requested}",
                BaselineLevel::Lta,
                format_family(*format)
            ),
        }
    }
}

impl core::error::Error for SignErrorKind {}

/// Whose certificate path a [`SignErrorKind::Material`] failure was
/// collected for.
///
/// A timestamp authority's path fails the signing only when it was the
/// sole authority configured: of several, one whose evidence fails is
/// skipped, and losing all of them is a [`SignErrorKind::Timestamp`]
/// that lists each refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MaterialPath {
    /// The signer certificate's path, up to one of the request's
    /// signer anchors.
    Signer,
    /// The path of the authority that answered for a signature
    /// timestamp, anchored on the certificates its token carries.
    SignatureTimestamp {
        /// The authority's address, as the request named it.
        authority: String,
    },
    /// The path of the authority that answered for the archive
    /// timestamp, anchored on the certificates its token carries.
    ArchiveTimestamp {
        /// The authority's address, as the request named it.
        authority: String,
    },
}

/// Why every signature timestamp authority's answer was lost.
const NO_SIGNATURE_TIMESTAMP: &str = "no timestamp authority produced an acceptable token, so the signature would carry no attested time";
/// Why one signature timestamp token was refused for its evidence.
const SIGNATURE_TIMESTAMP_WITHOUT_EVIDENCE: &str = "returned a cryptographically valid token, but complete current validation evidence for its chain could not be collected";
/// Why every archive timestamp authority's answer was lost.
const NO_ARCHIVE_TIMESTAMP: &str = "no authority produced an acceptable archive timestamp";
/// Why one archive timestamp token was refused for its evidence.
const ARCHIVE_TIMESTAMP_WITHOUT_EVIDENCE: &str =
    "returned an archive timestamp without complete current validation evidence";

/// The one authority a request names, when it names exactly one.
///
/// Its failures are the signing's own: no alternative is left to try.
fn sole_authority(authorities: &[String]) -> Option<&str> {
    match authorities {
        [only] => Some(only.as_str()),
        _ => None,
    }
}

/// Why a timestamp token's own certificate path or its evidence was
/// refused.
#[derive(Debug, Clone, PartialEq, Eq)]
enum TimestampEvidenceError {
    /// The token embeds no certificate to anchor its path on.
    NoEmbeddedCertificate,
    /// No path verifies within the token's embedded chain.
    EmbeddedPath(MaterialError),
    /// The path's chain or current revocation evidence could not be
    /// collected, or says a certificate on it is revoked.
    Material(MaterialError),
}

impl fmt::Display for TimestampEvidenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoEmbeddedCertificate => {
                f.write_str("the token embeds no certificate usable as its chain anchor")
            }
            Self::EmbeddedPath(error) => {
                write!(
                    f,
                    "no valid path within the token's embedded chain: {error}"
                )
            }
            Self::Material(error) => write!(f, "{error}"),
        }
    }
}

impl core::error::Error for TimestampEvidenceError {}

/// Why an archive timestamp token was not selected.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ArchiveTimestampRefusal {
    /// The token's path or its current evidence was refused.
    Evidence(TimestampEvidenceError),
    /// The token's verified path is empty.
    EmptyPath,
    /// A certificate on the token's path is not in the validation
    /// store the token covers.
    PathNotCovered,
}

impl fmt::Display for ArchiveTimestampRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Evidence(error) => write!(f, "{error}"),
            Self::EmptyPath => {
                f.write_str("outer timestamp has an empty authenticated certificate path")
            }
            Self::PathNotCovered => f.write_str(
                "outer timestamp certificate path is not byte-for-byte covered by embedded LT material",
            ),
        }
    }
}

impl core::error::Error for ArchiveTimestampRefusal {}

/// Verify a card's signature over `signed_octets` against the public
/// key of the certificate that names the card's key, before anything
/// built on the signature is finished or written. A local card's
/// signature and a paired phone's go through this one check.
pub(crate) fn verify_against_certificate(
    cert: &Certificate<'_>,
    algorithm: MessageSignatureAlgorithm,
    signed_octets: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    cert.spki
        .verify_message_signature(algorithm, signed_octets, signature)
        .map_err(|e| format!("{e}"))
}

/// Refuse a visible mark on a format other than `PAdES`.
///
/// Runs before PIN verification, so a misplaced mark cannot consume a
/// PIN retry.
pub(crate) fn ensure_visible_signature_format(
    request: &DocumentRequest,
) -> Result<(), SignErrorKind> {
    if request.metadata.visible_signature.is_some() && request.format != Format::Pades {
        return Err(SignErrorKind::VisibleSignatureFormat);
    }
    Ok(())
}

/// Ask a Time Stamp Authority to attest the signature's time.
///
/// The digest goes over the signature value as the format will store
/// it, which [`DocumentPlan::timestamp_digest`] works out; this only
/// carries it there and back.
fn fetch_timestamp(
    url: &str,
    credentials: Option<&TimestampCredentials>,
    retry_transient: bool,
    plan: &DocumentPlan,
    parameters: &SignerParameters<'_>,
    signature: &[u8],
    algorithm: DigestAlgorithm,
) -> Result<VerifiedTimestampToken, SignErrorKind> {
    /// A timestamp token with the TSA's certificate in it. Comfortably
    /// above what any TSA returns, and a bound rather than a promise.
    const MAX_RESPONSE: usize = 64 * 1024;
    /// Nonce width. RFC 3161 sets no size; 64 bits is what the TSA
    /// needs to tell one request from another.
    const NONCE_BYTES: usize = 8;

    // What gets timestamped depends on the format, so the plan is
    // asked rather than assumed.
    let digest = plan
        .timestamp_digest(parameters, signature, algorithm)
        .map_err(SignErrorKind::Document)?;
    let nonce = rng::array::<NONCE_BYTES>()
        .map_err(|e| SignErrorKind::Timestamp(format!("no random nonce: {e}")))?;
    let timestamp_query_der = timestamp::request(&digest, algorithm, Some(&nonce), true);

    let uri =
        Uri::parse(url.to_owned()).map_err(|e| SignErrorKind::Timestamp(format!("{url}: {e}")))?;
    let requested_at = now_date_time();
    let response = post_timestamp_query(
        &uri,
        &timestamp_query_der,
        MAX_RESPONSE,
        credentials,
        retry_transient,
    )
    .map_err(|e| SignErrorKind::Timestamp(format!("POST {url}: {e}")))?;
    let received_at = now_date_time();

    // Bound to this request: the digest we sent and the nonce we drew.
    // Authenticated transport alone would still not prove that a valid
    // old token answered this particular request.
    let token = timestamp::verified_token(&response, &digest, algorithm, Some(&nonce))
        .map_err(|e: TimestampError| SignErrorKind::Timestamp(format!("{e}")))?;
    require_live_timestamp_time(&token, requested_at, received_at)?;
    Ok(token)
}

fn post_timestamp_query(
    uri: &Uri,
    timestamp_query_der: &[u8],
    max_response: usize,
    credentials: Option<&TimestampCredentials>,
    retry_transient: bool,
) -> Result<Vec<u8>, crate::http::HttpError> {
    if !retry_transient {
        return post_timestamp_query_once(uri, timestamp_query_der, max_response, credentials);
    }
    retry_timestamp_query(
        || post_timestamp_query_once(uri, timestamp_query_der, max_response, credentials),
        |_attempt, delay, _error| {
            std::thread::sleep(delay);
        },
    )
}

fn post_timestamp_query_once(
    uri: &Uri,
    timestamp_query_der: &[u8],
    max_response: usize,
    credentials: Option<&TimestampCredentials>,
) -> Result<Vec<u8>, crate::http::HttpError> {
    credentials.map_or_else(
        || {
            crate::http::post_authority(
                uri,
                "application/timestamp-query",
                timestamp_query_der,
                max_response,
                None,
            )
        },
        |credentials| {
            credentials.with_authorization_header(|header| {
                crate::http::post_authority(
                    uri,
                    "application/timestamp-query",
                    timestamp_query_der,
                    max_response,
                    Some(header),
                )
            })
        },
    )
}

/// Repeats `post` on transient authority failures with a doubling delay.
///
/// The loop stops at `TIMESTAMP_RETRY_MAX_ATTEMPTS` attempts or when the
/// next wait would push the accumulated waiting past
/// `TIMESTAMP_RETRY_TOTAL_BUDGET`, whichever comes first, and returns the
/// last transient error unchanged. `wait` receives the number of the
/// attempt that just failed, the delay before the next one, and the
/// error.
fn retry_timestamp_query<T>(
    mut post: impl FnMut() -> Result<T, crate::http::HttpError>,
    mut wait: impl FnMut(u32, core::time::Duration, &crate::http::HttpError),
) -> Result<T, crate::http::HttpError> {
    let mut delay = TIMESTAMP_RETRY_INITIAL_DELAY;
    let mut waited = core::time::Duration::ZERO;
    let mut attempts: u32 = 0;
    loop {
        attempts = attempts.saturating_add(1);
        match post() {
            Ok(response) => return Ok(response),
            Err(error) if error.is_retryable_authority_failure() => {
                let next_waited = waited.saturating_add(delay);
                if attempts >= TIMESTAMP_RETRY_MAX_ATTEMPTS
                    || next_waited > TIMESTAMP_RETRY_TOTAL_BUDGET
                {
                    return Err(error);
                }
                wait(attempts, delay, &error);
                waited = next_waited;
                delay = delay
                    .checked_mul(2)
                    .unwrap_or(TIMESTAMP_RETRY_MAX_DELAY)
                    .min(TIMESTAMP_RETRY_MAX_DELAY);
            }
            Err(error) => return Err(error),
        }
    }
}

const fn retry_transient_authority_failures(authority_count: usize) -> bool {
    authority_count == 1
}

/// Require a nonce-bound response to describe the exchange that just ran.
fn require_live_timestamp_time(
    token: &VerifiedTimestampToken,
    requested_at: DateTime,
    received_at: DateTime,
) -> Result<(), SignErrorKind> {
    let earliest = requested_at
        .unix_duration()
        .saturating_sub(MAX_TIMESTAMP_CLOCK_SKEW);
    let latest = received_at
        .unix_duration()
        .saturating_add(MAX_TIMESTAMP_CLOCK_SKEW);
    let generated = token.generated_at().unix_duration();
    if generated < earliest || generated > latest {
        return Err(SignErrorKind::Timestamp(format!(
            "authenticated genTime {} is outside this request's clock-skew window",
            token.generated_at()
        )));
    }
    Ok(())
}

struct CollectedTimestamps {
    tokens: Vec<VerifiedTimestampToken>,
    material: ValidationMaterial,
    warnings: Vec<String>,
}

/// Obtain and verify every signature timestamp that remains usable.
///
/// Authorities are alternatives: a refused answer is reported and
/// skipped, while loss of every requested answer is fatal. The
/// authority itself is trusted as configured -- whoever names one
/// answers for it. LT/LTA additionally collects chain and current
/// revocation evidence for each retained token, anchored on the
/// certificates the token itself carries.
fn collect_document_timestamps(
    request: &DocumentRequest,
    authorities: &[String],
    plan: &DocumentPlan,
    parameters: &SignerParameters<'_>,
    signature_bytes: &[u8],
) -> Result<CollectedTimestamps, SignErrorKind> {
    let keep_material = request.requires_long_term_material();
    let credentials = request.timestamp_credentials.as_ref();
    let mut tokens = Vec::with_capacity(authorities.len());
    let mut material = ValidationMaterial::default();
    let mut refusals = Vec::new();
    for url in authorities {
        let token = match fetch_timestamp(
            url,
            credentials,
            retry_transient_authority_failures(authorities.len()),
            plan,
            parameters,
            signature_bytes,
            parameters.digest_algorithm,
        ) {
            Ok(token) => token,
            Err(why) => {
                refusals.push(format!("{url}: {why}"));
                continue;
            }
        };
        if keep_material {
            let timestamp_anchors: Vec<&[u8]> = request
                .timestamp_anchors
                .iter()
                .map(Vec::as_slice)
                .collect();
            match timestamp_validation_material(&token, &timestamp_anchors) {
                Ok(evidence) => merge_material(&mut material, evidence),
                Err(TimestampEvidenceError::Material(error))
                    if sole_authority(authorities).is_some() =>
                {
                    return Err(SignErrorKind::Material {
                        path: MaterialPath::SignatureTimestamp {
                            authority: url.clone(),
                        },
                        error,
                    });
                }
                Err(why) => {
                    refusals.push(format!(
                        "{url}: {SIGNATURE_TIMESTAMP_WITHOUT_EVIDENCE}: {why}"
                    ));
                    continue;
                }
            }
        }
        tokens.push(token);
    }
    if (!authorities.is_empty() || keep_material) && tokens.is_empty() {
        let detail = if refusals.is_empty() {
            "no timestamp authority was configured".to_owned()
        } else {
            refusals.join("; ")
        };
        return Err(SignErrorKind::Timestamp(format!(
            "{NO_SIGNATURE_TIMESTAMP} -- {detail}"
        )));
    }
    Ok(CollectedTimestamps {
        tokens,
        material,
        warnings: refusals,
    })
}

/// Finish one document from the signature its signer returned: the
/// one path after the private-key operation, whether a card in this
/// computer's reader or the paired phone's card signed.
///
/// The signature has already been verified against `cert`'s public
/// key over [`DocumentPlan::to_be_signed`]. The signer parameters are
/// rebuilt from `cert` exactly as the plan was built, so the finished
/// structure names the digest and algorithm the signature carries.
pub(crate) fn finish_document(
    request: &DocumentRequest,
    plan: DocumentPlan,
    cert: &OwnedCert,
    slot: SignSlot,
    signature_bytes: &[u8],
) -> Result<AssembledDocument, SignErrorKind> {
    let view = cert.view();
    let parameters = document_signer(&view, view.spki.algorithm(), slot, request.signing_time)?;
    assemble_document(request, plan, &parameters, signature_bytes, cert.as_der())
}

/// Fetch the timestamps and evidence a document signature asked for,
/// then assemble it, as the request's [`SigningBuild`] says.
///
/// Everything here needs the network and the signature both, so it can
/// only run once the signer has answered; it runs with no card session
/// held.
fn assemble_document(
    request: &DocumentRequest,
    plan: DocumentPlan,
    parameters: &SignerParameters<'_>,
    signature_bytes: &[u8],
    leaf_der: &[u8],
) -> Result<AssembledDocument, SignErrorKind> {
    match request.build {
        SigningBuild::Release => {
            assemble_at_requested_level(request, plan, parameters, signature_bytes, leaf_der)
        }
        #[cfg(debug_assertions)]
        SigningBuild::Development => {
            assemble_at_highest_level(request, &plan, parameters, signature_bytes, leaf_der)
        }
    }
}

/// A development build's assembly: the requested level, or else the
/// highest level below it that can be reached, with the reasons the
/// higher ones failed.
///
/// Only a failure to obtain the level's material lowers it: a
/// timestamp that cannot be had, or validation material that cannot be
/// collected (no anchor, no issuer, no revocation answer). A verified
/// answer that a certificate is revoked, a certificate that is
/// malformed, expired or wrongly issued, and every other failure are
/// never lowered past.
#[cfg(debug_assertions)]
fn assemble_at_highest_level(
    request: &DocumentRequest,
    plan: &DocumentPlan,
    parameters: &SignerParameters<'_>,
    signature_bytes: &[u8],
    leaf_der: &[u8],
) -> Result<AssembledDocument, SignErrorKind> {
    let requested = request.requested_level();
    let mut level = requested;
    let mut reasons: Vec<String> = Vec::new();
    loop {
        let attempt = request.lowered_to(level);
        match assemble_at_requested_level(
            &attempt,
            plan.clone(),
            parameters,
            signature_bytes,
            leaf_der,
        ) {
            Ok(mut assembled) => {
                // An assembly succeeds only at the level it was asked for.
                let reached = attempt.requested_level();
                if reached < requested {
                    assembled.below_requested = Some(BelowRequestedLevel {
                        format: request.format,
                        requested,
                        reached,
                        reasons,
                    });
                }
                return Ok(assembled);
            }
            Err(error) => {
                let Some(next) = level_below_failure(level, &error) else {
                    return Err(error);
                };
                let reason = error.to_string();
                if reasons.last() != Some(&reason) {
                    reasons.push(reason);
                }
                level = next;
            }
        }
    }
}

/// The level a development build tries after `error` at `level`, or
/// `None` when `error` is not one a lower level answers.
///
/// The signer's own path fails the same way at LT as at LTA, so a
/// signer-path failure goes straight to `B-T`.
#[cfg(debug_assertions)]
const fn level_below_failure(level: BaselineLevel, error: &SignErrorKind) -> Option<BaselineLevel> {
    match error {
        SignErrorKind::Material { path, error } if material_missing(error) => match path {
            MaterialPath::Signer if matches!(level, BaselineLevel::Lt | BaselineLevel::Lta) => {
                Some(BaselineLevel::T)
            }
            _ => level.lower(),
        },
        SignErrorKind::Timestamp(_) => level.lower(),
        _ => None,
    }
}

/// Whether `error` says the material could not be had, rather than
/// that a certificate on the path is unusable.
#[cfg(debug_assertions)]
const fn material_missing(error: &MaterialError) -> bool {
    matches!(
        error,
        MaterialError::NoChain
            | MaterialError::NoTrustAnchor
            | MaterialError::NoIssuer(_)
            | MaterialError::Revocation(_)
            | MaterialError::Rng(_)
    )
}

/// Assemble the document at exactly the level `request` asks for, or
/// fail: every path that cannot reach the level returns an error, so
/// an `Ok` is a document at that level.
fn assemble_at_requested_level(
    request: &DocumentRequest,
    plan: DocumentPlan,
    parameters: &SignerParameters<'_>,
    signature_bytes: &[u8],
    leaf_der: &[u8],
) -> Result<AssembledDocument, SignErrorKind> {
    // The timestamp is over the signature, so it can only be
    // fetched now.
    let authorities = request.timestamp_authorities.as_slice();
    let CollectedTimestamps {
        tokens,
        material: mut timestamp_material,
        mut warnings,
    } = collect_document_timestamps(request, authorities, &plan, parameters, signature_bytes)?;
    let keep_material = request.requires_long_term_material();
    let material = if keep_material {
        // The tokens go in too, so the store answers for the
        // authorities that attested the time as well as for the
        // signer. The archive timestamp below cannot add new evidence
        // after this store is written without changing the bytes it
        // signs. It must therefore reuse a TSA path already frozen here;
        // selection checks that exact coverage and revalidates current
        // evidence before accepting the outer token. A later archive
        // revision is where refreshed evidence for that token belongs.
        let signer_anchors: Vec<&[u8]> = request.signer_anchors.iter().map(Vec::as_slice).collect();
        let reference_time = tokens
            .iter()
            .map(|token| token.generated_at())
            .min()
            .unwrap_or_else(now_date_time);
        let signer_material = crate::material::collect_chains(&[ChainStart {
            leaf_der,
            reference_time,
            anchor: ChainAnchor::Approved(&signer_anchors),
            nonce_policy: NoncePolicy::RequireEcho,
            include_leaf: false,
            include_anchor: true,
        }])
        .map_err(|error| SignErrorKind::Material {
            path: MaterialPath::Signer,
            error,
        })?;
        merge_material(&mut timestamp_material, signer_material);
        timestamp_material
    } else {
        ValidationMaterial::default()
    };
    let token_bytes: Vec<Vec<u8>> = tokens.iter().map(|token| token.token().to_vec()).collect();
    // The containers and CMS signatures archive through octets built
    // from the finished signature -- a second manifest for ASiC-E with
    // CAdES, the ArchiveTimeStamp input for XAdES, the
    // archive-time-stamp-v3 input for CAdES -- so they branch here
    // rather than after assembly.
    if request.archive
        && let Some(archive_input) =
            plan.archive_input(parameters, signature_bytes, &token_bytes, &material)
    {
        let timestamp_anchors: Vec<&[u8]> = request
            .timestamp_anchors
            .iter()
            .map(Vec::as_slice)
            .collect();
        let archived = archived_container(
            plan,
            parameters,
            signature_bytes,
            &token_bytes,
            &material,
            &archive_input,
            |digest| {
                first_answering_token(
                    authorities,
                    request.timestamp_credentials.as_ref(),
                    digest,
                    parameters.digest_algorithm,
                    &material,
                    &timestamp_anchors,
                    &mut warnings,
                )
            },
        )?;
        return Ok(AssembledDocument::new(archived, &tokens, true, warnings));
    }
    let document = plan
        .finish(parameters, signature_bytes, &token_bytes, &material)
        .map_err(SignErrorKind::Document)?;
    // The archive timestamp goes over the finished document,
    // validation store and all, so it can only be taken once
    // everything else is in place.
    let (bytes, archive_timestamp_obtained) = if request.archive {
        let timestamp_anchors: Vec<&[u8]> = request
            .timestamp_anchors
            .iter()
            .map(Vec::as_slice)
            .collect();
        (
            archive_timestamp(
                &document,
                authorities,
                request.timestamp_credentials.as_ref(),
                parameters.digest_algorithm,
                &material,
                &timestamp_anchors,
                &mut warnings,
            )?,
            true,
        )
    } else {
        (document, false)
    };
    Ok(AssembledDocument::new(
        bytes,
        &tokens,
        archive_timestamp_obtained,
        warnings,
    ))
}

/// A container or CMS signature at level LTA: `archive_input` from
/// [`DocumentPlan::archive_input`] of the same arguments, its digest
/// handed to `obtain`, and the token `obtain` returns written in.
///
/// `obtain` answers for the token being acceptable: in production
/// [`first_answering_token`], which also requires the token's path to
/// be inside `material`. When it fails, nothing is assembled.
pub(crate) fn archived_container(
    plan: DocumentPlan,
    parameters: &SignerParameters<'_>,
    signature_bytes: &[u8],
    token_bytes: &[Vec<u8>],
    material: &ValidationMaterial,
    archive_input: &[u8],
    obtain: impl FnOnce(&[u8]) -> Result<VerifiedTimestampToken, SignErrorKind>,
) -> Result<Vec<u8>, SignErrorKind> {
    let token = obtain(&parameters.digest_algorithm.digest(archive_input))?;
    plan.finish_archived(
        parameters,
        signature_bytes,
        token_bytes,
        material,
        archive_input,
        token.token(),
    )
    .map_err(SignErrorKind::Document)
}

/// A finished document and what its timestamps established.
pub(crate) struct AssembledDocument {
    /// The document.
    pub(crate) bytes: Vec<u8>,
    /// Timestamp tokens obtained, the archive timestamp included.
    pub(crate) timestamps: usize,
    /// The earliest validated signature timestamp's `genTime`.
    pub(crate) best_signature_time: Option<BestSignatureTime>,
    /// Set when a development build saved the document below the
    /// requested level.
    pub(crate) below_requested: Option<BelowRequestedLevel>,
    /// Non-fatal timestamp authority refusals when another authority
    /// succeeded.
    pub(crate) timestamp_warnings: Vec<String>,
}

impl AssembledDocument {
    /// `bytes`, timestamped by `signature_timestamps` and, when
    /// `archive_timestamp_obtained`, an archive timestamp.
    fn new(
        bytes: Vec<u8>,
        signature_timestamps: &[VerifiedTimestampToken],
        archive_timestamp_obtained: bool,
        timestamp_warnings: Vec<String>,
    ) -> Self {
        Self {
            bytes,
            timestamps: reported_timestamp_tokens(
                signature_timestamps.len(),
                archive_timestamp_obtained,
            ),
            best_signature_time: BestSignatureTime::of_signature_timestamps(signature_timestamps),
            below_requested: None,
            timestamp_warnings,
        }
    }
}

fn reported_timestamp_tokens(
    signature_timestamps: usize,
    archive_timestamp_obtained: bool,
) -> usize {
    signature_timestamps.saturating_add(usize::from(archive_timestamp_obtained))
}

/// One RFC 3161 token from one authority, over `digest`.
///
/// The nonce is checked back, so an answer replayed from an earlier
/// exchange is refused rather than accepted as fresh.
fn request_token(
    url: &str,
    credentials: Option<&TimestampCredentials>,
    retry_transient: bool,
    digest: &[u8],
    algorithm: DigestAlgorithm,
) -> Result<VerifiedTimestampToken, SignErrorKind> {
    /// Nonce width, as for the signature timestamps.
    const NONCE_BYTES: usize = 8;
    /// Cap on the authority's answer.
    const MAX_RESPONSE: usize = 64 * 1024;

    let nonce = rng::array::<NONCE_BYTES>()
        .map_err(|e| SignErrorKind::Timestamp(format!("no random nonce: {e}")))?;
    let timestamp_query_der = timestamp::request(digest, algorithm, Some(&nonce), true);
    let uri =
        Uri::parse(url.to_owned()).map_err(|e| SignErrorKind::Timestamp(format!("{url}: {e}")))?;
    let requested_at = now_date_time();
    let response = post_timestamp_query(
        &uri,
        &timestamp_query_der,
        MAX_RESPONSE,
        credentials,
        retry_transient,
    )
    .map_err(|e| SignErrorKind::Timestamp(format!("POST {url}: {e}")))?;
    let received_at = now_date_time();
    let token = timestamp::verified_token(&response, digest, algorithm, Some(&nonce))
        .map_err(|e: TimestampError| SignErrorKind::Timestamp(format!("{e}")))?;
    require_live_timestamp_time(&token, requested_at, received_at)?;
    Ok(token)
}

/// Wrap `pdf` in a `PAdES` document timestamp.
///
/// A further revision whose `/Contents` is an RFC 3161 token over the
/// whole file, this dictionary included. It attests that the signature
/// and the evidence beside it existed intact at a time a third party
/// vouches for -- which is what makes the evidence archivable rather
/// than merely present.
fn archive_timestamp(
    pdf: &[u8],
    urls: &[String],
    credentials: Option<&TimestampCredentials>,
    algorithm: DigestAlgorithm,
    covered_material: &ValidationMaterial,
    timestamp_anchors: &[&[u8]],
    warnings: &mut Vec<String>,
) -> Result<Vec<u8>, SignErrorKind> {
    /// Room for the token. Generous: a token with the authority's
    /// certificate chain in it runs to a few kilobytes.
    const CAPACITY: usize = 16_384;
    let placeholder = crate::pades::prepare_document_timestamp(pdf, CAPACITY)
        .map_err(|e| SignErrorKind::Document(DocumentError::Pdf(e)))?;
    let token = first_answering_token(
        urls,
        credentials,
        &placeholder.digest(algorithm),
        algorithm,
        covered_material,
        timestamp_anchors,
        warnings,
    )?;
    placeholder
        .finish(token.token())
        .map_err(|e| SignErrorKind::Document(DocumentError::Pdf(e)))
}

/// A token from the first authority that answers.
///
/// An archive timestamp is one token, not a set: the PDF revision has a
/// single `/Contents` and the `ASiC` archive manifest names a single
/// file. The authorities are tried in the order given, so put the one
/// most trusted first; a refusal moves to the next rather than ending
/// the signing, and only silence from all of them is fatal.
fn first_answering_token(
    urls: &[String],
    credentials: Option<&TimestampCredentials>,
    digest: &[u8],
    algorithm: DigestAlgorithm,
    covered_material: &ValidationMaterial,
    timestamp_anchors: &[&[u8]],
    warnings: &mut Vec<String>,
) -> Result<VerifiedTimestampToken, SignErrorKind> {
    let mut refusals = Vec::new();
    for url in urls {
        match request_token(
            url,
            credentials,
            retry_transient_authority_failures(urls.len()),
            digest,
            algorithm,
        ) {
            Ok(token) => {
                match authenticate_archive_timestamp(&token, covered_material, timestamp_anchors) {
                    Ok(()) => {}
                    Err(ArchiveTimestampRefusal::Evidence(TimestampEvidenceError::Material(
                        error,
                    ))) if sole_authority(urls).is_some() => {
                        return Err(SignErrorKind::Material {
                            path: MaterialPath::ArchiveTimestamp {
                                authority: url.clone(),
                            },
                            error,
                        });
                    }
                    Err(why) => {
                        refusals.push(format!(
                            "{url} {ARCHIVE_TIMESTAMP_WITHOUT_EVIDENCE} ({why}), trying the next"
                        ));
                        continue;
                    }
                }
                warnings.extend(refusals);
                return Ok(token);
            }
            Err(why) => refusals.push(format!("{url} declined ({why}), trying the next")),
        }
    }
    Err(SignErrorKind::Timestamp(if urls.is_empty() {
        "an archive timestamp needs an authority".to_owned()
    } else {
        format!("{NO_ARCHIVE_TIMESTAMP} -- {}", refusals.join("; "))
    }))
}

/// Prove the outer timestamp has complete current validation evidence
/// before selecting it.
///
/// The returned evidence is deliberately only an acceptance gate. It
/// cannot be embedded in the revision the token signs without changing
/// those signed bytes; a later archive revision is where evidence for
/// the preceding outer timestamp belongs.
fn authenticate_archive_timestamp(
    token: &VerifiedTimestampToken,
    covered_material: &ValidationMaterial,
    timestamp_anchors: &[&[u8]],
) -> Result<(), ArchiveTimestampRefusal> {
    authenticate_archive_timestamp_with(
        token,
        covered_material,
        timestamp_anchors,
        timestamp_validation_material,
    )
}

fn authenticate_archive_timestamp_with<F>(
    token: &VerifiedTimestampToken,
    covered_material: &ValidationMaterial,
    timestamp_anchors: &[&[u8]],
    collect_evidence: F,
) -> Result<(), ArchiveTimestampRefusal>
where
    F: FnOnce(
        &VerifiedTimestampToken,
        &[&[u8]],
    ) -> Result<ValidationMaterial, TimestampEvidenceError>,
{
    let path = embedded_timestamp_path(token, timestamp_anchors)
        .map_err(ArchiveTimestampRefusal::Evidence)?;
    require_archive_path_covered(&path, covered_material)?;
    let _verified_current_evidence =
        collect_evidence(token, timestamp_anchors).map_err(ArchiveTimestampRefusal::Evidence)?;
    Ok(())
}

/// Require every certificate verified for the outer token to be
/// inside the LT store that token is about to cover.
///
/// Exact DER comparison includes the TSA leaf, intermediates, and the
/// chain's anchor. A signer rotation after the inner signature
/// timestamps were collected therefore moves to the next authority
/// instead of producing an archive whose path is outside its signed
/// validation store.
fn require_archive_path_covered(
    path: &[Vec<u8>],
    covered_material: &ValidationMaterial,
) -> Result<(), ArchiveTimestampRefusal> {
    if path.is_empty() {
        return Err(ArchiveTimestampRefusal::EmptyPath);
    }
    if path
        .iter()
        .all(|certificate| covered_material.certificates.contains(certificate))
    {
        return Ok(());
    }
    Err(ArchiveTimestampRefusal::PathNotCovered)
}

/// The token's certificate path, verified from its signer certificate
/// through the token's embedded certificates to an approved timestamp
/// anchor ([`ChainAnchor::Approved`]).
fn embedded_timestamp_path(
    token: &VerifiedTimestampToken,
    timestamp_anchors: &[&[u8]],
) -> Result<Vec<Vec<u8>>, TimestampEvidenceError> {
    let embedded = embedded_certificate_ders(token);
    if embedded.is_empty() {
        return Err(TimestampEvidenceError::NoEmbeddedCertificate);
    }
    crate::material::verify_chain_to_anchor(
        token.signer_certificate().as_der(),
        token.generated_at(),
        ChainAnchor::Approved(timestamp_anchors),
        &embedded,
    )
    .map_err(TimestampEvidenceError::EmbeddedPath)
}

/// The certificates the token embeds, as DER.
fn embedded_certificate_ders(token: &VerifiedTimestampToken) -> Vec<&[u8]> {
    token
        .embedded_certificates()
        .iter()
        .map(OwnedCert::as_der)
        .collect()
}

/// Collect chain and current revocation evidence for one token,
/// anchored on the caller's policy-approved timestamp anchors.
///
/// LT and LTA retain the result for their validation store; level T
/// has no store and skips this entirely.
fn timestamp_validation_material(
    token: &VerifiedTimestampToken,
    timestamp_anchors: &[&[u8]],
) -> Result<ValidationMaterial, TimestampEvidenceError> {
    let embedded = embedded_certificate_ders(token);
    if embedded.is_empty() {
        return Err(TimestampEvidenceError::NoEmbeddedCertificate);
    }
    crate::material::collect_chains_with_candidates(
        &[ChainStart {
            leaf_der: token.signer_certificate().as_der(),
            reference_time: token.generated_at(),
            anchor: ChainAnchor::Approved(timestamp_anchors),
            nonce_policy: NoncePolicy::AllowMissingEcho,
            include_leaf: true,
            include_anchor: true,
        }],
        &embedded,
    )
    .map_err(TimestampEvidenceError::Material)
}

/// Merge independently authenticated evidence without storing the same
/// DER object more than once.
fn merge_material(into: &mut ValidationMaterial, from: ValidationMaterial) {
    merge_unique(&mut into.certificates, from.certificates);
    merge_unique(&mut into.ocsp_responses, from.ocsp_responses);
    merge_unique(&mut into.crls, from.crls);
}

fn merge_unique(into: &mut Vec<Vec<u8>>, from: Vec<Vec<u8>>) {
    for item in from {
        if !into.contains(&item) {
            into.push(item);
        }
    }
}

/// The signer parameters a document signature is built from.
///
/// Digest and signature algorithm are taken from the certificate
/// rather than chosen: the card will sign with the key the
/// certificate names, under the one chain `sign_dispatch_by_alg`
/// drives for that key shape. Naming a different digest here would
/// produce a structure that claims one thing and carries another.
pub(crate) const fn document_signer<'a>(
    cert: &'a Certificate<'a>,
    cert_algorithm: PublicKeyAlgorithm,
    slot: SignSlot,
    signing_time: SigningTime,
) -> Result<SignerParameters<'a>, SignErrorKind> {
    let (digest_algorithm, signature_algorithm) = match cert_algorithm {
        PublicKeyAlgorithm::Rsa { .. } => {
            (DigestAlgorithm::Sha256, SignatureAlgorithm::RsaPkcs1Sha256)
        }
        PublicKeyAlgorithm::Ec(EcCurve::Secp384r1) => {
            (DigestAlgorithm::Sha384, SignatureAlgorithm::EcdsaSha384)
        }
        PublicKeyAlgorithm::Ec(_) | PublicKeyAlgorithm::Other => {
            return Err(SignErrorKind::UnsupportedDocumentKey(slot));
        }
    };
    Ok(SignerParameters {
        certificate: cert,
        digest_algorithm,
        signature_algorithm,
        signing_time: Some(signing_time),
    })
}

/// Read every file the request covers, in the order it named them.
///
/// The primary input is already in memory, so it is reused rather
/// than read twice; a container that signed a file which changed
/// between the two reads would attest something that never existed.
pub(crate) fn load_data_objects(
    input: &Path,
    request: &DocumentRequest,
    input_bytes: &[u8],
) -> Result<Vec<DataObject>, SignErrorKind> {
    let mut objects = vec![data_object(input, input_bytes.to_vec())];
    for path in &request.additional_inputs {
        let content = std::fs::read(path).map_err(|source| SignErrorKind::InputRead {
            path: path.clone(),
            source,
        })?;
        objects.push(data_object(path, content));
    }
    Ok(objects)
}

/// Name and media type for one file inside a container.
///
/// The name is the file name alone: a container entry called
/// `/home/someone/dossier.pdf` would leak a path and break the
/// archive layout both.
fn data_object(path: &Path, content: Vec<u8>) -> DataObject {
    let name = path
        .file_name()
        .map_or_else(|| "file".to_owned(), |n| n.to_string_lossy().into_owned());
    DataObject {
        mime_type: media_type_for(path).to_owned(),
        name,
        content,
    }
}

/// Media type guessed from the extension.
///
/// A guess is all this can be, and it is recorded in the signature,
/// so the fallback is the honest one rather than a plausible one.
fn media_type_for(path: &Path) -> &'static str {
    match path
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .as_deref()
    {
        Some("pdf") => "application/pdf",
        Some("txt") => "text/plain",
        Some("xml") => "text/xml",
        Some("html" | "htm") => "text/html",
        Some("json") => "application/json",
        Some("csv") => "text/csv",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("odt") => "application/vnd.oasis.opendocument.text",
        Some("docx") => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        _ => "application/octet-stream",
    }
}

impl fmt::Display for SignReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "{}", self.device)?;
        writeln!(f, "key: {}", self.slot.key_label())?;
        if let Some(cn) = &self.cert_subject_cn {
            writeln!(f, "cert subject CN: {cn}")?;
        }
        writeln!(f, "input length: {} bytes", self.input_len)?;
        writeln!(f, "input sha256: {}", self.input_sha256)?;
        writeln!(
            f,
            "output: {} ({} bytes)",
            self.signature_path.display(),
            self.output_len
        )?;
        // Named separately from the file size, which for a document
        // format is the whole document rather than the signature.
        writeln!(f, "card signature: {} bytes", self.signature_len)?;
        // How many tokens were obtained, including the outer archive
        // timestamp. This is deliberately not called an authority
        // count because one authority may issue both kinds of token.
        if self.timestamps > 0 {
            writeln!(f, "timestamp tokens obtained: {}", self.timestamps)?;
        }
        if let Some(p) = &self.cert_path {
            writeln!(f, "cert DER: {}", p.display())?;
        }
        if let Some(r) = self.pin_retries_after {
            writeln!(f, "{} retries after verify: {r}", self.slot.pin_label())?;
        }
        writeln!(
            f,
            "local verify (against on-card {} cert pubkey): {}",
            self.slot.key_label(),
            self.local_verify,
        )?;
        if let Some(below) = &self.below_requested_level {
            writeln!(f, "{below}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
