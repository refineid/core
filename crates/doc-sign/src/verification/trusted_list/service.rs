// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Trust services, status histories, granted periods, and trust-anchor
//! extraction (`ETSI TS 119 612` clauses 5.5 and 5.6, annex J).

use super::super::trust::{AnchorRole, GrantedPeriod, TrustAnchor};
use super::super::xades::xml_date_time;
use super::constants::{
    DIRECTIVE_REGIME_END, SERVICE_TYPE_CA_QC, SERVICE_TYPE_TSA_QTST, STATUS_PREFIX,
};
use refineid_cms::x509::{DateTime, OwnedCert};

/// What a listed service provides (TS 119 612 clause 5.5.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceType {
    /// Qualified certificates (`CA/QC`).
    QualifiedCertificates,
    /// Qualified time-stamps (`TSA/QTST`).
    QualifiedTimeStamps,
    /// A type this crate takes no anchor from, by its identifier.
    Other(String),
}

impl ServiceType {
    /// The type `uri` names.
    pub(super) fn from_uri(uri: &str) -> Self {
        match uri {
            SERVICE_TYPE_CA_QC => Self::QualifiedCertificates,
            SERVICE_TYPE_TSA_QTST => Self::QualifiedTimeStamps,
            other => Self::Other(other.to_owned()),
        }
    }

    /// The role an anchor taken from a service of this type plays.
    pub(super) const fn anchor_role(&self) -> Option<AnchorRole> {
        match self {
            Self::QualifiedCertificates => Some(AnchorRole::CertificateIssuing),
            Self::QualifiedTimeStamps => Some(AnchorRole::TimeStamping),
            Self::Other(_) => None,
        }
    }
}

/// The status of a listed service (TS 119 612 annex D.5.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceStatus {
    /// The qualified status is granted.
    Granted,
    /// The qualified status was not granted, or was withdrawn.
    Withdrawn,
    /// Under supervision (before Regulation (EU) No 910/2014 applied).
    UnderSupervision,
    /// Supervision of a service in cessation.
    SupervisionInCessation,
    /// Supervision ceased.
    SupervisionCeased,
    /// Supervision revoked.
    SupervisionRevoked,
    /// Accredited.
    Accredited,
    /// Accreditation ceased.
    AccreditationCeased,
    /// Accreditation revoked.
    AccreditationRevoked,
    /// Set by national law.
    SetByNationalLaw,
    /// Deprecated by national law.
    DeprecatedByNationalLaw,
    /// Recognised at national level.
    RecognisedAtNationalLevel,
    /// Deprecated at national level.
    DeprecatedAtNationalLevel,
}

impl ServiceStatus {
    /// The status `uri` names.
    pub(super) fn from_uri(uri: &str) -> Option<Self> {
        /// The identifiers under [`STATUS_PREFIX`], annex D.5.6.
        const NAMES: [(&str, ServiceStatus); 13] = [
            ("granted", ServiceStatus::Granted),
            ("withdrawn", ServiceStatus::Withdrawn),
            ("undersupervision", ServiceStatus::UnderSupervision),
            (
                "supervisionincessation",
                ServiceStatus::SupervisionInCessation,
            ),
            ("supervisionceased", ServiceStatus::SupervisionCeased),
            ("supervisionrevoked", ServiceStatus::SupervisionRevoked),
            ("accredited", ServiceStatus::Accredited),
            ("accreditationceased", ServiceStatus::AccreditationCeased),
            ("accreditationrevoked", ServiceStatus::AccreditationRevoked),
            ("setbynationallaw", ServiceStatus::SetByNationalLaw),
            (
                "deprecatedbynationallaw",
                ServiceStatus::DeprecatedByNationalLaw,
            ),
            (
                "recognisedatnationallevel",
                ServiceStatus::RecognisedAtNationalLevel,
            ),
            (
                "deprecatedatnationallevel",
                ServiceStatus::DeprecatedAtNationalLevel,
            ),
        ];
        let name = uri.strip_prefix(STATUS_PREFIX)?;
        NAMES
            .iter()
            .find(|(known, _)| *known == name)
            .map(|(_, status)| *status)
    }

    /// Whether this is a status a qualified certificate service held
    /// under Directive 1999/93/EC that annex J (a) turned into
    /// `granted` when the Regulation applied.
    const fn is_directive_grant(self) -> bool {
        matches!(
            self,
            Self::UnderSupervision | Self::SupervisionInCessation | Self::Accredited
        )
    }
}

/// [`DIRECTIVE_REGIME_END`] as an instant.
///
/// # Panics
/// Never: the constant is a well-formed `xsd:dateTime`.
pub(super) fn directive_regime_end() -> DateTime {
    #[expect(
        clippy::expect_used,
        reason = "DIRECTIVE_REGIME_END is a static well-formed xsd:dateTime constant"
    )]
    xml_date_time(DIRECTIVE_REGIME_END).expect("the end of the Directive regime is a dateTime")
}

/// How far one status entry grants trust in a service's outputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Grant {
    /// It grants nothing.
    Nothing,
    /// It grants until a later status says otherwise, and at the
    /// latest until this instant.
    Until(DateTime),
    /// It grants until a later status says otherwise.
    OpenEnded,
}

/// One status a service held, from when, and any certificates explicitly
/// named in that history instance's `ServiceDigitalIdentity`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusEntry {
    /// The status.
    pub(super) status: ServiceStatus,
    /// When it became effective.
    pub(super) since: DateTime,
    /// The service type the entry was recorded under.
    pub(super) service_type: ServiceType,
    /// Certificates explicitly carried by this entry's
    /// `ServiceDigitalIdentity` (only populated for `ServiceHistoryInstance`
    /// records that carry `X509Certificate` elements).
    pub(super) certificates: Vec<OwnedCert>,
    /// Whether this entry's `ServiceDigitalIdentity` carried one or more
    /// `X509Certificate` elements (readable or unreadable). When `true`,
    /// this period binds only to `certificates`, never to the service's
    /// current certificates.
    pub(super) has_explicit_identity: bool,
}

impl StatusEntry {
    /// What this entry grants a service of `service_type`. `granted`
    /// grants a qualified certificate or time-stamping service (clause
    /// 5.5.4). On a qualified certificate service the statuses of
    /// Directive 1999/93/EC that started before
    /// [`DIRECTIVE_REGIME_END`] grant until then at the latest (annex J
    /// (a)), and nothing when they start later; on a qualified
    /// time-stamping service annex J (c) made them `withdrawn`. An
    /// entry recorded under another service type grants nothing.
    fn grant(&self, service_type: &ServiceType) -> Grant {
        if self.service_type != *service_type {
            return Grant::Nothing;
        }
        match (service_type, self.status) {
            (
                ServiceType::QualifiedCertificates | ServiceType::QualifiedTimeStamps,
                ServiceStatus::Granted,
            ) => Grant::OpenEnded,
            (ServiceType::QualifiedCertificates, status) if status.is_directive_grant() => {
                let end = directive_regime_end();
                if self.since < end {
                    Grant::Until(end)
                } else {
                    Grant::Nothing
                }
            }
            _ => Grant::Nothing,
        }
    }

    /// The status.
    #[must_use]
    pub const fn status(&self) -> ServiceStatus {
        self.status
    }

    /// When it became effective.
    #[must_use]
    pub const fn since(&self) -> DateTime {
        self.since
    }
}

/// One trust service a list names (TS 119 612 clause 5.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustService {
    /// The provider's name.
    pub(super) provider: String,
    /// The service's name.
    pub(super) name: String,
    /// What it provides.
    pub(super) service_type: ServiceType,
    /// The certificates representing its public key, the trust anchor
    /// it yields; empty for a type this crate takes no anchor from, or
    /// when none of them reads.
    pub(super) certificates: Vec<OwnedCert>,
    /// How many certificates of its digital identity did not parse and
    /// were left out.
    pub(super) unreadable_certificates: usize,
    /// The current status, from when.
    pub(super) current: StatusEntry,
    /// The previous statuses, as listed.
    pub(super) history: Vec<StatusEntry>,
}

impl TrustService {
    /// The provider's name.
    #[must_use]
    pub fn provider(&self) -> &str {
        &self.provider
    }

    /// The service's name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// What it provides.
    #[must_use]
    pub const fn service_type(&self) -> &ServiceType {
        &self.service_type
    }

    /// The certificates representing its public key.
    #[must_use]
    pub fn certificates(&self) -> &[OwnedCert] {
        &self.certificates
    }

    /// How many certificates of its digital identity did not parse as
    /// certificates this crate reads and were left out: nothing is
    /// anchored on them.
    #[must_use]
    pub const fn unreadable_certificates(&self) -> usize {
        self.unreadable_certificates
    }

    /// The current status, from when.
    #[must_use]
    pub const fn current(&self) -> &StatusEntry {
        &self.current
    }

    /// The previous statuses, as listed.
    #[must_use]
    pub fn history(&self) -> &[StatusEntry] {
        &self.history
    }

    /// The periods during which the service's status granted trust in
    /// its outputs, walking every status in time order: a period opens
    /// at a status that grants and closes at
    /// the next that does not, an entry of another service type than
    /// the current one included, or at the end a Directive status
    /// grants until; it stays open-ended while the current status
    /// grants. Of statuses starting at one instant the most recent
    /// fact counts last: the history, listed newest first, from its
    /// last entry to its first, then the current status. A period that
    /// closes at the instant it opened grants nothing and is left out.
    #[must_use]
    pub fn granted_periods(&self) -> Vec<GrantedPeriod> {
        let mut entries: Vec<&StatusEntry> = self
            .history
            .iter()
            .rev()
            .chain(core::iter::once(&self.current))
            .collect();
        entries.sort_by_key(|entry| entry.since);
        let mut periods = Vec::new();
        let mut close = |from: DateTime, to: Option<DateTime>| {
            if to != Some(from) {
                periods.extend(GrantedPeriod::new(from, to).ok());
            }
        };
        let mut open: Option<(DateTime, Option<DateTime>)> = None;
        for entry in entries {
            if let Some((from, Some(until))) = open
                && until < entry.since
            {
                close(from, Some(until));
                open = None;
            }
            open = match (open, entry.grant(&self.service_type)) {
                (None, Grant::Nothing) => None,
                (Some((from, _until)), Grant::Nothing) => {
                    close(from, Some(entry.since));
                    None
                }
                (None, Grant::Until(until)) => Some((entry.since, Some(until))),
                (None, Grant::OpenEnded) => Some((entry.since, None)),
                (Some((from, _until)), Grant::Until(until)) => Some((from, Some(until))),
                (Some((from, _until)), Grant::OpenEnded) => Some((from, None)),
            };
        }
        if let Some((from, until)) = open {
            close(from, until);
        }
        periods
    }

    /// The anchors this service yields: one per certificate referenced by
    /// the current service information or a granting history instance, for
    /// the role its type names, with each certificate granted only for the
    /// status periods bound to its own digital identity; none for a type no
    /// anchor is taken from, and none for a service never granted.
    pub(super) fn anchors(&self) -> Vec<TrustAnchor> {
        let Some(role) = self.service_type.anchor_role() else {
            return Vec::new();
        };
        let mut entries: Vec<&StatusEntry> = self
            .history
            .iter()
            .rev()
            .chain(core::iter::once(&self.current))
            .collect();
        entries.sort_by_key(|entry| entry.since);

        let mut per_cert: Vec<(OwnedCert, Vec<GrantedPeriod>)> = Vec::new();
        for (idx, entry) in entries.iter().enumerate() {
            let next_since = entries.get(idx + 1).map(|next| next.since);
            let to = match entry.grant(&self.service_type) {
                Grant::Nothing => continue,
                Grant::OpenEnded => next_since,
                Grant::Until(until) => match next_since {
                    Some(next) if next < until => Some(next),
                    _ => Some(until),
                },
            };
            if to.is_some_and(|end| end <= entry.since) {
                continue;
            }
            let Ok(period) = GrantedPeriod::new(entry.since, to) else {
                continue;
            };
            let certs: &[OwnedCert] = if entry.has_explicit_identity {
                &entry.certificates
            } else {
                &self.certificates
            };
            for cert in certs {
                if let Some((_, periods)) = per_cert
                    .iter_mut()
                    .find(|(existing, _)| existing.as_der() == cert.as_der())
                {
                    if let Some(last) = periods.last_mut()
                        && last.to() == Some(period.from())
                        && let Ok(merged) = GrantedPeriod::new(last.from(), period.to())
                    {
                        *last = merged;
                        continue;
                    }
                    periods.push(period);
                } else {
                    per_cert.push((cert.clone(), vec![period]));
                }
            }
        }

        per_cert
            .into_iter()
            .filter_map(|(certificate, periods)| TrustAnchor::new(certificate, role, periods).ok())
            .collect()
    }
}
