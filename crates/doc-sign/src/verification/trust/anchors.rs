// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Trust anchors, their roles and granted periods.

use refineid_cms::x509::{Certificate, DateTime, OwnedCert};

/// What a trust anchor is trusted for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnchorRole {
    /// Issuing the certificates signatures are made under.
    CertificateIssuing,
    /// Issuing, or being, the certificates of time-stamping
    /// authorities.
    TimeStamping,
}

/// Why an anchor or a granted period was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnchorError {
    /// A period ends before it starts.
    PeriodEndsBeforeStart,
    /// An anchor names no period at all, so it is never trusted.
    NoGrantedPeriod,
}

impl core::fmt::Display for AnchorError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::PeriodEndsBeforeStart => "a granted period ends before it starts",
            Self::NoGrantedPeriod => "a trust anchor names no granted period",
        })
    }
}

impl core::error::Error for AnchorError {}

/// A period during which an anchor's status was granted, both ends
/// inclusive; open-ended when `to` is absent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrantedPeriod {
    /// When the status was granted.
    from: DateTime,
    /// When it was withdrawn, if it was.
    to: Option<DateTime>,
}

impl GrantedPeriod {
    /// The period from `from` until `to`, or open-ended.
    ///
    /// # Errors
    /// [`AnchorError::PeriodEndsBeforeStart`] when `to` precedes `from`.
    pub fn new(from: DateTime, to: Option<DateTime>) -> Result<Self, AnchorError> {
        if to.is_some_and(|to| to < from) {
            return Err(AnchorError::PeriodEndsBeforeStart);
        }
        Ok(Self { from, to })
    }

    /// The period without bounds: from the earliest instant
    /// [`DateTime`] represents, open-ended.
    ///
    /// # Panics
    /// Never: the Unix epoch is the floor of [`DateTime`].
    #[must_use]
    pub fn unbounded() -> Self {
        #[expect(
            clippy::expect_used,
            reason = "Duration::ZERO is the Unix epoch floor of DateTime"
        )]
        let from = DateTime::from_unix_duration(core::time::Duration::ZERO)
            .expect("the Unix epoch is a DateTime");
        Self { from, to: None }
    }

    /// When the status was granted.
    #[must_use]
    pub const fn from(&self) -> DateTime {
        self.from
    }

    /// When the status was withdrawn; `None` while it holds.
    #[must_use]
    pub const fn to(&self) -> Option<DateTime> {
        self.to
    }

    /// Whether `at` lies inside the period.
    pub(super) fn covers(&self, at: DateTime) -> bool {
        self.from <= at && self.to.is_none_or(|to| at <= to)
    }
}

/// One certificate the relying party trusts for one role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustAnchor {
    /// The anchor certificate; its subject and public key are the
    /// anchor.
    certificate: OwnedCert,
    /// What it is trusted for.
    role: AnchorRole,
    /// When it is trusted; never empty.
    granted: Vec<GrantedPeriod>,
}

impl TrustAnchor {
    /// Trust `certificate` for `role` during `granted`.
    ///
    /// # Errors
    /// [`AnchorError::NoGrantedPeriod`] when `granted` is empty.
    pub fn new(
        certificate: OwnedCert,
        role: AnchorRole,
        granted: Vec<GrantedPeriod>,
    ) -> Result<Self, AnchorError> {
        if granted.is_empty() {
            return Err(AnchorError::NoGrantedPeriod);
        }
        Ok(Self {
            certificate,
            role,
            granted,
        })
    }

    /// The anchor certificate.
    #[must_use]
    pub const fn certificate(&self) -> &OwnedCert {
        &self.certificate
    }

    /// What it is trusted for.
    #[must_use]
    pub const fn role(&self) -> AnchorRole {
        self.role
    }

    /// When it is trusted.
    #[must_use]
    pub fn granted(&self) -> &[GrantedPeriod] {
        &self.granted
    }

    /// Whether `certificate` carries this anchor's subject and key,
    /// and this anchor is trusted for `role` at `at`.
    fn anchors(&self, certificate: Certificate<'_>, role: AnchorRole, at: DateTime) -> bool {
        let anchor = self.certificate.view();
        self.role == role
            && self.granted.iter().any(|period| period.covers(at))
            && anchor.subject == certificate.subject
            && anchor.spki.to_der() == certificate.spki.to_der()
    }
}

/// The trust anchors a verdict is judged under, and when the lists
/// they came from were fetched.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustAnchors {
    /// Every anchor.
    anchors: Vec<TrustAnchor>,
    /// When the shell fetched the lists the anchors came from; `None`
    /// for anchors that come from no list.
    fetched_at: Option<DateTime>,
    /// The earliest next update the lists the anchors came from
    /// announce; the anchors come from a stale list after it. `None`
    /// for anchors from no list, or from closed lists.
    lists_valid_until: Option<DateTime>,
}

impl TrustAnchors {
    /// Exactly these anchors, from no fetched list.
    #[must_use]
    pub const fn new(anchors: Vec<TrustAnchor>) -> Self {
        Self {
            anchors,
            fetched_at: None,
            lists_valid_until: None,
        }
    }

    /// These anchors, taken from lists the shell fetched at
    /// `fetched_at`.
    #[must_use]
    pub const fn fetched(mut self, fetched_at: DateTime) -> Self {
        self.fetched_at = Some(fetched_at);
        self
    }

    /// These anchors, taken from lists whose earliest next update is
    /// `until`: from then on they come from a stale list.
    #[must_use]
    pub const fn valid_until(mut self, until: DateTime) -> Self {
        self.lists_valid_until = Some(until);
        self
    }

    /// Every anchor.
    #[must_use]
    pub fn anchors(&self) -> &[TrustAnchor] {
        &self.anchors
    }

    /// When the lists the anchors came from were fetched.
    #[must_use]
    pub const fn fetched_at(&self) -> Option<DateTime> {
        self.fetched_at
    }

    /// The earliest next update the lists the anchors came from
    /// announce; `None` for anchors from no list.
    #[must_use]
    pub const fn lists_valid_until(&self) -> Option<DateTime> {
        self.lists_valid_until
    }

    /// Borrow validated issuer certificates, including reissued certificates
    /// carrying the same subject and key as an active grant.
    pub fn certificate_issuers(&self, at: DateTime) -> impl Iterator<Item = &OwnedCert> {
        self.anchors
            .iter()
            .filter(|anchor| anchor.role == AnchorRole::CertificateIssuing)
            .filter(move |anchor| {
                anchor.granted.iter().any(|period| period.covers(at))
                    || self.is_anchor(anchor.certificate.view(), anchor.role, at)
            })
            .map(TrustAnchor::certificate)
    }

    /// Whether `certificate` is an anchor for `role` at `at`.
    #[must_use]
    pub fn is_anchor(&self, certificate: Certificate<'_>, role: AnchorRole, at: DateTime) -> bool {
        self.anchors
            .iter()
            .any(|anchor| anchor.anchors(certificate, role, at))
    }
}
