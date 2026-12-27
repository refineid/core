// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{AuthenticationLeaf, CertBundle, IssuerPath, OwnedCert};

impl CertBundle {
    /// Link only current public CA candidates to this observation. Neither
    /// a phone nor an offline directory can confer trust by supplying a path.
    pub(in crate::document) fn with_issuers(
        mut self,
        candidates: &[OwnedCert],
        now: refineid_cms::x509::DateTime,
    ) -> Self {
        let current: Vec<_> = candidates
            .iter()
            .filter(|cert| {
                let view = cert.view();
                cert.issuer_constraints().is_some()
                    && view.not_before <= now
                    && now <= view.not_after
            })
            .cloned()
            .collect();
        self.path = IssuerPath::select(self.certificate(), &current);
        self
    }

    pub(in crate::document) fn without_issuers(leaf: AuthenticationLeaf) -> Self {
        Self {
            leaf,
            path: IssuerPath {
                certificates: Vec::new(),
                reaches_root: false,
            },
        }
    }
}
