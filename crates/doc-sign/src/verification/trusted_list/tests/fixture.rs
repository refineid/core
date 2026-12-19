// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Synthetic world, constants, and status-history helpers for trusted-list tests.

use super::xml::{lotl_xml, national_xml, service, sign_list};
use super::{
    CachedList, SERVICE_TYPE_CA_QC, SERVICE_TYPE_TSA_QTST, ServiceStatus, ServiceType, StatusEntry,
    TrustAnchors, TrustService, TrustedLists,
};
use crate::testkit::{
    CertificateSpec, KEY_USAGE_NON_REPUDIATION, KEY_USAGE_NON_REPUDIATION_UNUSED, TestCurve,
    TestKey, ca_extensions, certificate, day, key_usage, timestamping_extensions,
};
use crate::verification::trust::GrantedPeriod;
use crate::xades::{SIGNATURE_METHOD_ECDSA_SHA256, SIGNATURE_METHOD_RSA_SHA256};
use refineid_cms::x509::{DateTime, OwnedCert};

pub(super) const NATIONAL_LOCATION: &str = "https://trusted-list.example/national.xml";
pub(super) const UNSERVED_LOCATION: &str = "https://trusted-list.example/unserved.xml";
pub(super) const NATIONAL_PDF_LOCATION: &str = "https://trusted-list.example/national.pdf";
pub(super) const UNFETCHABLE_LOCATION: &str = "ldap://trusted-list.example/national";
pub(super) const EU: &str = "EU";
pub(super) const TERRITORY: &str = "XX";
pub(super) const UNSERVED_TERRITORY: &str = "XY";
pub(super) const UNFETCHABLE_TERRITORY: &str = "XZ";
/// The scheme operator of the list of the lists.
pub(super) const LOTL_OPERATOR: &str = "Synthetic Commission";
pub(super) const NATIONAL_OPERATOR: &str = "Synthetic Supervisory Body";
pub(super) const PROVIDER: &str = "Synthetic Trust Service Provider";
pub(super) const CA: &str = "Synthetic Listed Qualified CA";
pub(super) const TSU: &str = "Synthetic Listed Time Stamping Unit";
pub(super) const SIGNER: &str = "Synthetic Signer";
pub(super) const OTHER_TYPE: &str = "http://uri.etsi.org/TrstSvc/Svctype/QESValidation/Q";

/// Serial of the list-of-the-lists signer.
pub(super) const LOTL_SERIAL: u8 = 1;
/// Serial of the national signer.
pub(super) const NATIONAL_SERIAL: u8 = 2;
/// Serial of the listed CA.
pub(super) const CA_SERIAL: u8 = 3;
/// Serial of the listed TSU.
pub(super) const TSU_SERIAL: u8 = 4;
/// Serial of the signer the CA issues.
pub(super) const SIGNER_SERIAL: u8 = 5;

/// Day every certificate starts.
pub(super) const ISSUED: u8 = 1;
/// Day the CA was under supervision from.
pub(super) const SUPERVISED: u8 = 2;
/// Day the CA and the TSU were granted from.
pub(super) const GRANTED: u8 = 3;
/// A day inside every granted period.
pub(super) const INSIDE: u8 = 5;
/// Day the TSU was withdrawn.
pub(super) const WITHDRAWN: u8 = 10;
/// A day after the withdrawal.
pub(super) const AFTER: u8 = 15;
/// The lists' next update.
pub(super) const NEXT_UPDATE: u8 = 25;
/// When the lists are fetched.
pub(super) const FETCHED: u8 = 20;
/// Day every certificate ends.
pub(super) const ENDS: u8 = 28;

/// A year under Directive 1999/93/EC.
pub(super) const DIRECTIVE_YEAR: u16 = 2015;
/// A year under Regulation (EU) No 910/2014.
pub(super) const REGULATION_YEAR: u16 = 2017;
/// January.
const JANUARY: u8 = 1;
/// The first day of a month.
const FIRST: u8 = 1;

pub(super) const LOTL_POINTER_COUNT: usize = 5;
pub(super) const NATIONAL_LIST_POINTER_COUNT: usize = 3;
pub(super) const NATIONAL_SERVICE_COUNT: usize = 3;
pub(super) const OTHER_SERVICE_INDEX: usize = 2;
pub(super) const NO_LOCATION_NATIONAL_INDEX: usize = 2;
pub(super) const CACHED_LIST_COUNT: usize = 2;
pub(super) const ANCHORED_SERVICE_COUNT: usize = 2;

/// Midnight UTC on the first of January of `year`.
pub(super) fn new_year(year: u16) -> DateTime {
    DateTime::new(year, JANUARY, FIRST, 0, 0, 0).expect("a calendar instant")
}

/// One status entry recorded under the service type `service_type`.
pub(super) fn entry(status: ServiceStatus, since: DateTime, service_type: &str) -> StatusEntry {
    StatusEntry {
        status,
        since,
        service_type: ServiceType::from_uri(service_type),
        certificates: Vec::new(),
        has_explicit_identity: false,
    }
}

/// A service of the current entry's type with `history`, newest first
/// as a list carries it, and no certificate.
pub(super) fn listed(current: StatusEntry, history: Vec<StatusEntry>) -> TrustService {
    TrustService {
        provider: PROVIDER.to_owned(),
        name: CA.to_owned(),
        service_type: current.service_type.clone(),
        certificates: Vec::new(),
        unreadable_certificates: 0,
        current,
        history,
    }
}

/// A granted period from `from` to `to`.
pub(super) fn period(from: DateTime, to: Option<DateTime>) -> GrantedPeriod {
    GrantedPeriod::new(from, to).expect("a period")
}

/// Keys and certificates of one test world.
pub(super) struct World {
    /// The list-of-the-lists signer, RSA.
    pub(super) lotl_key: TestKey,
    /// Its certificate.
    pub(super) lotl: Vec<u8>,
    /// The national list signer, P-256.
    pub(super) national_key: TestKey,
    /// Its certificate.
    pub(super) national: Vec<u8>,
    /// The listed CA.
    pub(super) ca: Vec<u8>,
    /// The listed TSU.
    pub(super) tsu: Vec<u8>,
    /// A signer the CA issued.
    pub(super) signer: Vec<u8>,
}

/// A certificate valid from [`ISSUED`] to [`ENDS`].
fn spec<'a>(
    serial: u8,
    subject: &'a str,
    issuer: &'a str,
    extensions: Vec<Vec<u8>>,
) -> CertificateSpec<'a> {
    CertificateSpec {
        serial,
        subject,
        issuer,
        not_before: day(ISSUED),
        not_after: day(ENDS),
        extensions,
    }
}

impl World {
    pub(super) fn new() -> Self {
        let lotl_key = TestKey::rsa_2048();
        let national_key = TestKey::derive(TestCurve::P256, b"national operator");
        let ca_key = TestKey::derive(TestCurve::P384, b"listed ca");
        let tsu_key = TestKey::derive(TestCurve::P256, b"listed tsu");
        let signer_key = TestKey::derive(TestCurve::P256, b"signer");
        Self {
            lotl: certificate(
                &spec(LOTL_SERIAL, LOTL_OPERATOR, LOTL_OPERATOR, Vec::new()),
                &lotl_key,
                &lotl_key,
            ),
            national: certificate(
                &spec(
                    NATIONAL_SERIAL,
                    NATIONAL_OPERATOR,
                    NATIONAL_OPERATOR,
                    Vec::new(),
                ),
                &national_key,
                &national_key,
            ),
            ca: certificate(&spec(CA_SERIAL, CA, CA, ca_extensions()), &ca_key, &ca_key),
            tsu: certificate(
                &spec(TSU_SERIAL, TSU, TSU, timestamping_extensions()),
                &tsu_key,
                &tsu_key,
            ),
            signer: certificate(
                &spec(
                    SIGNER_SERIAL,
                    SIGNER,
                    CA,
                    vec![key_usage(
                        KEY_USAGE_NON_REPUDIATION_UNUSED,
                        KEY_USAGE_NON_REPUDIATION,
                    )],
                ),
                &signer_key,
                &ca_key,
            ),
            lotl_key,
            national_key,
        }
    }

    pub(super) fn lotl_cert(&self) -> OwnedCert {
        OwnedCert::from_der(&self.lotl).expect("the LOTL signer parses")
    }

    /// The signed list of the lists, with the national list's spec
    /// pointing at [`NATIONAL_LOCATION`].
    pub(super) fn signed_lotl(&self, next_update: Option<u8>) -> Vec<u8> {
        sign_list(
            &lotl_xml(&self.national, next_update),
            &self.lotl_key,
            &self.lotl,
            SIGNATURE_METHOD_RSA_SHA256,
        )
    }

    /// The signed national list.
    pub(super) fn signed_national(&self, services: &str) -> Vec<u8> {
        sign_list(
            &national_xml(services),
            &self.national_key,
            &self.national,
            SIGNATURE_METHOD_ECDSA_SHA256,
        )
    }

    /// The services the national list carries: the CA, granted since
    /// [`GRANTED`] after supervision since [`SUPERVISED`]; the TSU,
    /// withdrawn since [`WITHDRAWN`] after being granted since
    /// [`GRANTED`]; and a service of another type.
    pub(super) fn services(&self) -> String {
        let ca = service(
            SERVICE_TYPE_CA_QC,
            CA,
            &self.ca,
            (ServiceStatus::Granted, GRANTED),
            &[(ServiceStatus::UnderSupervision, SUPERVISED)],
        );
        let tsu = service(
            SERVICE_TYPE_TSA_QTST,
            TSU,
            &self.tsu,
            (ServiceStatus::Withdrawn, WITHDRAWN),
            &[(ServiceStatus::Granted, GRANTED)],
        );
        let other = service(
            OTHER_TYPE,
            "Synthetic Validation Service",
            &self.tsu,
            (ServiceStatus::Granted, GRANTED),
            &[],
        );
        format!("{ca}{tsu}{other}")
    }

    /// Read the lists as a shell would after fetching both.
    pub(super) fn lists(&self) -> (TrustedLists, Vec<CachedList>) {
        let national = self.signed_national(&self.services());
        TrustedLists::read(
            self.signed_lotl(Some(NEXT_UPDATE)),
            &[self.lotl_cert()],
            |location| (location.to_string() == NATIONAL_LOCATION).then(|| national.clone()),
            day(FETCHED),
        )
        .expect("the lists read")
    }
}

/// The anchors `lists` yield at `at`.
pub(super) fn listed_anchors_at(lists: &TrustedLists, at: DateTime) -> TrustAnchors {
    TrustAnchors::from_trusted_lists_at(lists, at)
}

/// The signed national list with `edit` applied to its text.
pub(super) fn edited_national(world: &World, edit: impl Fn(&str) -> String) -> Vec<u8> {
    let signed = String::from_utf8(world.signed_national(&world.services())).expect("UTF-8");
    let edited = edit(&signed);
    assert!(edited != signed);
    edited.into_bytes()
}
