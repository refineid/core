// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Single trusted list and pointer types (`ETSI TS 119 612` clause 5.3).

use super::super::xades::{ELEMENT_SIGNATURE, xml_date_time};
use super::super::xml::{ElementRef, XmlDocument};
use super::constants::{
    ELEMENT_DATE_TIME, ELEMENT_LIST_ISSUE_DATE_TIME, ELEMENT_NEXT_UPDATE,
    ELEMENT_OTHER_TSL_POINTER, ELEMENT_POINTERS_TO_OTHER_TSL, ELEMENT_SCHEME_INFORMATION,
    ELEMENT_SCHEME_OPERATOR_NAME, ELEMENT_SCHEME_TERRITORY, ELEMENT_TRUST_SERVICE_PROVIDER,
    ELEMENT_TRUST_SERVICE_PROVIDER_LIST, ELEMENT_TRUST_SERVICE_STATUS_LIST,
    ELEMENT_TSL_SEQUENCE_NUMBER, ELEMENT_TSL_TYPE, ELEMENT_TSL_VERSION_IDENTIFIER,
    ELEMENT_TSP_INFORMATION, ELEMENT_TSP_NAME, ELEMENT_TSP_SERVICE, ELEMENT_TSP_SERVICES,
    MAX_LIST_BYTES, MAX_POINTERS, MAX_SERVICES, MIN_SEQUENCE_NUMBER, NAMESPACE_TSL,
};
use super::error::{ListBound, ListFormat, ListType, TrustedListError};
use super::parse::{preferred_name, read_pointer, read_service, required_text};
use super::service::TrustService;
use super::signature::verify_enveloped_signature;
use crate::uri::Uri;
use crate::xades::NAMESPACE_DSIG;
use refineid_cms::x509::{DateTime, OwnedCert};

/// A pointer to another list (TS 119 612 clause 5.3.13).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListPointer {
    /// Where the list is published; `None` when the location is not a
    /// URL this crate fetches.
    pub(super) location: Option<Uri>,
    /// The territory of the list pointed at.
    pub(super) territory: String,
    /// The declared type of the list pointed at; `None` for a type
    /// this crate does not read.
    pub(super) list_type: Option<ListType>,
    /// The declared form of the list pointed at.
    pub(super) format: ListFormat,
    /// The certificates entitled to sign the list pointed at.
    pub(super) signers: Vec<OwnedCert>,
    /// How many of the pointer's certificates did not parse and were
    /// left out.
    pub(super) unreadable_signers: usize,
}

impl ListPointer {
    /// Where the list is published.
    #[must_use]
    pub const fn location(&self) -> Option<&Uri> {
        self.location.as_ref()
    }

    /// The territory of the list pointed at.
    #[must_use]
    pub fn territory(&self) -> &str {
        &self.territory
    }

    /// The declared type of the list pointed at.
    #[must_use]
    pub const fn list_type(&self) -> Option<ListType> {
        self.list_type
    }

    /// The declared form of the list pointed at.
    #[must_use]
    pub const fn format(&self) -> ListFormat {
        self.format
    }

    /// The certificates entitled to sign the list pointed at.
    #[must_use]
    pub fn signers(&self) -> &[OwnedCert] {
        &self.signers
    }

    /// How many of the pointer's certificates did not parse as
    /// certificates this crate reads and were left out: a list signed
    /// under one of them does not read.
    #[must_use]
    pub const fn unreadable_signers(&self) -> usize {
        self.unreadable_signers
    }

    /// Whether this pointer names a machine-processable national list:
    /// the ones [`super::TrustedLists::read`] follows.
    #[must_use]
    pub fn names_national_list(&self) -> bool {
        self.list_type == Some(ListType::EuGeneric) && self.format == ListFormat::Xml
    }

    /// Whether this pointer names a machine-processable EU list of the
    /// lists (the LOTL self-pointer carrying the next generation of
    /// Commission signing certificates).
    #[must_use]
    pub fn names_list_of_the_lists(&self) -> bool {
        self.list_type == Some(ListType::EuListOfTheLists) && self.format == ListFormat::Xml
    }
}

/// Supported trusted-list templates (ETSI TS 119 612 clause 5.3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TslVersion {
    /// Earlier template retained for historical pivots and cached lists.
    V5,
    /// Template specified in TS 119 612 V2.4.1.
    V6,
}

impl TslVersion {
    fn read(scheme: ElementRef<'_>) -> Result<Self, TrustedListError> {
        const PIVOT_TEMPLATE: u64 = 5;
        const CURRENT_TEMPLATE: u64 = 6;
        let malformed = TrustedListError::Malformed(ELEMENT_TSL_VERSION_IDENTIFIER);
        let element = scheme
            .unique_child(NAMESPACE_TSL, ELEMENT_TSL_VERSION_IDENTIFIER)
            .map_err(|_| malformed)?
            .filter(|field| field.children().next().is_none())
            .ok_or(malformed)?;
        match element
            .text()
            .trim()
            .parse::<u64>()
            .map_err(|_| malformed)?
        {
            PIVOT_TEMPLATE => Ok(Self::V5),
            CURRENT_TEMPLATE => Ok(Self::V6),
            _ => Err(TrustedListError::UnknownVersion),
        }
    }
}

/// One trusted list, read and verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedList {
    version: TslVersion,
    /// Its monotonic sequence number (`TSLSequenceNumber`, clause 5.3.2).
    sequence_number: u64,
    /// Its type.
    list_type: ListType,
    /// The territory of its scheme.
    territory: String,
    /// The scheme operator's name.
    operator: String,
    /// When it was issued.
    issued_at: DateTime,
    /// By when the next update is due; `None` for a closed list.
    next_update: Option<DateTime>,
    /// Its pointers to other lists.
    pointers: Vec<ListPointer>,
    /// The services it lists, in document order.
    services: Vec<TrustService>,
    /// The certificate that signed it.
    signer: OwnedCert,
}

impl TrustedList {
    /// Read and verify one list: its signature must verify under one
    /// of `signers`, the certificates entitled to sign it.
    ///
    /// # Errors
    /// [`TrustedListError`] when the bytes are not a well-formed list
    /// inside the bounds, or the signature does not verify under
    /// `signers`.
    pub fn read(bytes: Vec<u8>, signers: &[OwnedCert]) -> Result<Self, TrustedListError> {
        if bytes.len() > MAX_LIST_BYTES {
            return Err(TrustedListError::TooLarge);
        }
        let document = XmlDocument::parse(bytes).map_err(TrustedListError::Xml)?;
        let root = document.root();
        if !root.is(NAMESPACE_TSL, ELEMENT_TRUST_SERVICE_STATUS_LIST) {
            return Err(TrustedListError::NotTrustedList);
        }
        let mut signatures = root.children_named(NAMESPACE_DSIG, ELEMENT_SIGNATURE);
        let signature = match (signatures.next(), signatures.next()) {
            (Some(signature), None) => signature,
            _ => return Err(TrustedListError::NoSignature),
        };
        let (signer, signing_time) =
            verify_enveloped_signature(&document, root, signature, signers)?;

        let scheme = root
            .unique_child(NAMESPACE_TSL, ELEMENT_SCHEME_INFORMATION)
            .map_err(|_| TrustedListError::Malformed(ELEMENT_SCHEME_INFORMATION))?
            .ok_or(TrustedListError::Malformed("no SchemeInformation"))?;
        let version = TslVersion::read(scheme)?;
        let sequence_number = required_text(scheme, ELEMENT_TSL_SEQUENCE_NUMBER)?
            .parse::<u64>()
            .ok()
            .filter(|&number| number >= MIN_SEQUENCE_NUMBER)
            .ok_or(TrustedListError::Malformed(
                "TSLSequenceNumber is not a positive integer",
            ))?;
        let list_type = ListType::from_uri(&required_text(scheme, ELEMENT_TSL_TYPE)?)
            .ok_or(TrustedListError::UnknownListType)?;
        let territory = required_text(scheme, ELEMENT_SCHEME_TERRITORY)?;
        let operator = scheme
            .child(NAMESPACE_TSL, ELEMENT_SCHEME_OPERATOR_NAME)
            .and_then(preferred_name)
            .ok_or(TrustedListError::Malformed("no SchemeOperatorName"))?;
        let issued_at = xml_date_time(&required_text(scheme, ELEMENT_LIST_ISSUE_DATE_TIME)?)
            .ok_or(TrustedListError::Malformed(
                "ListIssueDateTime is not a dateTime",
            ))?;
        let validity_time = signing_time.unwrap_or(issued_at);
        let signer_view = signer.view();
        if validity_time < signer_view.not_before || validity_time > signer_view.not_after {
            return Err(TrustedListError::SignatureInvalid);
        }
        let next_update_element = scheme
            .child(NAMESPACE_TSL, ELEMENT_NEXT_UPDATE)
            .ok_or(TrustedListError::Malformed("no NextUpdate"))?;
        let next_update = {
            let mut children = next_update_element.children();
            match (children.next(), children.next()) {
                (None, None) => {
                    if !next_update_element.text().trim().is_empty() {
                        return Err(TrustedListError::Malformed(
                            "unexpected text inside empty NextUpdate",
                        ));
                    }
                    None
                }
                (Some(time), None) if time.is(NAMESPACE_TSL, ELEMENT_DATE_TIME) => Some(
                    xml_date_time(&time.text())
                        .ok_or(TrustedListError::Malformed("NextUpdate is not a dateTime"))?,
                ),
                _ => {
                    return Err(TrustedListError::Malformed(
                        "NextUpdate must be empty or carry one dateTime",
                    ));
                }
            }
        };

        let mut pointers = Vec::new();
        for pointer in scheme
            .child(NAMESPACE_TSL, ELEMENT_POINTERS_TO_OTHER_TSL)
            .into_iter()
            .flat_map(|pointers| pointers.children_named(NAMESPACE_TSL, ELEMENT_OTHER_TSL_POINTER))
        {
            if pointers.len() >= MAX_POINTERS {
                return Err(TrustedListError::Bound(ListBound::Pointers));
            }
            pointers.push(read_pointer(pointer)?);
        }

        let mut services = Vec::new();
        for provider in root
            .child(NAMESPACE_TSL, ELEMENT_TRUST_SERVICE_PROVIDER_LIST)
            .into_iter()
            .flat_map(|list| list.children_named(NAMESPACE_TSL, ELEMENT_TRUST_SERVICE_PROVIDER))
        {
            let provider_name = provider
                .child(NAMESPACE_TSL, ELEMENT_TSP_INFORMATION)
                .and_then(|information| information.child(NAMESPACE_TSL, ELEMENT_TSP_NAME))
                .and_then(preferred_name)
                .ok_or(TrustedListError::Malformed("no TSPName"))?;
            for service in provider
                .child(NAMESPACE_TSL, ELEMENT_TSP_SERVICES)
                .into_iter()
                .flat_map(|list| list.children_named(NAMESPACE_TSL, ELEMENT_TSP_SERVICE))
            {
                if services.len() >= MAX_SERVICES {
                    return Err(TrustedListError::Bound(ListBound::Services));
                }
                services.push(read_service(service, &provider_name)?);
            }
        }

        Ok(Self {
            version,
            sequence_number,
            list_type,
            territory,
            operator,
            issued_at,
            next_update,
            pointers,
            services,
            signer,
        })
    }

    /// The authenticated template version (ETSI TS 119 612 clause 5.3.1).
    #[must_use]
    pub const fn version_identifier(&self) -> TslVersion {
        self.version
    }

    /// Its monotonic sequence number (`TSLSequenceNumber`, clause 5.3.2).
    #[must_use]
    pub const fn sequence_number(&self) -> u64 {
        self.sequence_number
    }

    /// Whether this list rolls back `previous`: strictly lower sequence
    /// number, or equal sequence number with an earlier issue time.
    #[must_use]
    pub fn is_rollback_of(&self, previous: &Self) -> bool {
        self.sequence_number < previous.sequence_number
            || (self.sequence_number == previous.sequence_number
                && self.issued_at < previous.issued_at)
    }

    /// The Commission signing certificates carried in this LOTL's XML
    /// self-pointer (`PointersToOtherTSL` pointing to `EUlistofthelists`),
    /// used when advancing through pivot LOTLs.
    #[must_use]
    pub fn self_pointer_signers(&self) -> Vec<OwnedCert> {
        self.pointers
            .iter()
            .filter(|pointer| pointer.names_list_of_the_lists())
            .flat_map(|pointer| pointer.signers.iter().cloned())
            .collect()
    }

    /// Its type.
    #[must_use]
    pub const fn list_type(&self) -> ListType {
        self.list_type
    }

    /// The territory of its scheme.
    #[must_use]
    pub fn territory(&self) -> &str {
        &self.territory
    }

    /// The scheme operator's name.
    #[must_use]
    pub fn operator(&self) -> &str {
        &self.operator
    }

    /// When it was issued.
    #[must_use]
    pub const fn issued_at(&self) -> DateTime {
        self.issued_at
    }

    /// By when the next update is due; `None` for a closed list.
    #[must_use]
    pub const fn next_update(&self) -> Option<DateTime> {
        self.next_update
    }

    /// Whether the list is past its next update at `now` (TS 119 612
    /// clause 5.3.15: such a list is expired).
    #[must_use]
    pub fn is_stale(&self, now: DateTime) -> bool {
        self.next_update.is_some_and(|due| due < now)
    }

    /// Its pointers to other lists.
    #[must_use]
    pub fn pointers(&self) -> &[ListPointer] {
        &self.pointers
    }

    /// The services it lists.
    #[must_use]
    pub fn services(&self) -> &[TrustService] {
        &self.services
    }

    /// The certificate that signed it.
    #[must_use]
    pub const fn signer(&self) -> &OwnedCert {
        &self.signer
    }
}
