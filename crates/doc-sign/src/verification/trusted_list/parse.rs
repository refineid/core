// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! XML element readers for EU trusted lists (`ETSI TS 119 612`).

use super::super::xades::xml_date_time;
use super::super::xml::ElementRef;
use super::constants::{
    ELEMENT_ADDITIONAL_INFORMATION, ELEMENT_DIGITAL_ID, ELEMENT_MIME_TYPE, ELEMENT_NAME,
    ELEMENT_OTHER_INFORMATION, ELEMENT_SCHEME_TERRITORY, ELEMENT_SERVICE_DIGITAL_IDENTITIES,
    ELEMENT_SERVICE_DIGITAL_IDENTITY, ELEMENT_SERVICE_HISTORY, ELEMENT_SERVICE_HISTORY_INSTANCE,
    ELEMENT_SERVICE_INFORMATION, ELEMENT_SERVICE_NAME, ELEMENT_SERVICE_STATUS,
    ELEMENT_SERVICE_TYPE_IDENTIFIER, ELEMENT_STATUS_STARTING_TIME, ELEMENT_TSL_LOCATION,
    ELEMENT_TSL_TYPE, ELEMENT_TSL_X509_CERTIFICATE, LANGUAGE_ENGLISH, MAX_HISTORY,
    MAX_IDENTITY_CERTIFICATES, MAX_POINTER_SIGNERS, MIME_TYPE_TSL_XML, NAMESPACE_TSL,
    NAMESPACE_TSL_ADDITIONAL, XML_LANG,
};
use super::error::{ListBound, ListFormat, ListType, TrustedListError};
use super::list::ListPointer;
use super::service::{ServiceStatus, ServiceType, StatusEntry, TrustService};
use crate::base64;
use crate::uri::Uri;
use refineid_cms::x509::OwnedCert;

/// The text of the one child `local` of `parent` in the trusted-list
/// namespace.
pub(super) fn required_text(
    parent: ElementRef<'_>,
    local: &'static str,
) -> Result<String, TrustedListError> {
    parent
        .child(NAMESPACE_TSL, local)
        .map(|element| element.text().trim().to_owned())
        .ok_or(TrustedListError::Malformed(local))
}

/// Of the multilingual `Name` children of `names`, the English one,
/// else the first (TS 119 612 clause 5.1.4).
pub(super) fn preferred_name(names: ElementRef<'_>) -> Option<String> {
    let mut candidates = names.children_named(NAMESPACE_TSL, ELEMENT_NAME);
    let first = candidates.next()?;
    let english = core::iter::once(first)
        .chain(candidates)
        .find(|name| name.xml_attribute(XML_LANG) == Some(LANGUAGE_ENGLISH));
    Some(english.unwrap_or(first).text().trim().to_owned())
}

/// The certificates of every `ServiceDigitalIdentity/DigitalId/
/// X509Certificate` under `parent`, at most `bound` of them, and how
/// many did not parse as certificates and were left out. One that is
/// not base64 is malformed; one that is base64 but not a certificate
/// this crate reads (the national lists carry decades-old ones) is
/// counted, since nothing can be anchored on it.
fn read_certificates(
    parent: ElementRef<'_>,
    bound: ListBound,
) -> Result<(Vec<OwnedCert>, usize), TrustedListError> {
    let limit = match bound {
        ListBound::PointerSigners => MAX_POINTER_SIGNERS,
        ListBound::IdentityCertificates => MAX_IDENTITY_CERTIFICATES,
        ListBound::Pointers | ListBound::Services | ListBound::History => 0,
    };
    let mut certificates = Vec::new();
    let mut unreadable = 0;
    for certificate in parent
        .descendants()
        .filter(|element| element.is(NAMESPACE_TSL, ELEMENT_DIGITAL_ID))
        .flat_map(|id| id.children_named(NAMESPACE_TSL, ELEMENT_TSL_X509_CERTIFICATE))
    {
        if certificates.len() + unreadable >= limit {
            return Err(TrustedListError::Bound(bound));
        }
        let der = base64::decode_wrapped(&certificate.text())
            .map_err(|_ignored| TrustedListError::Malformed("X509Certificate is not base64"))?;
        match OwnedCert::from_der(&der) {
            Ok(certificate) => certificates.push(certificate),
            Err(_unreadable) => unreadable += 1,
        }
    }
    Ok((certificates, unreadable))
}

/// Read one `OtherTSLPointer`.
pub(super) fn read_pointer(pointer: ElementRef<'_>) -> Result<ListPointer, TrustedListError> {
    let identities = pointer
        .child(NAMESPACE_TSL, ELEMENT_SERVICE_DIGITAL_IDENTITIES)
        .ok_or(TrustedListError::Malformed(
            "pointer without ServiceDigitalIdentities",
        ))?;
    let (signers, unreadable_signers) = read_certificates(identities, ListBound::PointerSigners)?;
    let location = Uri::parse(required_text(pointer, ELEMENT_TSL_LOCATION)?).ok();
    let information: Vec<ElementRef<'_>> = pointer
        .child(NAMESPACE_TSL, ELEMENT_ADDITIONAL_INFORMATION)
        .into_iter()
        .flat_map(|additional| additional.children_named(NAMESPACE_TSL, ELEMENT_OTHER_INFORMATION))
        .flat_map(ElementRef::children)
        .collect();
    let find = |namespace: &str, local: &str| {
        information
            .iter()
            .find(|element| element.is(namespace, local))
            .map(|element| element.text().trim().to_owned())
    };
    let territory = find(NAMESPACE_TSL, ELEMENT_SCHEME_TERRITORY).ok_or(
        TrustedListError::Malformed("pointer without SchemeTerritory"),
    )?;
    let list_type = find(NAMESPACE_TSL, ELEMENT_TSL_TYPE)
        .ok_or(TrustedListError::Malformed("pointer without TSLType"))?;
    let format = match find(NAMESPACE_TSL_ADDITIONAL, ELEMENT_MIME_TYPE) {
        Some(mime) if mime == MIME_TYPE_TSL_XML => ListFormat::Xml,
        _ => ListFormat::Other,
    };
    Ok(ListPointer {
        location,
        territory,
        list_type: ListType::from_uri(&list_type),
        format,
        signers,
        unreadable_signers,
    })
}

/// Read the type, status and status starting time of a
/// `ServiceInformation` or `ServiceHistoryInstance`, plus any explicit
/// `X509Certificate` digital identity carried by a history instance.
fn read_status_entry(
    information: ElementRef<'_>,
    read_identity: bool,
) -> Result<StatusEntry, TrustedListError> {
    let service_type = ServiceType::from_uri(&required_text(
        information,
        ELEMENT_SERVICE_TYPE_IDENTIFIER,
    )?);
    let status = ServiceStatus::from_uri(&required_text(information, ELEMENT_SERVICE_STATUS)?)
        .ok_or(TrustedListError::UnknownServiceStatus)?;
    let since = xml_date_time(&required_text(information, ELEMENT_STATUS_STARTING_TIME)?).ok_or(
        TrustedListError::Malformed("StatusStartingTime is not a dateTime"),
    )?;
    let (certificates, has_explicit_identity) = if read_identity {
        if let Some(identity) = information.child(NAMESPACE_TSL, ELEMENT_SERVICE_DIGITAL_IDENTITY) {
            let (certs, unreadable) = read_certificates(identity, ListBound::IdentityCertificates)?;
            let explicit = !certs.is_empty() || unreadable > 0;
            (certs, explicit)
        } else {
            (Vec::new(), false)
        }
    } else {
        (Vec::new(), false)
    };
    Ok(StatusEntry {
        status,
        since,
        service_type,
        certificates,
        has_explicit_identity,
    })
}

/// Read one `TSPService` of the provider named `provider`.
pub(super) fn read_service(
    service: ElementRef<'_>,
    provider: &str,
) -> Result<TrustService, TrustedListError> {
    let information = service
        .child(NAMESPACE_TSL, ELEMENT_SERVICE_INFORMATION)
        .ok_or(TrustedListError::Malformed(
            "service without ServiceInformation",
        ))?;
    let current = read_status_entry(information, false)?;
    let name = information
        .child(NAMESPACE_TSL, ELEMENT_SERVICE_NAME)
        .and_then(preferred_name)
        .ok_or(TrustedListError::Malformed("service without ServiceName"))?;
    let identity = information
        .child(NAMESPACE_TSL, ELEMENT_SERVICE_DIGITAL_IDENTITY)
        .ok_or(TrustedListError::Malformed(
            "service without ServiceDigitalIdentity",
        ))?;
    let (certificates, unreadable_certificates) =
        read_certificates(identity, ListBound::IdentityCertificates)?;
    if certificates.is_empty()
        && unreadable_certificates == 0
        && current.service_type.anchor_role().is_some()
    {
        return Err(TrustedListError::Malformed(
            "qualified service without a certificate",
        ));
    }
    let mut history = Vec::new();
    for instance in service
        .child(NAMESPACE_TSL, ELEMENT_SERVICE_HISTORY)
        .into_iter()
        .flat_map(|list| list.children_named(NAMESPACE_TSL, ELEMENT_SERVICE_HISTORY_INSTANCE))
    {
        if history.len() >= MAX_HISTORY {
            return Err(TrustedListError::Bound(ListBound::History));
        }
        history.push(read_status_entry(instance, true)?);
    }
    Ok(TrustService {
        provider: provider.to_owned(),
        name,
        service_type: current.service_type.clone(),
        certificates,
        unreadable_certificates,
        current,
        history,
    })
}
