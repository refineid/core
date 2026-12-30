// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Constants, bounds, namespaces, and XML element names for EU trusted lists
//! (`ETSI TS 119 612`).

/// Where the European Commission publishes the List of Trusted Lists
/// (its `DistributionPoints` entry, and the location notified in the
/// Official Journal).
pub const LOTL_LOCATION: &str = "https://ec.europa.eu/tools/lotl/eu-lotl.xml";

/// Most bytes one list may have: the largest national list is a few
/// megabytes.
pub const MAX_LIST_BYTES: usize = 16 * 1024 * 1024;

/// Most pointers one list may carry: the list of the lists carries
/// one or two per member state.
pub const MAX_POINTERS: usize = 64;

/// Most signer certificates one pointer may carry (TS 119 612 annex
/// A.2 asks operators to publish a few with shifted validity).
pub const MAX_POINTER_SIGNERS: usize = 16;

/// Most services one list may carry: the largest national list has
/// about a thousand.
pub const MAX_SERVICES: usize = 8192;

/// Most history entries one service may carry.
pub const MAX_HISTORY: usize = 64;

/// Most certificates one service digital identity may carry: they all
/// represent one public key (TS 119 612 clause 5.5.3). National lists
/// in use list up to 13 renewals of one key in one identity.
pub const MAX_IDENTITY_CERTIFICATES: usize = 32;

/// Most historical pivot LOTLs walked when bridging from pinned
/// Commission certificates to a newer LOTL signer generation.
pub const MAX_PIVOTS: usize = 32;

/// Smallest valid `TSLSequenceNumber` (ETSI TS 119 612 clause 5.3.2:
/// positive integer starting at 1).
pub(super) const MIN_SEQUENCE_NUMBER: u64 = 1;

/// File suffix identifying an archived XML pivot LOTL in
/// `SchemeInformationURI`.
pub(super) const PIVOT_XML_SUFFIX: &str = ".xml";

/// The trusted-list namespace (TS 119 612 annex B.0).
pub(super) const NAMESPACE_TSL: &str = "http://uri.etsi.org/02231/v2#";

/// The namespace of the additional types, among them a pointer's
/// `MimeType` (TS 119 612 annex B.0).
pub(super) const NAMESPACE_TSL_ADDITIONAL: &str = "http://uri.etsi.org/02231/v2/additionaltypes#";

/// The list type of the EU list of the lists (annex D.5.1).
pub(super) const TSL_TYPE_EU_LIST_OF_THE_LISTS: &str =
    "http://uri.etsi.org/TrstSvc/TrustedList/TSLType/EUlistofthelists";

/// The list type of an EU member state's list (annex D.5.1).
pub(super) const TSL_TYPE_EU_GENERIC: &str =
    "http://uri.etsi.org/TrstSvc/TrustedList/TSLType/EUgeneric";

/// The qualified certificate-issuing service type (clause 5.5.1.1 (a)).
pub(super) const SERVICE_TYPE_CA_QC: &str = "http://uri.etsi.org/TrstSvc/Svctype/CA/QC";

/// The qualified time-stamping service type (clause 5.5.1.1 (d)).
pub(super) const SERVICE_TYPE_TSA_QTST: &str = "http://uri.etsi.org/TrstSvc/Svctype/TSA/QTST";

/// The prefix every status identifier shares (annex D.5.6).
pub(super) const STATUS_PREFIX: &str = "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/";

/// The instant the Directive 1999/93/EC regime ended: Regulation (EU)
/// No 910/2014 applies from 1 July 2016 (its article 52(2)), and TS
/// 119 612 annex J moved every service holding a status of the
/// Directive to `granted` or `withdrawn` then.
pub(super) const DIRECTIVE_REGIME_END: &str = "2016-07-01T00:00:00Z";

/// The media type of a machine-processable list (clause 6.2).
pub(super) const MIME_TYPE_TSL_XML: &str = "application/vnd.etsi.tsl+xml";

/// The enveloped-signature transform (XML Signature 1.1 sec.6.6.4).
pub(super) const TRANSFORM_ENVELOPED_SIGNATURE: &str =
    "http://www.w3.org/2000/09/xmldsig#enveloped-signature";

/// The language tag of English, the operator and service name
/// preferred when a name comes in several languages (clause 5.1.4).
pub(super) const LANGUAGE_ENGLISH: &str = "en";

/// The `xml:lang` attribute.
pub(super) const XML_LANG: &str = "lang";

/// `TrustServiceStatusList`, the document element.
pub(super) const ELEMENT_TRUST_SERVICE_STATUS_LIST: &str = "TrustServiceStatusList";
/// `SchemeInformation`.
pub(super) const ELEMENT_SCHEME_INFORMATION: &str = "SchemeInformation";
/// `TSLSequenceNumber`.
pub(super) const ELEMENT_TSL_SEQUENCE_NUMBER: &str = "TSLSequenceNumber";
/// The trusted-list template version, ETSI TS 119 612 clause 5.3.1.
pub(super) const ELEMENT_TSL_VERSION_IDENTIFIER: &str = "TSLVersionIdentifier";
/// `TSLType`.
pub(super) const ELEMENT_TSL_TYPE: &str = "TSLType";
/// `SchemeOperatorName`.
pub(super) const ELEMENT_SCHEME_OPERATOR_NAME: &str = "SchemeOperatorName";
/// `Name`, a multilingual name entry.
pub(super) const ELEMENT_NAME: &str = "Name";
/// `SchemeTerritory`.
pub(super) const ELEMENT_SCHEME_TERRITORY: &str = "SchemeTerritory";
/// `SchemeInformationURI`.
pub(super) const ELEMENT_SCHEME_INFORMATION_URI: &str = "SchemeInformationURI";
/// `URI`, a multilingual URI entry inside `SchemeInformationURI`.
pub(super) const ELEMENT_URI: &str = "URI";
/// `PointersToOtherTSL`.
pub(super) const ELEMENT_POINTERS_TO_OTHER_TSL: &str = "PointersToOtherTSL";
/// `OtherTSLPointer`.
pub(super) const ELEMENT_OTHER_TSL_POINTER: &str = "OtherTSLPointer";
/// `ServiceDigitalIdentities`.
pub(super) const ELEMENT_SERVICE_DIGITAL_IDENTITIES: &str = "ServiceDigitalIdentities";
/// `ServiceDigitalIdentity`.
pub(super) const ELEMENT_SERVICE_DIGITAL_IDENTITY: &str = "ServiceDigitalIdentity";
/// `DigitalId`.
pub(super) const ELEMENT_DIGITAL_ID: &str = "DigitalId";
/// `X509Certificate` in the trusted-list namespace.
pub(super) const ELEMENT_TSL_X509_CERTIFICATE: &str = "X509Certificate";
/// `TSLLocation`.
pub(super) const ELEMENT_TSL_LOCATION: &str = "TSLLocation";
/// `AdditionalInformation`.
pub(super) const ELEMENT_ADDITIONAL_INFORMATION: &str = "AdditionalInformation";
/// `OtherInformation`.
pub(super) const ELEMENT_OTHER_INFORMATION: &str = "OtherInformation";
/// `MimeType`, in the additional-types namespace.
pub(super) const ELEMENT_MIME_TYPE: &str = "MimeType";
/// `ListIssueDateTime`.
pub(super) const ELEMENT_LIST_ISSUE_DATE_TIME: &str = "ListIssueDateTime";
/// `NextUpdate`.
pub(super) const ELEMENT_NEXT_UPDATE: &str = "NextUpdate";
/// `dateTime`, the child of `NextUpdate`.
pub(super) const ELEMENT_DATE_TIME: &str = "dateTime";
/// `TrustServiceProviderList`.
pub(super) const ELEMENT_TRUST_SERVICE_PROVIDER_LIST: &str = "TrustServiceProviderList";
/// `TrustServiceProvider`.
pub(super) const ELEMENT_TRUST_SERVICE_PROVIDER: &str = "TrustServiceProvider";
/// `TSPInformation`.
pub(super) const ELEMENT_TSP_INFORMATION: &str = "TSPInformation";
/// `TSPName`.
pub(super) const ELEMENT_TSP_NAME: &str = "TSPName";
/// `TSPServices`.
pub(super) const ELEMENT_TSP_SERVICES: &str = "TSPServices";
/// `TSPService`.
pub(super) const ELEMENT_TSP_SERVICE: &str = "TSPService";
/// `ServiceInformation`.
pub(super) const ELEMENT_SERVICE_INFORMATION: &str = "ServiceInformation";
/// `ServiceTypeIdentifier`.
pub(super) const ELEMENT_SERVICE_TYPE_IDENTIFIER: &str = "ServiceTypeIdentifier";
/// `ServiceName`.
pub(super) const ELEMENT_SERVICE_NAME: &str = "ServiceName";
/// `ServiceStatus`.
pub(super) const ELEMENT_SERVICE_STATUS: &str = "ServiceStatus";
/// `StatusStartingTime`.
pub(super) const ELEMENT_STATUS_STARTING_TIME: &str = "StatusStartingTime";
/// `ServiceHistory`.
pub(super) const ELEMENT_SERVICE_HISTORY: &str = "ServiceHistory";
/// `xades:SigningTime`.
pub(super) const ELEMENT_SIGNING_TIME: &str = "SigningTime";
/// `ServiceHistoryInstance`.
pub(super) const ELEMENT_SERVICE_HISTORY_INSTANCE: &str = "ServiceHistoryInstance";
