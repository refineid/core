// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! The independent validation gate: every format this crate writes is
//! signed the way a release build signs it, at the long-term level the
//! owner's rule requires, and then judged by the EU DSS library, which
//! is not this crate's code and does not share its mistakes.
//!
//! A signature passes only when DSS reports the format's `B-LTA` level
//! with indication `TOTAL_PASSED`, and this crate's own verifier agrees:
//! valid, with an anchored signature timestamp and an anchored archive
//! timestamp over it.
//!
//! Everything runs offline. The signer is a scripted phone holding a
//! synthetic card key; a synthetic PKI (root, issuing CA, timestamp
//! authority, OCSP responder, CRL) answers through an in-memory HTTP
//! transport; DSS trusts only the synthetic root. `tools/dss-gate.sh`
//! fetches and checks the pinned DSS release once, then runs this file
//! with `REFINEID_DSS_JAVA` and `REFINEID_DSS_CLASSPATH` set; without
//! them every test here fails rather than passes unexamined.

mod dss_gate_pki;

use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

use refineid_cms::x509::OwnedCert;
use refineid_doc_sign::cades::SigningTime;
use refineid_doc_sign::document::Format;
use refineid_doc_sign::now_date_time;
use refineid_doc_sign::pades::SignatureMetadata;
use refineid_doc_sign::remote::{PhoneSignOptions, sign_on_phone};
use refineid_doc_sign::service::{DocumentRequest, SignOutput, SigningBuild};
use refineid_doc_sign::testkit::minimal_pdf;
use refineid_doc_sign::verification::{
    AnchorRole, DocumentFile, GrantedPeriod, SignatureOutcome, TimestampReport, TrustAnchor,
    TrustAnchors, verify,
};

use self::dss_gate_pki::{Pki, SyntheticPhone, TSA_URL, pki};

type TestResult = Result<(), Box<dyn core::error::Error>>;

/// Content of the non-PDF documents.
const TEXT: &[u8] = b"terms agreed under the DSS gate";

/// Environment variable naming the `java` launcher.
const JAVA_VARIABLE: &str = "REFINEID_DSS_JAVA";
/// Environment variable naming the DSS class path, validator included.
const CLASSPATH_VARIABLE: &str = "REFINEID_DSS_CLASSPATH";
/// The validator's main class (`tools/dss-gate/DssGate.java`).
const VALIDATOR_CLASS: &str = "DssGate";

/// DSS's indication for a signature that passed every check
/// (ETSI EN 319 102-1 clause 5.1.3).
const TOTAL_PASSED: &str = "TOTAL_PASSED";
/// DSS's container type for an `ASiC-E` (ETSI EN 319 162-1).
const ASIC_E: &str = "ASiC-E";

/// A scratch directory for one format, removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> io::Result<Self> {
        let path =
            std::env::temp_dir().join(format!("refineid-dss-gate-{label}-{}", std::process::id()));
        if path.exists() {
            std::fs::remove_dir_all(&path)?;
        }
        std::fs::create_dir_all(&path)?;
        Ok(Self(path))
    }

    fn write(&self, name: &str, bytes: &[u8]) -> io::Result<PathBuf> {
        let path = self.0.join(name);
        std::fs::write(&path, bytes)?;
        Ok(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ignored = std::fs::remove_dir_all(&self.0);
    }
}

/// What DSS concluded about the one signature of a document.
#[derive(Debug)]
struct DssVerdict {
    format: String,
    indication: String,
    subindication: String,
    container: String,
    transcript: String,
}

/// Run the DSS validator over `signed`, `detached` being the original
/// a detached signature covers.
fn dss(signed: &Path, detached: Option<&Path>, root: &Path) -> Result<DssVerdict, String> {
    let java = std::env::var(JAVA_VARIABLE).map_err(|_| {
        format!("{JAVA_VARIABLE} is not set: run the gate through tools/dss-gate.sh")
    })?;
    let classpath = std::env::var(CLASSPATH_VARIABLE).map_err(|_| {
        format!("{CLASSPATH_VARIABLE} is not set: run the gate through tools/dss-gate.sh")
    })?;
    let mut command = Command::new(java);
    command
        .arg("-cp")
        .arg(classpath)
        .arg(VALIDATOR_CLASS)
        .arg("--anchor")
        .arg(root);
    if let Some(original) = detached {
        command.arg("--detached").arg(original);
    }
    let output = command
        .arg(signed)
        .output()
        .map_err(|error| format!("cannot run DSS: {error}"))?;
    let transcript = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    if !output.status.success() {
        return Err(format!("DSS failed ({}):\n{transcript}", output.status));
    }
    let signatures: Vec<&str> = transcript
        .lines()
        .filter(|line| line.starts_with("signature "))
        .collect();
    let [line] = signatures.as_slice() else {
        return Err(format!("DSS found no single signature:\n{transcript}"));
    };
    let field = |name: &str| {
        line.split_whitespace()
            .find_map(|word| word.strip_prefix(name))
            .unwrap_or_default()
            .to_owned()
    };
    let container = transcript
        .lines()
        .find_map(|line| line.strip_prefix("container="))
        .unwrap_or_default()
        .to_owned();
    Ok(DssVerdict {
        format: field("format="),
        indication: field("indication="),
        subindication: field("subindication="),
        container,
        transcript,
    })
}

/// The synthetic root as this crate's verifier trusts it: for issuing
/// signers' certificates and timestamp authorities' alike.
fn anchors(pki: &Pki) -> Result<TrustAnchors, Box<dyn core::error::Error>> {
    let root = || OwnedCert::from_der(&pki.root);
    Ok(TrustAnchors::new(vec![
        TrustAnchor::new(
            root()?,
            AnchorRole::CertificateIssuing,
            vec![GrantedPeriod::unbounded()],
        )
        .map_err(|error| format!("{error:?}"))?,
        TrustAnchor::new(
            root()?,
            AnchorRole::TimeStamping,
            vec![GrantedPeriod::unbounded()],
        )
        .map_err(|error| format!("{error:?}"))?,
    ]))
}

/// Whether `report` proves a time from an anchored authority.
const fn anchored(report: &TimestampReport) -> bool {
    matches!(report, TimestampReport::Anchored { .. })
}

/// This crate's verifier on `signed`: one valid signature, its own
/// timestamp anchored, and an anchored archive timestamp over it (a
/// `PAdES` document timestamp covering it, or the `CAdES` or `XAdES`
/// archive timestamp).
fn own_verifier_agrees(pki: &Pki, signed: &[u8]) -> Result<(), String> {
    let anchors = anchors(pki).map_err(|error| error.to_string())?;
    let file = DocumentFile::from_file(std::io::Cursor::new(signed.to_vec()))
        .map_err(|error| error.to_string())?;
    let report = verify(&file, &anchors, now_date_time()).map_err(|error| error.to_string())?;
    let [row] = report.rows() else {
        return Err(format!("{} signatures, one expected", report.rows().len()));
    };
    let SignatureOutcome::Judged(judged) = row.outcome() else {
        return Err("signature not judged".to_owned());
    };
    if !judged.is_valid() {
        return Err(format!("verdict {:?}", judged.verdict()));
    }
    if !judged.timestamps().iter().any(anchored) {
        return Err("no anchored signature timestamp".to_owned());
    }
    let archived = judged
        .archive_timestamps()
        .iter()
        .any(|archive| anchored(archive.timestamp()))
        || judged
            .covering_document_timestamps()
            .iter()
            .any(|document| anchored(document.timestamp()));
    if archived {
        Ok(())
    } else {
        Err(
            "no anchored archive timestamp: it judges CAdES and XAdES archive \
             timestamps and PDF document timestamps, and passes over an ASiC archive \
             manifest and its token unjudged"
                .to_owned(),
        )
    }
}

/// Sign one document of `format` as a release build does, asking for
/// the long-term archive level, judge it with DSS, and require
/// `expected` with `TOTAL_PASSED`; then require this crate's verifier
/// to agree.
fn gate(format: Format, label: &str, expected: &str, container: Option<&str>) -> TestResult {
    let pki = pki();
    let scratch = Scratch::new(label)?;
    let (name, content) = if format == Format::Pades {
        ("document.pdf", minimal_pdf())
    } else {
        ("document.txt", TEXT.to_vec())
    };
    let input = scratch.write(name, &content)?;
    let output = scratch.0.join(format!("signed-{label}"));
    let root = scratch.write("root.der", &pki.root)?;
    let document = PhoneSignOptions {
        input: input.clone(),
        output: SignOutput::At(output.clone()),
        document: DocumentRequest {
            format,
            additional_inputs: Vec::new(),
            signing_time: SigningTime::now(),
            metadata: SignatureMetadata::default(),
            archive: true,
            long_term: true,
            signer_anchors: vec![pki.root.clone()],
            timestamp_anchors: vec![pki.root.clone()],
            timestamp_authorities: vec![TSA_URL.to_owned()],
            timestamp_credentials: None,
            build: SigningBuild::Release,
        },
    };
    let outcomes = sign_on_phone(&mut SyntheticPhone(pki), vec![document])
        .map_err(|error| format!("{label}: release build refused the B-LTA request: {error}"))?;
    let [outcome] = outcomes.as_slice() else {
        return Err(format!("{label}: {} outcomes, one expected", outcomes.len()).into());
    };
    if let Err(error) = outcome {
        return Err(format!("{label}: release build refused the B-LTA request: {error}").into());
    }

    let detached = (format == Format::CadesDetached).then_some(input.as_path());
    let verdict = dss(&output, detached, &root).map_err(|error| format!("{label}: {error}"))?;
    let reached = verdict.format == expected
        && verdict.indication == TOTAL_PASSED
        && container.is_none_or(|kind| verdict.container == kind);
    if !reached {
        return Err(format!(
            "{label}: DSS reports {} {} {} in container {}, required {expected} {TOTAL_PASSED}{}\n{}",
            verdict.format,
            verdict.indication,
            verdict.subindication,
            verdict.container,
            container.map_or_else(String::new, |kind| format!(" in {kind}")),
            verdict.transcript
        )
        .into());
    }

    if format != Format::CadesDetached {
        let signed = std::fs::read(&output)?;
        own_verifier_agrees(pki, &signed)
            .map_err(|error| format!("{label}: DSS passed it, but our verifier: {error}"))?;
    }
    Ok(())
}

#[test]
fn pades_reaches_b_lta_in_dss() -> TestResult {
    gate(Format::Pades, "pades.pdf", "PAdES-BASELINE-LTA", None)
}

#[test]
fn asic_e_with_xades_reaches_b_lta_in_dss() -> TestResult {
    gate(
        Format::AsicEXades,
        "asic-e-xades.asice",
        "XAdES-BASELINE-LTA",
        Some(ASIC_E),
    )
}

#[test]
fn asic_e_with_cades_reaches_b_lta_in_dss() -> TestResult {
    gate(
        Format::AsicECades,
        "asic-e-cades.asice",
        "CAdES-BASELINE-LTA",
        Some(ASIC_E),
    )
}

#[test]
fn cades_attached_reaches_b_lta_in_dss() -> TestResult {
    gate(Format::Cades, "cades.p7m", "CAdES-BASELINE-LTA", None)
}

#[test]
fn cades_detached_reaches_b_lta_in_dss() -> TestResult {
    gate(
        Format::CadesDetached,
        "cades.p7s",
        "CAdES-BASELINE-LTA",
        None,
    )
}
