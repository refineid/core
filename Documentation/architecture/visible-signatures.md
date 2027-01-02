# Visible PDF signatures

An electronic signature is cryptographic evidence inside an electronic file,
not ink or graphics on a page. Printing, scanning, screenshotting, or
flattening a signed document strips the signature and its validation data
away. An electronic signature cannot be printed and verified by eye.

Many signing tools and institutions still place paper-style signature blocks
on PDF pages: handwritten-style graphics, checkmarks, printed signer names,
titles, dates, serial numbers, legal declarations, or validation links. None
of these verify a signature. A viewer that does not validate electronic
signatures displays page graphics identically whether the cryptographic
signature is valid, revoked, altered, or missing altogether.

Printing identity or status claims inside a visual stamp creates a false
sense of verification. A reader who sees a signer's name or a checkmark in a
stamp inside a browser or basic PDF viewer is led to trust unverified page
graphics instead of checking the signature in a verifier. The same text and
graphics survive printing, flattening, and copy-pasting long after the
underlying signature is gone, and a document can never attest to its own
legal qualification simply by printing a paragraph that claims it. Where a
reader needs to know who a document names, that belongs in the document's
own text, not in a graphic asserting a signature.

Neither EU law nor electronic signature standards require any visual mark on
a document. An electronic signature without a visible stamp is legally and
technically identical to one with a stamp.

RefineID therefore treats verification strictly as the verifier's job, never
the page's. It does not place handwritten-style graphics, checkmarks, signer
names, dates, legal boilerplate, or validation links onto pages. When a
visible PDF mark is enabled, it renders only a localized instruction to
check the electronic signature — making no claim about identity, time,
qualification, or validity.

## Technical details

### Cryptographic verification

Verifying an electronic signature requires the original electronic file
([document-verification.md](document-verification.md),
[signature-evidence.md](signature-evidence.md)):

- **Integrity:** digest verification over `/ByteRange` (PDF) or container
  references and manifests.
- **Origin:** cryptographic signature verification under the signer's public
  key.
- **Trust chain:** certificate path to an EU Trusted List anchor
  (ETSI TS 119 612).
- **Proof of existence:** anchored RFC 3161 signature and archive timestamps.
- **Revocation status:** OCSP responses and CRLs in `/DSS` or the container.

None of these inputs exist on paper or in flattened page graphics.

### Standards and law

- **Regulation (EU) No 910/2014 (eIDAS):** Article 3(10) defines an
  electronic signature as *data in electronic form* attached to or logically
  associated with other electronic data. Articles 25(2), 26, and 32 govern
  legal effect, requirements, and validation solely on cryptographic linkage,
  signer control, integrity detection, qualified certificates, and electronic
  validation. A paper printout carries none of these and is not a verifiable
  qualified electronic signature.
- **Commission Implementing Decision (EU) 2015/1506 and ETSI baseline
  profiles:** `CAdES` (EN 319 122-1), `XAdES` (EN 319 132-1), and `ASiC`
  (EN 319 162-1) have no page-rendering layer. Under `PAdES` (EN 319 142-1),
  an invisible signature with no widget appearance is compliant and legally
  equivalent to a visible one.
- **ISO 32000-1 (§12.7.4.5, §12.8.1) and ISO 32000-2 (§12.7.5.5):** A PDF
  signature widget appearance (`/AP`) is optional presentation, not the
  signature. ISO 32000-2 §12.7.5.5 deprecates validation-state icons inside
  signature appearances because validation results belong to the verifier,
  not static page content.
- **ETSI EN 319 102-1:** Validation is defined over the electronic signature,
  its validation data, and trusted lists, not over page graphics.

### Implementation in RefineID

- **Signature dictionary fields:** PDF `/Reason`, `/Location`, `/ContactInfo`,
  and `/Name` remain absent by default; verifiers read signer identity from
  the verified certificate rather than self-asserted strings.
- **Visible PDF mark:** Implemented as `VisibleSignature` in
  [crates/doc-sign/src/pades/stamp/](../../crates/doc-sign/src/pades/stamp/)
  and `PdfStampRenderer` on Apple platforms. When enabled, the appearance
  stream is written inside the signature's own incremental revision as
  presentation only.
- **Non-PDF formats:** `ASiC-E`, `BDOC`, and standalone `CAdES` carry no
  visual mark.

## References

- Regulation (EU) No 910/2014 (eIDAS), Articles 3(10), 25(2), 26, and 32.
- Commission Implementing Decision (EU) 2015/1506.
- ISO 32000-1 (§12.7.4.5, §12.8.1); ISO 32000-2 (§12.7.5.5).
- ETSI EN 319 102-1, EN 319 122-1, EN 319 132-1, EN 319 142-1, EN 319 162-1,
  and TS 119 612.
