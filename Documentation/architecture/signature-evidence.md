# Signature evidence and renewal

The file verifier produces a SignatureReport for each judged signature.
Its verdict answers whether the signature verifies under the current trust
policy. Its SignatureLevel records what the file itself established, before
any live revocation lookup. A live answer can change the verdict only.
No reader, identity discovery or private key is needed for this operation.

| Evidence level | Additional condition |
| --- | --- |
| Unverified | Signed content changed or the signature value failed. No baseline level is displayed. |
| B-B | The data is intact and the signature value verifies. The signer may be untrusted. |
| B-T | An anchored timestamp proves the signature existed. A claimed date is insufficient. |
| B-LT | The selected anchored signer path has its intermediates and a good retained status for each link below the anchor. |
| B-LTA | An anchored archive timestamp covers that signature and a complete set of those answers. |

These tiers describe verified evidence in RefineID. They do not certify every
structural requirement of a profile or establish the legal status of a signature.
For PAdES the status values must be in the PDF document security store (DSS).
A document timestamp covers a signer only when the signed revision precedes
the timestamp gap. Core resolves that revision's DSS at the timestamp's own
end offset. For CAdES, XAdES and ASiC, the format reader supplies the material
covered by each verified imprint. Values added for a timestamp authority
after the stamp cannot serve as covered signer evidence.

The last qualifying archive in document order determines the renewal boundary.
A renewal cannot predate an anchored timestamp it covers, including a
token from a different signer. Each sealed PDF
revision supplies its own status answers, even when an earlier CMS proof
determines the validation time. A verified revocation that invalidates
the proof vetoes promotion. A later supersession cannot itself supply
a positive retained answer. A disallowed revision still fails integrity.
Core takes the earliest certificate end across the timestamp signer and its
chain including the anchor. Each key in that path is also limited by the
signing key policy in EU DSS 6.5.1
(`policy/constraint.xml`, `Cryptographic/AlgoExpirationDate`, pinned in
[the DSS gate](../../tools/dss-gate/dss.lock)). The verifier reports whether
its clock has reached the boundary. An expired renewal window does not by
itself invalidate a historical signature. Only B-LTA carries this date.

## Safety checks

| Unsafe feedback | Loss | Control and regression case |
| --- | --- | --- |
| Show a trusted verdict from a level label | Reliance on an unknown signer | Keep the verdict separate. Exercise an intact self-signed file. |
| Credit revocation learned online or after an archive | Discard necessary validation material | Judge the selected path with retained values only. Test an early timestamp, a later DSS and a renewal. |
| Show a date later than the evidence supports | Miss a renewal | Check the authority chain and the policy ceiling. Test the exact cutoff and an expired archive. |

The tests use complete synthetic files under explicit test anchors. A user
file is verified under the ordinary EU trusted lists. It is never a fixture.

## References

* [ETSI EN 319 142-1, clauses 5.4 and 6](https://www.etsi.org/deliver/etsi_en/319100_319199/31914201/01.03.01_60/en_31914201v010301p.pdf)
* [ETSI EN 319 132-1, clauses 5.5 and 6](https://www.etsi.org/deliver/etsi_en/319100_319199/31913201/01.02.01_60/en_31913201v010201p.pdf)
* [ETSI EN 319 122-1](https://www.etsi.org/deliver/etsi_en/319100_319199/31912201/)
* [ETSI EN 319 102-1, clauses 5.2 and 5.6](https://www.etsi.org/deliver/etsi_en/319100_319199/31910201/01.03.01_60/en_31910201v010301p.pdf)