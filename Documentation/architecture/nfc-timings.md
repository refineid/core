<!-- Copyright 2026 Petri Koistinen -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Comparing read-only NFC runs

Use the same card profile, reader, cache state and purpose for each
comparison. Put each configuration in a separate CSV file. Start a new
field for every sample. Measure recognition, setup and full inspection
separately. A read on an already open channel cannot measure a fresh tap.
Stop before PIN entry, signing or writes.

## One row per phase

This is the interchange format for the Core/Unix and Swift reporting work
in [Core #141](https://github.com/refineid/core/issues/141). This synthetic
example describes one successful recognition run.

```csv
run,phase,result,exchanges,tx_bytes,rx_bytes,payload_bytes,wait_ms,elapsed_ms
1,acquisition,ok,0,0,0,0,0,120
1,pace,ok,9,500,500,0,2400,2460
1,recognition,ok,2,60,90,32,150,155
1,local,ok,0,0,0,0,0,5
1,total,ok,11,560,590,32,2550,2740
```

- Restart the anonymous run counter at one in each file. Include one
  `total` per run, even on failure. Report `ok`, `cancelled`, `unavailable`,
  `transport`, `refused`, `malformed` or `mismatch`. Never include free text.
- Time acquisition from starting the scan to first connection. Include
  opening the secure channel and selecting the application in `pace`.
  Use `recognition` for the serial selection and bounded read. For a full
  read use `token_info` or `authentication`. Keep `activation`, `issuer`
  and `recovery` separate when requested. Use `local` for remaining
  device work outside those phases.
- Count every transport exchange once, including continuations and failed
  attempts. Transmitted and received byte counts include framing at the
  APDU boundary, secure messaging and status words. Payload counts include
  only useful file data returned after unwrapping. Exclude handshake data.
- Measure monotonic wall time per phase and for the complete run.
  `wait_ms` is the part of `elapsed_ms` spent waiting on the transport.
  Never add the two. Leave unobserved metrics empty. Do not compare totals
  with different acquisition boundaries. A missing phase is not a zero.
- Export only these aggregates. Exclude raw traffic, identifiers, serials,
  certificate contents, secrets, status words and retry counts.

## Compare two files

Save the example as `before.csv` and `after.csv` for a smoke test. The
command reports success counts, elapsed milliseconds as median and range,
and failures by class. A failed operation never becomes a fast success.

```sh
python3 - before.csv after.csv <<'PY'
import collections, csv, statistics, sys

for index, filename in enumerate(sys.argv[1:], 1):
    with open(filename, encoding="utf-8", newline="") as source:
        runs = [r for r in csv.DictReader(source) if r["phase"] == "total"]
    samples = [float(r["elapsed_ms"]) for r in runs if r["result"] == "ok" and r["elapsed_ms"]]
    print("file", index, "runs", len(runs), "timed successes", len(samples))
    if samples:
        print("elapsed ms, median and range", statistics.median(samples), min(samples), max(samples))
    results = collections.Counter(r["result"] for r in runs)
    for reason in ("cancelled", "unavailable", "transport", "refused", "malformed", "mismatch"):
        if results[reason]:
            print(reason, results[reason])
PY
```

In the example, both files report one timed success at 2,740 ms. Record
the sample size and spread for each configuration. No example value
represents a measured card.

## Contact reader comparison

Five paired reads on one FINEID S4-1 v3.1 citizen card with an RSA
authentication key returned the same complete serial. Each measurement
starts after application selection and includes file selection, reading
and parsing on a PC/SC contact reader.

| TokenInfo read | Logical commands | File bytes | Median | Range |
| --- | ---: | ---: | ---: | ---: |
| Serial prefix | 2 | 32 | 32.2 ms | 31.0–34.3 ms |
| Complete DER object | 6 | 974 | 153.9 ms | 147.9–154.4 ms |

The shorter read saved four commands on this card. These measurements
exclude NFC acquisition, PACE and secure messaging. Measure those
separately before estimating the duration of a phone tap.

## Separate login setup from image retrieval

On a Finnish personal ID, login needs a verified authentication
certificate and the applicable card checks. A portrait, handwritten
signature image and document-signing certificate have different uses.
Fetch the first two when someone opens the document. Resolve signing
eligibility when a document needs signing. Never infer permission to
authenticate or sign from a saved preview.

These are field observations on one card using the built-in iPhone
antenna and the Swift implementation. Times cover the instrumented
operation. Response totals include transport framing. Each row is a
separate operation. The two preview runs used extended image reads.

| Operation | Runs | Replies per run | Received per run | Elapsed |
| --- | ---: | ---: | ---: | ---: |
| Setup including travel data | 1 | 158 | 32,281 B | 9.56 s |
| Login setup alone | 1 | 21 | 1,775 B | 2.53 s |
| Separate preview, short reads | 1 | 146 | 30,752 B | 8.16 s |
| Separate preview, extended images | 2 | 41 | 28,543 B | 5.94–5.96 s |

Deferring the preview removed about 95% of the response bytes from
setup. For the preview itself, reducing the number of replies by 72%
saved about 27% of elapsed time. Transferring the portrait body still
occupied about 2.25 s in one command. See the [Swift command
breakdown](https://github.com/refineid/apple/blob/main/Documentation/design/nfc-reads.md#the-41-reply-preview)
for the remaining work. Repeat the comparison on each target before
choosing its transfer size.

### Choose the read size per application and transport

- The FINEID authentication file on this card used five protected
  reads of at most 223 bytes. A successful large eMRTD image response
  gives no evidence about the eID application.
- In [Core's travel reader](../../crates/emrtd/src/travel/foreground.rs),
  `read_foreground_document` requests up to 4,096 image bytes at a time.
  On a capable PC/SC path, `read_local_identity` can request the
  remaining body of each listed image in one command. Check extended
  response support across the card, reader, driver and platform.
- With plain READ BINARY direct addressing, bit 8 of P1 selects the
  addressing mode. The other 15 offset bits address bytes 0–32,767.
  [Core's file bound](../../crates/emrtd/src/reader.rs) is therefore
  32,768 bytes per file. Retaining four header bytes leaves at most
  32,764 bytes for that body's request. The transport must also carry
  the secure messaging overhead. This bound describes our reader
  implementation. Other addressing methods and larger files exist.

Measure first access separately from a cache hit. Count header bytes
once, validate complete records against EF.SOD, and distinguish digest
consistency from trust in the issuer. A cache hit for local display
requires no card command. It supplies no live evidence for a new
operation.
