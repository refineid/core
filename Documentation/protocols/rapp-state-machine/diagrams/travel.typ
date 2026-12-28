// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

#import "style.typ": *

#diagram(
  spacing: (15mm, 12mm),
  st((0, 0), <ask>, [requested], sub: [Custodian]),
  st((1, 0), <consent>, [awaiting consent], sub: [peer and fields]),
  st((2, 0), <read>, [executing], sub: [read, verify, transfer]),
  st((3, 0), <sent>, [completed], sub: [final result]),
  st((1, 1), <reject>, [rejected], sub: [no disclosure], kind: "quiet"),
  st((0, 2), <start>, [requested], sub: [Requester]),
  st((2, 2), <wait>, [requested], sub: [buffer privately]),
  st((3, 2), <release>, [completed], sub: [release together]),
  tr(<ask>, <consent>, [turn]),
  tr(<consent>, <read>, [approve]),
  tr(<consent>, <reject>, [deny]),
  tr(<read>, <sent>, [success]),
  ev(<start>, <ask>, [selection]),
  ev(<read>, <wait>, [counts, then chunks], label-side: right),
  ev(<sent>, <release>, [response]),
  tr(<start>, <wait>, [receive progress]),
  tr(<wait>, <release>, [validate]),
)
