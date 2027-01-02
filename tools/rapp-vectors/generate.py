#!/usr/bin/env python3
# Copyright Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
"""Derive the RAPP conformance corpora from their inputs.

Usage:
  tools/rapp-vectors/generate.py [--write]

Every corpus under Documentation/protocols/vectors holds inputs (fixed keys, offer
identifiers, pairing codes, times, instance names) and values derived from
them by the specification. This tool recomputes the derived values with the
standard-library primitives of primitives.py, never with the engine. Without
--write it fails when a corpus differs from its derivation; with --write it
rewrites the corpora.
"""

import copy
import hashlib
import json
import os
import struct
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from primitives import (  # noqa: E402
    Q, cbor, cbor_decode, decode, encode, from_uniform_bytes, hkdf256, hmac256, hmac512, noise_kk,
    noise_xxpsk3, scalar_mult, selftest, sha256, sha512, x25519, x25519_public,
)

# The wire version triple: bumped whenever the wire vocabulary changes
# (RAPP v26.12.29 section 10.1 item 4). The corpora keep the document's name.
VERSION = [26, 12, 29]
DOCUMENT = "26.12.29"
OFFER_TTL_MS = 300000
BUSY_RETRY_AFTER_MIN_MS = 1
BUSY_RETRY_AFTER_MAX_MS = 5000
PRE_AUTHENTICATION_SPACING_MS = 500
BLE = "fi.refineid.rapp.ble"
STREAM = "fi.refineid.stream"
CANDIDATE = {BLE: "ble", STREAM: "stream"}
DOMAIN = {BLE: "rapp-ble", STREAM: "rapp-stream"}
SERVICE_UUID = "7E39FD01-A6B5-4D78-9E11-37E28E9545F1"
PAIRING_SUITE = "CPACE-RISTR255-SHA512-RAPP-KC2 + Noise_XXpsk3_25519_ChaChaPoly_SHA512"
SESSION_SUITE = "Noise_KK_25519_ChaChaPoly_SHA512"
CPACE_DSI = b"CPaceRistretto255"
CPACE_ISK_DSI = b"CPaceRistretto255_ISK"
SHA512_BLOCK = 128
DISCOVERY_EPOCH_SECONDS = 900
WITHDRAWAL_COUNTER_SECONDS = 60
GENERATOR = "tools/rapp-vectors/generate.py"
# The largest plaintext one transport frame carries (section 7.2 item 4): the
# 65535-byte frame less the 16-byte AEAD tag.
FRAME_PLAINTEXT_LIMIT = 65519
# The widest encoding of an envelope's sequence (section 7.2 item 3).
MAX_SEQUENCE = 2 ** 64 - 1
SESSION_ID_SIZE = 16
# Rejected envelopes that test the version field itself keep their own; every
# other one carries the stamped version, so it fails for its stated reason.
VERSION_ENVELOPE_VECTORS = ("missing-version", "wrong-version-type", "unsupported-version")
PRIMITIVE_CHECKS = "RFC 7748 section 6.1, RFC 8439 section 2.8.2 and RFC 9496 appendix A.1"

VECTORS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "Documentation", "protocols", "vectors")


def h(x):
    return bytes.fromhex(x)


def provenance(sections):
    return (f"Derived by {GENERATOR} from the inputs in this file and RAPP v{DOCUMENT} {sections}, "
            f"with standard-library primitives checked against {PRIMITIVE_CHECKS}; the engine is not used.")


# ---------------------------------------------------------------- CPace KC2 (section 6.1)


LEB128_PAYLOAD_MASK = 127
LEB128_CONTINUATION = 128


def leb128(n):
    out = bytearray()
    while True:
        b = n & LEB128_PAYLOAD_MASK
        n >>= 7
        out.append(b | (LEB128_CONTINUATION if n else 0))
        if not n:
            return bytes(out)


def lv(b):
    return leb128(len(b)) + b


def lv_cat(*items):
    return b"".join(lv(i) for i in items)


def cpace(e):
    profile = e["transport_profile"]
    c = cbor(["rapp-pairing-context", VERSION, PAIRING_SUITE, profile, e["candidate_id"],
              h(e["offer_hash_hex"]), "requester", "custodian"])
    sid = h(e["offer_id_hex"])
    prs = e["pairing_code"].encode()
    zero_padding = bytes(SHA512_BLOCK - 1 - len(lv(prs)) - len(lv(CPACE_DSI)))
    g = from_uniform_bytes(sha512(lv_cat(CPACE_DSI, prs, zero_padding, c, sid)))
    xa = int.from_bytes(h(e["test_only_initiator_random_hex"]), "little") % Q
    xb = int.from_bytes(h(e["test_only_responder_random_hex"]), "little") % Q
    ya, yb = encode(scalar_mult(xa, g)), encode(scalar_mult(xb, g))
    k = encode(scalar_mult(xb, decode(ya)))
    assert k == encode(scalar_mult(xa, decode(yb)))
    isk = sha512(lv_cat(CPACE_ISK_DSI, sid, k) + lv_cat(ya, b"") + lv_cat(yb, b""))
    th = sha512(lv_cat(b"rapp-cpace-transcript", sid, c, ya, yb))
    prk = hmac512(th, isk)

    def expand(info):
        return hmac512(prk, info + bytes([1]))[:32]

    ka, kb = expand(b"rapp-cpace-confirm-a-key"), expand(b"rapp-cpace-confirm-b-key")
    tb = hmac512(kb, lv_cat(b"rapp-cpace-confirm-b", th))[:32]
    ta = hmac512(ka, lv_cat(b"rapp-cpace-confirm-a", th))[:32]
    return {"context_hex": c.hex(), "context_length": len(c), "generator_hex": encode(g).hex(),
            "step1_hex": ya.hex(), "step2_hex": (yb + tb).hex(), "step3_hex": ta.hex()}


# ---------------------------------------------------------------- offer, grants, identifiers, Noise (sections 4.2, 4.3, 6.2, 6.3)


def offer(e):
    transports = []
    for profile in sorted(e["transport_profiles"]):
        parameters = {"service_uuid": SERVICE_UUID} if profile == BLE else {}
        transports.append({"profile": profile, "candidate_id": CANDIDATE[profile], "parameters": parameters})
    body = cbor({"scheme": "rapp", "version": VERSION, "offer_id": h(e["offer_id_hex"]),
                 "suites": [PAIRING_SUITE], "profiles": e["profiles"], "transports": transports,
                 "offer_ttl_ms": OFFER_TTL_MS})
    return {"encoded_hex": body.hex(), "encoded_length": len(body), "offer_hash_hex": sha256(body).hex()}


def busy(retry_after_ms=None, version=VERSION, **extra):
    """A pairing-busy body (section 4.2, "PairingBusy Schema"); None leaves the wait out."""
    body = {"scheme": "rapp", "version": version, **extra}
    if retry_after_ms is not None:
        body["retry_after_ms"] = retry_after_ms
    return cbor(body)


def pairing_busy():
    accepted = [("least-wait", BUSY_RETRY_AFTER_MIN_MS), ("spacing-wait", PRE_AUTHENTICATION_SPACING_MS),
                ("greatest-wait", BUSY_RETRY_AFTER_MAX_MS)]
    rejected = [
        ("zero-wait", busy(0), "RetryAfterOutOfRange { got: 0 }"),
        ("wait-above-greatest", busy(BUSY_RETRY_AFTER_MAX_MS + 1),
         f"RetryAfterOutOfRange {{ got: {BUSY_RETRY_AFTER_MAX_MS + 1} }}"),
        ("missing-wait", busy(), 'MissingField { field: "retry_after_ms" }'),
        ("wrong-version", busy(PRE_AUTHENTICATION_SPACING_MS, VERSION[:2] + [VERSION[2] + 1]), "UnsupportedVersion"),
        ("extra-field", busy(PRE_AUTHENTICATION_SPACING_MS, offer_ttl_ms=OFFER_TTL_MS), "UnknownField"),
    ]
    return ([{"name": n, "retry_after_ms": ms, "encoded_hex": busy(ms).hex()} for n, ms in accepted],
            [{"name": n, "encoded_hex": b.hex(), "error": err} for n, b, err in rejected])


def grants(e):
    canonical = cbor(sorted(set(e["profiles"]), key=lambda s: s.encode()))
    return {"canonical_cbor_hex": canonical.hex(), "sha256_hex": sha256(canonical).hex()}


def identifiers(handshake_hash):
    return (sha512(b"rapp-session-id" + handshake_hash)[:16].hex(),
            sha512(b"rapp-pair-id" + handshake_hash)[:16].hex())


def noise(e):
    i_s, r_s = h(e["test_only_initiator_static_private_hex"]), h(e["test_only_responder_static_private_hex"])
    i_e, r_e = h(e["test_only_initiator_ephemeral_private_hex"]), h(e["test_only_responder_ephemeral_private_hex"])
    out = {"initiator_static_public_hex": x25519_public(i_s).hex(),
           "responder_static_public_hex": x25519_public(r_s).hex()}
    if e["suite"] == SESSION_SUITE:
        prologue = cbor(["rapp-session", VERSION, SESSION_SUITE, h(e["pair_id_hex"]), h(e["grants_hash_hex"]),
                         e["transport_profile"]])
        messages, handshake_hash, c1, c2 = noise_kk(prologue, i_s, r_s, i_e, r_e)
        out.update(c1_initiator_to_responder_hex=c1.hex(), c2_responder_to_initiator_hex=c2.hex(),
                   session_id_hex=identifiers(handshake_hash)[0])
    else:
        prologue = cbor(["rapp-pairing", VERSION, PAIRING_SUITE, h(e["offer_hash_hex"]), e["transport_profile"]])
        messages, handshake_hash, _, _ = noise_xxpsk3(prologue, i_s, r_s, i_e, r_e, h(e["test_only_pairing_secret_hex"]))
        out["session_id_hex"], out["pair_id_hex"] = identifiers(handshake_hash)
    out.update(prologue_hex=prologue.hex(), messages_hex=[m.hex() for m in messages],
               handshake_hash_hex=handshake_hash.hex())
    return out


# ---------------------------------------------------------------- keys from the static agreement (sections 2.2.1, 4.3, 4.5)


def pair_key(info, pair_id, own_private, peer_private):
    agreement = x25519(own_private, x25519_public(peer_private))
    return agreement, hkdf256(pair_id, agreement, info)


def routing_tag(key, domain, nonce):
    d = domain.encode()
    return hmac256(key, bytes([len(d)]) + d + nonce)[:16]


def discovery_hint(key, epoch):
    return hmac256(key, struct.pack(">Q", epoch))[:8]


def withdrawal_hint(key, instance, counter):
    i = instance.encode()
    return hmac256(key, bytes([len(i)]) + i + struct.pack(">Q", counter))[:8]


def is_filler(entry):
    return len(entry) == 16 and len(set(entry[i:i + 2] for i in range(0, 16, 2))) == 1


def with_hint(value, hint):
    """Replace every non-filler 16-digit entry of a TXT list with hint, keeping its case."""
    out = []
    for entry in value.split(","):
        if len(entry) == 16 and not is_filler(entry):
            entry = hint.upper() if entry.isupper() else hint
        out.append(entry)
    return ",".join(out)


# ---------------------------------------------------------------- corpora


def main_corpus(d):
    d["format"] = "fi.refineid.rapp.conformance"
    d["protocol_document_version"] = DOCUMENT
    d["provenance"] = provenance("sections 4.2, 4.3, 6.1 to 6.3, 7.1 and 7.2")
    for e in d["cpace_kc2"]:
        e.update(cpace(e))
    for e in d["pairing_offer"]:
        e.update(offer(e))
    d["pairing_busy"], d["rejected_pairing_busy"] = pairing_busy()
    for e in d["grants_hash"]:
        e.update(grants(e))
    for e in d["identifier_derivation"]:
        e["session_id_hex"], e["pair_id_hex"] = identifiers(h(e["handshake_hash_hex"]))
    for e in d["noise_handshake"]:
        e.update(noise(e))
    for e in d["wire_version"]:
        if e["expected"] == "accepted":
            e["version"] = VERSION
    for e in d["deterministic_cbor"]:
        e["encoded_hex"] = cbor(typed(e["value"])).hex()
    for e in d["rejected_envelope"]:
        if e["name"] in VERSION_ENVELOPE_VECTORS:
            continue
        envelope = cbor_decode(h(e["canonical_cbor_hex"]))
        envelope["version"] = VERSION
        e["canonical_cbor_hex"] = cbor(envelope).hex()
    for e in d["pairing_hello"]:
        e.update(pairing_hello(e))
    for e in d["session_name"]:
        e.update(session_name(e))
    return d


def session_name(e):
    """A session.ready or session.hello envelope carrying a display name (sections 4.3 item 4 and 7.1),
    and whether the receiver replaces the name its pair record holds."""
    body = {}
    if e["message"] == "session.ready":
        body = {"parameters": {"version": VERSION, "suite": SESSION_SUITE, "transport_profile": e["transport_profile"],
                               "candidate_id": CANDIDATE[e["transport_profile"]],
                               "grants_hash": h(e["grants_hash_hex"])},
                "nonce": h(e["nonce_hex"])}
    if e["display_name"] is not None:
        body["display_name"] = hello_display_name(e)
    envelope = {"version": VERSION, "session_id": h(e["session_id_hex"]), "sequence": 0,
                "type": e["message"], "body": body}
    name = body.get("display_name")
    accepted = e["expected"] == "accepted"
    return {"display_name_utf8_length": None if name is None else len(name.encode("utf-8")),
            "record_name_after": (name if accepted else e["record_name_before"]),
            "record_rewritten": accepted and name != e["record_name_before"],
            "envelope_cbor_hex": cbor(envelope).hex()}


def hello_display_name(e):
    """The display_name a pairing_hello vector sends: its text, repeated `repeat` times when given."""
    name = e["display_name"]
    return name["text"] * name.get("repeat", 1) if isinstance(name, dict) else name


def pairing_hello(e):
    """A pairing.hello envelope (sections 4.3 item 3 and 7.1) with the vector's display name."""
    body = {"parameters": {"version": VERSION, "suite": PAIRING_SUITE, "offer_hash": h(e["offer_hash_hex"]),
                           "transport_profile": e["transport_profile"],
                           "candidate_id": CANDIDATE[e["transport_profile"]]},
            "platform": e["platform"]}
    if e["display_name"] is not None:
        body["display_name"] = hello_display_name(e)
    if "requested_profiles" in e:
        body["requested_profiles"] = e["requested_profiles"]
    envelope = {"version": VERSION, "session_id": h(e["session_id_hex"]), "sequence": 0,
                "type": "pairing.hello", "body": body}
    name = body.get("display_name")
    return {"display_name_utf8_length": None if name is None else len(name.encode("utf-8")),
            "envelope_cbor_hex": cbor(envelope).hex()}


def typed(v):
    """The value a deterministic_cbor vector describes in its typed JSON form."""
    kind = v["kind"]
    if kind in ("unsigned", "negative", "bool", "text"):
        return v["value"]
    if kind == "null":
        return None
    if kind == "bytes":
        return bytes.fromhex(v["hex"])
    if kind == "array":
        return [typed(x) for x in v["items"]]
    if kind == "map":
        return {e["key"]: typed(e["value"]) for e in v["entries"]}
    raise ValueError(kind)


def routing_corpus(d):
    d["format"] = "fi.refineid.rapp.routing-vectors"
    d["protocol_document_version"] = DOCUMENT
    d["provenance"] = provenance("sections 2.2.1 and 4.3 and hierarchy specification section 4.3")
    k = d["pair_keys"][0]
    pair_id = h(k["pair_id_hex"])
    custodian, requester = h(k["custodian_static_private_hex"]), h(k["requester_static_private_hex"])
    agreement, disc = pair_key(b"rapp-discovery-hint", pair_id, custodian, requester)
    agreement_back, route = pair_key(b"rapp-routing", pair_id, requester, custodian)
    assert agreement == agreement_back
    _, withdrawal = pair_key(b"rapp-withdrawal", pair_id, custodian, requester)
    k.update(shared_secret_hex=agreement.hex(), discovery_key_hex=disc.hex(), routing_key_hex=route.hex())
    published = {}
    for e in d["discovery_hint"]:
        e["discovery_hint_hex"] = discovery_hint(disc, e["epoch"]).hex()
        published[e["epoch"]] = e["discovery_hint_hex"]
    for e in d["discovery_acceptance"]:
        if e["name"] == "withdrawal-hint-is-not-a-discovery-hint":
            minute = e["published_epoch"] * DISCOVERY_EPOCH_SECONDS // WITHDRAWAL_COUNTER_SECONDS
            e["withdrawal_counter"] = minute
            e["published_hint_hex"] = withdrawal_hint(withdrawal, e["withdrawal_instance_name"], minute).hex()
        else:
            e["published_hint_hex"] = published[e["published_epoch"]]
    tags = {}
    for e in d["routing_tag"]:
        e["routing_tag_hex"] = routing_tag(route, DOMAIN[e["transport_profile"]], h(e["nonce_hex"])).hex()
        tags[e["transport_profile"]] = (e["nonce_hex"], e["routing_tag_hex"])
    for e in d["routing_preamble"]:
        value = b""
        if e["purpose"] == "session":
            e["routing_tag_hex"] = routing_tag(route, DOMAIN[e["transport_profile"]], h(e["nonce_hex"])).hex()
            value = h(e["nonce_hex"] + e["routing_tag_hex"])
        e["encoded_hex"] = cbor([DOMAIN[e["transport_profile"]], e["purpose"], value]).hex()
    for e in d["routing_lookup"]:
        nonce, tag = tags[STREAM]
        if e["name"] == "ble-tag-on-stream":
            tag = tags[BLE][1]
        elif e["name"] == "altered-tag":
            flipped = bytearray(h(tag))
            flipped[0] ^= 1
            tag = flipped.hex()
        e["routing_hex"] = nonce + tag
    hint = published[max(published)]
    for e in d["discovery_record"]:
        e["txt"] = [[key, with_hint(value, hint) if key.lower() == "hints" else value] for key, value in e["txt"]]
        if "hints_hex" in e:
            e["hints_hex"] = [hint for _ in e["hints_hex"]]
    return d


def withdrawal_corpus(d):
    d["format"] = "fi.refineid.rapp.withdrawal-vectors"
    d["protocol_document_version"] = DOCUMENT
    d["provenance"] = provenance("section 4.5 and the session-close-body schema of section 7.1")
    k = d["withdrawal_key"][0]
    pair_id = h(k["pair_id_hex"])
    custodian, requester = h(k["custodian_static_private_hex"]), h(k["requester_static_private_hex"])
    agreement, key = pair_key(b"rapp-withdrawal", pair_id, custodian, requester)
    k.update(shared_secret_hex=agreement.hex(), withdrawal_key_hex=key.hex(),
             custodian_static_public_hex=x25519_public(custodian).hex(),
             requester_static_public_hex=x25519_public(requester).hex())
    for e in d["withdrawal_hint"]:
        e["withdrawal_hint_hex"] = withdrawal_hint(key, e["instance_name"], e["counter"]).hex()
    hint = d["withdrawal_hint"][-1]["withdrawal_hint_hex"]
    for section in ("withdrawn_record", "malformed_record"):
        for e in d[section]:
            e["txt"] = [[k2, with_hint(v, hint) if k2.lower() == "withdrawn" else v] for k2, v in e["txt"]]
    for e in d["session_close"]:
        e["body_cbor_hex"] = cbor({"reason": e["reason"]}).hex()
    return d


def lifecycle_corpus(d):
    d["format"] = "fi.refineid.rapp.lifecycle-vectors"
    d["protocol_document_version"] = DOCUMENT
    d["provenance"] = (f"Written independently from RAPP v{DOCUMENT} sections 4.5, 4.6 and 8.3 and hierarchy "
                       "specification section 5.2: each scenario walks one lifecycle machine of "
                       f"rapp-state-machine-v{DOCUMENT}.yaml from a start state through events, naming the state "
                       f"and the ordered actions after each. {GENERATOR} keeps only the metadata current.")
    return d


def ble_sar_corpus(d):
    d["format"] = "fi.refineid.rapp.ble-sar-vectors"
    d["protocol_document_version"] = DOCUMENT
    d["provenance"] = (f"Written independently from RAPP v{DOCUMENT} section 5.3: header layout, flags, "
                       "capacity formula and the receive rules. Timestamps are monotonic milliseconds; error "
                       f"names label the violated receive rule. {GENERATOR} keeps only the metadata current.")
    return d


def operation_corpus(d):
    d["format"] = "fi.refineid.rapp.operation-vectors"
    d["protocol_document_version"] = DOCUMENT
    d["provenance"] = provenance("sections 7.1, 9 and 10.3: the CDDL of every protocol message body")
    f = d["fixed_inputs"]
    card, auth, sign = "fi.refineid.card-status", "fi.refineid.authentication", "fi.refineid.document-signing"
    request_id, result_id, error_id = (h(f[k]) for k in ("operation_id_request", "operation_id_result", "operation_id_error"))

    def request(profile, action, context, payload):
        return {"operation_id": request_id, "profile": profile, "action": action, "context": context,
                "payload": payload, "expires_after_ms": f["expires_after_ms"]}

    package_payload = {"digest": h(f["digest_sha256"]), "algorithm": "rsa_pkcs1_sha256", "key_profile": "rsa_2048"}

    def pairing_hello_body(transport_profile, requested_profiles=None, suite=PAIRING_SUITE):
        body = {
            "parameters": {
                "version": VERSION,
                "suite": suite,
                "offer_hash": h(f["offer_hash"]),
                "transport_profile": transport_profile,
                "candidate_id": CANDIDATE[transport_profile],
            },
            "display_name": f["display_name"],
            "platform": f["platform"],
        }
        if requested_profiles is not None:
            body["requested_profiles"] = requested_profiles
        return body

    def session_ready_body(transport_profile=STREAM, suite=SESSION_SUITE, include_grants_hash=True, nonce=None):
        parameters = {
            "version": VERSION,
            "suite": suite,
            "transport_profile": transport_profile,
            "candidate_id": CANDIDATE[transport_profile],
        }
        if include_grants_hash:
            parameters["grants_hash"] = h(f["grants_hash"])
        return {
            "parameters": parameters,
            "nonce": h(f["session_nonce"]) if nonce is None else nonce,
            "display_name": f["display_name"],
        }

    def result(status, error=None, response=None):
        body = {"operation_id": result_id, "status": status}
        if error is not None:
            body["error"] = error
        if response is not None:
            body["response"] = response
        return body

    def error(name, operation_id):
        body = {"error_name": name, "message": f["error_messages"][name]}
        if operation_id is not None:
            body["operation_id"] = operation_id
        return body

    def card_status(card_present, reader_attached, certificate_fingerprint, signing="unavailable"):
        return {"travel": False, "card_travel": False, "card_present": card_present, "reader_attached": reader_attached, "signing": signing,
                "certificate_fingerprint": certificate_fingerprint}

    fingerprint = sha256(h(f["certificate_der"]))
    nonce_hash = sha256(b"synthetic-web-eid-nonce")

    def web_payload(origin=f["origin"], nonce_hash=nonce_hash):
        return {"certificate_fingerprint": fingerprint, "nonce_hash": nonce_hash,
                "digest": sha256(sha256(origin.encode()) + nonce_hash),
                "algorithm": "rsa_pkcs1_sha256", "key_profile": "rsa_3072"}

    vectors = [
        ("request-inspect-card", "OperationRequest", request(card, "inspect_card", {}, {})),
        ("request-read-identity", "OperationRequest", request(card, "read_identity", {}, {})),
        ("request-read-certificate-authentication", "OperationRequest",
         request(auth, "read_certificate", {}, {"kind": "authentication"})),
        ("request-read-certificate-signature", "OperationRequest",
         request(sign, "read_certificate", {}, {"kind": "signature"})),
        ("request-browser-authenticate", "OperationRequest",
         request(auth, "browser_authenticate", {"origin": f["origin"]},
                 {"digest": h(f["digest_sha256"]), "algorithm": "rsa_pkcs1_sha256", "key_profile": "rsa_3072"})),
        ("request-web-eid-authenticate", "OperationRequest",
         request(auth, "web_eid_authenticate", {"origin": f["origin"]},
                 web_payload())),
        ("request-sign-document", "OperationRequest",
         request(sign, "sign_document", {"document_name": f["document_name"]},
                 {"digest": h(f["digest_sha384"]), "algorithm": "ecdsa_sha384", "key_profile": "ecdsa_p384"})),
        ("request-sign-document-package", "OperationRequest",
         request(sign, "sign_document", package_context(f["package_name"], f["package_files"]),
                 {"digest": h(f["digest_sha256"]), "algorithm": "rsa_pkcs1_sha256", "key_profile": "rsa_2048"})),
        ("request-batch-sign-documents", "OperationRequest",
         request(sign, "batch_sign_documents", {"document_names": f["batch_document_names"]},
                 {"digests": [h(x) for x in f["batch_digests_sha256"]], "algorithm": "ecdsa_sha256",
                  "key_profile": "ecdsa_p256"})),
        ("result-completed-inspection", "OperationResult",
         result("completed", response={"atr": h(f["atr"])})),
        ("result-completed-identity", "OperationResult",
         result("completed", response={"card_holder_name": f["holder_name"], "card_id": f["card_id"],
                                       "issuance_date": f["issuance_date"], "expiration_date": f["expiration_date"],
                                       "certificates": [h(f["certificate_der"])]})),
        ("result-completed-certificate", "OperationResult",
         result("completed", response={"certificate": h(f["certificate_der"])})),
        ("result-completed-signature", "OperationResult",
         result("completed", response={"signature": h(f["signature_bytes"])})),
        ("result-completed-batch-signatures", "OperationResult",
         result("completed", response={"signatures": [h(x) for x in f["batch_signatures"]]})),
        ("result-rejected-user-cancelled", "OperationResult", result("rejected", "user_cancelled")),
        ("result-cancelled-operation-expired", "OperationResult", result("cancelled", "operation_expired")),
        ("result-rejected-card-error", "OperationResult", result("rejected", "card_error")),
        ("result-rejected-unsupported-parameter", "OperationResult", result("rejected", "unsupported_parameter")),
        ("result-rejected-invalid-lifetime", "OperationResult", result("rejected", "invalid_lifetime")),
        ("result-rejected-unauthorized", "OperationResult", result("rejected", "unauthorized")),
        ("result-rejected-retry-floor", "OperationResult", result("rejected", "retry_floor")),
        ("result-rejected-operation-failed", "OperationResult", result("rejected", "operation_failed")),
        ("error-busy", "Error", error("busy", error_id)),
        ("error-duplicate-operation", "Error", error("duplicate_operation", error_id)),
        ("error-operation-failed-bare", "Error", error("operation_failed", None)),
        ("progress-queued", "OperationProgress", {"operation_id": result_id, "event": "queued"}),
        ("progress-consent-shown", "OperationProgress", {"operation_id": result_id, "event": "consent_shown"}),
        ("progress-waiting-for-card", "OperationProgress", {"operation_id": result_id, "event": "waiting_for_card"}),
        ("progress-card-wait-ended", "OperationProgress", {"operation_id": result_id, "event": "card_wait_ended"}),
        ("card-status-present-reader-attached", "CardStatus",
         card_status(True, True, fingerprint, "available")),
        ("card-status-on-demand", "CardStatus",
         card_status(True, False, fingerprint, "on_demand")),
        ("card-status-pin2-change-required", "CardStatus",
         card_status(True, True, fingerprint, "pin2_change_required")),
        ("card-status-present-no-reader", "CardStatus",
         card_status(True, False, fingerprint)),
        ("card-status-absent-reader-attached", "CardStatus",
         card_status(False, True, bytes(len(fingerprint)))),
        ("card-status-absent-no-reader", "CardStatus",
         card_status(False, False, bytes(len(fingerprint)))),
        ("pairing-stored", "PairingStored", {"pair_id": h(f["pair_id"])}),
        ("pairing-hello-custodian", "PairingHello", pairing_hello_body(STREAM)),
        ("pairing-hello-requester", "PairingHello", pairing_hello_body(BLE, f["granted_profiles"])),
        ("pairing-confirm", "PairingConfirm", {"granted_profiles": f["granted_profiles"]}),
        ("pairing-abort", "PairingAbort", {"reason": f["abort_reason"]}),
        ("session-ready", "SessionReady", session_ready_body()),
        ("session-hello", "SessionHello", {"display_name": f["display_name"]}),
        ("liveness-ping", "LivenessPing", {"challenge": h(f["liveness_challenge"])}),
        ("liveness-pong", "LivenessPong", {"challenge": h(f["liveness_challenge"])}),
    ]
    rejected = [
        ("card-status-present-without-fingerprint", "CardStatus",
         card_status(True, True, bytes(len(fingerprint)))),
        ("card-status-absent-with-fingerprint", "CardStatus",
         card_status(False, True, fingerprint)),
        ("card-status-missing-reader-attached", "CardStatus",
         {"travel": False, "card_travel": False, "card_present": False, "signing": "unavailable", "certificate_fingerprint": bytes(len(fingerprint))}),
        ("card-status-missing-signing", "CardStatus",
         {"travel": False, "card_travel": False, "card_present": True, "reader_attached": True, "certificate_fingerprint": fingerprint}),
        ("card-status-missing-travel", "CardStatus",
         {"card_travel": False, "card_present": True, "reader_attached": True, "signing": "unavailable", "certificate_fingerprint": fingerprint}),
        ("card-status-missing-card-travel", "CardStatus",
         {"travel": True, "card_present": True, "reader_attached": True, "signing": "unavailable", "certificate_fingerprint": fingerprint}),
        ("card-status-card-travel-not-boolean", "CardStatus",
         dict(card_status(True, False, fingerprint), card_travel=1)),
        ("card-status-absent-card-travel", "CardStatus",
         dict(card_status(False, False, bytes(len(fingerprint))), card_travel=True)),
        ("card-status-unknown-signing", "CardStatus",
         card_status(True, True, fingerprint, "unknown")),
        ("card-status-absent-can-sign", "CardStatus",
         card_status(False, True, bytes(len(fingerprint)), "available")),
        ("card-status-absent-on-demand", "CardStatus",
         card_status(False, False, bytes(len(fingerprint)), "on_demand")),
        ("card-status-absent-pin2-change", "CardStatus",
         card_status(False, False, bytes(len(fingerprint)), "pin2_change_required")),
        ("result-completed-with-error", "OperationResult",
         result("completed", "operation_failed", {"signature": h(f["signature_bytes"])})),
        ("result-rejected-busy", "OperationResult", result("rejected", "busy")),
        ("result-unregistered-error", "OperationResult", result("rejected", "invalid_credential")),
        ("progress-unregistered-event", "OperationProgress", {"operation_id": result_id, "event": "unknown"}),
        ("error-unregistered-name", "Error", {"error_name": "unknown_operation", "message": "Unknown."}),
        ("pairing-hello-missing-parameters", "PairingHello",
         {"display_name": f["display_name"], "platform": f["platform"]}),
        ("pairing-hello-wrong-suite", "PairingHello", pairing_hello_body(STREAM, suite=SESSION_SUITE)),
        ("pairing-hello-empty-requested-profiles", "PairingHello", pairing_hello_body(BLE, [])),
        ("pairing-confirm-empty-grants", "PairingConfirm", {"granted_profiles": []}),
        ("pairing-confirm-duplicate-grants", "PairingConfirm", {"granted_profiles": [auth, auth]}),
        ("pairing-confirm-unknown-profile", "PairingConfirm",
         {"granted_profiles": ["fi.refineid.apdu-tunnel"]}),
        ("pairing-confirm-extra-field", "PairingConfirm", {"granted_profiles": [auth], "extra": True}),
        ("session-ready-short-nonce", "SessionReady",
         session_ready_body(nonce=h(f["session_nonce"])[:SESSION_ID_SIZE])),
        ("session-ready-wrong-suite", "SessionReady", session_ready_body(suite=PAIRING_SUITE)),
        ("session-ready-missing-grants-hash", "SessionReady", session_ready_body(include_grants_hash=False)),
        ("session-ready-extra-field", "SessionReady", {**session_ready_body(), "extra": True}),
    ]
    scs_vectors, scs_refused = scs_requests(request, f, fingerprint, auth, sign)
    vectors.extend(scs_vectors)
    d["vectors"] = [{"name": n, "message_type": m, "body_hex": cbor(b).hex()} for n, m, b in vectors]
    d["rejected"] = [{"name": n, "message_type": m, "body_hex": cbor(b).hex()} for n, m, b in rejected]
    # Well-formed requests the custodian answers with a rejected result rather than a closed session.
    refused = [
        ("request-web-eid-missing-origin", "OperationRequest",
         request(auth, "web_eid_authenticate", {},
                 web_payload())),
        ("request-web-eid-insecure", "OperationRequest",
         request(auth, "web_eid_authenticate", {"origin": "http://example.test"},
                 web_payload("http://example.test"))),
        ("request-web-eid-path", "OperationRequest",
         request(auth, "web_eid_authenticate", {"origin": "https://example.test/login"},
                 web_payload("https://example.test/login"))),
        ("request-web-eid-credentials", "OperationRequest",
         request(auth, "web_eid_authenticate", {"origin": "https://test@example.test"},
                 web_payload("https://test@example.test"))),
        ("request-web-eid-port", "OperationRequest",
         request(auth, "web_eid_authenticate", {"origin": "https://example.test:65536"},
                 web_payload("https://example.test:65536"))),
        ("request-web-eid-substituted-origin", "OperationRequest",
         request(auth, "web_eid_authenticate", {"origin": "https://other.example"}, web_payload())),
        ("request-web-eid-absent-card", "OperationRequest",
         request(auth, "web_eid_authenticate", {"origin": f["origin"]},
                 dict(web_payload(), certificate_fingerprint=bytes(len(fingerprint))))),
        ("request-web-eid-short-nonce-hash", "OperationRequest",
         request(auth, "web_eid_authenticate", {"origin": f["origin"]},
                 web_payload(nonce_hash=nonce_hash[:-1]))),
        ("request-web-eid-extra", "OperationRequest",
         request(auth, "web_eid_authenticate", {"origin": f["origin"], "reuse": True},
                 web_payload())),
        ("request-sign-document-package-without-entries", "OperationRequest",
         request(sign, "sign_document", package_context(f["package_name"], []), package_payload)),
        ("request-sign-document-package-repeated-entry", "OperationRequest",
         request(sign, "sign_document", package_context(f["package_name"], f["package_files"][:1] * 2),
                 package_payload)),
        ("request-sign-document-package-reserved-entry", "OperationRequest",
         request(sign, "sign_document",
                 package_context(f["package_name"], f["package_files"] + [f["package_reserved_entry"]]),
                 package_payload)),
        ("request-sign-document-package-entry-over-bound", "OperationRequest",
         request(sign, "sign_document",
                 package_context(f["package_name"], f["package_files"] + ["n" * (DISPLAY_NAME_LIMIT + 1)]),
                 package_payload)),
    ]
    refused.extend(scs_refused)
    d["refused"] = [{"name": n, "message_type": m, "body_hex": cbor(b).hex(), "error": "unsupported_parameter"}
                    for n, m, b in refused]
    d["rejected_by_frame_bound"] = [package_over_one_frame(
        f["package_over_one_frame"], lambda context: request(sign, "sign_document", context, package_payload))]
    return d


def scs_cms_attributes(document_digest, leaf_digest):
    """Section 9.5 SHA-384 signed attributes, independently encoded under X.690."""
    # X.690 §§8.1, 8.6, 8.15, 8.19, 8.21 and 11.6. This fixture needs
    # at most one subsequent length octet and has no implicit [0] tag.
    octets, identifier, sequence, set_of = 4, 6, 48, 49
    long_form, one_length_octet = 128, 129
    radix, first_arc_factor = 128, 40

    def der(tag, value):
        size = len(value)
        prefix = (tag, size) if size < long_form else (tag, one_length_octet, size)
        return bytes(prefix) + value

    def oid(dotted):
        first, second, *tail = map(int, dotted.split("."))
        body = bytearray()
        for arc in [first * first_arc_factor + second, *tail]:
            digits = [arc % radix]
            while arc >= radix:
                arc //= radix
                digits.append(radix + arc % radix)
            body.extend(reversed(digits))
        return der(identifier, body)

    def attribute(name, value):
        return der(sequence, oid(name) + der(set_of, value))

    # RFC 5754 §2 and RFC 5035 §3. Parameters, issuerSerial and policies absent.
    algorithm = der(sequence, oid("2.16.840.1.101.3.4.2.2"))
    cert_id = der(sequence, algorithm + der(octets, leaf_digest))
    certificate = der(sequence, der(sequence, cert_id))
    # RFC 5652 §§5.4 and 11.1–2 and RFC 5035 §3.
    attributes = [
        attribute("1.2.840.113549.1.9.3", oid("1.2.840.113549.1.7.1")),
        attribute("1.2.840.113549.1.9.4", der(octets, document_digest)),
        attribute("1.2.840.113549.1.9.16.2.47", certificate),
    ]
    return der(set_of, b"".join(sorted(attributes)))


def scs_requests(request, f, fingerprint, auth, sign):
    """Section 9.5 wire cases. Synthetic JWS segments have no service authority.

    The operation corpus exercises the wire syntax. Only a custodian with
    the live agreement can check an execute digest against its server key
    or signed attributes.
    """
    context = {"origin": f["origin"]}
    leaf = b"synthetic qualified leaf"
    signing = sha256(leaf)
    agreement = h(f["operation_id_result"])
    nonce = b" synthetic nonce" * 4
    service = b"eyJhbGciOiJFUzI1NiJ9.e30.c2FtcGxl"
    response = b"eyJhbGciOiJFUzI1NiJ9.e30"

    def sha384(data):
        return hashlib.sha384(data).digest()

    def challenge_hash(value):
        return sha512(f["origin"].encode() + b";" + value)

    def payload(form, kind, key_profile, algorithm, digest, **fields):
        return dict(form=form, kind=kind, key_profile=key_profile, algorithm=algorithm, digest=digest,
                    authentication_fingerprint=fingerprint,
                    certificate_fingerprint=fingerprint if kind == "authentication" else signing, **fields)

    def begin(kind, key, algorithm, data, hash_fn):
        return payload("begin", kind, key, algorithm, hash_fn(data), service_request=service, signing_input=data)

    challenge = payload("challenge", "authentication", "rsa_3072", "rsa_pkcs1_sha512",
                        challenge_hash(nonce), nonce=nonce)
    document = payload("document", "signature", "rsa_3072", "rsa_pkcs1_sha384", h(f["digest_sha384"]))
    auth_begin = begin("authentication", "ecdsa_p256", "ecdsa_sha256", response, sha256)
    sign_begin = begin("signature", "ecdsa_p384", "ecdsa_sha384", b"eyJhbGciOiJFUzM4NCJ9.e30", sha384)
    rsa_begin = begin("authentication", "rsa_2048", "rsa_pkcs1_sha256", b"eyJhbGciOiJSUzI1NiJ9.e30", sha256)
    execute_auth = payload("execute_challenge", "authentication", "ecdsa_p256", "ecdsa_sha256",
                           sha256(f["origin"].encode() + b";" + nonce + b";syntheticKey"),
                           agreement=agreement, nonce=nonce)
    execute_doc = payload("execute_document", "signature", "ecdsa_p384", "ecdsa_sha512",
                          sha512(b"synthetic document"), agreement=agreement)
    document_digest = sha384(b"synthetic document")
    attributes = scs_cms_attributes(document_digest, sha384(leaf))
    execute_cms = payload("execute_cms", "signature", "ecdsa_p384", "ecdsa_sha384",
                          sha384(attributes), agreement=agreement, document_digest=document_digest)

    def case(name, profile, data, origin=context):
        return "request-scs-" + name, "OperationRequest", request(profile, "scs_sign", origin, data)

    vectors = [
        case("challenge", auth, challenge),
        case("document", sign, document),
        case("begin-authentication", auth, auth_begin),
        case("begin-signature", sign, sign_begin),
        case("begin-rsa", auth, rsa_begin),
        case("execute-challenge", auth, execute_auth),
        case("execute-document", sign, execute_doc),
        case("execute-cms", sign, execute_cms),
    ]
    refused = [
        case("missing-origin", sign, document, {}),
        case("invalid-origin", sign, document, {"origin": "http://example.test"}),
        case("extra-context", sign, document, dict(context, document_name=f["document_name"])),
        case("substituted-origin", auth, challenge, {"origin": "https://other.example"}),
        case("wrong-grant", auth, document),
        case("wrong-kind", auth, dict(document, kind="authentication", certificate_fingerprint=fingerprint)),
        case("wrong-challenge-kind", sign, dict(challenge, kind="signature", certificate_fingerprint=signing)),
        case("unknown-form", sign, dict(document, form="batch")),
        case("absent-authentication", sign, dict(document, authentication_fingerprint=bytes(len(fingerprint)))),
        case("absent-leaf", sign, dict(document, certificate_fingerprint=bytes(len(signing)))),
        case("short-leaf", sign, dict(document, certificate_fingerprint=signing[:-1])),
        case("short-authentication", sign, dict(document, authentication_fingerprint=fingerprint[:-1])),
        case("unbound-authentication", auth, dict(challenge, certificate_fingerprint=signing)),
        case("same-leaf", sign, dict(document, certificate_fingerprint=fingerprint)),
        case("wrong-key", sign, dict(document, key_profile="ecdsa_p384")),
        case("short-digest", sign, dict(document, digest=document["digest"][:-1])),
        case("pss", sign, dict(document, algorithm="rsa_pss_sha256", digest=h(f["digest_sha256"]))),
        # Negative test case verifying that ecdsa_sha224 is refused.
        case("sha224", sign, dict(execute_doc, algorithm="ecdsa_sha224", digest=hashlib.sha224(b"sample").digest())),  # nosemgrep: python.lang.security.audit.sha224-hash.sha224-hash
        case("unexpected-nonce", sign, dict(document, nonce=nonce)),
        case("unexpected-agreement", auth, dict(challenge, agreement=agreement)),
        case("extra-payload", sign, dict(document, content=b"sample")),
        case("wrong-challenge-digest", auth, dict(challenge, digest=sha512(nonce))),
        case("nonce-text", auth, dict(challenge, nonce=nonce.decode())),
        case("begin-empty-segment", auth, dict(auth_begin, service_request=b"e30..e30")),
        case("begin-signature-missing", auth, dict(auth_begin, service_request=response)),
        case("begin-padded", auth, dict(auth_begin, service_request=service + b"=")),
        case("begin-service-length", auth, dict(auth_begin, service_request=b"e30.e30.A")),
        case("begin-service-tail", auth, dict(auth_begin, service_request=b"e30.e31.YQ")),
        case("begin-input-length", auth, dict(auth_begin, signing_input=b"A.e30", digest=sha256(b"A.e30"))),
        case("begin-input-tail", auth, dict(auth_begin, signing_input=b"e30.YR", digest=sha256(b"e30.YR"))),
        case("begin-bad-alphabet", auth, dict(auth_begin, signing_input=response + b"+", digest=sha256(response + b"+"))),
        case("begin-extra-segment", auth, dict(auth_begin, signing_input=service, digest=sha256(service))),
        case("begin-wrong-digest", auth, dict(auth_begin, digest=sha256(service))),
        case("begin-wrong-curve", auth, dict(auth_begin, key_profile="ecdsa_p384")),
        case("begin-rsa-wrong-hash", auth, dict(rsa_begin, algorithm="rsa_pkcs1_sha384",
                                               digest=sha384(rsa_begin["signing_input"]))),
        case("missing-agreement", sign, dict(document, form="execute_document")),
        case("short-agreement", auth, dict(execute_auth, agreement=agreement[:-1])),
        case("reused-operation-id", sign, dict(execute_doc, agreement=h(f["operation_id_request"]))),
        case("execute-missing-nonce", auth, {k: v for k, v in execute_auth.items() if k != "nonce"}),
        case("execute-extra-digest", sign, dict(execute_cms, form="execute_document")),
        case("cms-missing-digest", sign, dict(execute_doc, form="execute_cms")),
        case("cms-digest-size", sign, dict(execute_cms, document_digest=h(f["digest_sha256"]))),
    ]
    for name, value in [("short", nonce[:-1]), ("separator", nonce + b";"), ("control", nonce + b"\n"),
                        ("non-ascii", nonce + "ä".encode())]:
        refused.append(case("nonce-" + name, auth, dict(challenge, nonce=value, digest=challenge_hash(value))))
    return vectors, refused


# The longest name the custodian shows (sections 9.2 and 9.3): origin, document_name,
# an entry of document_names or of contained_files.
DISPLAY_NAME_LIMIT = 256


def package_context(name, files):
    """The sign_document context of a package (section 9.3)."""
    return {"document_name": name, "contained_files": files}


def package_over_one_frame(e, request):
    """The smallest package whose sign_document request exceeds one frame (section 9.3).

    Entry i, counted from 0, is its zero-padded decimal index of entry_index_digits digits
    padded with the letter x to entry_bytes bytes. The envelope is the request at the widest
    sequence with a zero session_id. The body itself is too long to keep; its digest is.
    """
    def entry(i):
        index = f"{i:0{e['entry_index_digits']}d}"
        return index + "x" * (e["entry_bytes"] - len(index))

    def envelope(count):
        body = request(package_context(e["document_name"], [entry(i) for i in range(count)]))
        return body, cbor({"version": VERSION, "type": "operation.request", "session_id": bytes(SESSION_ID_SIZE),
                           "sequence": MAX_SEQUENCE, "body": body})

    count = 1
    while len(envelope(count)[1]) <= FRAME_PLAINTEXT_LIMIT:
        count += 1
    body, encoded = envelope(count)
    return {"name": "request-sign-document-package-over-one-frame", "message_type": "OperationRequest",
            "document_name": e["document_name"], "entry_bytes": e["entry_bytes"],
            "entry_index_digits": e["entry_index_digits"],
            "entry_rule": ("entry i, counted from 0, is its zero-padded decimal index of entry_index_digits "
                           "digits padded with the letter x to entry_bytes bytes; the payload is that of "
                           "request-sign-document-package"),
            "envelope_rule": "the operation.request envelope at sequence 2^64-1 with a session_id of 16 zero bytes",
            "frame_plaintext_limit": FRAME_PLAINTEXT_LIMIT,
            "smallest_refused_count": count,
            "admitted_envelope_length": len(envelope(count - 1)[1]),
            "refused_envelope_length": len(encoded),
            "refused_body_sha256_hex": sha256(cbor(body)).hex()}


def travel_corpus(_):
    """Section 9.4. One confirmed session per case. Plaintext envelopes in receive order."""
    # §9.4 selection masks. Image requests can also carry the document binding.
    portrait, signature, surname = 1, 2, 4
    binding_fields, text_fields, all_fields = 1792, 4092, 4095
    sid = b"synthetic-travel"
    op = b"synthetic-read-1"
    request = {"operation_id": op, "profile": "fi.refineid.card-status", "context": {},
               "action": "read_travel_document", "payload": {"fields": portrait | signature}, "expires_after_ms": 300000}
    status = {"travel": True, "card_travel": False, "card_present": False, "reader_attached": False,
              "certificate_fingerprint": bytes(32), "signing": "unavailable"}

    def envelope(seq, kind, body, session=sid):
        return cbor({"version": VERSION, "type": kind, "session_id": session,
                     "sequence": seq, "body": body}).hex()

    # Synthetic one-pixel grey JPEG. The single DC and AC codewords both encode zero.
    image = h("ffd8ffdb004300") + bytes([1]) * 64 + h("ffc0000b080001000101011100")
    for table in (0, 16):
        image += h("ffc40014") + bytes([table, 1]) + bytes(16)
    image += h("ffda0008010100003f003fffd9")
    cases = []

    confirmed = envelope(0, "session.ready", {
        "parameters": {"version": VERSION, "suite": SESSION_SUITE, "transport_profile": STREAM,
                       "candidate_id": CANDIDATE[STREAM], "grants_hash": bytes([136]) * 32},
        "nonce": bytes([153]) * 32, "display_name": "Scanner"})

    def case(name, outcome, *frames, available=True, fields=None, report=None, bound=None):
        first = envelope(1, "card.status", report or dict(status, travel=available))
        trace = {"name": name, "outcome": outcome,
                 "frames": [confirmed, first] + [envelope(i, *frame) for i, frame in enumerate(frames, 2)]}
        if fields is not None or bound is not None:
            payload = dict(request["payload"]) if fields is None else {"fields": fields}
            if bound is not None:
                payload["certificate_fingerprint"] = bound
            selection = dict(request, payload=payload)
            trace["request"] = envelope(1, "operation.request", selection)
        cases.append(trace)

    def progress(event, **counts):
        return "operation.progress", dict(operation_id=op, event=event, **counts)

    def chunk(**changes):
        body = dict(operation_id=op, field="portrait", offset=0, total=len(image), data=image)
        return "travel.chunk", dict(body, **changes)

    def completed(**fields):
        response = dict({"verification": "sod_hashes"}, **fields)
        return "operation.result", dict(operation_id=op, status="completed", response=response)

    def success(**changes):
        return completed(**dict({"portrait": len(image)}, **changes))

    consent = progress("consent_shown")
    started = progress("travel_read", accepted=1, total=len(image))
    end = progress("travel_read", accepted=len(image), total=len(image))
    ready = (consent, started, end)
    case("scanner-without-card", "completed", *ready, chunk(), success())
    leaf = sha256(b"synthetic authentication certificate")
    standalone = dict(status, card_present=True, certificate_fingerprint=leaf)
    bound_only = dict(standalone, travel=False, card_travel=True)
    both = dict(standalone, card_travel=True)
    case("standalone-beside-card", "completed", *ready, chunk(), success(), report=standalone)
    case("standalone-cannot-bind", "unsupported", report=standalone, bound=leaf)
    case("bound-cannot-scan-standalone", "unsupported", report=bound_only)
    case("bound-without-standalone", "completed", *ready, chunk(), success(), report=bound_only, bound=leaf)
    lost = ("card.status", dict(standalone, travel=False))
    unrelated = ("card.status", standalone)
    case("crossed-scanner-update", "rejected", lost, unrelated,
         ("operation.result", dict(operation_id=op, status="rejected", error="unsupported_parameter")),
         report=bound_only, bound=leaf)
    case("crossed-card-loss", "rejected", lost, ("card.status", status),
         ("operation.result", dict(operation_id=op, status="rejected", error="card_error")),
         report=bound_only, bound=leaf)
    case("crossed-card-return", "interrupted", lost, ("card.status", both),
         report=bound_only, bound=leaf)
    case("withdrawn-after-buffering", "violation", *ready, chunk(), lost, success(),
         report=bound_only, bound=leaf)
    case("status-after-admitted-withdrawal", "violation", consent, lost, ("card.status", status),
         ("operation.result", dict(operation_id=op, status="rejected", error="card_error")),
         report=bound_only, bound=leaf)
    case("both-can-bind", "completed", *ready, chunk(), success(), report=both, bound=leaf)
    case("both-can-scan-standalone", "completed", *ready, chunk(), success(), report=both)
    case("wrong-card", "card_error", report=both, bound=sha256(b"other card"))
    case("both-images", "completed", *ready, chunk(), chunk(field="signature"), success(signature=len(image)))
    details = dict(surname="SAMPLE", given_names="ALPHA BETA", date_of_birth="2000-02-29", sex="X",
                   personal_number="A1+2-3", nationality="UTO", issuing_country="UTO",
                   document_type="TD3", document_number="TEST123", date_of_expiry="2032-12-31")
    case("all-fields", "completed", *ready, chunk(), chunk(field="signature"),
         success(signature=len(image), **details), fields=all_fields)
    required = {key: value for key, value in details.items() if key not in ("given_names", "personal_number")}
    case("no-optional-values", "completed", *ready, chunk(), success(**required), fields=all_fields)
    # §9.4. Only the complete text selection carries DG7 availability.
    with_signature = dict(details, signature_available=True)
    case("text-only", "completed", *ready, completed(**with_signature), fields=text_fields)
    case("text-only-no-signature", "completed", *ready, completed(**details, signature_available=False),
         fields=text_fields, report=bound_only, bound=leaf)
    case("missing-availability", "violation", *ready, completed(**details), fields=text_fields)
    case("integer-availability", "violation", *ready, completed(**details, signature_available=1),
         fields=text_fields)
    case("text-availability", "violation", *ready, completed(**details, signature_available="true"),
         fields=text_fields)
    case("availability-on-all-fields", "violation", *ready, chunk(), chunk(field="signature"),
         success(signature=len(image), **with_signature), fields=all_fields)
    case("availability-on-surname", "violation", *ready, completed(surname="SAMPLE", signature_available=False),
         fields=surname)
    identity = {key: details[key] for key in ("issuing_country", "document_type", "document_number")}
    for image_bit, field in [(portrait, "portrait"), (signature, "signature")]:
        for mask, extra in [(image_bit, {}), (binding_fields | image_bit, identity)]:
            response = completed(**{field: len(image)}, **extra, signature_available=True)
            case(f"availability-on-image-{mask}", "violation", *ready, chunk(field=field), response, fields=mask)
    for name, key, invalid in [
            ("surname-filler", "surname", "SAMPLE<NAME"),
            ("given-names-spacing", "given_names", "ALPHA  BETA"),
            ("birth-not-leap", "date_of_birth", "1900-02-29"),
            ("unknown-sex", "sex", "<"),
            ("personal-number-filler", "personal_number", "A1<2"),
            ("lowercase-nationality", "nationality", "uto"),
            ("short-country", "issuing_country", "UT"),
            ("unknown-format", "document_type", "TD2"),
            ("document-number-symbol", "document_number", "TEST-123"),
            ("expiry-not-date", "date_of_expiry", "2032-04-31")]:
        case(name, "violation", *ready, completed(**dict(with_signature, **{key: invalid})), fields=text_fields)
    case("missing-surname", "violation", *ready, completed(), fields=surname)
    case("unselected-optional", "violation", *ready, completed(surname="SAMPLE", given_names="ALPHA"), fields=surname)
    case("unsupported", "unsupported", available=False)
    case("denied", "rejected", consent,
         ("operation.result", dict(operation_id=op, status="rejected", error="user_cancelled")))
    case("expired-in-transfer", "cancelled", *ready, chunk(),
         ("operation.result", dict(operation_id=op, status="cancelled", error="operation_expired")))
    case("interrupted", "disconnect", *ready, chunk())
    case("wrong-session", "violation", *ready, (*chunk(), bytes(SESSION_ID_SIZE)))
    case("wrong-operation", "violation", *ready, chunk(operation_id=bytes(len(op))))
    case("no-consent", "violation", end)
    case("incomplete-read", "violation", consent, started, chunk())
    case("changed-total", "violation", consent, started, progress("travel_read", accepted=2, total=2))
    case("repeated-count", "violation", consent, started, started)
    case("duplicate", "violation", *ready, chunk(), chunk())
    case("missing", "violation", *ready, success())
    case("wrong-order", "violation", *ready, chunk(field="signature"))
    case("wrong-offset", "violation", *ready, chunk(offset=1))
    case("oversized", "violation", *ready, chunk(total=1048577, data=bytes(8192)))
    case("bad-format", "violation", *ready, chunk(data=bytes(len(image))), success())
    case("length-mismatch", "violation", *ready, chunk(), success(portrait=1))
    case("extra-field", "violation", *ready, chunk(), success(surname="SAMPLE"))
    case("wrong-evidence", "violation", *ready, chunk(), success(verification="trusted"))
    return {"version": VERSION, "session_id": sid.hex(),
            "request": envelope(1, "operation.request", request), "cases": cases}


CORPORA = {
    "rapp-travel-v26.12.29.json": travel_corpus,
    "rapp-v26.12.29.json": main_corpus,
    "rapp-routing-v26.12.29.json": routing_corpus,
    "rapp-withdrawal-v26.12.29.json": withdrawal_corpus,
    "rapp-ble-sar-v26.12.29.json": ble_sar_corpus,
    "rapp-operation-v26.12.29.json": operation_corpus,
    "rapp-lifecycle-v26.12.29.json": lifecycle_corpus,
}


def render(d):
    return json.dumps(d, indent=2, ensure_ascii=False) + "\n"


def main():
    selftest()
    write = "--write" in sys.argv[1:]
    failed = False
    for name, derive in CORPORA.items():
        path = os.path.join(VECTORS, name)
        with open(path, encoding="utf-8") as f:
            text = f.read()
        derived = render(derive(copy.deepcopy(json.loads(text))))
        if derived == text:
            continue
        if write:
            with open(path, "w", encoding="utf-8") as f:
                f.write(derived)
            print(f"{name}: rewritten")
        else:
            print(f"{name}: differs from its derivation; run {GENERATOR} --write")
            failed = True
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
