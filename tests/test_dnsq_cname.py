"""CNAME parsing, offline: the takeover check needs the chain start (A9)."""

from __future__ import annotations

import struct

from lowhunt import dnsq, takeover


def encode(name: str) -> bytes:
    out = b""
    for label in name.split("."):
        out += bytes([len(label)]) + label.encode()
    return out + b"\x00"


def response(cname_target: str, qid: int = 0x1234) -> bytes:
    header = struct.pack(">HHHHHH", qid, 0x8180, 1, 1, 0, 0)
    question = encode("shop.example.com") + struct.pack(">HH", 5, 1)
    rdata = encode(cname_target)
    answer = (b"\xc0\x0c" + struct.pack(">HHIH", 5, 1, 60, len(rdata)) + rdata)
    return header + question + answer


def test_a_cname_answer_is_extracted():
    packet = response("acme.s3.amazonaws.com")
    assert dnsq.parse_cname_response(packet, 0x1234) == "acme.s3.amazonaws.com"


def test_a_wrong_transaction_id_is_ignored():
    assert dnsq.parse_cname_response(response("acme.github.io"), 0x9999) == ""


def test_a_response_without_a_cname_answers_nothing():
    header = struct.pack(">HHHHHH", 0x1234, 0x8180, 1, 0, 0, 0)
    question = encode("shop.example.com") + struct.pack(">HH", 1, 1)
    assert dnsq.parse_cname_response(header + question, 0x1234) == ""


def test_the_chain_start_feeds_the_classifier():
    target = dnsq.parse_cname_response(response("acme.s3.amazonaws.com"), 0x1234)
    assert takeover.classify(target) == "AWS S3"
