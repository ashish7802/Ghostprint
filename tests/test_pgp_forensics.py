"""Unit tests for OpenPGP packet parser and vendor rebranding detector."""

from __future__ import annotations

import base64

from ghostprint.plugins.pgp_forensics.parser import (
    PgpForensicsAnalyzer,
    parse_openpgp_ascii_armor,
)


def _encode_new_packet(tag: int, body: bytes) -> bytes:
    header = bytes([0xC0 | (tag & 0x3F), len(body)])
    return header + body


def _build_synthetic_pgp_key(
    created_ts: int,
    uid: str,
    subkey_ts: int,
    ciphers: bytes = b"\x09\x08\x07",
) -> str:
    # Tag 6: v4 RSA key
    pub_body = b"\x04" + created_ts.to_bytes(4, "big") + b"\x01" + b"\xaa" * 16
    # Tag 13: User ID
    uid_body = uid.encode("utf-8")
    # Tag 2: v4 self-signature with subpacket 2 (sig time) and 11 (preferred ciphers)
    sub_time = bytes([5, 2]) + (created_ts + 60).to_bytes(4, "big")
    sub_ciph = bytes([1 + len(ciphers), 11]) + ciphers
    subpackets = sub_time + sub_ciph
    sig_body = b"\x04\x13\x01\x08" + len(subpackets).to_bytes(2, "big") + subpackets + b"\x00\x00"
    # Tag 14: v4 Subkey
    subkey_body = b"\x04" + subkey_ts.to_bytes(4, "big") + b"\x01" + b"\xbb" * 16

    raw = (
        _encode_new_packet(6, pub_body)
        + _encode_new_packet(13, uid_body)
        + _encode_new_packet(2, sig_body)
        + _encode_new_packet(14, subkey_body)
    )
    b64 = base64.encodebytes(raw).decode("ascii")
    return f"-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n{b64}-----END PGP PUBLIC KEY BLOCK-----\n"


def test_parse_openpgp_extracts_fingerprint_subkey_uid_and_prefs() -> None:
    armor = _build_synthetic_pgp_key(1700000000, "ShadowVendor <shadow@onion>", 1700000100)
    profile = parse_openpgp_ascii_armor(armor)

    assert len(profile.primary_fingerprint) == 40
    assert profile.user_ids == ("ShadowVendor <shadow@onion>",)
    assert len(profile.subkey_fingerprints) == 1
    assert profile.preferred_ciphers == (9, 8, 7)
    assert len(profile.signature_timestamps_utc) == 1


def test_pgp_analyzer_detects_rebranding_on_same_key() -> None:
    key_a = _build_synthetic_pgp_key(1700000000, "OldAlias <old@onion>", 1700000100)
    key_b = _build_synthetic_pgp_key(1700000000, "NewAlias <new@onion>", 1700000100)

    analyzer = PgpForensicsAnalyzer()
    res = analyzer.analyze(key_a, key_b)

    assert res.score == 1.0
    assert res.evidence["rebranded"] is True
    assert "vendor_rebrand_same_key_new_uid" in res.evidence["reasons"]
