"""Pure-Python RFC 4880 OpenPGP ASCII-armor packet & subkey forensics."""

from __future__ import annotations

import base64
import hashlib
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from ghostprint.plugins.base import BaseAnalyzer, SignalCategory, SignalResult

_ARMOR_BLOCK_RE = re.compile(
    r"-----BEGIN PGP (?:PUBLIC KEY BLOCK|SIGNATURE|SIGNED MESSAGE)-----"
    r"(.*?)"
    r"-----END PGP (?:PUBLIC KEY BLOCK|SIGNATURE)-----",
    re.DOTALL,
)


@dataclass(frozen=True)
class PgpKeyProfile:
    """Extracted forensic profile of an OpenPGP public key or signed message."""

    primary_fingerprint: str = ""
    primary_created_utc: str = ""
    primary_algorithm: int = 0
    subkey_fingerprints: tuple[str, ...] = ()
    subkey_created_utc: tuple[str, ...] = ()
    user_ids: tuple[str, ...] = ()
    preferred_ciphers: tuple[int, ...] = ()
    preferred_hashes: tuple[int, ...] = ()
    preferred_compression: tuple[int, ...] = ()
    signature_timestamps_utc: tuple[str, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)


def _decode_armor_bytes(armored_text: str) -> bytes:
    lines = armored_text.strip().splitlines()
    b64_lines: list[str] = []
    in_body = False
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("-----BEGIN PGP "):
            in_body = False
            continue
        if stripped.startswith("-----END PGP "):
            break
        if not in_body:
            if stripped == "":
                in_body = True
                continue
            if ":" in stripped and not stripped.endswith("="):
                # Armor header line (e.g., Version:, Comment:)
                continue
            # HTML-stripped armor without blank separator line
            in_body = True
        if stripped.startswith("="):
            # CRC-24 checksum line
            break
        b64_lines.append(stripped)
    if not b64_lines:
        return b""
    return base64.b64decode("".join(b64_lines))


def _iter_packets(raw: bytes) -> list[tuple[int, bytes]]:
    packets: list[tuple[int, bytes]] = []
    idx = 0
    total = len(raw)
    while idx < total:
        ptag = raw[idx]
        idx += 1
        if not (ptag & 0x80):
            break
        if ptag & 0x40:
            # New format packet
            tag = ptag & 0x3F
            if idx >= total:
                break
            first = raw[idx]
            idx += 1
            if first < 192:
                length = first
            elif first < 224:
                if idx >= total:
                    break
                length = ((first - 192) << 8) + raw[idx] + 192
                idx += 1
            elif first == 255:
                if idx + 4 > total:
                    break
                length = int.from_bytes(raw[idx : idx + 4], "big")
                idx += 4
            else:
                # Partial body length unsupported in single-buffer parser
                break
        else:
            # Old format packet
            tag = (ptag >> 2) & 0x0F
            len_type = ptag & 0x03
            if len_type == 0:
                if idx >= total:
                    break
                length = raw[idx]
                idx += 1
            elif len_type == 1:
                if idx + 2 > total:
                    break
                length = int.from_bytes(raw[idx : idx + 2], "big")
                idx += 2
            elif len_type == 2:
                if idx + 4 > total:
                    break
                length = int.from_bytes(raw[idx : idx + 4], "big")
                idx += 4
            else:
                length = total - idx

        body = raw[idx : idx + length]
        idx += length
        packets.append((tag, body))
    return packets


def _v4_key_fingerprint(body: bytes) -> tuple[str, str, int]:
    if len(body) < 6 or body[0] != 4:
        return "", "", 0
    created_ts = int.from_bytes(body[1:5], "big")
    algo = body[5]
    created_iso = datetime.fromtimestamp(created_ts, tz=UTC).isoformat()
    prefix = b"\x99" + len(body).to_bytes(2, "big")
    fp = hashlib.sha1(prefix + body, usedforsecurity=False).hexdigest().upper()
    return fp, created_iso, algo


def _parse_sig_subpackets(
    sub_bytes: bytes,
) -> tuple[list[str], tuple[int, ...], tuple[int, ...], tuple[int, ...]]:
    sig_times: list[str] = []
    ciphers: tuple[int, ...] = ()
    hashes: tuple[int, ...] = ()
    comp: tuple[int, ...] = ()
    idx = 0
    total = len(sub_bytes)
    while idx < total:
        first = sub_bytes[idx]
        idx += 1
        if first < 192:
            sub_len = first
        elif first < 255:
            if idx >= total:
                break
            sub_len = ((first - 192) << 8) + sub_bytes[idx] + 192
            idx += 1
        else:
            if idx + 4 > total:
                break
            sub_len = int.from_bytes(sub_bytes[idx : idx + 4], "big")
            idx += 4
        if sub_len <= 0 or idx + sub_len > total:
            break
        sub_type = sub_bytes[idx] & 0x7F
        sub_data = sub_bytes[idx + 1 : idx + sub_len]
        idx += sub_len

        if sub_type == 2 and len(sub_data) == 4:
            ts = int.from_bytes(sub_data, "big")
            sig_times.append(datetime.fromtimestamp(ts, tz=UTC).isoformat())
        elif sub_type == 11:
            ciphers = tuple(sub_data)
        elif sub_type == 21:
            hashes = tuple(sub_data)
        elif sub_type == 22:
            comp = tuple(sub_data)
    return sig_times, ciphers, hashes, comp


def parse_openpgp_ascii_armor(armored_text: str) -> PgpKeyProfile:
    """Parse an ASCII-armored OpenPGP public key or signature into a PgpKeyProfile."""
    raw = _decode_armor_bytes(armored_text)
    if not raw:
        return PgpKeyProfile()

    primary_fp = ""
    primary_created = ""
    primary_algo = 0
    sub_fps: list[str] = []
    sub_created: list[str] = []
    user_ids: list[str] = []
    pref_ciphers: tuple[int, ...] = ()
    pref_hashes: tuple[int, ...] = ()
    pref_comp: tuple[int, ...] = ()
    sig_times: list[str] = []

    for tag, body in _iter_packets(raw):
        if tag == 6 and not primary_fp:
            primary_fp, primary_created, primary_algo = _v4_key_fingerprint(body)
        elif tag == 14:
            sfp, screated, _ = _v4_key_fingerprint(body)
            if sfp:
                sub_fps.append(sfp)
                sub_created.append(screated)
        elif tag == 13:
            uid = body.decode("utf-8", errors="replace").strip()
            if uid:
                user_ids.append(uid)
        elif tag == 2 and len(body) >= 6 and body[0] == 4:
            hashed_len = int.from_bytes(body[4:6], "big")
            hashed_end = 6 + hashed_len
            if hashed_end <= len(body):
                times, cph, hsh, cmp = _parse_sig_subpackets(body[6:hashed_end])
                sig_times.extend(times)
                if cph:
                    pref_ciphers = cph
                if hsh:
                    pref_hashes = hsh
                if cmp:
                    pref_comp = cmp

    return PgpKeyProfile(
        primary_fingerprint=primary_fp,
        primary_created_utc=primary_created,
        primary_algorithm=primary_algo,
        subkey_fingerprints=tuple(sub_fps),
        subkey_created_utc=tuple(sub_created),
        user_ids=tuple(user_ids),
        preferred_ciphers=pref_ciphers,
        preferred_hashes=pref_hashes,
        preferred_compression=pref_comp,
        signature_timestamps_utc=tuple(sig_times),
    )


class PgpForensicsAnalyzer(BaseAnalyzer):
    """Detect PGP identity continuity and vendor rebranding across aliases."""

    name = "pgp_forensics_analyzer"
    category = SignalCategory.PGP_OPSEC

    def analyze(self, subject_a: Any, subject_b: Any = None, **kwargs: Any) -> SignalResult:
        prof_a = parse_openpgp_ascii_armor(subject_a) if isinstance(subject_a, str) else subject_a
        prof_b = parse_openpgp_ascii_armor(subject_b) if isinstance(subject_b, str) else subject_b
        if not isinstance(prof_a, PgpKeyProfile) or not isinstance(prof_b, PgpKeyProfile):
            raise TypeError("PgpForensicsAnalyzer requires PgpKeyProfile or armored strings")

        reasons: list[str] = []
        score = 0.0
        rebranded = False

        if prof_a.primary_fingerprint and prof_a.primary_fingerprint == prof_b.primary_fingerprint:
            score = 1.0
            reasons.append(f"exact_primary_fingerprint:{prof_a.primary_fingerprint}")
            if set(prof_a.user_ids) != set(prof_b.user_ids) and prof_a.user_ids and prof_b.user_ids:
                rebranded = True
                reasons.append("vendor_rebrand_same_key_new_uid")

        shared_subs = set(prof_a.subkey_fingerprints) & set(prof_b.subkey_fingerprints)
        if shared_subs and score < 0.95:
            score = 0.95
            reasons.append(f"shared_subkey:{sorted(shared_subs)[0]}")

        if score == 0.0:
            pref_match = (
                bool(prof_a.preferred_ciphers)
                and prof_a.preferred_ciphers == prof_b.preferred_ciphers
                and prof_a.preferred_hashes == prof_b.preferred_hashes
            )
            if pref_match:
                # Weak corroborator alone to avoid false positives on stock GPG defaults
                score = 0.30
                reasons.append("identical_gpg_algorithm_preferences")

        return SignalResult(
            plugin_name=self.name,
            category=self.category,
            score=round(score, 4),
            explanation=(
                "PGP forensics: " + (", ".join(reasons) if reasons else "no cryptographic overlap")
            ),
            evidence={
                "reasons": reasons,
                "rebranded": rebranded,
                "fp_a": prof_a.primary_fingerprint,
                "fp_b": prof_b.primary_fingerprint,
            },
        )
