# Research Brief: PGP Identity & Subkey Forensics

## 1. Methodology
Darknet vendors frequently rebrand across markets by changing their alias and User ID while reusing or partially migrating OpenPGP keys:
- **RFC 4880 Packet Parsing:** Pure-Python binary parser for ASCII-armored OpenPGP blocks (`PUBLIC KEY BLOCK` and `SIGNATURE`). Extracts v4 primary key fingerprints (`SHA-1(0x99 || len_hi || len_lo || body)`), subkey creation timestamps, User IDs (Tag 13), and signature subpackets (Tag 2: creation time, preferred symmetric/hash/compression algorithms).
- **Rebranding Detection:** Exact primary fingerprint match across different User IDs proves cryptographic identity continuity. Shared subkey fingerprints or identical `(preferred_ciphers, preferred_hashes, preferred_compression)` + key-generation timestamp proximity provide secondary corroboration.

## 2. Edge Cases & False-Positive Scenarios
- **Default GPG Preferences:** Many users generate keys with stock GnuPG 2.x defaults, so identical preferred cipher/hash vectors *alone* are weak evidence (capped at `<= 0.35`) and must never trigger attribution without fingerprint or timestamp corroboration.
- **Malformed/Truncated Armor & CRC-24:** Keys copied from forums may lack the `=XXXX` CRC-24 checksum line or have whitespace wrapping; the parser strips armor headers and decodes base64 cleanly, failing gracefully on corrupt packets.
