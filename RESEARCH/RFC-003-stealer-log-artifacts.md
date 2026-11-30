# RFC-003: Stealer-Log Credential & Artifact Correlation (Passive)

## 1. Methodology
Extract passive host metadata from public stealer-log summaries (machine HWID hashes, OS build strings, browser profile paths, and local wallet extension IDs) without storing raw victim credentials or PII.

## 2. Legal Safety
Strictly passive IOC correlation on public breach metadata; PII/passwords are hashed or dropped in RAM.

## 3. False-Positive Failure Modes
- Default VM machine names (`DESKTOP-XXXX`, `WIN10-PRO`) collide across unrelated sandboxes; require multi-artifact overlap (HWID + wallet + timezone).
