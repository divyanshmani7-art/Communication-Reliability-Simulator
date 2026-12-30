# Security & Cryptographic Integrity Laboratory

## 1. Error Detection vs Integrity vs Authentication

A core pedagogical objective of CRS (`integrity/integrity_comparison.py`) is demonstrating why data-link and transport error-control codes cannot replace cryptographic security:

| Mechanism | Keyed? | Accidental Noise | Active Adversary Recomputing Tag | Origin Authentication | Confidentiality | Replay Protection |
|---|---|---|---|---|---|---|
| **VRC Parity** | No | Odd weights only | Bypassed trivially | No | No | No |
| **RFC 1071 Checksum** | No | Most random errors | Bypassed trivially | No | No | No |
| **CRC-32/ISO-HDLC** | No | Strong burst/noise | Bypassed trivially (linear over GF(2)) | No | No | No |
| **SHA-256** | No | Cryptographic strength | Detects tampering ONLY if expected digest comes from a trusted channel | No (unkeyed) | No | No |
| **HMAC-SHA-256** | Yes (shared secret) | Cryptographic strength | Resists forgery without secret key | Yes (between key holders) | No | No (needs nonce/seq) |

## 2. Six Demonstrated Scenarios

1. **Accidental Single-Bit Flip:** All 5 mechanisms detect an un-forged single-bit flip.
2. **Deliberate Modification + Recomputed Unkeyed Tags:** Attacker alters message and recomputes Parity, Internet Checksum, and CRC-32 $\to$ all three unkeyed error detectors accept the forged message.
3. **SHA-256 with Trusted Out-of-Band Digest:** Receiver compares computed digest against a trusted reference $\to$ tampering detected reliably.
4. **Untrusted SHA-256 Digest:** Attacker replaces BOTH message and unkeyed SHA-256 digest in transit $\to$ receiver accepts forged pair; unkeyed hash does not establish origin authentication.
5. **HMAC-SHA-256 Valid Verification:** Receiver verifies genuine message using shared ephemeral key via constant-time `hmac.compare_digest` $\to$ authenticated.
6. **HMAC-SHA-256 Tampered Rejection:** Attacker alters message without knowing the shared secret key (keeping original tag or signing with wrong key) $\to$ rejected.

## 3. Threat-Model Boundaries & Security Precautions

- Uses Python standard-library `hashlib.sha256`, `hmac.new`, `hmac.compare_digest`, and `secrets.token_bytes` exclusively — no custom cryptographic primitives, no stored real secrets.
- **What HMAC-SHA-256 does NOT provide:**
  - **Confidentiality:** Plaintext remains readable; requires encryption (e.g., AEAD).
  - **Replay protection:** Valid old `(message, tag)` pairs can be replayed unless fresh nonces, sequence numbers, or timestamps are bound inside the authenticated input.
  - **Non-repudiation:** Both parties hold the symmetric key; third-party non-repudiation requires asymmetric digital signatures.
- **Web Application Security (`web/app.py`, `web/static/js/app.js`):** Localhost-only default binding (`127.0.0.1`), `debug=False`, 10 MB upload bound, filename sanitization, path-traversal checks, XSS escaping via `escapeHtml()`, and single-user local operation assumption.
