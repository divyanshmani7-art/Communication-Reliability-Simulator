"""Cryptographic Integrity Laboratory — Accidental Error Detection vs Authentication.

Implements CRS Specification Section 40:
Compares:
1. Parity (VRC, even)
2. Standardized CRC-32/ISO-HDLC
3. 16-bit Internet Checksum (RFC 1071)
4. SHA-256 (standard-library `hashlib.sha256`)
5. HMAC-SHA-256 (standard-library `hmac.new` + constant-time `hmac.compare_digest`)

Demonstrates all 6 required educational scenarios on synthetic messages with
ephemeral demonstration keys (NO real secrets stored; NO custom crypto primitives):
1. Accidental single-bit modification (all 5 mechanisms detect).
2. Deliberate modification with recomputed unkeyed checksum/CRC (Parity, CRC,
   and Internet Checksum are completely bypassed!).
3. SHA-256 verification against a trusted out-of-band expected digest (detects tampering).
4. Untrusted SHA-256 digest (attacker modifies message AND recomputes hash ->
   unkeyed digest fails to establish origin authentication!).
5. HMAC-SHA-256 verification with shared secret key (authenticates genuine message).
6. HMAC-SHA-256 rejection when message is altered without knowing the shared secret key.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from typing import Any, Dict, List, Optional

from algorithms.checksum import internet_checksum_bytes
from algorithms.crc import STANDARD_CRC_CONFIGS, crc_table_driven
from algorithms.parity import compute_parity_bit
from core.validation import bytes_to_bits

SECURITY_CONCEPTS: Dict[str, str] = {
    "error_detection": (
        "Protects against accidental random or burst noise during transmission (e.g., Parity, "
        "Checksum, CRC). Uses public unkeyed algorithms; offers ZERO resistance against an active adversary."
    ),
    "integrity": (
        "Assurance that data has not been altered in transit or storage. Unkeyed cryptographic "
        "hashes (SHA-256) verify integrity ONLY when the reference digest is obtained over a trusted channel."
    ),
    "authentication": (
        "Assurance of BOTH data integrity AND origin authenticity using a secret key (HMAC-SHA-256) "
        "or digital signature. An attacker without the key cannot forge a valid tag for a modified message."
    ),
    "keyed_vs_unkeyed": (
        "Unkeyed functions (Parity, Checksum, CRC, SHA-256) can be recomputed by anyone. "
        "Keyed MACs (HMAC-SHA-256) require knowledge of a shared secret key."
    ),
    "collision_resistance": (
        "SHA-256 is designed so finding two distinct inputs with the same digest is computationally "
        "infeasible. CRC and Internet Checksum are linear/algebraic and trivial to collide deliberately."
    ),
    "crc_not_adversarial": (
        "Because CRC is linear over GF(2), an attacker can modify a payload and immediately recompute "
        "a valid CRC (or craft an error polynomial divisible by G(x)) in microseconds."
    ),
    "hmac_no_confidentiality": (
        "HMAC-SHA-256 authenticates a plaintext message; it does NOT encrypt the message or hide its contents."
    ),
    "hmac_no_replay_protection": (
        "HMAC alone does not stop an attacker from re-sending an older validly authenticated message; "
        "replay resistance requires sequence numbers, nonces, or timestamps inside the authenticated payload."
    ),
    "hmac_no_non_repudiation": (
        "Because both sender and receiver share the same symmetric secret key, either party could produce "
        "a valid HMAC tag; third-party non-repudiation requires asymmetric digital signatures."
    ),
}


def _flip_single_bit(data: bytes, byte_index: int = 0, bit_mask: int = 0x01) -> bytes:
    if not data:
        return b"\x01"
    arr = bytearray(data)
    idx = byte_index % len(arr)
    arr[idx] ^= bit_mask
    return bytes(arr)


def compute_integrity_tags(message: bytes, secret_key: bytes) -> Dict[str, str]:
    """Compute Parity, Internet Checksum, CRC-32/ISO-HDLC, SHA-256, and HMAC-SHA-256 tags."""
    bits = bytes_to_bits(message) if message else "0"
    parity_bit = compute_parity_bit(bits, mode="even")
    chk16 = internet_checksum_bytes(message)
    crc32 = crc_table_driven(message, STANDARD_CRC_CONFIGS["CRC-32/ISO-HDLC"])
    sha256_hex = hashlib.sha256(message).hexdigest()
    hmac_hex = hmac.new(secret_key, message, hashlib.sha256).hexdigest()

    return {
        "vrc_even_parity": parity_bit,
        "internet_checksum_16": f"0x{chk16:04X}",
        "crc32_iso_hdlc": f"0x{crc32:08X}",
        "sha256": sha256_hex,
        "hmac_sha256": hmac_hex,
    }


def verify_hmac_sha256(message: bytes, secret_key: bytes, tag_hex: str) -> bool:
    """Verify HMAC-SHA-256 using constant-time `hmac.compare_digest`."""
    expected = hmac.new(secret_key, message, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, tag_hex)


def run_integrity_laboratory(
    message_text: str = "Transfer $100 to Account #4021",
    tampered_text: str = "Transfer $999 to Account #9999",
    *,
    demo_key_hex: Optional[str] = None,
) -> Dict[str, Any]:
    """Execute all 6 mandatory cryptographic integrity vs error-detection scenarios."""
    msg_bytes = message_text.encode("utf-8")
    tampered_bytes = tampered_text.encode("utf-8")
    if tampered_bytes == msg_bytes:
        tampered_bytes = msg_bytes + b" [TAMPERED]"
        tampered_text = tampered_bytes.decode("utf-8", errors="replace")

    if demo_key_hex is not None:
        secret_key = bytes.fromhex(demo_key_hex)
        key_source = "caller_supplied_ephemeral_demo_key"
    else:
        secret_key = secrets.token_bytes(32)
        key_source = "ephemeral_random_256bit_demo_key"

    orig_tags = compute_integrity_tags(msg_bytes, secret_key)

    # Scenario 1: Accidental single-bit flip (tags NOT recomputed)
    accidental_bytes = _flip_single_bit(msg_bytes, byte_index=0, bit_mask=0x01)
    acc_tags = compute_integrity_tags(accidental_bytes, secret_key)
    scenario_1 = {
        "id": 1,
        "title": "Accidental Single-Bit Corruption",
        "threat_model": "Random physical channel noise (no adversary recomputing tags).",
        "results": {
            "vrc_detected": acc_tags["vrc_even_parity"] != orig_tags["vrc_even_parity"],
            "internet_checksum_detected": acc_tags["internet_checksum_16"] != orig_tags["internet_checksum_16"],
            "crc32_detected": acc_tags["crc32_iso_hdlc"] != orig_tags["crc32_iso_hdlc"],
            "sha256_detected": not hmac.compare_digest(acc_tags["sha256"], orig_tags["sha256"]),
            "hmac_sha256_detected": not verify_hmac_sha256(accidental_bytes, secret_key, orig_tags["hmac_sha256"]),
        },
        "takeaway": "All 5 mechanisms detect an accidental single-bit flip when tags are not forged.",
    }

    # Scenario 2: Deliberate modification + attacker recomputes unkeyed Parity, Checksum, CRC-32
    forged_tags = compute_integrity_tags(tampered_bytes, secret_key)
    scenario_2 = {
        "id": 2,
        "title": "Deliberate Tampering with Recomputed Unkeyed Checksum/CRC",
        "threat_model": "Active adversary alters payload and recomputes public Parity, Checksum, and CRC-32.",
        "forged_unkeyed_tags": {
            "vrc_even_parity": forged_tags["vrc_even_parity"],
            "internet_checksum_16": forged_tags["internet_checksum_16"],
            "crc32_iso_hdlc": forged_tags["crc32_iso_hdlc"],
        },
        "results": {
            "vrc_accepts_tampered_message": True,
            "internet_checksum_accepts_tampered_message": True,
            "crc32_accepts_tampered_message": True,
        },
        "takeaway": (
            "Parity, Internet Checksum, and CRC-32 ALL accept the forged message because anyone "
            "can recompute an unkeyed check value. Error detection is NOT security."
        ),
    }

    # Scenario 3: SHA-256 verification using a trusted out-of-band expected digest
    trusted_sha_match = hmac.compare_digest(
        hashlib.sha256(tampered_bytes).hexdigest(), orig_tags["sha256"]
    )
    scenario_3 = {
        "id": 3,
        "title": "SHA-256 Verification with Trusted Out-of-Band Digest",
        "threat_model": "Receiver holds authentic SHA-256 digest from a trusted channel.",
        "expected_trusted_sha256": orig_tags["sha256"],
        "computed_tampered_sha256": forged_tags["sha256"],
        "tampering_detected": not trusted_sha_match,
        "takeaway": "SHA-256 reliably detects tampering when the expected digest itself cannot be altered.",
    }

    # Scenario 4: Untrusted SHA-256 digest (attacker modifies message AND replaces digest in transit)
    attacker_supplied_sha = hashlib.sha256(tampered_bytes).hexdigest()
    untrusted_sha_accepts = hmac.compare_digest(
        hashlib.sha256(tampered_bytes).hexdigest(), attacker_supplied_sha
    )
    scenario_4 = {
        "id": 4,
        "title": "Failure of Untrusted SHA-256 Digest to Authenticate Origin",
        "threat_model": "Adversary replaces BOTH message and unkeyed SHA-256 digest on an untrusted channel.",
        "attacker_digest": attacker_supplied_sha,
        "receiver_accepts_forged_pair": untrusted_sha_accepts,
        "takeaway": "An unkeyed hash transmitted alongside the message does NOT prove who created it.",
    }

    # Scenario 5: HMAC-SHA-256 verification on genuine intact message with shared secret key
    hmac_valid_orig = verify_hmac_sha256(msg_bytes, secret_key, orig_tags["hmac_sha256"])
    scenario_5 = {
        "id": 5,
        "title": "HMAC-SHA-256 Authentication of Genuine Message",
        "threat_model": "Sender and receiver share an ephemeral secret key.",
        "hmac_tag": orig_tags["hmac_sha256"],
        "verified": hmac_valid_orig,
        "takeaway": "Constant-time `hmac.compare_digest` confirms both integrity and key-holder authenticity.",
    }

    # Scenario 6: HMAC-SHA-256 failure when message changes without knowing the shared secret key
    attacker_wrong_key = secrets.token_bytes(32)
    forged_hmac_attempt = hmac.new(attacker_wrong_key, tampered_bytes, hashlib.sha256).hexdigest()
    hmac_rejects_orig_tag = not verify_hmac_sha256(tampered_bytes, secret_key, orig_tags["hmac_sha256"])
    hmac_rejects_forged_tag = not verify_hmac_sha256(tampered_bytes, secret_key, forged_hmac_attempt)
    scenario_6 = {
        "id": 6,
        "title": "HMAC-SHA-256 Rejection of Tampered Message Without Secret Key",
        "threat_model": "Adversary modifies message and either keeps original tag or forges tag with wrong key.",
        "rejects_reused_original_tag": hmac_rejects_orig_tag,
        "rejects_forged_wrong_key_tag": hmac_rejects_forged_tag,
        "takeaway": "Without the shared secret key, the adversary cannot forge a valid HMAC-SHA-256 tag.",
    }

    return {
        "message_text": message_text,
        "tampered_text": tampered_text,
        "key_source": key_source,
        "key_length_bits": len(secret_key) * 8,
        "original_tags": orig_tags,
        "scenarios": [scenario_1, scenario_2, scenario_3, scenario_4, scenario_5, scenario_6],
        "security_concepts": SECURITY_CONCEPTS,
        "disclaimer": (
            "Educational local laboratory using standard-library hashlib/hmac with ephemeral "
            "synthetic keys. Not a production cryptographic library or exploitation tool."
        ),
    }
