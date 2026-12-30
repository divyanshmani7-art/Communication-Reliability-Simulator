"""CRS Algorithm Library Registry and Unified Factory.

Pure Python (standard library only). Exposes every supported error-control
algorithm behind the `ErrorControlAlgorithm` contract.
"""

from __future__ import annotations

from typing import Any, Dict, List

from algorithms.base import ErrorControlAlgorithm
from algorithms.parity import VRCAlgorithm
from algorithms.lrc import LRCAlgorithm
from algorithms.two_dim_parity import TwoDimParityAlgorithm
from algorithms.checksum import InternetChecksumAlgorithm
from algorithms.crc import EducationalCRCAlgorithm, StandardCRCAlgorithm, STANDARD_CRC_CONFIGS
from algorithms.hamming import Hamming74Algorithm
from algorithms.secded import SECDEDAlgorithm

ALGORITHM_CATALOG: List[Dict[str, Any]] = [
    {
        "id": "vrc",
        "name": "Vertical Redundancy Check (VRC)",
        "category": "Error Detection",
        "d_min": 2,
        "supports_correction": False,
        "default_params": {"mode": "even"},
    },
    {
        "id": "lrc",
        "name": "Longitudinal Redundancy Check (LRC)",
        "category": "Error Detection",
        "d_min": 2,
        "supports_correction": False,
        "default_params": {"block_size": 8, "parity_mode": "even"},
    },
    {
        "id": "two_dim_parity",
        "name": "Two-Dimensional Parity",
        "category": "Error Detection / 1-bit Correction",
        "d_min": 4,
        "supports_correction": True,
        "default_params": {"col_size": 8, "correction_mode": False},
    },
    {
        "id": "internet_checksum",
        "name": "Internet Checksum (RFC 1071)",
        "category": "Arithmetic Checksum",
        "d_min": 2,
        "supports_correction": False,
        "default_params": {"word_size": 16},
    },
    {
        "id": "crc_edu",
        "name": "Educational CRC (GF(2) Division)",
        "category": "Polynomial Code",
        "d_min": None,
        "supports_correction": False,
        "default_params": {"generator": "100000111"},
    },
    {
        "id": "crc_std",
        "name": "Standardized Parameterized CRC",
        "category": "Standardized Polynomial Code",
        "d_min": None,
        "supports_correction": False,
        "default_params": {"preset": "CRC-32/ISO-HDLC", "implementation": "table"},
    },
    {
        "id": "hamming74",
        "name": "Hamming (7,4)",
        "category": "Forward Error Correction",
        "d_min": 3,
        "supports_correction": True,
        "default_params": {},
    },
    {
        "id": "secded",
        "name": "Extended Hamming (8,4) SECDED",
        "category": "Forward Error Correction (SEC-DED)",
        "d_min": 4,
        "supports_correction": True,
        "default_params": {},
    },
]


def list_algorithms() -> List[Dict[str, Any]]:
    """Return metadata entries for all supported CRS algorithms."""
    return [dict(item) for item in ALGORITHM_CATALOG]


def create_algorithm(algorithm_id: str, **params: Any) -> ErrorControlAlgorithm:
    """Instantiate a CRS `ErrorControlAlgorithm` by canonical ID or common alias."""
    norm = algorithm_id.strip().lower().replace("-", "_").replace(" ", "_")

    if norm in ("vrc", "parity", "vrc_parity", "vrc_/_parity", "parity_check"):
        return VRCAlgorithm(mode=str(params.get("mode", "even")))
    if norm in ("lrc", "longitudinal_redundancy_check"):
        return LRCAlgorithm(
            block_size=int(params.get("block_size", 8)),
            parity_mode=str(params.get("parity_mode", "even")),
        )
    if norm in ("two_dim_parity", "2d_parity", "2d", "two_dimensional_parity"):
        return TwoDimParityAlgorithm(
            col_size=int(params.get("col_size", 8)),
            correction_mode=bool(params.get("correction_mode", False)),
        )
    if norm in ("internet_checksum", "checksum", "rfc1071", "checksum_16", "checksum_8"):
        default_ws = 8 if norm == "checksum_8" else 16
        return InternetChecksumAlgorithm(word_size=int(params.get("word_size", default_ws)))
    if norm in ("crc_edu", "educational_crc", "crc", "crc_8", "crc8", "crc_4", "crc4"):
        gen = params.get("generator", "10011" if norm in ("crc_4", "crc4") else "100000111")
        return EducationalCRCAlgorithm(generator=str(gen))
    if norm in (
        "crc_std",
        "standard_crc",
        "crc_8/smbus",
        "crc_16/ibm_3740",
        "crc_16/ccitt_false",
        "crc_32/iso_hdlc",
        "crc32",
    ):
        preset = params.get("preset")
        if preset is None:
            if "smbus" in norm:
                preset = "CRC-8/SMBUS"
            elif "16" in norm:
                preset = "CRC-16/IBM-3740"
            else:
                preset = "CRC-32/ISO-HDLC"
        return StandardCRCAlgorithm(
            preset=str(preset),
            implementation=str(params.get("implementation", "table")),
        )
    if norm in ("hamming", "hamming74", "hamming_74", "hamming_(7,4)"):
        return Hamming74Algorithm()
    if norm in ("secded", "hamming84", "extended_hamming", "hamming_(8,4)"):
        return SECDEDAlgorithm()

    raise ValueError(
        f"Unknown algorithm '{algorithm_id}'. Available IDs: {[a['id'] for a in ALGORITHM_CATALOG]}."
    )


__all__ = [
    "ErrorControlAlgorithm",
    "VRCAlgorithm",
    "LRCAlgorithm",
    "TwoDimParityAlgorithm",
    "InternetChecksumAlgorithm",
    "EducationalCRCAlgorithm",
    "StandardCRCAlgorithm",
    "STANDARD_CRC_CONFIGS",
    "Hamming74Algorithm",
    "SECDEDAlgorithm",
    "ALGORITHM_CATALOG",
    "list_algorithms",
    "create_algorithm",
]
