"""Theoretical Detection, Correction, and Channel Bounds for CRS.

Provides closed-form coding-theory and stochastic-channel formulas while
strictly distinguishing guaranteed properties from conditional or empirical
estimates (CRS Specification Sections 13-23 & 34).
"""

from __future__ import annotations

from typing import Any, Dict, Optional, Union


def get_theoretical_detection(
    technique: str,
    error_type: str,
    error_param: Union[int, float, str, Any] = 1,
    crc_degree: int = 8,
    has_x_plus_1_factor: bool = True,
) -> Dict[str, Any]:
    """Retrieve theoretical detection/correction expectation and mathematical rationale.

    Returns dict with:
        'value': float in [0.0, 1.0] or None when no universal closed-form guarantee exists.
        'note': Concise derivation or limitation note.
    """
    tech = (technique or "").strip().lower()
    err = (error_type or "").strip().lower()

    param_int: Optional[int] = None
    try:
        if isinstance(error_param, (int, float)) and not isinstance(error_param, bool):
            param_int = int(error_param)
        elif isinstance(error_param, str) and error_param.strip().isdigit():
            param_int = int(error_param.strip())
    except (ValueError, TypeError):
        param_int = None

    if err in ("clean", "none", "0") or param_int == 0:
        return {
            "value": None,
            "note": "Clean transmission (0 bit errors injected; detection rate conditional on corruption is undefined).",
        }

    # 2D Rectangular Parity (d_min = 4)
    if "2d" in tech or "two_dim" in tech or "two-dim" in tech:
        if err == "single" or (err in ("multiple", "fixed_count") and param_int in (1, 2, 3)):
            return {
                "value": 1.0,
                "note": f"Full 2D parity has d_min = 4: all nonzero error patterns of weight <= 3 are 100% detectable.",
            }
        return {
            "value": None,
            "note": "Weight >= 4 errors may form undetectable rectangular patterns (e.g., 4-bit rectangle).",
        }

    # VRC / Simple Parity (d_min = 2)
    if "parity" in tech or "vrc" in tech:
        if err == "single":
            return {"value": 1.0, "note": "All single-bit errors invert parity (100% guaranteed, d_min = 2)."}
        if err in ("multiple", "fixed_count"):
            if param_int is not None:
                if param_int % 2 == 1:
                    return {
                        "value": 1.0,
                        "note": f"Odd number of bit flips ({param_int}) always inverts parity (100% guaranteed).",
                    }
                return {
                    "value": 0.0,
                    "note": f"Even number of bit flips ({param_int}) leaves parity invariant (0% detected; d_min = 2).",
                }
            return {"value": None, "note": "Depends on whether error weight is odd or even."}
        if err in ("burst", "stochastic_burst"):
            if param_int == 2:
                return {"value": 0.0, "note": "2-bit burst flips both endpoints (even weight = 2 -> 0% detected)."}
            return {"value": None, "note": "Stochastic interior produces mixed odd/even weights (~50% detected)."}
        if err in ("dense_burst", "consecutive_burst", "consecutive") and param_int is not None:
            val = 1.0 if param_int % 2 == 1 else 0.0
            return {
                "value": val,
                "note": f"Dense burst of length {param_int} flips exactly {param_int} bits ({'100%' if val else '0%'} detected).",
            }
        return {"value": None, "note": "No universal closed-form guarantee for this error pattern."}

    # SECDED Extended Hamming (8,4) (d_min = 4)
    if "secded" in tech or "8,4" in tech:
        if err == "single" or (err in ("multiple", "fixed_count") and param_int == 1):
            return {
                "value": 1.0,
                "note": "SECDED (8,4) has d_min = 4: 100% of single-bit errors per block are detected and corrected.",
            }
        if err in ("multiple", "fixed_count") and param_int == 2:
            return {
                "value": 1.0,
                "note": "SECDED (8,4) detects 100% of double-bit errors within a block as uncorrectable (no miscorrection).",
            }
        return {
            "value": None,
            "note": "Weight >= 3 errors per block have mixed detection, miscorrection, and undetected outcomes.",
        }

    # Hamming (7,4) (d_min = 3)
    if "hamming" in tech:
        if err == "single" or (err in ("multiple", "fixed_count") and param_int == 1):
            return {
                "value": 1.0,
                "note": "Hamming (7,4) has d_min = 3: 100% of single-bit errors per block are detected and corrected.",
            }
        if err in ("multiple", "fixed_count") and param_int == 2:
            return {
                "value": 1.0,
                "note": "Hamming (7,4) indicates a nonzero syndrome on 100% of 2-bit errors per block, BUT single-error decoding miscorrects 100% of them!",
            }
        return {
            "value": None,
            "note": "Weight >= 3 errors per block include undetectable nonzero codewords (weight 3, 4, 7).",
        }

    # CRC (Educational & Standardized)
    if "crc" in tech:
        r = crc_degree
        if err == "single":
            return {
                "value": 1.0,
                "note": "All single-bit errors are 100% detected for nontrivial generators with nonzero constant term.",
            }
        if err in ("multiple", "fixed_count"):
            if param_int is not None and param_int % 2 == 1 and has_x_plus_1_factor:
                return {
                    "value": 1.0,
                    "note": f"All odd-weight errors ({param_int}) are 100% detected because (x + 1) divides G(x).",
                }
            return {
                "value": None,
                "note": "Even-weight or arbitrary multi-bit detection depends on generator period and frame length.",
            }
        if err in ("burst", "stochastic_burst", "dense_burst", "consecutive_burst"):
            if param_int is not None:
                if param_int <= r:
                    return {
                        "value": 1.0,
                        "note": f"All nonzero bursts of length L <= r ({param_int} <= {r}) are 100% guaranteed detected.",
                    }
                if err in ("burst", "stochastic_burst") and param_int == r + 1:
                    val = 1.0 - (2.0 ** -(r - 1))
                    return {
                        "value": val,
                        "note": (
                            f"Under uniform random interior bits, burst length L = r + 1 ({param_int}) has "
                            f"expected detection probability 1 - 2^-(r-1) = {val * 100:.4f}% (conditional on model)."
                        ),
                    }
                if err in ("burst", "stochastic_burst"):
                    val = 1.0 - (2.0 ** -r)
                    return {
                        "value": val,
                        "note": (
                            f"Under uniform random interior bits, burst length L > r + 1 ({param_int}) has "
                            f"model-dependent approximation 1 - 2^-r = {val * 100:.4f}% (NOT a universal unconditional guarantee)."
                        ),
                    }
                return {
                    "value": None,
                    "note": "Dense (all-ones) burst detection for L > r depends deterministically on whether (x^L + 1)/(x + 1) is divisible by G(x).",
                }
            return {"value": None, "note": "Burst bound requires burst length specification."}
        return {"value": None, "note": "No universal closed-form guarantee for this error pattern."}

    # LRC (d_min = 2)
    if "lrc" in tech:
        if err == "single":
            return {"value": 1.0, "note": "All single-bit errors alter column parity (100% guaranteed)."}
        if err in ("burst", "stochastic_burst", "dense_burst", "consecutive_burst") and param_int is not None and param_int <= 8:
            return {"value": 1.0, "note": f"Bursts of length <= block_size ({param_int} <= 8) touch distinct columns (100% detected)."}
        return {"value": None, "note": "Column-only LRC misses even flips in the same column; no universal closed form."}

    # Internet Checksum
    if "checksum" in tech or "rfc1071" in tech:
        if err == "single":
            return {"value": 1.0, "note": "All single-bit errors change the 1's-complement word sum (100% guaranteed)."}
        return {
            "value": None,
            "note": "Word reordering and carry-compensating flips prevent a universal closed-form multi-bit detection bound.",
        }

    return {"value": None, "note": "No established closed-form theoretical bound."}
