"""Two-Dimensional Rectangular Parity Check (Full Product Code).

Mathematical Properties (CRS Specification Section 16):
- Organizes payload into R rows x C columns (`col_size`, default 8 bits),
  appending trailing-zero padding when `len(payload) % col_size != 0`.
- Appends 1 even-parity bit to each data row (row parity).
- Appends 1 column-parity row of length C plus 1 bottom-right corner parity bit
  (even parity of row parities == even parity of column parities).
- Frame layout (row-major):
    Row 0 (C data bits + P_row0), ..., Row R-1 (C data bits + P_row{R-1}),
    Column Parity Row (C col-parity bits + P_corner).
  Total encoded length: (R + 1) * (C + 1).
- Minimum Hamming distance: d_min = 4.
- Detection-only mode: guarantees detection of every nonzero error pattern of
  weight <= 3 (1, 2, or 3 bit flips anywhere in the matrix including parity).
- Correction mode: uniquely localizes and corrects every single-bit error (at
  the intersection of 1 failing row and 1 failing column). NOTE: an apparent
  single-bit syndrome does NOT prove only 1 bit flipped (for example, certain
  3-bit patterns produce a 1-row, 1-column syndrome and cause miscorrection!).
- Known undetectable patterns: 4-bit rectangular patterns at (r1,c1), (r1,c2),
  (r2,c1), (r2,c2) leave every row and column parity unchanged.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from algorithms.base import ErrorControlAlgorithm
from core.models import (
    AlgorithmConfig,
    EncodedFrame,
    ReceiverResult,
    ReceiverStatus,
    TransmittedFrame,
)
from core.validation import validate_binary_string, validate_positive_int


def pad_to_block_size(data: str, col_size: int = 8) -> Tuple[str, int]:
    """Pad binary data with trailing '0' bits so length is a multiple of `col_size`."""
    validate_binary_string(data, allow_empty=False, field_name="data")
    validate_positive_int(col_size, "col_size", min_val=1, max_val=256)
    remainder = len(data) % col_size
    if remainder != 0:
        padding_needed = col_size - remainder
        return data + ("0" * padding_needed), padding_needed
    return data, 0


def encode_2d_parity(data: str, col_size: int = 8) -> Tuple[str, Dict[str, Any]]:
    """Encode binary data using full two-dimensional rectangular even parity."""
    padded_data, pad_count = pad_to_block_size(data, col_size)
    num_rows = len(padded_data) // col_size

    rows: List[str] = [
        padded_data[i * col_size : (i + 1) * col_size] for i in range(num_rows)
    ]
    row_parities: List[str] = ["0" if row.count("1") % 2 == 0 else "1" for row in rows]

    col_parities: List[str] = []
    for c in range(col_size):
        col_ones = sum(1 for r in range(num_rows) if rows[r][c] == "1")
        col_parities.append("0" if col_ones % 2 == 0 else "1")
    col_parity_block = "".join(col_parities)

    corner_bit = "0" if row_parities.count("1") % 2 == 0 else "1"

    frame_parts = [rows[r] + row_parities[r] for r in range(num_rows)]
    frame_parts.append(col_parity_block + corner_bit)
    protected_frame = "".join(frame_parts)

    payload_positions: List[int] = []
    row_width = col_size + 1
    placed = 0
    for r in range(num_rows):
        for c in range(col_size):
            if placed < len(data):
                payload_positions.append(r * row_width + c)
                placed += 1

    details = {
        "col_size": col_size,
        "num_rows": num_rows,
        "original_payload_length": len(data),
        "pad_count": pad_count,
        "data_rows": rows,
        "row_parities": row_parities,
        "col_parities": col_parities,
        "corner_bit": corner_bit,
        "redundancy_bits": len(protected_frame) - len(padded_data),
        "total_added_bits": len(protected_frame) - len(data),
        "protected_frame": protected_frame,
        "matrix_rows": frame_parts,
        "payload_bit_positions": tuple(payload_positions),
    }
    return protected_frame, details


def check_2d_parity(
    frame: str,
    col_size: int = 8,
    attempt_correction: bool = False,
    original_payload_length: Optional[int] = None,
) -> Tuple[bool, Dict[str, Any]]:
    """Verify (and optionally attempt 1-bit correction on) a 2D parity frame."""
    validate_binary_string(frame, allow_empty=False, field_name="frame")
    validate_positive_int(col_size, "col_size", min_val=1, max_val=256)

    row_width = col_size + 1
    if len(frame) < 2 * row_width or len(frame) % row_width != 0:
        return False, {
            "is_valid": False,
            "error_message": (
                f"Frame length {len(frame)} must be a multiple of row width {row_width} "
                f"and at least {2 * row_width} bits."
            ),
        }

    total_matrix_rows = len(frame) // row_width
    num_data_rows = total_matrix_rows - 1
    matrix_rows = [
        frame[i * row_width : (i + 1) * row_width] for i in range(total_matrix_rows)
    ]

    failed_rows = [r for r in range(total_matrix_rows) if matrix_rows[r].count("1") % 2 != 0]
    failed_cols = [
        c
        for c in range(row_width)
        if sum(1 for r in range(total_matrix_rows) if matrix_rows[r][c] == "1") % 2 != 0
    ]

    row_syndrome = "".join("1" if r in failed_rows else "0" for r in range(total_matrix_rows))
    col_syndrome = "".join("1" if c in failed_cols else "0" for c in range(row_width))

    is_valid = len(failed_rows) == 0 and len(failed_cols) == 0
    single_error_coord: Optional[Tuple[int, int]] = None
    correction_attempted = False
    corrected_frame = frame
    corrected_position: Optional[int] = None

    if len(failed_rows) == 1 and len(failed_cols) == 1:
        single_error_coord = (failed_rows[0], failed_cols[0])
        if attempt_correction:
            r_err, c_err = single_error_coord
            corrected_position = r_err * row_width + c_err
            chars = list(frame)
            chars[corrected_position] = "1" if chars[corrected_position] == "0" else "0"
            corrected_frame = "".join(chars)
            correction_attempted = True

    # Extract payload bits from (possibly corrected) matrix
    source_rows = [
        corrected_frame[i * row_width : (i + 1) * row_width]
        for i in range(total_matrix_rows)
    ]
    extracted_padded = "".join(source_rows[r][:col_size] for r in range(num_data_rows))
    if original_payload_length is not None:
        if original_payload_length < 0 or original_payload_length > len(extracted_padded):
            return False, {
                "is_valid": False,
                "error_message": (
                    f"Negotiated original_payload_length ({original_payload_length}) exceeds "
                    f"data capacity ({len(extracted_padded)})."
                ),
            }
        decoded_payload = extracted_padded[:original_payload_length]
    else:
        decoded_payload = extracted_padded

    details = {
        "is_valid": is_valid,
        "col_size": col_size,
        "num_data_rows": num_data_rows,
        "matrix_rows": matrix_rows,
        "failed_rows": failed_rows,
        "failed_cols": failed_cols,
        "row_syndrome": row_syndrome,
        "col_syndrome": col_syndrome,
        "single_error_coord": single_error_coord,
        "correction_attempted": correction_attempted,
        "corrected_position": corrected_position,
        "corrected_frame": corrected_frame,
        "decoded_payload": decoded_payload,
        "error_count_estimate": max(len(failed_rows), len(failed_cols)),
    }
    return is_valid, details


def format_2d_matrix_display(details: Dict[str, Any]) -> str:
    """Format the 2D parity matrix and syndromes as an ASCII grid."""
    if "matrix_rows" not in details:
        return "No matrix structure available."

    rows = details["matrix_rows"]
    col_size = details["col_size"]
    failed_rows = set(details.get("failed_rows", []))
    failed_cols = set(details.get("failed_cols", []))

    lines = [
        "=" * 64,
        " TWO-DIMENSIONAL RECTANGULAR PARITY (d_min = 4)",
        "=" * 64,
        "       " + " ".join(f"C{c}" for c in range(col_size)) + " | RowP",
        "     +" + "-" * (col_size * 3 + 1) + "+------",
    ]
    for r in range(len(rows) - 1):
        row_data = "  ".join(rows[r][:col_size])
        row_par = rows[r][col_size]
        flag = " [FAIL]" if r in failed_rows else " [OK]  "
        lines.append(f"  R{r:<2} | {row_data} |  {row_par}   {flag}")

    lines.append("     +" + "-" * (col_size * 3 + 1) + "+------")
    lrc_row = rows[-1]
    col_pars = "  ".join(lrc_row[:col_size])
    corner = lrc_row[col_size]
    flag_corner = " [FAIL]" if (len(rows) - 1) in failed_rows else " [OK]  "
    lines.append(f" ColP | {col_pars} |  {corner}   {flag_corner}")
    col_status = "       " + " ".join(" X " if c in failed_cols else " . " for c in range(col_size))
    corner_col_flag = "   X" if col_size in failed_cols else "   ."
    lines.append(col_status + corner_col_flag)
    lines.append("=" * 64)
    return "\n".join(lines)


class TwoDimParityAlgorithm(ErrorControlAlgorithm):
    """CRS typed implementation of full 2D Rectangular Parity (detection or 1-bit correction)."""

    def __init__(self, col_size: int = 8, correction_mode: bool = False):
        self._col_size = validate_positive_int(col_size, "col_size", min_val=1, max_val=256)
        self._correction_mode = bool(correction_mode)
        self._config = AlgorithmConfig.from_dict(
            "two_dim_parity",
            {"col_size": self._col_size, "correction_mode": self._correction_mode},
        )

    @property
    def algorithm_id(self) -> str:
        return "two_dim_parity"

    @property
    def display_name(self) -> str:
        mode_tag = "Correction Mode" if self._correction_mode else "Detection Mode"
        return f"2D Parity ({self._col_size}-col, {mode_tag})"

    @property
    def config(self) -> AlgorithmConfig:
        return self._config

    @property
    def supports_correction(self) -> bool:
        return self._correction_mode

    @property
    def min_distance(self) -> int:
        return 4

    def encode(self, payload: str) -> EncodedFrame:
        protected, details = encode_2d_parity(payload, col_size=self._col_size)
        return EncodedFrame(
            encoded_bits=protected,
            algorithm_id=self.algorithm_id,
            original_payload_length=len(payload),
            padding_length=details["pad_count"],
            redundancy_length=details["redundancy_bits"],
            negotiated_config=(
                ("col_size", self._col_size),
                ("correction_mode", self._correction_mode),
                ("original_payload_length", len(payload)),
            ),
            payload_bit_positions=details["payload_bit_positions"],
        )

    def decode(self, frame: TransmittedFrame) -> ReceiverResult:
        try:
            validate_binary_string(frame.received_bits, allow_empty=False, field_name="received_bits")
        except (TypeError, ValueError) as exc:
            return ReceiverResult(
                status=ReceiverStatus.INVALID_FRAME,
                error_indicated=True,
                decoded_payload=None,
                failure_reason=str(exc),
            )

        cfg = frame.config_dict()
        col_size = int(cfg.get("col_size", self._col_size))
        correction_mode = bool(cfg.get("correction_mode", self._correction_mode))
        orig_len = cfg.get("original_payload_length")

        is_valid, details = check_2d_parity(
            frame.received_bits,
            col_size=col_size,
            attempt_correction=correction_mode,
            original_payload_length=orig_len,
        )
        if "error_message" in details:
            return ReceiverResult(
                status=ReceiverStatus.INVALID_FRAME,
                error_indicated=True,
                decoded_payload=None,
                failure_reason=details["error_message"],
            )

        syndrome_str = f"R:{details['row_syndrome']}|C:{details['col_syndrome']}"
        obs = (
            ("failed_rows", tuple(details["failed_rows"])),
            ("failed_cols", tuple(details["failed_cols"])),
            ("single_error_coord", details["single_error_coord"]),
            ("correction_mode", correction_mode),
        )

        if is_valid:
            return ReceiverResult(
                status=ReceiverStatus.ACCEPTED_NO_ERROR_INDICATED,
                error_indicated=False,
                decoded_payload=details["decoded_payload"],
                syndrome_or_check=syndrome_str,
                observations=obs,
            )

        if correction_mode and details["correction_attempted"]:
            return ReceiverResult(
                status=ReceiverStatus.CORRECTION_ATTEMPTED,
                error_indicated=True,
                decoded_payload=details["decoded_payload"],
                syndrome_or_check=syndrome_str,
                correction_attempted=True,
                attempted_correction_positions=(details["corrected_position"],),
                observations=obs,
            )

        if correction_mode:
            return ReceiverResult(
                status=ReceiverStatus.REJECTED_UNCORRECTABLE,
                error_indicated=True,
                decoded_payload=None,
                syndrome_or_check=syndrome_str,
                observations=obs,
                failure_reason=(
                    f"2D parity detected non-localizable error pattern "
                    f"(failed_rows={details['failed_rows']}, failed_cols={details['failed_cols']})."
                ),
            )

        return ReceiverResult(
            status=ReceiverStatus.REJECTED_ERROR_DETECTED,
            error_indicated=True,
            decoded_payload=None,
            syndrome_or_check=syndrome_str,
            observations=obs,
            failure_reason=(
                f"2D parity mismatch (failed_rows={details['failed_rows']}, "
                f"failed_cols={details['failed_cols']})."
            ),
        )

    def trace(self, payload: str) -> Dict[str, Any]:
        protected, details = encode_2d_parity(payload, col_size=self._col_size)
        return {
            **details,
            "encoded_frame": protected,
            "formatted_text": format_2d_matrix_display(details),
        }
