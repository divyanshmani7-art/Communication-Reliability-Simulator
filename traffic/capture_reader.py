"""Bounded Streaming PCAP / PCAPNG Reader with Format Validation & Privacy Controls.

Implements CRS Specification Section 37:
- Streams packets via Scapy `PcapReader` instead of unconditionally loading
  entire capture files into memory.
- Validates capture file magic bytes (PCAP classic LE/BE, nanosecond LE/BE,
  and PCAPNG Section Header Block) before parsing.
- Enforces configurable file-size and packet-count limits.
- Sanitizes filenames and prevents path traversal.
- Provides explicit cleanup for temporary uploaded captures.
- Never performs live capture or packet injection.
"""

from __future__ import annotations

import os
import re
import time
import uuid
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

from scapy.utils import PcapReader

DEFAULT_MAX_CAPTURE_BYTES = 10 * 1024 * 1024  # 10 MB
DEFAULT_MAX_PACKETS = 500

_VALID_MAGIC_PREFIXES = {
    b"\xd4\xc3\xb2\xa1": "pcap_le_microsec",
    b"\xa1\xb2\xc3\xd4": "pcap_be_microsec",
    b"\x4d\x3c\xb2\xa1": "pcap_le_nanosec",
    b"\xa1\xb2\x3c\x4d": "pcap_be_nanosec",
    b"\x0a\x0d\x0d\x0a": "pcapng",
}

_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")


def sanitize_upload_filename(original_name: str) -> str:
    """Create a collision-resistant, path-traversal-safe capture filename."""
    base = os.path.basename(original_name or "capture.pcap")
    cleaned = _SAFE_NAME_RE.sub("_", base).strip("._")
    if not cleaned:
        cleaned = "capture.pcap"
    ext = os.path.splitext(cleaned)[1].lower()
    if ext not in (".pcap", ".pcapng", ".cap"):
        raise ValueError("Unsupported capture extension. Only .pcap, .pcapng, and .cap are allowed.")
    stem = os.path.splitext(cleaned)[0][:48]
    token = uuid.uuid4().hex[:10]
    return f"crs_{int(time.time())}_{token}_{stem}{ext}"


def resolve_safe_capture_path(base_dir: str | Path, filename: str) -> Path:
    """Resolve `filename` strictly inside `base_dir`, preventing path traversal."""
    base_resolved = Path(base_dir).resolve()
    candidate = (base_resolved / os.path.basename(filename)).resolve()
    try:
        candidate.relative_to(base_resolved)
    except ValueError as exc:
        raise ValueError("Path traversal attempt rejected.") from exc
    return candidate


def validate_capture_format(
    file_path: str | Path,
    *,
    max_file_bytes: int = DEFAULT_MAX_CAPTURE_BYTES,
) -> Tuple[bool, str, Optional[str]]:
    """Validate file existence, size limit, and PCAP/PCAPNG magic bytes.

    Returns:
        (is_valid, format_or_error_message, detected_format_or_None)
    """
    p = Path(file_path)
    if not p.exists() or not p.is_file():
        return False, "Capture file does not exist.", None

    size = p.stat().st_size
    if size == 0:
        return False, "Capture file is empty (0 bytes).", None
    if size > max_file_bytes:
        return (
            False,
            f"Capture file size ({size:,} bytes) exceeds configured limit ({max_file_bytes:,} bytes).",
            None,
        )

    with open(p, "rb") as f:
        header = f.read(4)
    if len(header) < 4:
        return False, "Capture file is truncated (fewer than 4 header bytes).", None

    fmt = _VALID_MAGIC_PREFIXES.get(header)
    if fmt is None:
        return (
            False,
            f"Invalid capture magic bytes (0x{header.hex()}). File is not a valid PCAP or PCAPNG capture.",
            None,
        )
    return True, fmt, fmt


def stream_capture_packets(
    file_path: str | Path,
    *,
    max_packets: int = DEFAULT_MAX_PACKETS,
    max_file_bytes: int = DEFAULT_MAX_CAPTURE_BYTES,
    count_remaining: bool = True,
    max_total_scan: int = 10_000,
) -> Dict[str, Any]:
    """Stream packets from a PCAP/PCAPNG file with bounded memory and error recovery.

    Returns a dict with:
        - `success`: bool
        - `format`: detected capture format string
        - `packets`: list of `(index, packet, wirelen_or_None)` up to `max_packets`
        - `inspected_packets`: count of parsed packets returned
        - `total_packets_seen`: total packets counted (bounded by `max_total_scan`)
        - `truncated_by_packet_limit`: bool
        - `malformed_or_truncated_tail`: bool
        - `warnings`: list[str]
    """
    ok, msg, fmt = validate_capture_format(file_path, max_file_bytes=max_file_bytes)
    if not ok:
        return {"success": False, "error": msg}

    packets: List[Tuple[int, Any, Optional[int]]] = []
    warnings: List[str] = []
    total_seen = 0
    truncated_tail = False
    truncated_by_limit = False

    reader = None
    try:
        reader = PcapReader(str(file_path))
        while True:
            try:
                pkt = reader.read_packet()
            except EOFError:
                break
            except Exception as exc:
                truncated_tail = True
                warnings.append(f"Stopped reading at malformed/truncated packet #{total_seen + 1}: {exc}")
                break

            if pkt is None:
                break

            wirelen = getattr(pkt, "wirelen", None)
            if total_seen < max_packets:
                packets.append((total_seen, pkt, wirelen))
            else:
                truncated_by_limit = True
                if not count_remaining or total_seen >= max_total_scan:
                    break
            total_seen += 1
    except Exception as exc:
        return {"success": False, "error": f"Failed to open capture stream: {exc}"}
    finally:
        if reader is not None:
            try:
                reader.close()
            except Exception:
                pass

    if len(packets) == 0:
        return {
            "success": False,
            "error": (
                "Capture contains 0 readable packets."
                + (f" ({warnings[0]})" if warnings else "")
            ),
        }

    return {
        "success": True,
        "format": fmt,
        "packets": packets,
        "inspected_packets": len(packets),
        "total_packets_seen": total_seen,
        "truncated_by_packet_limit": truncated_by_limit,
        "malformed_or_truncated_tail": truncated_tail,
        "warnings": warnings,
    }


def cleanup_capture_file(file_path: str | Path, *, allowed_dir: str | Path) -> bool:
    """Safely remove a temporary capture file only if it resides inside `allowed_dir`."""
    try:
        base = Path(allowed_dir).resolve()
        target = Path(file_path).resolve()
        target.relative_to(base)
        if target.exists() and target.is_file() and target.name != ".gitkeep":
            target.unlink()
            return True
    except Exception:
        return False
    return False
