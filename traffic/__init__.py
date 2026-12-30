"""CRS Offline Packet Analysis Subsystem (Read-Only, Streaming, Privacy-Bounded)."""

from traffic.capture_reader import (
    DEFAULT_MAX_CAPTURE_BYTES,
    DEFAULT_MAX_PACKETS,
    validate_capture_format,
    sanitize_upload_filename,
    resolve_safe_capture_path,
    stream_capture_packets,
    cleanup_capture_file,
)
from traffic.checksum_audit import audit_packet_checksums
from traffic.packet_parser import (
    parse_packet_record,
    inspect_capture_file,
    extract_packet_payload,
    simulate_on_captured_payload,
    generate_synthetic_pcap_suite,
)

__all__ = [
    "DEFAULT_MAX_CAPTURE_BYTES",
    "DEFAULT_MAX_PACKETS",
    "validate_capture_format",
    "sanitize_upload_filename",
    "resolve_safe_capture_path",
    "stream_capture_packets",
    "cleanup_capture_file",
    "audit_packet_checksums",
    "parse_packet_record",
    "inspect_capture_file",
    "extract_packet_payload",
    "simulate_on_captured_payload",
    "generate_synthetic_pcap_suite",
]
