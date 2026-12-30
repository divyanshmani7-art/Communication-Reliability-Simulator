"""Backward-Compatible Traffic Analysis Facade delegating to `traffic/`.

Preserves all public functions required by `tests/test_traffic.py` and existing
web routes while utilizing the new streaming reader (`traffic.capture_reader`)
and independent RFC 1071 checksum verifier (`traffic.checksum_audit`).
"""

from __future__ import annotations

import os
import time
from typing import Any, Dict, List, Optional

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

from core.detection import get_detection_strategy
from simulation.error_generator import (
    burst_error,
    manual_error,
    multiple_bit_error,
    single_bit_error,
)
from traffic.checksum_audit import audit_packet_checksums
from traffic.packet_parser import (
    extract_packet_payload,
    inspect_capture_file,
    parse_packet_record,
)


def inspect_packet_checksums(pkt: Any) -> Dict[str, Any]:
    """Audit packet checksums independently via `traffic.checksum_audit`."""
    return audit_packet_checksums(pkt)


def parse_packet_metadata(pkt: Any, index: int) -> Dict[str, Any]:
    """Extract structured packet metadata via `traffic.packet_parser`."""
    return parse_packet_record(pkt, index)


def parse_pcap_file(file_path: str, max_packets: int = 150) -> Dict[str, Any]:
    """Stream and parse a PCAP/PCAPNG capture file with bounded limits."""
    return inspect_capture_file(file_path, max_packets=max_packets)


def extract_packet_payload_details(file_path: str, packet_index: int) -> Dict[str, Any]:
    """Extract bounded payload hex, ASCII, and binary bitstream from packet."""
    return extract_packet_payload(file_path, packet_index)


def evaluate_traffic_error_detection(
    binary_payload: str,
    technique: str = "CRC",
    inject_error: bool = False,
    error_type: str = "single",
    error_amount: Any = 1,
    crc_generator: str = "100000111",
    checksum_word_size: int = 8,
    positions: Optional[List[int]] = None,
) -> Dict[str, Any]:
    """Apply an error-control technique to a copy of an extracted packet payload."""
    if not binary_payload or not all(c in "01" for c in binary_payload):
        return {"success": False, "error": "Invalid binary payload."}

    strategy = get_detection_strategy(
        technique=technique,
        crc_generator=crc_generator,
        checksum_word_size=checksum_word_size,
    )

    t_start = time.perf_counter()
    protected_frame = strategy.encode(binary_payload)
    overhead_bits = strategy.get_redundancy_bits(binary_payload)
    overhead_pct = strategy.get_overhead_percentage(binary_payload)

    flipped_indices: List[int] = []
    corrupted_frame = protected_frame
    errors_injected = 0

    if inject_error:
        err_type_clean = error_type.lower().strip()
        if positions is not None and len(positions) > 0:
            corrupted_frame, flipped_indices = manual_error(
                protected_frame, positions=positions, return_indices=True
            )
        elif err_type_clean == "single":
            corrupted_frame, flipped_indices = single_bit_error(
                protected_frame, return_indices=True
            )
        elif err_type_clean == "multiple":
            cnt = int(error_amount) if isinstance(error_amount, (int, float)) else 2
            corrupted_frame, flipped_indices = multiple_bit_error(
                protected_frame, number_of_errors=cnt, return_indices=True
            )
        elif err_type_clean == "burst":
            span = int(error_amount) if isinstance(error_amount, (int, float)) else 4
            corrupted_frame, flipped_indices = burst_error(
                protected_frame, burst_length=span, return_indices=True
            )
        else:
            corrupted_frame, flipped_indices = single_bit_error(
                protected_frame, return_indices=True
            )
        errors_injected = len(flipped_indices)

    is_valid, diagnostics = strategy.verify(corrupted_frame)
    proc_time = time.perf_counter() - t_start
    error_detected = not is_valid
    tech_name = strategy.name

    if not inject_error or errors_injected == 0:
        verdict = "[CLEAN / VALID BASELINE]"
        explanation = (
            f"Simulated baseline check on copied capture payload ({len(binary_payload)} bits) "
            f"protected with {tech_name} (+{overhead_bits} check bits). 0 artificial errors injected."
        )
    elif "Hamming" in tech_name or "SECDED" in tech_name:
        if diagnostics.get("uncorrectable_detected"):
            verdict = "[ERROR DETECTED - UNCORRECTABLE]"
            explanation = f"{tech_name} detected an uncorrectable multi-bit error in the simulated copy."
        elif diagnostics.get("decoded_payload") == binary_payload:
            verdict = "[ERROR DETECTED AND CORRECTED]"
            explanation = (
                f"{tech_name} detected and corrected artificial single-bit error(s) at "
                f"position(s) {diagnostics.get('corrected_positions', [])} on copied payload."
            )
        else:
            verdict = "[ERROR DETECTED - NOT CORRECTABLE / MISCORRECTED]"
            explanation = f"{tech_name} could not recover original payload under multi-bit corruption."
    elif error_detected:
        verdict = "[ERROR DETECTED - FRAME REJECTED]"
        explanation = f"{tech_name} detected simulated artificial corruption ({errors_injected} flipped bit(s))."
    else:
        verdict = "[ERROR MISSED - UNDETECTED CORRUPTION]"
        explanation = f"{tech_name} failed to detect simulated artificial corruption ({errors_injected} flipped bit(s))."

    return {
        "success": True,
        "simulation_disclaimer": "Artificial corruption applied to an in-memory payload copy only; not an observed real-network event.",
        "technique": tech_name,
        "payload_bits": len(binary_payload),
        "frame_bits": len(corrupted_frame),
        "overhead_bits": overhead_bits,
        "overhead_percentage": round(overhead_pct, 2),
        "inject_error": inject_error,
        "error_type": error_type if inject_error else "clean",
        "errors_injected": errors_injected,
        "flipped_indices": flipped_indices,
        "original_frame": protected_frame,
        "corrupted_frame": corrupted_frame,
        "is_valid": is_valid,
        "error_detected": error_detected,
        "verdict": verdict,
        "explanation": explanation,
        "processing_time_us": round(proc_time * 1e6, 2),
        "diagnostics": diagnostics,
    }


def compare_all_traffic_techniques(
    binary_payload: str,
    inject_error: bool = False,
    error_type: str = "single",
    error_amount: Any = 1,
    positions: Optional[List[int]] = None,
) -> Dict[str, Any]:
    """Compare canonical techniques on a copy of an extracted packet payload."""
    techniques = [
        ("VRC / Parity", "even"),
        ("LRC", 8),
        ("Checksum", 16),
        ("CRC", "100000111"),
        ("Hamming (7,4)", None),
    ]
    forced_indices = positions
    if inject_error and forced_indices is None:
        err_clean = error_type.lower().strip()
        payload_len = len(binary_payload)
        if err_clean == "single":
            forced_indices = [0]
        elif err_clean == "multiple":
            cnt = int(error_amount) if isinstance(error_amount, (int, float)) else 2
            forced_indices = list(range(min(cnt, payload_len)))
        elif err_clean == "burst":
            span = int(error_amount) if isinstance(error_amount, (int, float)) else 4
            forced_indices = list(range(min(span, payload_len)))
        else:
            forced_indices = [0]

    results = []
    for tech_name, param in techniques:
        res = evaluate_traffic_error_detection(
            binary_payload=binary_payload,
            technique=tech_name,
            inject_error=inject_error,
            error_type=error_type,
            error_amount=error_amount,
            checksum_word_size=param if tech_name == "Checksum" else 8,
            positions=forced_indices,
        )
        if res.get("success"):
            results.append(res)

    return {
        "success": True,
        "payload_bits": len(binary_payload),
        "inject_error": inject_error,
        "error_type": error_type if inject_error else "clean",
        "forced_indices": forced_indices if inject_error else [],
        "results": results,
        "count": len(results),
    }


def generate_sample_pcap(output_path: str) -> str:
    """Generate a synthetic 7-packet institutional-free PCAP compatible with existing tests."""
    os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
    eth_hdr = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")

    pkts = [
        eth_hdr
        / IP(src="192.0.2.10", dst="198.51.100.20")
        / TCP(sport=49152, dport=80, flags="PA", seq=1001, ack=2001)
        / Raw(load=b"GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: CRS-Client\r\n\r\n"),
        eth_hdr
        / IP(src="198.51.100.20", dst="192.0.2.10")
        / TCP(sport=80, dport=49152, flags="PA", seq=2001, ack=1072)
        / Raw(load=b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nCommunication Reliability Simulator"),
        eth_hdr
        / IP(src="192.0.2.10", dst="198.51.100.53")
        / UDP(sport=53210, dport=53)
        / Raw(load=b"\x1a\x2b\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"),
        eth_hdr
        / IP(src="192.0.2.10", dst="192.0.2.1")
        / ICMP(type=8, code=0, id=0x1234, seq=1)
        / Raw(load=b"CRS_NETWORK_CHANNEL_TEST_BITS"),
        eth_hdr
        / IP(src="192.0.2.10", dst="198.51.100.20")
        / TCP(sport=49153, dport=443, flags="S", seq=5000),
        eth_hdr
        / IPv6(src="2001:db8::1", dst="2001:db8::2")
        / TCP(sport=52000, dport=80, flags="PA", seq=3000)
        / Raw(load=b"GET /sensors/temperature HTTP/1.1\r\nHost: [2001:db8::2]\r\n\r\n"),
        eth_hdr
        / IP(src="192.0.2.5", dst="192.0.2.1", chksum=0xDEAD)
        / UDP(sport=4000, dport=5000)
        / Raw(load=b"TRANSMISSION_ERROR_IN_HEADER"),
    ]
    wrpcap(output_path, pkts)
    return output_path
