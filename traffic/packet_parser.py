"""Packet Metadata Extraction, Bounded Payload Rendering, and Captured-Payload Simulation.

Implements CRS Specification Sections 37 & 39:
- Extracts timestamp, link-layer type, captured length, original length,
  addresses, protocol identifiers, transport ports, header fields, and bounded
  payload representations (hex, binary, safe printable ASCII).
- Captured-payload simulation copies payload bytes without mutating or
  re-transmitting the capture and clearly labels all injected corruption as
  simulated artificial corruption (never an observed real-network event).
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict, List, Optional

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import ICMPv6EchoRequest, IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

from core.validation import bytes_to_bits
from simulation.simulator import run_crs_simulation
from traffic.capture_reader import (
    DEFAULT_MAX_CAPTURE_BYTES,
    DEFAULT_MAX_PACKETS,
    stream_capture_packets,
)
from traffic.checksum_audit import audit_packet_checksums

DEFAULT_MAX_PAYLOAD_DISPLAY_BYTES = 512


def _extract_raw_payload(pkt: Any) -> bytes:
    if pkt.haslayer(Raw):
        return bytes(pkt[Raw].load)
    if pkt.haslayer(ICMP) and hasattr(pkt[ICMP], "load"):
        return bytes(pkt[ICMP].load)
    if pkt.haslayer(ICMPv6EchoRequest) and hasattr(pkt[ICMPv6EchoRequest], "data"):
        return bytes(pkt[ICMPv6EchoRequest].data)
    if pkt.haslayer(TCP) and len(bytes(pkt[TCP].payload)) > 0:
        return bytes(pkt[TCP].payload)
    if pkt.haslayer(UDP) and len(bytes(pkt[UDP].payload)) > 0:
        return bytes(pkt[UDP].payload)
    return b""


def parse_packet_record(
    pkt: Any,
    index: int,
    *,
    wirelen: Optional[int] = None,
) -> Dict[str, Any]:
    """Extract structured packet metadata and independent checksum audit."""
    captured_len = len(pkt)
    orig_len = wirelen if wirelen is not None else captured_len
    timestamp = float(getattr(pkt, "time", 0.0))

    link_layer = "Ethernet" if pkt.haslayer(Ether) else pkt.__class__.__name__
    proto_name = link_layer
    src_addr = "N/A"
    dst_addr = "N/A"
    sport: Optional[int] = None
    dport: Optional[int] = None
    headers: Dict[str, Any] = {"link_layer": link_layer}

    if pkt.haslayer(Ether):
        headers["eth_type"] = hex(pkt[Ether].type)
    if pkt.haslayer(IP):
        ip = pkt[IP]
        src_addr = ip.src
        dst_addr = ip.dst
        proto_name = "IPv4"
        headers["ip_version"] = 4
        headers["ip_ihl_bytes"] = int(ip.ihl or 5) * 4
        headers["ip_ttl"] = int(ip.ttl)
        headers["ip_proto"] = int(ip.proto)
        headers["ip_frag_offset"] = int(ip.frag)
    elif pkt.haslayer(IPv6):
        ip6 = pkt[IPv6]
        src_addr = ip6.src
        dst_addr = ip6.dst
        proto_name = "IPv6"
        headers["ip_version"] = 6
        headers["ipv6_nh"] = int(ip6.nh)
        headers["ipv6_hlim"] = int(ip6.hlim)
    elif pkt.haslayer(ARP):
        src_addr = pkt[ARP].psrc
        dst_addr = pkt[ARP].pdst
        proto_name = "ARP"

    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        proto_name = "TCP"
        sport = int(tcp.sport)
        dport = int(tcp.dport)
        headers["tcp_flags"] = str(tcp.flags)
        headers["tcp_seq"] = int(tcp.seq)
    elif pkt.haslayer(UDP):
        udp = pkt[UDP]
        proto_name = "UDP"
        sport = int(udp.sport)
        dport = int(udp.dport)
        headers["udp_len"] = int(udp.len) if udp.len is not None else len(bytes(udp))
    elif pkt.haslayer(ICMP):
        proto_name = "ICMP"
        headers["icmp_type"] = int(pkt[ICMP].type)
        headers["icmp_code"] = int(pkt[ICMP].code)
    elif pkt.haslayer(ICMPv6EchoRequest):
        proto_name = "ICMPv6"
        headers["icmpv6_type"] = int(pkt[ICMPv6EchoRequest].type)

    if sport in (80, 8080) or dport in (80, 8080):
        proto_name = "HTTP (TCP)"
    elif sport == 443 or dport == 443:
        proto_name = "TLS/HTTPS (TCP)"
    elif sport == 53 or dport == 53:
        proto_name = "DNS (UDP)"

    raw_payload = _extract_raw_payload(pkt)
    payload_len = len(raw_payload)
    chk = audit_packet_checksums(pkt, wirelen=wirelen)

    return {
        "packet_index": index,
        "packet_number": index + 1,
        "timestamp": round(timestamp, 6),
        "link_layer": link_layer,
        "captured_length": captured_len,
        "original_length": orig_len,
        "protocol": proto_name,
        "src_ip": src_addr,
        "dst_ip": dst_addr,
        "src_port": sport,
        "dst_port": dport,
        "headers": headers,
        "packet_size_bytes": captured_len,
        "has_payload": payload_len > 0,
        "payload_size_bytes": payload_len,
        "payload_size_bits": payload_len * 8,
        "crs_checksum_status": chk["overall_status"],
        "checksum_audit": chk,
        # Legacy fields
        "checksum_status": chk["status"],
        "checksum_label": chk["label"],
        "checksum_badge": chk["badge_class"],
        "checksum_details": chk["details"],
    }


def inspect_capture_file(
    file_path: str | Path,
    *,
    max_packets: int = DEFAULT_MAX_PACKETS,
    max_file_bytes: int = DEFAULT_MAX_CAPTURE_BYTES,
) -> Dict[str, Any]:
    """Stream and summarize an offline PCAP/PCAPNG file with bounded resources."""
    stream_res = stream_capture_packets(
        file_path,
        max_packets=max_packets,
        max_file_bytes=max_file_bytes,
    )
    if not stream_res.get("success"):
        return stream_res

    parsed_packets: List[Dict[str, Any]] = []
    protocols_count: Dict[str, int] = {}
    payload_count = 0
    crs_status_counts: Dict[str, int] = {}
    legacy_breakdown = {"valid": 0, "mismatch": 0, "offload": 0, "no_checksum": 0, "unverified": 0}

    for idx, pkt, wirelen in stream_res["packets"]:
        meta = parse_packet_record(pkt, idx, wirelen=wirelen)
        parsed_packets.append(meta)

        proto = meta["protocol"].split()[0]
        protocols_count[proto] = protocols_count.get(proto, 0) + 1
        if meta["has_payload"]:
            payload_count += 1

        cst = meta["crs_checksum_status"]
        crs_status_counts[cst] = crs_status_counts.get(cst, 0) + 1
        lst = meta["checksum_status"]
        if lst in legacy_breakdown:
            legacy_breakdown[lst] += 1

    summary = {
        "capture_format": stream_res["format"],
        "total_packets": stream_res["total_packets_seen"],
        "displayed_packets": len(parsed_packets),
        "inspected_packets": len(parsed_packets),
        "truncated_by_packet_limit": stream_res["truncated_by_packet_limit"],
        "malformed_or_truncated_tail": stream_res["malformed_or_truncated_tail"],
        "warnings": stream_res["warnings"],
        "packets_with_payload": payload_count,
        "protocols": protocols_count,
        "crs_checksum_summary": crs_status_counts,
        "checksum_summary": legacy_breakdown,
    }
    return {
        "success": True,
        "packets": parsed_packets,
        "summary": summary,
    }


def extract_packet_payload(
    file_path: str | Path,
    packet_index: int,
    *,
    max_display_bytes: int = DEFAULT_MAX_PAYLOAD_DISPLAY_BYTES,
    max_file_bytes: int = DEFAULT_MAX_CAPTURE_BYTES,
) -> Dict[str, Any]:
    """Stream to `packet_index` and extract bounded payload representations."""
    if packet_index < 0:
        return {"success": False, "error": f"Invalid negative packet index {packet_index}."}

    stream_res = stream_capture_packets(
        file_path,
        max_packets=packet_index + 1,
        max_file_bytes=max_file_bytes,
        count_remaining=False,
    )
    if not stream_res.get("success"):
        return stream_res

    if packet_index >= len(stream_res["packets"]):
        return {
            "success": False,
            "error": f"Packet index {packet_index} out of range (capture has {len(stream_res['packets'])} packets).",
        }

    idx, pkt, wirelen = stream_res["packets"][packet_index]
    meta = parse_packet_record(pkt, idx, wirelen=wirelen)
    raw_payload = _extract_raw_payload(pkt)

    if len(raw_payload) == 0:
        return {
            "success": True,
            "has_payload": False,
            "metadata": meta,
            "reason": (
                f"Packet #{packet_index + 1} ({meta['protocol']}) contains 0 application payload bytes "
                "(control/header-only packet such as TCP SYN/ACK/FIN)."
            ),
        }

    bounded = raw_payload[:max_display_bytes]
    truncated = len(raw_payload) > max_display_bytes
    binary_str = bytes_to_bits(bounded)
    hex_dump = " ".join(f"{b:02X}" for b in bounded)
    ascii_str = "".join(chr(b) if 32 <= b <= 126 else "." for b in bounded)

    return {
        "success": True,
        "has_payload": True,
        "metadata": meta,
        "byte_length": len(raw_payload),
        "displayed_byte_length": len(bounded),
        "payload_truncated_for_display": truncated,
        "bit_length": len(binary_str),
        "hex_dump": hex_dump,
        "ascii_preview": ascii_str,
        "binary_string": binary_str,
    }


def simulate_on_captured_payload(
    binary_payload_copy: str,
    *,
    algorithm_id: str = "crc_std",
    algorithm_params: Optional[Dict[str, Any]] = None,
    channel_type: str = "single",
    channel_params: Optional[Dict[str, Any]] = None,
    seed: Optional[int] = 42,
) -> Dict[str, Any]:
    """Run CRS simulation on a COPY of an extracted capture payload.

    Clearly labels all corruption as SIMULATED ARTIFICIAL CORRUPTION — never an
    observed real-network event, and never mutates the capture file.
    """
    res = run_crs_simulation(
        payload=binary_payload_copy,
        algorithm_id=algorithm_id,
        algorithm_params=algorithm_params,
        channel_type=channel_type,
        channel_params=channel_params,
        seed=seed,
    )
    return {
        "success": True,
        "simulation_disclaimer": (
            "SIMULATED ARTIFICIAL CORRUPTION: Applied to an in-memory copy of the extracted "
            "capture payload. The original capture file is untouched and no packets were transmitted."
        ),
        "simulation": res.to_dict(),
    }


def generate_synthetic_pcap_suite(output_path: str | Path) -> str:
    """Generate a synthetic RFC 5737/2606 institutional-free PCAP suite for testing & demos.

    Contains 9 synthetic packets:
    1. Valid IPv4 + TCP HTTP GET (clean valid checksums).
    2. Valid IPv4 + TCP HTTP 200 OK.
    3. Valid IPv4 + UDP DNS query (valid UDP checksum).
    4. Valid IPv4 + UDP with 0x0000 checksum (optional IPv4 zero-checksum per RFC 768).
    5. Valid IPv4 + ICMPv4 Echo Request.
    6. Valid IPv4 + TCP SYN control packet (0 payload bytes).
    7. Valid IPv6 + TCP HTTP request (IPv6 no header checksum, valid TCP checksum).
    8. Valid IPv6 + ICMPv6 Echo Request (valid ICMPv6 checksum).
    9. Intentionally corrupted IPv4 header checksum (0xDEAD) + UDP.
    """
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    eth = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")

    p1 = (
        eth
        / IP(src="192.0.2.10", dst="198.51.100.20")
        / TCP(sport=49152, dport=80, flags="PA", seq=1001, ack=2001)
        / Raw(load=b"GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: CRS-Test\r\n\r\n")
    )
    p2 = (
        eth
        / IP(src="198.51.100.20", dst="192.0.2.10")
        / TCP(sport=80, dport=49152, flags="PA", seq=2001, ack=1070)
        / Raw(load=b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nCRS Synthetic Payload OK")
    )
    p3 = (
        eth
        / IP(src="192.0.2.10", dst="198.51.100.53")
        / UDP(sport=53210, dport=53)
        / Raw(load=b"\x1a\x2b\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01")
    )
    p4 = (
        eth
        / IP(src="192.0.2.10", dst="198.51.100.54")
        / UDP(sport=50000, dport=50001, chksum=0x0000)
        / Raw(load=b"UDP_IPV4_OPTIONAL_ZERO_CHECKSUM")
    )
    p5 = (
        eth
        / IP(src="192.0.2.10", dst="192.0.2.1")
        / ICMP(type=8, code=0, id=0x1234, seq=1)
        / Raw(load=b"CRS_SYNTHETIC_ICMP_ECHO_DATA")
    )
    p6 = (
        eth
        / IP(src="192.0.2.10", dst="198.51.100.20")
        / TCP(sport=49153, dport=443, flags="S", seq=5000)
    )
    p7 = (
        eth
        / IPv6(src="2001:db8::1", dst="2001:db8::2")
        / TCP(sport=52000, dport=80, flags="PA", seq=3000)
        / Raw(load=b"GET /status HTTP/1.1\r\nHost: [2001:db8::2]\r\n\r\n")
    )
    p8 = (
        eth
        / IPv6(src="2001:db8::1", dst="2001:db8::2")
        / ICMPv6EchoRequest(id=0x2222, seq=1, data=b"CRS_ICMPV6_PAYLOAD")
    )
    p9 = (
        eth
        / IP(src="192.0.2.99", dst="192.0.2.1", chksum=0xDEAD)
        / UDP(sport=4000, dport=5000)
        / Raw(load=b"CORRUPTED_IPV4_HEADER_CHECKSUM")
    )

    wrpcap(str(out), [p1, p2, p3, p4, p5, p6, p7, p8, p9])
    return str(out)
