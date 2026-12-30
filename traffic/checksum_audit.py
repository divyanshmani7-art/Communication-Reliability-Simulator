"""Independent Protocol-Specific Checksum Verification (CRS Specification Section 38).

Computes IPv4, TCP (IPv4 & IPv6), UDP (IPv4 & IPv6), ICMPv4, and ICMPv6 checksums
independently using CRS's verified `algorithms.checksum.internet_checksum_bytes`
(RFC 1071 one's-complement arithmetic) rather than trusting Scapy self-comparisons.

Explicit Statuses (`ChecksumStatus`):
- VALID
- INVALID
- NOT_PRESENT
- NOT_APPLICABLE
- INCONCLUSIVE
- UNSUPPORTED

Important Engineering Caveats Documented in Results:
- Ethernet FCS (CRC-32) is stripped by standard OS capture drivers unless
  explicitly preserved and verified -> reported as NOT_PRESENT.
- IPv6 intentionally omits a network-layer header checksum (RFC 8200) -> NOT_APPLICABLE.
- Fragmented IP packets or snaplen-truncated captures cannot have complete L4
  transport checksums verified -> INCONCLUSIVE.
- An INVALID transport checksum does NOT automatically prove wire corruption or
  tampering: NIC TX checksum offloading commonly produces 0x0000 or partial
  pseudo-header sums on outbound captures.
"""

from __future__ import annotations

import socket
import struct
from typing import Any, Dict, Optional

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import ICMPv6EchoReply, ICMPv6EchoRequest, IPv6
from scapy.layers.l2 import ARP, Ether

from algorithms.checksum import internet_checksum_bytes
from core.models import ChecksumStatus


def _ipv4_pseudo_header(src_ip: str, dst_ip: str, protocol: int, l4_length: int) -> bytes:
    return (
        socket.inet_aton(src_ip)
        + socket.inet_aton(dst_ip)
        + struct.pack("!BBH", 0, protocol, l4_length)
    )


def _ipv6_pseudo_header(src_ip: str, dst_ip: str, next_header: int, l4_length: int) -> bytes:
    return (
        socket.inet_pton(socket.AF_INET6, src_ip)
        + socket.inet_pton(socket.AF_INET6, dst_ip)
        + struct.pack("!I3xB", l4_length, next_header)
    )


def verify_ipv4_header_checksum(ip_raw: bytes) -> Dict[str, Any]:
    """Verify IPv4 header checksum independently using RFC 1071."""
    if len(ip_raw) < 20:
        return {
            "protocol": "IPv4",
            "status": ChecksumStatus.INCONCLUSIVE.value,
            "stored": None,
            "computed": None,
            "detail": f"Truncated IPv4 header ({len(ip_raw)} bytes < 20 bytes minimum).",
        }
    ihl_bytes = (ip_raw[0] & 0x0F) * 4
    if ihl_bytes < 20 or len(ip_raw) < ihl_bytes:
        return {
            "protocol": "IPv4",
            "status": ChecksumStatus.INCONCLUSIVE.value,
            "stored": None,
            "computed": None,
            "detail": f"Invalid or truncated IPv4 header length (IHL={ihl_bytes} bytes, available={len(ip_raw)} bytes).",
        }

    header = bytearray(ip_raw[:ihl_bytes])
    stored = (header[10] << 8) | header[11]
    header[10] = 0
    header[11] = 0
    computed = internet_checksum_bytes(bytes(header))

    if stored == computed:
        return {
            "protocol": "IPv4",
            "status": ChecksumStatus.VALID.value,
            "stored": f"0x{stored:04X}",
            "computed": f"0x{computed:04X}",
            "header_bytes": ihl_bytes,
            "detail": f"IPv4 header ({ihl_bytes} bytes) checksum 0x{stored:04X} verified valid via RFC 1071.",
        }
    return {
        "protocol": "IPv4",
        "status": ChecksumStatus.INVALID.value,
        "stored": f"0x{stored:04X}",
        "computed": f"0x{computed:04X}",
        "header_bytes": ihl_bytes,
        "detail": (
            f"IPv4 header checksum mismatch: stored 0x{stored:04X} != computed 0x{computed:04X} "
            "(may indicate corruption or capture/offload artifact)."
        ),
    }


def verify_tcp_checksum(
    tcp_raw: bytes,
    *,
    ip_version: int,
    src_ip: str,
    dst_ip: str,
    expected_l4_len: int,
    is_fragmented: bool = False,
) -> Dict[str, Any]:
    """Verify TCP checksum over pseudo-header + TCP header + payload."""
    if is_fragmented:
        return {
            "protocol": "TCP",
            "status": ChecksumStatus.INCONCLUSIVE.value,
            "stored": None,
            "computed": None,
            "detail": "TCP checksum inconclusive: IP packet is fragmented and requires full reassembly.",
        }
    if len(tcp_raw) < 20 or len(tcp_raw) < expected_l4_len:
        return {
            "protocol": "TCP",
            "status": ChecksumStatus.INCONCLUSIVE.value,
            "stored": None,
            "computed": None,
            "detail": (
                f"TCP checksum inconclusive: captured segment ({len(tcp_raw)} bytes) is truncated "
                f"(expected {expected_l4_len} bytes)."
            ),
        }

    seg = bytearray(tcp_raw[:expected_l4_len])
    stored = (seg[16] << 8) | seg[17]
    seg[16] = 0
    seg[17] = 0

    pseudo = (
        _ipv4_pseudo_header(src_ip, dst_ip, 6, len(seg))
        if ip_version == 4
        else _ipv6_pseudo_header(src_ip, dst_ip, 6, len(seg))
    )
    computed = internet_checksum_bytes(pseudo + bytes(seg))

    if stored == computed:
        return {
            "protocol": "TCP",
            "status": ChecksumStatus.VALID.value,
            "stored": f"0x{stored:04X}",
            "computed": f"0x{computed:04X}",
            "detail": f"TCP checksum 0x{stored:04X} verified valid (IPv{ip_version} pseudo-header + {len(seg)}-byte segment).",
        }
    offload_note = (
        "Stored 0x0000 strongly suggests NIC TX checksum offloading."
        if stored == 0x0000
        else "Mismatch may reflect NIC TX checksum offloading or segment corruption; does not prove wire tampering."
    )
    return {
        "protocol": "TCP",
        "status": ChecksumStatus.INVALID.value,
        "stored": f"0x{stored:04X}",
        "computed": f"0x{computed:04X}",
        "possible_offload": True,
        "detail": f"TCP checksum mismatch: stored 0x{stored:04X} != computed 0x{computed:04X}. {offload_note}",
    }


def verify_udp_checksum(
    udp_raw: bytes,
    *,
    ip_version: int,
    src_ip: str,
    dst_ip: str,
    is_fragmented: bool = False,
) -> Dict[str, Any]:
    """Verify UDP checksum with RFC 768 (IPv4 optional zero) & RFC 8200 (IPv6 mandatory) semantics."""
    if is_fragmented:
        return {
            "protocol": "UDP",
            "status": ChecksumStatus.INCONCLUSIVE.value,
            "stored": None,
            "computed": None,
            "detail": "UDP checksum inconclusive: IP packet is fragmented.",
        }
    if len(udp_raw) < 8:
        return {
            "protocol": "UDP",
            "status": ChecksumStatus.INCONCLUSIVE.value,
            "stored": None,
            "computed": None,
            "detail": f"UDP header truncated ({len(udp_raw)} bytes < 8 bytes).",
        }

    udp_len = (udp_raw[4] << 8) | udp_raw[5]
    stored = (udp_raw[6] << 8) | udp_raw[7]

    if udp_len < 8 or len(udp_raw) < udp_len:
        return {
            "protocol": "UDP",
            "status": ChecksumStatus.INCONCLUSIVE.value,
            "stored": f"0x{stored:04X}",
            "computed": None,
            "detail": f"UDP datagram truncated (captured {len(udp_raw)} bytes < UDP length {udp_len}).",
        }

    if stored == 0x0000:
        if ip_version == 4:
            return {
                "protocol": "UDP",
                "status": ChecksumStatus.NOT_PRESENT.value,
                "stored": "0x0000",
                "computed": None,
                "detail": "UDP checksum is 0x0000 (optional/omitted in IPv4 per RFC 768).",
            }
        return {
            "protocol": "UDP",
            "status": ChecksumStatus.INVALID.value,
            "stored": "0x0000",
            "computed": None,
            "detail": (
                "UDP checksum is 0x0000 in IPv6 (generally mandatory per RFC 8200; "
                "RFC 6935 zero-checksum tunnel exceptions are not verified here)."
            ),
        }

    dgram = bytearray(udp_raw[:udp_len])
    dgram[6] = 0
    dgram[7] = 0
    pseudo = (
        _ipv4_pseudo_header(src_ip, dst_ip, 17, udp_len)
        if ip_version == 4
        else _ipv6_pseudo_header(src_ip, dst_ip, 17, udp_len)
    )
    computed = internet_checksum_bytes(pseudo + bytes(dgram))
    # RFC 768: if computed checksum is 0x0000, it is transmitted as all ones (0xFFFF)
    if computed == 0x0000:
        computed = 0xFFFF

    if stored == computed:
        return {
            "protocol": "UDP",
            "status": ChecksumStatus.VALID.value,
            "stored": f"0x{stored:04X}",
            "computed": f"0x{computed:04X}",
            "detail": f"UDP checksum 0x{stored:04X} verified valid (IPv{ip_version} pseudo-header + {udp_len} bytes).",
        }
    return {
        "protocol": "UDP",
        "status": ChecksumStatus.INVALID.value,
        "stored": f"0x{stored:04X}",
        "computed": f"0x{computed:04X}",
        "possible_offload": True,
        "detail": (
            f"UDP checksum mismatch: stored 0x{stored:04X} != computed 0x{computed:04X} "
            "(may reflect NIC checksum offloading or datagram corruption)."
        ),
    }


def verify_icmpv4_checksum(icmp_raw: bytes, *, expected_len: int, is_fragmented: bool = False) -> Dict[str, Any]:
    """Verify ICMPv4 message checksum via RFC 1071."""
    if is_fragmented:
        return {
            "protocol": "ICMPv4",
            "status": ChecksumStatus.INCONCLUSIVE.value,
            "stored": None,
            "computed": None,
            "detail": "ICMPv4 checksum inconclusive: IP packet is fragmented.",
        }
    if len(icmp_raw) < 8 or len(icmp_raw) < expected_len:
        return {
            "protocol": "ICMPv4",
            "status": ChecksumStatus.INCONCLUSIVE.value,
            "stored": None,
            "computed": None,
            "detail": f"ICMPv4 message truncated ({len(icmp_raw)} bytes < expected {expected_len} bytes).",
        }
    msg = bytearray(icmp_raw[:expected_len])
    stored = (msg[2] << 8) | msg[3]
    msg[2] = 0
    msg[3] = 0
    computed = internet_checksum_bytes(bytes(msg))
    if stored == computed:
        return {
            "protocol": "ICMPv4",
            "status": ChecksumStatus.VALID.value,
            "stored": f"0x{stored:04X}",
            "computed": f"0x{computed:04X}",
            "detail": f"ICMPv4 checksum 0x{stored:04X} verified valid ({len(msg)} bytes).",
        }
    return {
        "protocol": "ICMPv4",
        "status": ChecksumStatus.INVALID.value,
        "stored": f"0x{stored:04X}",
        "computed": f"0x{computed:04X}",
        "detail": f"ICMPv4 checksum mismatch: stored 0x{stored:04X} != computed 0x{computed:04X}.",
    }


def verify_icmpv6_checksum(
    icmpv6_raw: bytes,
    *,
    src_ip: str,
    dst_ip: str,
    expected_len: int,
) -> Dict[str, Any]:
    """Verify ICMPv6 checksum over IPv6 pseudo-header (Next Header = 58) + ICMPv6 message."""
    if len(icmpv6_raw) < 4 or len(icmpv6_raw) < expected_len:
        return {
            "protocol": "ICMPv6",
            "status": ChecksumStatus.INCONCLUSIVE.value,
            "stored": None,
            "computed": None,
            "detail": f"ICMPv6 message truncated ({len(icmpv6_raw)} bytes < expected {expected_len} bytes).",
        }
    msg = bytearray(icmpv6_raw[:expected_len])
    stored = (msg[2] << 8) | msg[3]
    msg[2] = 0
    msg[3] = 0
    pseudo = _ipv6_pseudo_header(src_ip, dst_ip, 58, len(msg))
    computed = internet_checksum_bytes(pseudo + bytes(msg))
    if stored == computed:
        return {
            "protocol": "ICMPv6",
            "status": ChecksumStatus.VALID.value,
            "stored": f"0x{stored:04X}",
            "computed": f"0x{computed:04X}",
            "detail": f"ICMPv6 checksum 0x{stored:04X} verified valid (IPv6 pseudo-header + {len(msg)} bytes).",
        }
    return {
        "protocol": "ICMPv6",
        "status": ChecksumStatus.INVALID.value,
        "stored": f"0x{stored:04X}",
        "computed": f"0x{computed:04X}",
        "detail": f"ICMPv6 checksum mismatch: stored 0x{stored:04X} != computed 0x{computed:04X}.",
    }


def audit_packet_checksums(pkt: Any, *, wirelen: Optional[int] = None) -> Dict[str, Any]:
    """Perform independent multi-layer checksum audit on a Scapy packet."""
    captured_len = len(pkt)
    truncated_capture = wirelen is not None and wirelen > captured_len

    eth_result = {
        "protocol": "Ethernet FCS",
        "status": ChecksumStatus.NOT_PRESENT.value,
        "detail": "Ethernet FCS (CRC-32) is stripped by standard OS capture drivers unless explicitly preserved.",
    }
    l3_result: Dict[str, Any] = {
        "protocol": "Network Layer",
        "status": ChecksumStatus.UNSUPPORTED.value,
        "detail": "No supported IPv4/IPv6 network header present.",
    }
    l4_result: Dict[str, Any] = {
        "protocol": "Transport Layer",
        "status": ChecksumStatus.NOT_APPLICABLE.value,
        "detail": "No supported L4 transport protocol (TCP/UDP/ICMP) detected.",
    }

    if pkt.haslayer(ARP):
        l3_result = {
            "protocol": "ARP",
            "status": ChecksumStatus.NOT_APPLICABLE.value,
            "detail": "ARP does not define a network-layer checksum.",
        }
    elif pkt.haslayer(IP):
        ip_layer = pkt[IP]
        ip_raw = bytes(ip_layer)
        l3_result = verify_ipv4_header_checksum(ip_raw)

        ihl_bytes = (ip_raw[0] & 0x0F) * 4 if len(ip_raw) >= 1 else 20
        total_len = (ip_raw[2] << 8) | ip_raw[3] if len(ip_raw) >= 4 else len(ip_raw)
        ip_truncated = truncated_capture or (len(ip_raw) < total_len)
        is_fragmented = bool(ip_layer.frag != 0 or (int(ip_layer.flags) & 0x1))
        l4_expected_len = max(0, total_len - ihl_bytes)
        l4_raw = ip_raw[ihl_bytes:]

        if ip_truncated:
            l4_result = {
                "protocol": f"IPv4 Proto {ip_layer.proto}",
                "status": ChecksumStatus.INCONCLUSIVE.value,
                "detail": (
                    f"Capture truncated (captured IP bytes={len(ip_raw)} < IP total_len={total_len}); "
                    "transport checksum cannot be verified reliably."
                ),
            }
        elif ip_layer.proto == 6:
            l4_result = verify_tcp_checksum(
                l4_raw,
                ip_version=4,
                src_ip=ip_layer.src,
                dst_ip=ip_layer.dst,
                expected_l4_len=l4_expected_len,
                is_fragmented=is_fragmented,
            )
        elif ip_layer.proto == 17:
            l4_result = verify_udp_checksum(
                l4_raw,
                ip_version=4,
                src_ip=ip_layer.src,
                dst_ip=ip_layer.dst,
                is_fragmented=is_fragmented,
            )
        elif ip_layer.proto == 1:
            l4_result = verify_icmpv4_checksum(
                l4_raw, expected_len=l4_expected_len, is_fragmented=is_fragmented
            )
        else:
            l4_result = {
                "protocol": f"IPv4 Proto {ip_layer.proto}",
                "status": ChecksumStatus.UNSUPPORTED.value,
                "detail": f"Checksum verification not implemented for IPv4 protocol {ip_layer.proto}.",
            }

    elif pkt.haslayer(IPv6):
        ip6 = pkt[IPv6]
        ip6_raw = bytes(ip6)
        l3_result = {
            "protocol": "IPv6",
            "status": ChecksumStatus.NOT_APPLICABLE.value,
            "detail": "IPv6 omits a header checksum by design (RFC 8200); integrity relies on L2/L4.",
        }
        plen = (ip6_raw[4] << 8) | ip6_raw[5] if len(ip6_raw) >= 6 else 0
        nh = ip6.nh
        l4_raw = ip6_raw[40:]
        ip6_truncated = truncated_capture or (len(l4_raw) < plen)

        if ip6_truncated:
            l4_result = {
                "protocol": f"IPv6 NextHdr {nh}",
                "status": ChecksumStatus.INCONCLUSIVE.value,
                "detail": f"IPv6 payload truncated (captured {len(l4_raw)} bytes < plen {plen}).",
            }
        elif nh == 6:
            l4_result = verify_tcp_checksum(
                l4_raw, ip_version=6, src_ip=ip6.src, dst_ip=ip6.dst, expected_l4_len=plen
            )
        elif nh == 17:
            l4_result = verify_udp_checksum(
                l4_raw, ip_version=6, src_ip=ip6.src, dst_ip=ip6.dst
            )
        elif nh == 58:
            l4_result = verify_icmpv6_checksum(
                l4_raw, src_ip=ip6.src, dst_ip=ip6.dst, expected_len=plen
            )
        else:
            l4_result = {
                "protocol": f"IPv6 NextHdr {nh}",
                "status": ChecksumStatus.UNSUPPORTED.value,
                "detail": f"IPv6 next header {nh} (e.g., extension headers) checksum audit not implemented.",
            }

    # Summarize overall CRS status + backward-compatible legacy badge mapping
    statuses = [l3_result["status"], l4_result["status"]]
    if ChecksumStatus.INVALID.value in statuses:
        overall = ChecksumStatus.INVALID.value
        legacy_status = "mismatch"
        legacy_label = "Checksum Error Detected"
        legacy_badge = "badge-danger"
    elif ChecksumStatus.INCONCLUSIVE.value in statuses:
        overall = ChecksumStatus.INCONCLUSIVE.value
        legacy_status = "unverified"
        legacy_label = "Inconclusive (Truncated/Fragmented)"
        legacy_badge = "badge-warning"
    elif l3_result["status"] == ChecksumStatus.NOT_APPLICABLE.value and pkt.haslayer(IPv6):
        overall = (
            ChecksumStatus.VALID.value
            if l4_result["status"] == ChecksumStatus.VALID.value
            else ChecksumStatus.NOT_APPLICABLE.value
        )
        legacy_status = "no_checksum"
        legacy_label = "No IP Checksum (IPv6)"
        legacy_badge = "badge-neutral"
    elif ChecksumStatus.VALID.value in statuses:
        overall = ChecksumStatus.VALID.value
        legacy_status = "valid"
        legacy_label = "Valid Checksums"
        legacy_badge = "badge-success"
    elif ChecksumStatus.NOT_PRESENT.value in statuses:
        overall = ChecksumStatus.NOT_PRESENT.value
        legacy_status = "offload"
        legacy_label = "Checksum Not Present"
        legacy_badge = "badge-neutral"
    elif ChecksumStatus.NOT_APPLICABLE.value in statuses:
        overall = ChecksumStatus.NOT_APPLICABLE.value
        legacy_status = "no_checksum"
        legacy_label = "No Header Checksum"
        legacy_badge = "badge-neutral"
    else:
        overall = ChecksumStatus.UNSUPPORTED.value
        legacy_status = "unverified"
        legacy_label = "Unsupported Protocol"
        legacy_badge = "badge-neutral"

    details_joined = " | ".join([eth_result["detail"], l3_result["detail"], l4_result["detail"]])
    return {
        "overall_status": overall,
        "ethernet_fcs": eth_result,
        "network_layer": l3_result,
        "transport_layer": l4_result,
        # Backward-compatible keys
        "status": legacy_status,
        "label": legacy_label,
        "badge_class": legacy_badge,
        "details": details_joined,
        "ipv4_checksum": l3_result["detail"],
        "l4_checksum": l4_result["detail"],
    }
