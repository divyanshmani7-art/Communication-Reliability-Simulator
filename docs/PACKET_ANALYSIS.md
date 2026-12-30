# Offline Packet Analysis & Protocol Checksum Verification

## 1. Scope & Safety Controls (`traffic/`)

CRS performs **strictly offline, read-only** inspection of `.pcap` and `.pcapng` files via Scapy's streaming `PcapReader`. Live packet capture, packet injection, and modification of network traffic are neither implemented nor authorized.

**Resource & Privacy Controls (`traffic/capture_reader.py`):**
- **Streaming:** Reads packets incrementally rather than loading entire capture files into RAM.
- **Bounds:** Enforces `DEFAULT_MAX_CAPTURE_BYTES = 10 MB` (both CLI/library and Flask `MAX_CONTENT_LENGTH`) and bounded `max_packets` inspection (distinguishing `inspected_packets` from `total_packets_seen`).
- **Format Validation:** Verifies magic bytes (PCAP LE/BE microsecond/nanosecond and PCAPNG Section Header Block `0x0a0d0d0a`) prior to invoking Scapy.
- **Filename & Path Hardening:** `sanitize_upload_filename()` and `resolve_safe_capture_path()` prevent path traversal and reject non-capture extensions.
- **Explicit Cleanup:** `/api/traffic/cleanup` and `cleanup_capture_file()` delete temporary uploads safely inside `uploads/`.
- **Bounded Payload Display:** Truncates hex/ASCII/binary preview at 512 bytes by default and escapes all rendered text in the web UI.

## 2. Independent Protocol Checksum Audit (`traffic/checksum_audit.py`)

All protocol checksums are computed independently using CRS's verified `algorithms.checksum.internet_checksum_bytes` (RFC 1071) rather than relying on Scapy's self-inspection fields:

| Layer / Protocol | Verification Coverage | Possible Statuses |
|---|---|---|
| **Ethernet FCS** | Stripped by standard OS capture drivers unless explicitly present | `NOT_PRESENT` |
| **IPv4 Header** | Complete IPv4 header (including options via `IHL * 4`), checksum zeroed | `VALID`, `INVALID`, `INCONCLUSIVE` |
| **IPv6 Header** | Omitted by RFC 8200 design | `NOT_APPLICABLE` |
| **TCP (IPv4 / IPv6)** | RFC 793 / RFC 8200 pseudo-header + TCP header + payload | `VALID`, `INVALID`, `INCONCLUSIVE` |
| **UDP (IPv4 / IPv6)** | Pseudo-header + UDP header + payload; RFC 768 `0x0000` optional in IPv4, mandatory in IPv6; `0x0000` computed transmitted as `0xFFFF` | `VALID`, `INVALID`, `NOT_PRESENT`, `INCONCLUSIVE` |
| **ICMPv4** | Complete ICMPv4 message with checksum bytes zeroed | `VALID`, `INVALID`, `INCONCLUSIVE` |
| **ICMPv6** | IPv6 pseudo-header (Next Header 58) + ICMPv6 message | `VALID`, `INVALID`, `INCONCLUSIVE` |

**Important Interpretation Caveats:**
- **Fragmentation & Truncation:** Fragmented IP packets (`MF=1` or `frag_offset != 0`) or snaplen-truncated captures (`wirelen > captured_len` or `len < IP total_len`) return `INCONCLUSIVE` instead of false `INVALID` claims.
- **NIC TX Checksum Offloading:** Outbound captures taken at the host OS driver frequently contain `0x0000` or partial pseudo-header sums computed before NIC hardware fills the checksum. Therefore, an `INVALID` checksum does **not** prove physical wire corruption or adversarial tampering.

## 3. Captured-Payload Simulation (`traffic/packet_parser.py`)

Users can simulate CRS algorithms and artificial bit flips on an in-memory **copy** of a packet's extracted payload. The original capture file is never altered, no packets are transmitted, and all outputs carry an explicit `SIMULATED ARTIFICIAL CORRUPTION` disclaimer.
