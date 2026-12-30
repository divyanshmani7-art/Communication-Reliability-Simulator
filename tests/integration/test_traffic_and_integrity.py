"""Level 5 Integration Tests: Streaming PCAP Fixtures, Protocol Checksums, Privacy & Integrity Lab."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import ICMPv6EchoRequest, IPv6
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

from core.models import ChecksumStatus
from integrity.integrity_comparison import (
    compute_integrity_tags,
    run_integrity_laboratory,
    verify_hmac_sha256,
)
from traffic.capture_reader import (
    cleanup_capture_file,
    resolve_safe_capture_path,
    sanitize_upload_filename,
    validate_capture_format,
)
from traffic.checksum_audit import audit_packet_checksums
from traffic.packet_parser import (
    extract_packet_payload,
    generate_synthetic_pcap_suite,
    inspect_capture_file,
    simulate_on_captured_payload,
)


class TestTrafficAndIntegrity(unittest.TestCase):
    def test_synthetic_pcap_protocol_checksums_and_edge_cases(self):
        with tempfile.TemporaryDirectory() as tmp:
            suite_path = Path(tmp) / "suite.pcap"
            generate_synthetic_pcap_suite(suite_path)
            res = inspect_capture_file(suite_path)
            self.assertTrue(res["success"])
            pkts = res["packets"]
            self.assertEqual(len(pkts), 9)

            # Packet 1: Valid IPv4 + Valid TCP
            self.assertEqual(pkts[0]["checksum_audit"]["network_layer"]["status"], ChecksumStatus.VALID.value)
            self.assertEqual(pkts[0]["checksum_audit"]["transport_layer"]["status"], ChecksumStatus.VALID.value)
            # Ethernet FCS always honestly reported NOT_PRESENT
            self.assertEqual(pkts[0]["checksum_audit"]["ethernet_fcs"]["status"], ChecksumStatus.NOT_PRESENT.value)
            # Packet 4: IPv4 UDP 0x0000 -> NOT_PRESENT (optional per RFC 768)
            self.assertEqual(pkts[3]["checksum_audit"]["transport_layer"]["status"], ChecksumStatus.NOT_PRESENT.value)
            # Packet 5: Valid ICMPv4
            self.assertEqual(pkts[4]["checksum_audit"]["transport_layer"]["status"], ChecksumStatus.VALID.value)
            # Packet 7: IPv6 -> NOT_APPLICABLE header + VALID TCP
            self.assertEqual(pkts[6]["checksum_audit"]["network_layer"]["status"], ChecksumStatus.NOT_APPLICABLE.value)
            self.assertEqual(pkts[6]["checksum_audit"]["transport_layer"]["status"], ChecksumStatus.VALID.value)
            # Packet 8: IPv6 ICMPv6 -> VALID
            self.assertEqual(pkts[7]["checksum_audit"]["transport_layer"]["status"], ChecksumStatus.VALID.value)
            # Packet 9: Corrupted IPv4 checksum -> INVALID
            self.assertEqual(pkts[8]["checksum_audit"]["network_layer"]["status"], ChecksumStatus.INVALID.value)

            # Captured-payload simulation does NOT modify original capture
            orig_bytes = suite_path.read_bytes()
            ext = extract_packet_payload(suite_path, 0)
            sim = simulate_on_captured_payload(ext["binary_string"], algorithm_id="crc_std", channel_type="single", seed=42)
            self.assertTrue(sim["success"])
            self.assertIn("SIMULATED ARTIFICIAL CORRUPTION", sim["simulation_disclaimer"])
            self.assertEqual(suite_path.read_bytes(), orig_bytes)

    def test_fragmented_truncated_corrupted_tcp_and_malformed_capture(self):
        eth = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")

        # Fragmented IPv4 -> transport checksum INCONCLUSIVE
        frag_pkt = eth / IP(src="192.0.2.1", dst="192.0.2.2", flags="MF", frag=0) / UDP(sport=1000, dport=2000) / Raw(load=b"FRAGMENT")
        chk_frag = audit_packet_checksums(Ether(bytes(frag_pkt)))
        self.assertEqual(chk_frag["transport_layer"]["status"], ChecksumStatus.INCONCLUSIVE.value)

        # Truncated capture (wirelen > captured_len) -> INCONCLUSIVE
        good_tcp = Ether(bytes(eth / IP(src="192.0.2.1", dst="192.0.2.2") / TCP(sport=1234, dport=80) / Raw(load=b"HELLO_WORLD")))
        chk_trunc = audit_packet_checksums(good_tcp, wirelen=len(good_tcp) + 40)
        self.assertEqual(chk_trunc["transport_layer"]["status"], ChecksumStatus.INCONCLUSIVE.value)

        # Invalid TCP checksum -> INVALID
        bad_tcp = Ether(bytes(eth / IP(src="192.0.2.1", dst="192.0.2.2") / TCP(sport=1234, dport=80, chksum=0x1234) / Raw(load=b"DATA")))
        chk_bad_tcp = audit_packet_checksums(bad_tcp)
        self.assertEqual(chk_bad_tcp["transport_layer"]["status"], ChecksumStatus.INVALID.value)

        # Malformed magic bytes & file-size limit & cleanup
        with tempfile.TemporaryDirectory() as tmp:
            bad_file = Path(tmp) / "fake.pcap"
            bad_file.write_bytes(b"NOT_A_PCAP_FILE")
            ok, err, _ = validate_capture_format(bad_file)
            self.assertFalse(ok)
            self.assertIn("Invalid capture magic", err)

            # File-size limit enforced
            ok_sz, err_sz, _ = validate_capture_format(bad_file, max_file_bytes=4)
            self.assertFalse(ok_sz)
            self.assertIn("exceeds configured limit", err_sz)

            # Cleanup works inside allowed_dir
            self.assertTrue(cleanup_capture_file(bad_file, allowed_dir=tmp))
            self.assertFalse(bad_file.exists())

            # Filename sanitization & extension check
            safe = sanitize_upload_filename("../../evil/test capture.pcapng")
            self.assertNotIn("..", safe)
            self.assertTrue(safe.endswith(".pcapng"))
            with self.assertRaises(ValueError):
                sanitize_upload_filename("script.exe")
            resolved = resolve_safe_capture_path(tmp, safe)
            self.assertEqual(resolved.parent, Path(tmp).resolve())

    def test_cryptographic_integrity_laboratory_all_6_scenarios(self):
        lab = run_integrity_laboratory(
            message_text="Pay 100 units",
            tampered_text="Pay 900 units",
            demo_key_hex="00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
        )
        self.assertEqual(len(lab["scenarios"]), 6)
        self.assertTrue(all(lab["scenarios"][0]["results"].values()))
        self.assertTrue(lab["scenarios"][1]["results"]["crc32_accepts_tampered_message"])
        self.assertTrue(lab["scenarios"][2]["tampering_detected"])
        self.assertTrue(lab["scenarios"][3]["receiver_accepts_forged_pair"])
        self.assertTrue(lab["scenarios"][4]["verified"])
        self.assertTrue(lab["scenarios"][5]["rejects_reused_original_tag"])
        self.assertTrue(lab["scenarios"][5]["rejects_forged_wrong_key_tag"])

        key = bytes.fromhex("00112233445566778899aabbccddeeff")
        tags = compute_integrity_tags(b"hello", key)
        self.assertTrue(verify_hmac_sha256(b"hello", key, tags["hmac_sha256"]))
        self.assertFalse(verify_hmac_sha256(b"hell0", key, tags["hmac_sha256"]))


if __name__ == "__main__":
    unittest.main()
