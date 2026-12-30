"""Level 1 & 2 Tests: Independent Mathematical Reference Vectors for All Algorithms.

Every expected value below is independently hand-worked or taken from published
standards (RFC 1071, Rocksoft / RevEng CRC Catalogue, Python binascii.crc32)
rather than computed by the implementation under test.
"""

from __future__ import annotations

import binascii
import random
import unittest

from algorithms.checksum import (
    InternetChecksumAlgorithm,
    internet_checksum_bytes,
    verify_internet_checksum_bytes,
)
from algorithms.crc import (
    STANDARD_CRC_CONFIGS,
    EducationalCRCAlgorithm,
    StandardCRCAlgorithm,
    crc_bitwise,
    crc_check_detailed,
    crc_encode,
    crc_table_driven,
    serialize_crc_bytes,
    verify_standard_crc_bytes,
)
from algorithms.hamming import Hamming74Algorithm, encode_74_block
from algorithms.lrc import LRCAlgorithm, calculate_lrc
from algorithms.parity import VRCAlgorithm, add_parity, check_parity
from algorithms.secded import SECDEDAlgorithm, decode_secded_block, encode_secded_block
from algorithms.two_dim_parity import TwoDimParityAlgorithm, check_2d_parity, encode_2d_parity
from core.models import ReceiverStatus


class TestAlgorithmReferenceVectors(unittest.TestCase):
    # --- Section 14: VRC ---
    def test_vrc_spec_reference_vectors(self):
        self.assertEqual(add_parity("1011001", "even"), "10110010")
        self.assertEqual(add_parity("1011001", "odd"), "10110011")
        ok_even, det_even = check_parity("10110010", "even")
        self.assertTrue(ok_even)
        self.assertEqual(det_even["xor_of_codeword"], 0)
        ok_odd, det_odd = check_parity("10110011", "odd")
        self.assertTrue(ok_odd)
        self.assertEqual(det_odd["xor_of_codeword"], 1)

        # Leading zeros preserved & parity-bit corruption detected
        vrc = VRCAlgorithm("even")
        enc = vrc.encode("00001")
        self.assertEqual(enc.encoded_bits, "000011")
        rx_clean = vrc.decode(enc.to_transmitted_frame())
        self.assertEqual(rx_clean.status, ReceiverStatus.ACCEPTED_NO_ERROR_INDICATED)
        self.assertEqual(rx_clean.decoded_payload, "00001")
        rx_flip_par = vrc.decode(enc.to_transmitted_frame("000010"))
        self.assertEqual(rx_flip_par.status, ReceiverStatus.REJECTED_ERROR_DETECTED)

    # --- Section 15: LRC ---
    def test_lrc_spec_reference_vector_and_same_column_cancellation(self):
        # Rows: 10110010 and 01101100 -> XOR = 11011110
        lrc_blk, _ = calculate_lrc("1011001001101100", block_size=8)
        self.assertEqual(lrc_blk, "11011110")

        # Same-column 2-bit flip cancels out -> undetectable by column-only LRC!
        alg = LRCAlgorithm(block_size=8)
        enc = alg.encode("1011001001101100")
        bits = list(enc.encoded_bits)
        bits[0] = "0" if bits[0] == "1" else "1"  # Row 0, Col 0
        bits[8] = "0" if bits[8] == "1" else "1"  # Row 1, Col 0
        rx = alg.decode(enc.to_transmitted_frame("".join(bits)))
        self.assertEqual(rx.status, ReceiverStatus.ACCEPTED_NO_ERROR_INDICATED)

        # Padding preserved via pre-negotiated length (no ambiguous trimming)
        enc_pad = alg.encode("00100")
        self.assertEqual(enc_pad.padding_length, 3)
        rx_pad = alg.decode(enc_pad.to_transmitted_frame())
        self.assertEqual(rx_pad.decoded_payload, "00100")

    # --- Section 16: 2D Parity ---
    def test_2d_parity_rectangular_undetectable_and_correction_modes(self):
        # 2x4 data: row0=1010 (P=0), row1=0110 (P=0), colP=1100, corner=0
        frame, details = encode_2d_parity("10100110", col_size=4)
        self.assertEqual(frame, "10100" + "01100" + "11000")

        # 4-bit rectangle at (0,0), (0,1), (1,0), (1,1) -> indices 0,1,5,6 -> undetectable!
        rect = list(frame)
        for idx in (0, 1, 5, 6):
            rect[idx] = "1" if rect[idx] == "0" else "0"
        ok_rect, _ = check_2d_parity("".join(rect), col_size=4)
        self.assertTrue(ok_rect)

        # 3-bit pattern at (0,0), (0,1), (1,0) produces single-bit syndrome at (1,1) -> MISCORRECTION in correction mode!
        alg_corr = TwoDimParityAlgorithm(col_size=4, correction_mode=True)
        enc = alg_corr.encode("10100110")
        tri = list(enc.encoded_bits)
        for idx in (0, 1, 5):
            tri[idx] = "1" if tri[idx] == "0" else "0"
        rx_tri = alg_corr.decode(enc.to_transmitted_frame("".join(tri)))
        self.assertEqual(rx_tri.status, ReceiverStatus.CORRECTION_ATTEMPTED)
        self.assertNotEqual(rx_tri.decoded_payload, "10100110")

    # --- Section 17: Educational CRC ---
    def test_educational_crc_spec_reference_vector(self):
        # Payload: 1101011011, Generator: 10011 (deg 4) -> rem 1110, frame 11010110111110
        encoded = crc_encode("1101011011", "10011")
        self.assertEqual(encoded, "11010110111110")
        ok, det = crc_check_detailed(encoded, "10011", include_steps=True)
        self.assertTrue(ok)
        self.assertEqual(det["syndrome_remainder"], "0000")
        self.assertGreater(len(det["division_steps"]), 0)

        with self.assertRaises(ValueError):
            EducationalCRCAlgorithm("01011")
        with self.assertRaises(ValueError):
            EducationalCRCAlgorithm("10010")

    # --- Section 18: Standardized CRC ---
    def test_standardized_crc_mandatory_vectors_and_binascii(self):
        check_bytes = b"123456789"
        expected_table = {
            "CRC-8/SMBUS": (0xF4, "0x00"),
            "CRC-16/IBM-3740": (0x29B1, "0x0000"),
            "CRC-32/ISO-HDLC": (0xCBF43926, "0xDEBB20E3"),
        }
        for name, (exp_check, exp_res_hex) in expected_table.items():
            params = STANDARD_CRC_CONFIGS[name]
            b_val = crc_bitwise(check_bytes, params)
            t_val = crc_table_driven(check_bytes, params)
            self.assertEqual(b_val, exp_check, f"{name} bitwise mismatch")
            self.assertEqual(t_val, exp_check, f"{name} table mismatch")

            cw = check_bytes + serialize_crc_bytes(t_val, params)
            ok, det = verify_standard_crc_bytes(cw, params, implementation="table")
            self.assertTrue(ok)
            self.assertEqual(det["codeword_pre_xor_residue_hex"], exp_res_hex)

        # Independent cross-check against Python C binascii.crc32 across random payloads
        rng = random.Random(12345)
        p32 = STANDARD_CRC_CONFIGS["CRC-32/ISO-HDLC"]
        for length in (0, 1, 7, 64, 513):
            buf = bytes(rng.randrange(256) for _ in range(length))
            c_ref = binascii.crc32(buf) & 0xFFFFFFFF
            self.assertEqual(crc_bitwise(buf, p32), c_ref)
            self.assertEqual(crc_table_driven(buf, p32), c_ref)

    # --- Section 19: Internet Checksum ---
    def test_internet_checksum_spec_vectors_and_edge_cases(self):
        # 0x1234 + 0x5678 = 0x68AC -> ~0x68AC = 0x9753
        self.assertEqual(internet_checksum_bytes(bytes.fromhex("12345678")), 0x9753)
        ok1, _ = verify_internet_checksum_bytes(bytes.fromhex("123456789753"))
        self.assertTrue(ok1)

        # 0xFFFF + 0x0001 -> folded sum 0x0001 -> ~0x0001 = 0xFFFE
        self.assertEqual(internet_checksum_bytes(bytes.fromhex("FFFF0001")), 0xFFFE)
        ok2, _ = verify_internet_checksum_bytes(bytes.fromhex("FFFF0001FFFE"))
        self.assertTrue(ok2)

        # Multiple carry folds: 0xFFFF * 4 -> sum = 0x3FFFC -> 0xFFFC + 3 = 0xFFFF -> ~0xFFFF = 0x0000
        self.assertEqual(internet_checksum_bytes(bytes.fromhex("FFFFFFFFFFFFFFFF")), 0x0000)

        # Odd-length byte sequence calculation padding (0x1234 + 0x5600 = 0x6834 -> ~0x6834 = 0x97CB)
        self.assertEqual(internet_checksum_bytes(bytes.fromhex("123456")), 0x97CB)

        # All-zero vs all-one representations of zero
        self.assertEqual(internet_checksum_bytes(b"\x00\x00\x00\x00"), 0xFFFF)
        self.assertEqual(internet_checksum_bytes(b"\xFF\xFF"), 0x0000)

        # Word reordering invariance (known limitation!)
        self.assertEqual(
            internet_checksum_bytes(bytes.fromhex("12345678")),
            internet_checksum_bytes(bytes.fromhex("56781234")),
        )

        # 3-bit carry-cancellation counterexample (proves checksum does NOT detect all odd errors!)
        # Words: 0x0000, 0x0000, 0x0002 -> sum = 0x0002 -> checksum = 0xFFFD
        # Flip bit 0 of word 0 (+1), bit 0 of word 1 (+1), bit 1 of word 2 (-2) -> net delta = 0!
        orig = bytes.fromhex("000000000002FFFD")
        corrupt = bytes.fromhex("000100010000FFFD")
        self.assertTrue(verify_internet_checksum_bytes(orig)[0])
        self.assertTrue(verify_internet_checksum_bytes(corrupt)[0])

    # --- Section 20 & 21: Hamming (7,4) & SECDED (8,4) ---
    def test_hamming_and_secded_reference_vectors(self):
        self.assertEqual(encode_74_block("1011"), "0110011")
        self.assertEqual(encode_secded_block("1011"), "01100110")

        # SECDED all 4 rows of decision table
        cw = "01100110"
        # Row 1: S=0, P=0 -> accept
        c0, d0, diag0 = decode_secded_block(cw)
        self.assertEqual(diag0["decision_action"], "accept_clean")
        self.assertEqual(d0, "1011")
        # Row 2: S!=0, P=1 -> correct Hamming bit (flip pos 3 -> index 2)
        f1 = cw[:2] + ("0" if cw[2] == "1" else "1") + cw[3:]
        c1, d1, diag1 = decode_secded_block(f1)
        self.assertEqual(diag1["decision_action"], "correct_hamming_bit")
        self.assertEqual(diag1["corrected_position_1based"], 3)
        self.assertEqual(d1, "1011")
        # Row 3: S=0, P=1 -> correct overall parity bit (pos 8 -> index 7)
        f8 = cw[:7] + ("0" if cw[7] == "1" else "1")
        c8, d8, diag8 = decode_secded_block(f8)
        self.assertEqual(diag8["decision_action"], "correct_overall_parity_bit")
        self.assertEqual(diag8["corrected_position_1based"], 8)
        self.assertEqual(d8, "1011")
        # Row 4: S!=0, P=0 -> reject uncorrectable (flip indices 0 and 2)
        f2 = list(cw)
        f2[0] = "1" if f2[0] == "0" else "0"
        f2[2] = "1" if f2[2] == "0" else "0"
        c2, d2, diag2 = decode_secded_block("".join(f2))
        self.assertEqual(diag2["decision_action"], "reject_uncorrectable")
        self.assertIsNone(c2)
        self.assertIsNone(d2)


if __name__ == "__main__":
    unittest.main()
