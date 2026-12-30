"""Level 3 Exhaustive Verification Tests (CRS Specification Sections 20, 21, 46).

Exhaustively enumerates:
- VRC: all 16 4-bit payloads x 32 5-bit error masks = 512 combinations.
- 2D Parity: all weight 1, 2, 3 error patterns on a 3x4 codeword (298 masks) + weight-4 rectangles.
- Educational CRC: all single-bit errors, all nonzero bursts of length <= r, and odd-weight errors.
- Hamming (7,4): ALL 16 payloads x 128 error masks = 2,048 combinations.
- Extended Hamming (8,4) SECDED: ALL 16 payloads x 256 error masks = 4,096 combinations.
"""

from __future__ import annotations

import itertools
import unittest
from collections import Counter

from algorithms.crc import EducationalCRCAlgorithm
from algorithms.hamming import Hamming74Algorithm
from algorithms.parity import VRCAlgorithm
from algorithms.secded import SECDEDAlgorithm
from algorithms.two_dim_parity import TwoDimParityAlgorithm
from core.channel import ManualChannel
from core.models import ReceiverStatus
from core.networking import CommunicationPipeline


def _mask_to_positions(mask: int, width: int) -> list[int]:
    return [i for i in range(width) if (mask >> i) & 1]


class TestExhaustiveCodes(unittest.TestCase):
    def setUp(self) -> None:
        self.pipeline = CommunicationPipeline()

    def test_exhaustive_vrc_512_combinations(self):
        alg = VRCAlgorithm("even")
        total = 0
        for val in range(16):
            payload = f"{val:04b}"
            for mask in range(32):
                positions = _mask_to_positions(mask, 5)
                weight = len(positions)
                res = self.pipeline.run(payload, alg, ManualChannel(positions))
                ev = res.evaluation_result
                total += 1
                if weight == 0:
                    self.assertFalse(ev.error_indicated)
                    self.assertFalse(ev.false_alarm)
                elif weight % 2 == 1:
                    self.assertTrue(ev.error_indicated, f"VRC missed odd weight {weight}")
                else:
                    self.assertFalse(ev.error_indicated, f"VRC unexpectedly detected even weight {weight}")
                    self.assertTrue(ev.undetected_frame_corruption)
        self.assertEqual(total, 512)

    def test_exhaustive_2d_parity_weights_1_2_3_and_weight4_rectangles(self):
        # 2x3 data = 6 bits -> 3x4 = 12-bit codeword (d_min = 4)
        payload = "101011"
        alg_det = TwoDimParityAlgorithm(col_size=3, correction_mode=False)
        alg_cor = TwoDimParityAlgorithm(col_size=3, correction_mode=True)
        n = 12

        # All weight 1, 2, 3 masks -> 100% detected in detection mode
        for w in (1, 2, 3):
            for combo in itertools.combinations(range(n), w):
                res = self.pipeline.run(payload, alg_det, ManualChannel(combo))
                self.assertTrue(res.evaluation_result.error_indicated, f"2D parity missed weight-{w} {combo}")

        # All weight 1 masks -> 100% corrected in correction mode
        for pos in range(n):
            res = self.pipeline.run(payload, alg_cor, ManualChannel([pos]))
            self.assertTrue(res.evaluation_result.successful_correction)
            self.assertTrue(res.evaluation_result.payload_recovered_correctly)

        # Weight 4: C(3,2) * C(4,2) = 3 * 6 = 18 exact rectangular undetectable patterns!
        undetected_w4 = 0
        for combo in itertools.combinations(range(n), 4):
            res = self.pipeline.run(payload, alg_det, ManualChannel(combo))
            if res.evaluation_result.undetected_frame_corruption:
                undetected_w4 += 1
        self.assertEqual(undetected_w4, 18)

    def test_exhaustive_crc_single_bursts_and_odd_weights(self):
        # CRC-4 (10011, r=4): all single-bit & all bursts of length <= 4
        payload = "11010110"
        crc4 = EducationalCRCAlgorithm("10011")
        n4 = len(crc4.encode(payload).encoded_bits)  # 12 bits
        for pos in range(n4):
            res = self.pipeline.run(payload, crc4, ManualChannel([pos]))
            self.assertTrue(res.evaluation_result.error_indicated)

        # All nonzero burst patterns of span L <= 4 (start and end flipped, arbitrary interior)
        burst_count = 0
        for span in range(1, 5):
            for start in range(n4 - span + 1):
                if span == 1:
                    patterns = [[start]]
                elif span == 2:
                    patterns = [[start, start + 1]]
                else:
                    interior_bits = list(range(start + 1, start + span - 1))
                    patterns = []
                    for sub_mask in range(1 << len(interior_bits)):
                        p = [start] + [interior_bits[j] for j in range(len(interior_bits)) if (sub_mask >> j) & 1] + [start + span - 1]
                        patterns.append(p)
                for pat in patterns:
                    burst_count += 1
                    res = self.pipeline.run(payload, crc4, ManualChannel(pat))
                    self.assertTrue(res.evaluation_result.error_indicated, f"CRC-4 missed burst {pat}")
        self.assertGreater(burst_count, 50)

        # CRC-8 (100000111, has (x+1) factor): all odd-weight patterns on 12-bit codeword (4-bit payload + 8-bit CRC)
        crc8 = EducationalCRCAlgorithm("100000111")
        p_small = "1011"
        n8 = len(crc8.encode(p_small).encoded_bits)  # 12 bits
        for w in (1, 3, 5):
            for combo in itertools.combinations(range(n8), w):
                res = self.pipeline.run(p_small, crc8, ManualChannel(combo))
                self.assertTrue(res.evaluation_result.error_indicated, f"CRC-8 missed odd weight {w}")

    def test_exhaustive_hamming74_all_2048_combinations(self):
        """Evaluate ALL 16 payloads x 128 error masks = 2,048 combinations (Section 20)."""
        alg = Hamming74Algorithm()
        by_weight: dict[int, Counter] = {w: Counter() for w in range(8)}
        total = 0

        for val in range(16):
            payload = f"{val:04b}"
            for mask in range(128):
                positions = _mask_to_positions(mask, 7)
                w = len(positions)
                res = self.pipeline.run(payload, alg, ManualChannel(positions))
                ev = res.evaluation_result
                by_weight[w][ev.outcome_label] += 1
                total += 1

                if w == 0:
                    self.assertEqual(ev.outcome_label, "CLEAN_ACCEPTED")
                    self.assertTrue(ev.payload_recovered_correctly)
                elif w == 1:
                    self.assertEqual(ev.outcome_label, "CORRECTED_SUCCESSFULLY")
                    self.assertTrue(ev.successful_correction)
                    self.assertTrue(ev.payload_recovered_correctly)
                elif w == 2:
                    # Standard Hamming (7,4) ALWAYS miscorrects 2-bit errors!
                    self.assertEqual(ev.outcome_label, "MISCORRECTED")
                    self.assertTrue(ev.miscorrection)
                    self.assertFalse(ev.successful_correction)
                    self.assertFalse(ev.payload_recovered_correctly)

        self.assertEqual(total, 2048)
        self.assertEqual(by_weight[0]["CLEAN_ACCEPTED"], 16)
        self.assertEqual(by_weight[1]["CORRECTED_SUCCESSFULLY"], 112)
        self.assertEqual(by_weight[2]["MISCORRECTED"], 336)
        # Weight 3 has 7 weight-3 codewords * 16 payloads = 112 undetected codewords!
        self.assertEqual(
            by_weight[3]["UNDETECTED_PAYLOAD_CORRUPTION"] + by_weight[3]["UNDETECTED_FRAME_CORRUPTION"],
            112,
        )

    def test_exhaustive_secded84_all_4096_combinations(self):
        """Evaluate ALL 16 payloads x 256 error masks = 4,096 combinations (Section 21)."""
        alg = SECDEDAlgorithm()
        by_weight: dict[int, Counter] = {w: Counter() for w in range(9)}
        total = 0

        for val in range(16):
            payload = f"{val:04b}"
            for mask in range(256):
                positions = _mask_to_positions(mask, 8)
                w = len(positions)
                res = self.pipeline.run(payload, alg, ManualChannel(positions))
                ev = res.evaluation_result
                rx = res.receiver_result
                assert rx is not None
                by_weight[w][ev.outcome_label] += 1
                total += 1

                if w == 0:
                    self.assertEqual(rx.status, ReceiverStatus.ACCEPTED_NO_ERROR_INDICATED)
                    self.assertEqual(ev.outcome_label, "CLEAN_ACCEPTED")
                    self.assertTrue(ev.payload_recovered_correctly)
                elif w == 1:
                    self.assertEqual(rx.status, ReceiverStatus.CORRECTION_ATTEMPTED)
                    self.assertEqual(ev.outcome_label, "CORRECTED_SUCCESSFULLY")
                    self.assertTrue(ev.successful_correction)
                    self.assertTrue(ev.payload_recovered_correctly)
                elif w == 2:
                    # Mandatory assertion: EVERY double-bit error rejected without correction attempt!
                    self.assertEqual(rx.status, ReceiverStatus.REJECTED_UNCORRECTABLE)
                    self.assertFalse(rx.correction_attempted)
                    self.assertEqual(ev.outcome_label, "DETECTED_UNCORRECTABLE")
                    self.assertFalse(ev.miscorrection)
                    self.assertFalse(ev.frame_accepted)

        self.assertEqual(total, 4096)
        self.assertEqual(by_weight[0]["CLEAN_ACCEPTED"], 16)
        self.assertEqual(by_weight[1]["CORRECTED_SUCCESSFULLY"], 128)
        self.assertEqual(by_weight[2]["DETECTED_UNCORRECTABLE"], 448)
        # Weight 3: every 3-bit error has odd parity & distance 1 from another codeword -> miscorrected!
        self.assertEqual(by_weight[3]["MISCORRECTED"], 16 * 56)
        # Weight 4: extended Hamming (8,4) has 14 weight-4 codewords -> 16 * 14 = 224 undetected!
        self.assertEqual(
            by_weight[4]["UNDETECTED_PAYLOAD_CORRUPTION"] + by_weight[4]["UNDETECTED_FRAME_CORRUPTION"],
            224,
        )


if __name__ == "__main__":
    unittest.main()
