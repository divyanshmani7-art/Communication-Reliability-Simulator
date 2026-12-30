"""Level 4 & 5 Integration Tests: Receiver Isolation, Stochastic Channels, and Fair Regimes A-D."""

from __future__ import annotations

import random
import unittest

from algorithms import create_algorithm
from core.channel import (
    FixedCountChannel,
    FrameErasureChannel,
    ManualChannel,
    MultipleBurstChannel,
    create_channel,
)
from core.models import ComparisonRegime, ReceiverStatus
from core.networking import CommunicationPipeline, FairComparisonEngine, IsolatedReceiver
from simulation.binary_symmetric import BinarySymmetricChannel
from simulation.gilbert_elliott import GilbertElliottChannel


class TestChannelsAndPipeline(unittest.TestCase):
    def test_receiver_isolation_enforced(self):
        rx = IsolatedReceiver()
        alg = create_algorithm("hamming74")
        enc = alg.encode("1011")

        # Passing EncodedFrame (which contains ground truth length/positions) must raise TypeError!
        with self.assertRaises(TypeError):
            rx.receive(enc, alg)  # type: ignore[arg-type]

        # TransmittedFrame carries zero ground-truth fields
        tx = enc.to_transmitted_frame("1110011")
        self.assertFalse(hasattr(tx, "original_payload"))
        self.assertFalse(hasattr(tx, "effective_corruption_positions"))
        res = rx.receive(tx, alg)
        self.assertEqual(res.status, ReceiverStatus.CORRECTION_ATTEMPTED)

    def test_bsc_boundaries_and_determinism(self):
        frame = "10110011" * 8
        # p = 0 exact
        r0 = BinarySymmetricChannel(p=0.0, seed=1).transmit(frame)
        self.assertEqual(r0.received_bits, frame)
        self.assertEqual(r0.effective_error_count, 0)
        self.assertEqual(BinarySymmetricChannel.prob_no_corruption(64, 0.0), 1.0)

        # p = 1 exact
        r1 = BinarySymmetricChannel(p=1.0, seed=1).transmit(frame)
        self.assertEqual(r1.effective_error_count, len(frame))
        self.assertEqual(BinarySymmetricChannel.prob_no_corruption(64, 1.0), 0.0)

        # Determinism
        a = BinarySymmetricChannel(p=0.15, seed=99).transmit(frame)
        b = BinarySymmetricChannel(p=0.15, seed=99).transmit(frame)
        self.assertEqual(a.effective_corruption_positions, b.effective_corruption_positions)

    def test_gilbert_elliott_degenerate_and_ergodic_occupancy(self):
        # Degenerate alpha=0, beta=0: stays permanently in initial state
        ge_deg = GilbertElliottChannel(alpha=0.0, beta=0.0, p_good=0.0, p_bad=1.0, initial_state="G", seed=1)
        self.assertIsNone(ge_deg.stationary_bad_prob)
        res = ge_deg.transmit("00001111")
        self.assertEqual(res.effective_error_count, 0)
        self.assertEqual(set(res.channel_state_trace or ()), {"G"})

        # Ergodic convergence to stationary pi_B = 0.2 / (0.2 + 0.8) = 0.2
        ge = GilbertElliottChannel(alpha=0.2, beta=0.8, p_good=0.0, p_bad=0.5, seed=77)
        self.assertAlmostEqual(ge.stationary_bad_prob or 0.0, 0.2, places=6)
        for _ in range(100):
            ge.transmit("0" * 100)
        rep = ge.occupancy_report()
        self.assertAlmostEqual(rep["observed_bad_fraction"], 0.2, delta=0.03)

    def test_manual_fixed_count_multiburst_and_erasure(self):
        # Manual rejects duplicates
        with self.assertRaises(ValueError):
            ManualChannel([1, 1], allow_duplicates=False).transmit("1010")

        # FixedCount rejects impossible k > len
        with self.assertRaises(ValueError):
            FixedCountChannel(count=10).transmit("1010")

        # Overlapping multiple bursts reports exact effective flipped mask (XOR)
        mb = MultipleBurstChannel(num_bursts=3, burst_length=4, allow_overlap=True, dense=True, seed=5)
        frame = "0" * 12
        res = mb.transmit(frame)
        actual_diffs = tuple(i for i in range(len(frame)) if frame[i] != (res.received_bits or "")[i])
        self.assertEqual(res.effective_corruption_positions, actual_diffs)

        # Frame erasure p=1.0 returns explicit erased=True, received_bits=None
        er = FrameErasureChannel(erasure_prob=1.0, seed=1).transmit("10101010")
        self.assertTrue(er.erased)
        self.assertIsNone(er.received_bits)

    def test_fair_comparison_regimes_and_order_independence(self):
        engine = FairComparisonEngine()
        payload = "1011001111001100"
        algs_fwd = [
            create_algorithm("vrc"),
            create_algorithm("crc_edu"),
            create_algorithm("hamming74"),
            create_algorithm("secded"),
        ]
        algs_rev = list(reversed(algs_fwd))

        for reg in (
            ComparisonRegime.PAYLOAD_TARGETED,
            ComparisonRegime.COMPLETE_CODEWORD,
            ComparisonRegime.FIXED_WEIGHT,
            ComparisonRegime.EQUAL_RESOURCE,
        ):
            c1 = engine.compare(payload, algs_fwd, regime=reg, channel_type="fixed_count", channel_params={"count": 2}, master_seed=123)
            c2 = engine.compare(payload, algs_rev, regime=reg, channel_type="fixed_count", channel_params={"count": 2}, master_seed=123)
            m1 = {r["algorithm_id"]: r for r in c1["results"]}
            m2 = {r["algorithm_id"]: r for r in c2["results"]}
            for aid in m1:
                if reg == ComparisonRegime.EQUAL_RESOURCE:
                    self.assertEqual(m1[aid]["delivered_correct_payload_bits"], m2[aid]["delivered_correct_payload_bits"])
                else:
                    self.assertEqual(
                        m1[aid]["channel_result"]["effective_corruption_positions"],
                        m2[aid]["channel_result"]["effective_corruption_positions"],
                    )
                    self.assertEqual(
                        m1[aid]["evaluation_result"]["outcome_label"],
                        m2[aid]["evaluation_result"]["outcome_label"],
                    )


if __name__ == "__main__":
    unittest.main()
