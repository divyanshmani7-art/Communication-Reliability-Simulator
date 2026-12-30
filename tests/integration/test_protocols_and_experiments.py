"""Level 5 Integration Tests: Framing, All 12 Stop-and-Wait ARQ Scenarios, Strategies A-D, Experiments."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from algorithms import create_algorithm
from experiments.experiment_runner import run_experiment_from_config
from experiments.historical_audit import audit_historical_artifacts
from experiments.statistics import exact_zero_failure_upper_bound, wilson_confidence_interval
from protocols.framing import (
    EducationalFrame,
    FrameType,
    decode_protocol_frame,
    encode_protocol_frame,
    parse_frame_body,
)
from protocols.protocol_metrics import compare_reliability_strategies
from protocols.stop_and_wait import ScriptedChannel, StopAndWaitConfig, StopAndWaitSimulator


class TestProtocolsAndExperiments(unittest.TestCase):
    def test_framing_bounded_parsing_and_header_corruption(self):
        # Corrupted oversized payload_length in header rejected safely
        malformed_header = "0001" + "00" + "0" + "0" + f"{9999:016b}" + "1010"
        parsed, err = parse_frame_body(malformed_header)
        self.assertIsNone(parsed)
        self.assertIn("exceeds bounded maximum", err or "")

        # Header bit flip detected by CRC protecting header+payload
        alg = create_algorithm("crc_std", preset="CRC-16/IBM-3740")
        frame = EducationalFrame(version=1, frame_type=FrameType.DATA, seq_num=0, payload_length=8, payload="10110011")
        enc = encode_protocol_frame(frame, alg)
        flipped_hdr = ("0" if enc.encoded_bits[0] == "1" else "1") + enc.encoded_bits[1:]
        p2, rx2, _ = decode_protocol_frame(flipped_hdr, alg, negotiated_config=enc.negotiated_config)
        self.assertIsNone(p2)
        self.assertTrue(rx2.error_indicated)

    def test_arq_all_12_mandatory_scenarios(self):
        p0, p1, p2 = "10101010", "11001100", "00110011"

        # 1. Clean successful delivery
        r1 = StopAndWaitSimulator().run([p0])
        self.assertEqual(r1["metrics"]["correctly_delivered_payloads"], 1)
        self.assertEqual(r1["metrics"]["retransmissions"], 0)

        # 2. Detected frame corruption followed by retry
        r2 = StopAndWaitSimulator(
            forward_channel=ScriptedChannel([{"mode": "flip", "positions": [4]}, {"mode": "clean"}])
        ).run([p0])
        self.assertEqual(r2["metrics"]["correctly_delivered_payloads"], 1)
        self.assertEqual(r2["metrics"]["corrupted_data_frames_rejected"], 1)
        self.assertEqual(r2["metrics"]["retransmissions"], 1)

        # 3. Frame loss (erasure) -> timeout -> retry
        r3 = StopAndWaitSimulator(
            forward_channel=ScriptedChannel([{"mode": "erasure"}, {"mode": "clean"}])
        ).run([p0])
        self.assertEqual(r3["metrics"]["correctly_delivered_payloads"], 1)
        self.assertEqual(r3["metrics"]["lost_data_frames"], 1)
        self.assertEqual(r3["metrics"]["timeouts"], 1)

        # 4 & 6. ACK loss -> retry -> duplicate frame arrival suppressed & re-ACKed
        r4 = StopAndWaitSimulator(
            feedback_channel=ScriptedChannel([{"mode": "erasure"}, {"mode": "clean"}])
        ).run([p0, p1])
        self.assertEqual(r4["metrics"]["correctly_delivered_payloads"], 2)
        self.assertEqual(r4["metrics"]["lost_acks"], 1)
        self.assertEqual(r4["metrics"]["duplicate_frames_received"], 1)
        self.assertEqual(r4["metrics"]["duplicate_deliveries_suppressed"], 1)
        self.assertEqual([d["decoded_payload"] for d in r4["delivered_payloads"]], [p0, p1])

        # 5. ACK corruption -> ignored -> timeout -> retry
        r5 = StopAndWaitSimulator(
            feedback_channel=ScriptedChannel([{"mode": "flip", "positions": [2]}, {"mode": "clean"}])
        ).run([p0])
        self.assertEqual(r5["metrics"]["correctly_delivered_payloads"], 1)
        self.assertEqual(r5["metrics"]["corrupted_acks_ignored"], 1)
        self.assertEqual(r5["metrics"]["duplicate_deliveries_suppressed"], 1)

        # 7, 8 & 12. Late ACK after timeout + duplicate ACK handling
        r_late = StopAndWaitSimulator(
            feedback_channel=ScriptedChannel([{"mode": "clean", "extra_delay_s": 0.08}]),
            config=StopAndWaitConfig(timeout_s=0.05, propagation_delay_s=0.01),
        ).run([p0, p1])
        self.assertEqual(r_late["metrics"]["correctly_delivered_payloads"], 2)
        self.assertGreaterEqual(r_late["metrics"]["retransmissions"], 1)
        self.assertEqual([d["decoded_payload"] for d in r_late["delivered_payloads"]], [p0, p1])

        # 9. Retry exhaustion
        r9 = StopAndWaitSimulator(
            forward_channel=ScriptedChannel([{"mode": "erasure"}] * 10),
            config=StopAndWaitConfig(max_retries=2),
        ).run([p0])
        self.assertEqual(r9["metrics"]["retry_exhaustion_count"], 1)
        self.assertEqual(r9["metrics"]["delivery_failures"], 1)
        self.assertEqual(r9["metrics"]["total_data_frames_sent"], 3)

        # 10. Multiple consecutive payload deliveries (seq 0, 1, 0)
        r10 = StopAndWaitSimulator().run([p0, p1, p2])
        self.assertEqual(r10["metrics"]["correctly_delivered_payloads"], 3)
        self.assertEqual([d["seq_num"] for d in r10["delivered_payloads"]], [0, 1, 0])

        # 11. Deterministic event ordering
        r11_a = StopAndWaitSimulator(seed=77).run([p0, p1])
        r11_b = StopAndWaitSimulator(seed=77).run([p0, p1])
        self.assertEqual(r11_a["event_log"], r11_b["event_log"])

    def test_reliability_strategy_comparison_a_b_c_d(self):
        res = compare_reliability_strategies(
            ["10110011" * 4] * 10,
            forward_channel_type="bsc",
            forward_channel_params={"p": 0.005},
            seed=42,
        )
        self.assertEqual(len(res["strategies"]), 4)
        for s in res["strategies"]:
            self.assertGreaterEqual(s["goodput_bps"], 0.0)
            self.assertEqual(s["unique_payloads_offered"], 10)

    def test_statistics_and_reproducible_experiments(self):
        # Zero-denominator returns None (never fabricated as 0)
        ci0 = wilson_confidence_interval(0, 0)
        self.assertIsNone(ci0["proportion"])
        self.assertIsNone(ci0["lower"])

        # Exact 1-sided 95% upper bound for 0 failures in N=100 trials: 1 - 0.05^(1/100) ~ 0.029513
        ub = exact_zero_failure_upper_bound(100, 0.95)
        self.assertAlmostEqual(ub or 0.0, 1.0 - (0.05 ** 0.01), places=9)

        # Deterministic experiment reproducibility
        cfg = {
            "schema_version": "1.0",
            "experiment_id": "unit_repro_test",
            "comparison_regime": "regime_b_complete_codeword",
            "payload_lengths": [16],
            "trials": 10,
            "master_seed": 1234,
            "algorithms": [{"id": "vrc", "params": {"mode": "even"}}, {"id": "secded", "params": {}}],
            "channels": [{"type": "clean", "params": {}}, {"type": "fixed_count", "params": {"count": 2}}],
        }
        with tempfile.TemporaryDirectory() as tmp:
            r1 = run_experiment_from_config(cfg, output_dir=tmp, write_outputs=True)
            r2 = run_experiment_from_config(cfg, write_outputs=False)
            self.assertTrue((Path(tmp) / "metadata.json").exists())
            self.assertTrue((Path(tmp) / "aggregated_metrics.csv").exists())
            # Clean cell must have detection_rate_given_corruption == None!
            clean_rows = [row for row in r1["aggregated_metrics"] if row["channel_name"] == "clean"]
            self.assertTrue(all(row["detection_rate_given_corruption"] is None for row in clean_rows))
            # Exact reproducibility
            for a, b in zip(r1["aggregated_metrics"], r2["aggregated_metrics"]):
                self.assertEqual(a["corrupted_error_indicated"], b["corrupted_error_indicated"])

        audit = audit_historical_artifacts()
        self.assertEqual(audit["raw_trial_count"], 80000)
        self.assertEqual(audit["raw_vs_metrics_count_mismatches"], 0)


if __name__ == "__main__":
    unittest.main()
