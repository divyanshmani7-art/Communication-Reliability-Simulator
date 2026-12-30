"""Level 6 Application Regression Tests: CLI Subcommands & Flask 7-Lab Web Routes."""

from __future__ import annotations

import io
import json
import subprocess
import sys
import unittest
from pathlib import Path

from web.app import app

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent


class TestCLIAndFlaskApp(unittest.TestCase):
    def setUp(self) -> None:
        app.config["TESTING"] = True
        self.client = app.test_client()

    def _run_cli(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(PROJECT_ROOT / "main.py"), *args],
            cwd=str(PROJECT_ROOT),
            capture_output=True,
            text=True,
            timeout=30,
        )

    def test_cli_core_subcommands_and_error_handling(self):
        # algorithms --json
        p1 = self._run_cli("algorithms", "--json")
        self.assertEqual(p1.returncode, 0, p1.stderr)
        data1 = json.loads(p1.stdout)
        self.assertEqual(len(data1["algorithms"]), 8)

        # encode + verify roundtrip
        p2 = self._run_cli("encode", "-a", "crc_edu", "-p", "1101011011", "--param", "generator=10011", "--json")
        self.assertEqual(p2.returncode, 0, p2.stderr)
        enc = json.loads(p2.stdout)
        self.assertEqual(enc["encoded_bits"], "11010110111110")

        p3 = self._run_cli("verify", "-a", "crc_edu", "-f", enc["encoded_bits"], "--param", "generator=10011", "--json")
        self.assertEqual(p3.returncode, 0, p3.stderr)
        ver = json.loads(p3.stdout)
        self.assertFalse(ver["error_indicated"])

        # simulate + compare + protocol + integrity + pcap
        for cmd in [
            ("simulate", "-a", "secded", "-p", "1011", "-c", "manual", "--ch-param", "positions=0,2", "--json"),
            ("compare", "-p", "10110011", "-r", "a", "-c", "single", "--json"),
            ("protocol", "--frames", "2", "--forward-channel", "clean", "--json"),
            ("integrity", "--json"),
            ("pcap", "-f", "samples/sample_capture.pcap", "--json"),
            ("experiment", "--config", "experiments/configurations/smoke_test.json", "--estimate-only", "--json"),
        ]:
            proc = self._run_cli(*cmd)
            self.assertEqual(proc.returncode, 0, f"CLI failed for {cmd}: {proc.stderr}")
            json.loads(proc.stdout)

        # Invalid user input exits cleanly with code 2 (no Python traceback)
        p_bad = self._run_cli("encode", "-a", "vrc", "-p", "10201")
        self.assertEqual(p_bad.returncode, 2)
        self.assertNotIn("Traceback", p_bad.stderr)

    def test_flask_all_7_laboratories_and_security_controls(self):
        # Main HTML workbench
        r_idx = self.client.get("/")
        self.assertEqual(r_idx.status_code, 200)
        self.assertIn(b"Communication Reliability Simulator", r_idx.data)

        # Lab 1: Simulate & Fair Compare
        r_sim = self.client.post(
            "/api/crs/simulate",
            json={"data": "1011", "algorithm_id": "secded", "channel_type": "manual", "channel_params": {"positions": [0, 2]}},
        )
        self.assertEqual(r_sim.status_code, 200)
        j_sim = r_sim.get_json()
        self.assertEqual(j_sim["result"]["receiver_result"]["status"], "REJECTED_UNCORRECTABLE")
        self.assertEqual(j_sim["result"]["evaluation_result"]["outcome_label"], "DETECTED_UNCORRECTABLE")

        # Invalid binary rejected cleanly with 400
        r_bad = self.client.post("/api/crs/simulate", json={"data": "10201", "algorithm_id": "vrc"})
        self.assertEqual(r_bad.status_code, 400)

        r_cmp = self.client.post("/api/crs/compare", json={"data": "10110011", "regime": "regime_c_fixed_weight", "channel_params": {"count": 2}})
        self.assertEqual(r_cmp.status_code, 200)
        self.assertEqual(len(r_cmp.get_json()["results"]), 8)

        # Lab 2: Coding Trace
        r_tr = self.client.post("/api/crs/trace", json={"data": "1101011011", "algorithm_id": "crc_edu", "algorithm_params": {"generator": "10011"}})
        self.assertEqual(r_tr.status_code, 200)
        self.assertEqual(r_tr.get_json()["trace"]["remainder"], "1110")

        # Lab 3: Channel Lab
        r_ch = self.client.post("/api/crs/channel-lab", json={"channel_type": "gilbert_elliott", "frame_length": 32, "num_frames": 10, "seed": 42})
        self.assertEqual(r_ch.status_code, 200)
        self.assertTrue(r_ch.get_json()["success"])

        # Lab 4: ARQ & Strategies
        r_arq = self.client.post("/api/crs/arq", json={"scenario": "ack_loss_duplicate", "num_frames": 2})
        self.assertEqual(r_arq.status_code, 200)
        self.assertEqual(r_arq.get_json()["metrics"]["duplicate_deliveries_suppressed"], 1)

        r_st = self.client.post("/api/crs/strategies", json={"num_frames": 5, "forward_params": {"p": 0.005}})
        self.assertEqual(r_st.status_code, 200)
        self.assertEqual(len(r_st.get_json()["strategies"]), 4)

        # Lab 5: Experiments configs & historical audit
        r_exp = self.client.get("/api/crs/experiments/configs")
        self.assertEqual(r_exp.status_code, 200)
        self.assertEqual(r_exp.get_json()["historical_audit"]["raw_trial_count"], 80000)

        # Lab 6: Traffic sample, select, bad upload rejected, cleanup
        r_smp = self.client.post("/api/traffic/sample")
        self.assertEqual(r_smp.status_code, 200)
        self.assertEqual(len(r_smp.get_json()["packets"]), 7)

        r_sel = self.client.post("/api/traffic/select", json={"packet_index": 0})
        self.assertEqual(r_sel.status_code, 200)
        self.assertTrue(r_sel.get_json()["has_payload"])

        r_bad_up = self.client.post(
            "/api/traffic/upload",
            data={"file": (io.BytesIO(b"not a pcap"), "malicious.pcap")},
            content_type="multipart/form-data",
        )
        self.assertEqual(r_bad_up.status_code, 400)

        r_cln = self.client.post("/api/traffic/cleanup")
        self.assertEqual(r_cln.status_code, 200)

        # Lab 7: Integrity Lab
        r_int = self.client.post("/api/crs/integrity", json={"message": "Msg A", "tampered": "Msg B"})
        self.assertEqual(r_int.status_code, 200)
        self.assertEqual(len(r_int.get_json()["scenarios"]), 6)


if __name__ == "__main__":
    unittest.main()
