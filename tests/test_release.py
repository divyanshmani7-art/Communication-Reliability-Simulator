"""Independent finite codebooks and release regressions."""
import tempfile
import unittest
from pathlib import Path

from algorithms.hamming import Hamming74Algorithm
from algorithms.secded import SECDEDAlgorithm
from core.channel import ManualChannel
from core.networking import CommunicationPipeline
from experiments.experiment_runner import run_experiment_from_config
from protocols.stop_and_wait import ScriptedChannel, StopAndWaitConfig, StopAndWaitSimulator


class ReleaseTests(unittest.TestCase):
    def test_nearest_codeword(self):
        # Enumerate the kernel of the parity-check matrix, independent of encoder.
        pipeline = CommunicationPipeline()
        for width, code in [(7, Hamming74Algorithm()), (8, SECDEDAlgorithm())]:
            book = {}
            for word in range(1 << width):
                bits = format(word, f"0{width}b")
                ones = [i for i, b in enumerate(bits[:7], 1) if b == "1"]
                if any(sum(bool(i & j) for i in ones) % 2 for j in (1, 2, 4)):
                    continue
                if width == 8 and word.bit_count() % 2:
                    continue
                book[word] = bits[2] + bits[4:7]
            self.assertEqual(len(set(book.values())), 16)
            for sent, data in book.items():
                self.assertEqual(int(code.encode(data).encoded_bits, 2), sent)
                for mask in range(1 << width):
                    wire = sent ^ mask
                    nearby = [v for k, v in book.items() if (wire ^ k).bit_count() <= 1]
                    expected = nearby[0] if nearby else None
                    flips = [i for i in range(width) if mask & (1 << (width-i-1))]
                    result = pipeline.run(data, code, ManualChannel(flips))
                    rx, ev = result.receiver_result, result.evaluation_result
                    self.assertEqual(rx.decoded_payload, expected)
                    self.assertEqual(rx.accepted, bool(nearby))
                    self.assertEqual(rx.error_indicated, wire not in book)
                    attempted = bool(nearby) and wire not in book
                    self.assertEqual(ev.miscorrection, attempted and expected != data)
                    self.assertEqual(ev.successful_correction, attempted and expected == data)
                    self.assertEqual(ev.undetected_payload_corruption, wire in book and mask != 0)

    def test_exhaustion(self):
        for link in ("forward_channel", "feedback_channel"):
            channel = ScriptedChannel([{"mode": "erasure"}])
            run = StopAndWaitSimulator(config=StopAndWaitConfig(max_retries=0),
                                       **{link: channel}).run(["1010", "1111"])
            self.assertEqual(run["metrics"]["total_data_frames_sent"], 1)
            self.assertEqual(run["metrics"]["unsent_payloads"], 1)
            self.assertEqual(len(run["delivered_payloads"]), int(link == "feedback_channel"))
        with self.assertRaises(ValueError):
            StopAndWaitSimulator(config=StopAndWaitConfig(timeout_s=0)).run(["1"])

    def test_experiment(self):
        cfg = dict(experiment_id="audit", algorithms=[dict(id="hamming74")],
                   channels=[dict(type="manual", params=dict(positions=[0, 1])),
                             dict(type="bsc", params=dict(p=0.2))],
                   payload_lengths=[4], trials=30)
        def run():
            rows = run_experiment_from_config(cfg, write_outputs=False)["aggregated_metrics"]
            return {r["channel_name"]: r["residual_payload_corruption_rate"] for r in rows}
        before = run()
        self.assertEqual(before["manual"], 1)
        cfg["channels"].reverse()
        self.assertEqual(before, run())
        cfg["trials"] = 0
        with self.assertRaises(ValueError):
            run()

    def test_web_and_pcapng(self):
        from scapy.utils import PcapNgWriter
        from scapy.layers.l2 import Ether
        from scapy.layers.inet import IP, UDP
        from traffic.capture_reader import stream_capture_packets
        from web.app import app
        client = app.test_client()
        self.assertEqual(client.post("/api/crs/arq", json=[1]).status_code, 400)
        self.assertEqual(client.post("/api/crs/experiments/run", json={"seed":"bad"}).status_code, 400)
        with tempfile.TemporaryDirectory() as folder:
            f = Path(folder) / "test.pcapng"
            with PcapNgWriter(str(f)) as writer:
                writer.write(Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") /
                             IP(src="192.0.2.1", dst="192.0.2.2") / UDP() / b"abcd")
            self.assertEqual(len(stream_capture_packets(f)["packets"]), 1)
            with f.open("rb") as upload:
                self.assertEqual(client.post("/api/traffic/upload", data={"file":upload}).status_code, 200)
            with client.session_transaction() as session:
                name = session["active_pcap_filename"]
            self.assertEqual(client.post("/api/traffic/sample").status_code, 200)
            self.assertFalse((Path("uploads") / name).exists())
