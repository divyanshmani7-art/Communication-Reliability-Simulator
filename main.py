"""Communication Reliability Simulator (CRS) — Command-Line Interface.

Provides complete non-Flask CLI access to every CRS subsystem (Specification Section 41):
  algorithms  - List supported algorithms and mathematical properties.
  encode      - Encode binary/ASCII/UTF-8 payloads and optionally show traces.
  verify      - Verify a received bitstring with an isolated receiver.
  decode      - Decode/attempt correction on a received bitstring.
  simulate    - Execute Sender -> Channel -> IsolatedReceiver -> Evaluator pipeline.
  compare     - Run fair comparison across Regimes A, B, C, or D.
  experiment  - Estimate or run reproducible JSON experiment configs + historical audit.
  protocol    - Run Stop-and-Wait ARQ over DES or compare Strategies A, B, C, D.
  pcap        - Stream and audit offline PCAP/PCAPNG captures (read-only).
  integrity   - Run the 6-scenario Cryptographic Integrity Laboratory.
  benchmark   - Execute computational benchmark suite.
  interactive - Launch legacy interactive terminal menu.

Supports `--json` machine-readable output, strict validation, and clean exit codes.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, Dict, List, Optional

PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from algorithms import create_algorithm, list_algorithms
from core.channel import create_channel
from core.models import ComparisonRegime, TransmittedFrame
from core.networking import IsolatedReceiver
from core.validation import ascii_to_bits, utf8_to_bits, validate_binary_string
from experiments.experiment_runner import estimate_workload, run_experiment_from_config
from experiments.historical_audit import audit_historical_artifacts
from integrity.integrity_comparison import run_integrity_laboratory
from protocols.protocol_metrics import compare_reliability_strategies
from protocols.stop_and_wait import StopAndWaitConfig, StopAndWaitSimulator
from simulation.simulator import compare_crs_algorithms, run_crs_simulation
from visualization.plot_results import generate_crs_experiment_plots


def _resolve_payload(raw: str, encoding: str) -> str:
    if encoding == "binary":
        return validate_binary_string(raw.strip(), allow_empty=False, field_name="payload")
    if encoding == "ascii":
        return ascii_to_bits(raw)
    if encoding == "utf8":
        return utf8_to_bits(raw)
    raise ValueError(f"Unsupported input encoding '{encoding}'.")


def _parse_kv_params(pairs: Optional[List[str]]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for item in pairs or []:
        if "=" not in item:
            raise ValueError(f"Parameter '{item}' must be in key=value format.")
        k, v = item.split("=", 1)
        k = k.strip()
        v_s = v.strip()
        if v_s.lower() == "true":
            out[k] = True
        elif v_s.lower() == "false":
            out[k] = False
        elif "," in v_s and all(tok.strip().lstrip("-").isdigit() for tok in v_s.split(",")):
            out[k] = [int(tok.strip()) for tok in v_s.split(",")]
        else:
            try:
                out[k] = int(v_s)
            except ValueError:
                try:
                    out[k] = float(v_s)
                except ValueError:
                    out[k] = v_s
    return out


def _print_output(data: Any, as_json: bool, human_fn=None) -> None:
    if as_json:
        print(json.dumps(data, indent=2, default=str))
    elif human_fn is not None:
        human_fn(data)
    else:
        print(json.dumps(data, indent=2, default=str))


def cmd_algorithms(args: argparse.Namespace) -> int:
    catalog = list_algorithms()

    def _fmt(items):
        print("Supported CRS Error-Control Algorithms:")
        print("-" * 76)
        for it in items:
            dmin = it["d_min"] if it["d_min"] is not None else "poly-dependent"
            print(
                f"  {it['id']:<18} | {it['name']:<35} | d_min={str(dmin):<14} | FEC={it['supports_correction']}"
            )

    _print_output({"algorithms": catalog}, args.json, lambda d: _fmt(d["algorithms"]))
    return 0


def cmd_encode(args: argparse.Namespace) -> int:
    payload = _resolve_payload(args.payload, args.encoding)
    alg_params = _parse_kv_params(args.param)
    alg = create_algorithm(args.algorithm, **alg_params)
    enc = alg.encode(payload)
    out = enc.to_dict()
    if args.trace:
        out["trace"] = alg.trace(payload)

    def _fmt(d):
        print(f"Algorithm      : {alg.display_name}")
        print(f"Payload Bits   : {payload} (k={d['original_payload_length']})")
        print(f"Encoded Frame  : {d['encoded_bits']} (n={d['encoded_length']})")
        print(
            f"Padding/Redund : pad={d['padding_length']} bits, redundancy={d['redundancy_length']} bits, "
            f"R={d['code_rate']:.4f}, overhead={d['overhead_ratio'] * 100:.2f}%"
        )
        if args.trace:
            print("\n" + d["trace"]["formatted_text"])

    _print_output(out, args.json, _fmt)
    return 0


def cmd_verify_or_decode(args: argparse.Namespace) -> int:
    frame_bits = validate_binary_string(args.frame.strip(), allow_empty=False, field_name="frame")
    alg_params = _parse_kv_params(args.param)
    alg = create_algorithm(args.algorithm, **alg_params)
    neg = dict(alg.config.params_dict())
    if args.original_length is not None:
        neg["original_payload_length"] = args.original_length

    rx = IsolatedReceiver()
    tx_frame = TransmittedFrame(
        received_bits=frame_bits,
        algorithm_id=alg.algorithm_id,
        negotiated_config=tuple(sorted(neg.items())),
    )
    res = rx.receive(tx_frame, alg)
    out = res.to_dict()

    def _fmt(d):
        print(f"Algorithm      : {alg.display_name}")
        print(f"Receiver Status: {d['status']}")
        print(f"Error Indicated: {d['error_indicated']}")
        print(f"Syndrome/Check : {d['syndrome_or_check']}")
        if d["correction_attempted"]:
            print(f"Attempted Pos  : {d['attempted_correction_positions']}")
        if d["decoded_payload"] is not None:
            print(f"Decoded Payload: {d['decoded_payload']}")
        if d["failure_reason"]:
            print(f"Reason         : {d['failure_reason']}")

    _print_output(out, args.json, _fmt)
    return 0


def cmd_simulate(args: argparse.Namespace) -> int:
    payload = _resolve_payload(args.payload, args.encoding)
    alg_params = _parse_kv_params(args.alg_param)
    ch_params = _parse_kv_params(args.ch_param)
    res = run_crs_simulation(
        payload=payload,
        algorithm_id=args.algorithm,
        algorithm_params=alg_params,
        channel_type=args.channel,
        channel_params=ch_params,
        seed=args.seed,
    )
    out = res.to_dict()

    def _fmt(d):
        ev = d["evaluation_result"]
        ch = d["channel_result"]
        rx = d["receiver_result"]
        print("=" * 72)
        print(f" CRS TRANSMISSION SIMULATION — {d['algorithm_name']}")
        print("=" * 72)
        print(f" Payload (k={d['encoded_frame']['original_payload_length']}): {d['original_payload']}")
        print(f" Encoded (n={d['encoded_frame']['encoded_length']}): {d['encoded_frame']['encoded_bits']}")
        print(f" Channel       : {ch['channel_name']} | Flipped={ch['effective_corruption_positions']} | Erased={ch['erased']}")
        if rx:
            print(f" Receiver Obs  : {rx['status']} | Syndrome={rx['syndrome_or_check']}")
        print(f" Ground Truth  : {ev['outcome_label']} | PayloadRecovered={ev['payload_recovered_correctly']}")
        print(
            f" Code Metrics  : R={ev['code_rate']:.4f}, Overhead={ev['overhead_ratio']*100:.2f}%, "
            f"Runtime={d['total_time_us']:.2f} us"
        )
        print("=" * 72)

    _print_output(out, args.json, _fmt)
    return 0


def cmd_compare(args: argparse.Namespace) -> int:
    payload = _resolve_payload(args.payload, args.encoding)
    ch_params = _parse_kv_params(args.ch_param)
    regime_map = {
        "a": ComparisonRegime.PAYLOAD_TARGETED,
        "b": ComparisonRegime.COMPLETE_CODEWORD,
        "c": ComparisonRegime.FIXED_WEIGHT,
        "d": ComparisonRegime.EQUAL_RESOURCE,
    }
    regime = regime_map[args.regime.lower()]
    res = compare_crs_algorithms(
        payload=payload,
        regime=regime,
        channel_type=args.channel,
        channel_params=ch_params,
        master_seed=args.seed,
        bit_budget=args.bit_budget,
    )

    def _fmt(d):
        print(f"Comparison Regime: {d['regime']}")
        print(f"Note: {d['regime_note']}")
        print("-" * 88)
        for item in d["results"]:
            if regime == ComparisonRegime.EQUAL_RESOURCE:
                print(
                    f"  {item['algorithm_name']:<32} | Frames={item['frames_transmitted']:<4} | "
                    f"GoodputRatio={item['effective_goodput_ratio']:.4f} | Undet={item['undetected_frames']}"
                )
            else:
                ev = item["evaluation_result"]
                rx = item["receiver_result"]
                st = rx["status"] if rx else "ERASED"
                print(
                    f"  {item['algorithm_name']:<32} | Flips={ev['effective_error_count']:<2} | "
                    f"Rx={st:<28} | Truth={ev['outcome_label']}"
                )

    _print_output(res, args.json, _fmt)
    return 0


def cmd_experiment(args: argparse.Namespace) -> int:
    if args.audit_historical:
        audit = audit_historical_artifacts()
        _print_output(audit, args.json)
        return 0

    if not args.config:
        raise ValueError("Specify --config <path.json> or --audit-historical.")

    with open(args.config, "r", encoding="utf-8") as f:
        cfg = json.load(f)

    wl = estimate_workload(cfg)
    if args.estimate_only:
        _print_output({"config": args.config, "workload_estimate": wl}, args.json)
        return 0

    res = run_experiment_from_config(
        cfg, output_dir=args.output_dir, write_outputs=True, verbose=not args.json
    )
    plots = []
    if args.plots and res["files"].get("aggregated_metrics"):
        plots = generate_crs_experiment_plots(
            res["files"]["aggregated_metrics"], res["files"]["output_dir"]
        )
    res["generated_plots"] = plots
    _print_output(
        {
            "experiment_id": res["experiment_id"],
            "total_trials": res["total_trials"],
            "files": res["files"],
            "generated_plots": plots,
            "metadata": res["metadata"],
        },
        args.json,
    )
    return 0


def cmd_protocol(args: argparse.Namespace) -> int:
    payloads = [
        _resolve_payload(p, args.encoding) for p in (args.payloads or ["1011001111001100"] * args.frames)
    ]
    fwd_params = _parse_kv_params(args.fwd_param)
    fb_params = _parse_kv_params(args.fb_param)
    cfg = StopAndWaitConfig(
        link_rate_bps=args.link_rate,
        propagation_delay_s=args.prop_delay,
        timeout_s=args.timeout,
        max_retries=args.max_retries,
    )

    if args.compare_strategies:
        res = compare_reliability_strategies(
            payloads,
            forward_channel_type=args.forward_channel,
            forward_channel_params=fwd_params,
            feedback_channel_type=args.feedback_channel,
            feedback_channel_params=fb_params,
            config=cfg,
            seed=args.seed,
        )

        def _fmt(d):
            print("Reliability Strategy Comparison (Strategies A, B, C, D):")
            print("-" * 92)
            for s in d["strategies"]:
                print(
                    f"  {s['strategy']:<44} | Deliv={s['correctly_delivered_payloads']}/{s['unique_payloads_offered']} | "
                    f"Retries={s['retransmissions']:<3} | Goodput={s['goodput_bps']:>8.2f} bps | Time={s['simulated_completion_time_s']:.4f}s"
                )
            print("\n" + d["engineering_note"])

        _print_output(res, args.json, _fmt)
        return 0

    alg = create_algorithm(args.algorithm)
    sim = StopAndWaitSimulator(
        data_algorithm=alg,
        forward_channel=create_channel(args.forward_channel, **fwd_params),
        feedback_channel=create_channel(args.feedback_channel, **fb_params),
        config=cfg,
        seed=args.seed,
    )
    res = sim.run(payloads)

    def _fmt_arq(d):
        m = d["metrics"]
        print(f"Protocol: {d['protocol']} ({d['data_algorithm']})")
        print(
            f"Delivered: {m['correctly_delivered_payloads']}/{m['unique_payloads_offered']} | "
            f"Failures: {m['delivery_failures']} | Retries: {m['retransmissions']} | "
            f"DupSuppressed: {m['duplicate_deliveries_suppressed']}"
        )
        print(
            f"Simulated Time: {m['simulated_completion_time_s']:.6f}s | "
            f"Goodput: {m['goodput_bps']:.2f} bps | Total Bits: {m['total_bits_transmitted_all']}"
        )

    _print_output(res, args.json, _fmt_arq)
    return 0


def cmd_pcap(args: argparse.Namespace) -> int:
    from traffic.packet_parser import extract_packet_payload, inspect_capture_file

    if args.packet is not None:
        res = extract_packet_payload(args.file, args.packet)
    else:
        res = inspect_capture_file(args.file, max_packets=args.max_packets)
    if not res.get("success"):
        print(f"Error: {res.get('error')}", file=sys.stderr)
        return 2

    def _fmt(d):
        if "packets" in d:
            s = d["summary"]
            print(
                f"Capture Format: {s['capture_format']} | Inspected: {s['inspected_packets']} "
                f"| Total Seen: {s['total_packets']} | With Payload: {s['packets_with_payload']}"
            )
            print("-" * 96)
            for p in d["packets"]:
                print(
                    f"  #{p['packet_number']:<3} | {p['protocol']:<12} | {p['src_ip']} -> {p['dst_ip']} | "
                    f"Payload={p['payload_size_bytes']:>4}B | Checksum={p['crs_checksum_status']}"
                )
        else:
            m = d["metadata"]
            print(f"Packet #{m['packet_number']} ({m['protocol']}): {m['src_ip']} -> {m['dst_ip']}")
            print(f"Checksum Audit: {m['checksum_details']}")
            if d["has_payload"]:
                print(f"Payload Bytes : {d['byte_length']} (displayed {d['displayed_byte_length']})")
                print(f"ASCII Preview : {d['ascii_preview'][:120]}")
            else:
                print(d["reason"])

    _print_output(res, args.json, _fmt)
    return 0


def cmd_integrity(args: argparse.Namespace) -> int:
    res = run_integrity_laboratory(
        message_text=args.message,
        tampered_text=args.tampered,
    )

    def _fmt(d):
        print("=" * 72)
        print(" CRYPTOGRAPHIC INTEGRITY LABORATORY")
        print("=" * 72)
        print(f" Original : {d['message_text']}")
        print(f" Tampered : {d['tampered_text']}")
        for sc in d["scenarios"]:
            print(f"\n Scenario {sc['id']}: {sc['title']}")
            print(f"   Takeaway: {sc['takeaway']}")
        print("\n" + d["disclaimer"])

    _print_output(res, args.json, _fmt)
    return 0


def cmd_benchmark(args: argparse.Namespace) -> int:
    from benchmarks.run_benchmarks import run_all_benchmarks

    res = run_all_benchmarks(quick=args.quick)

    def _fmt(d):
        print(f"CRS Benchmarks saved to: {d['saved_to']}")
        print(f"Environment: Python {d['environment']['python_version']} ({d['environment']['platform']})")
        print("-" * 80)
        for row in d["equivalent_crc_benchmarks"]:
            print(f"  {row['family']} ({row['payload_bytes']}B): {row}")
        wf = d["workflow_benchmarks"]
        print(
            f"  Workflow: {wf['experiment_throughput_trials_per_s']} trials/s | "
            f"PCAP: {wf['pcap_throughput_packets_per_s']} pkts/s"
        )

    _print_output(res, args.json, _fmt)
    return 0


def build_parser() -> argparse.ArgumentParser:
    json_parent = argparse.ArgumentParser(add_help=False)
    json_parent.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="Emit machine-readable JSON output.")

    parser = argparse.ArgumentParser(
        prog="crs",
        description="Communication Reliability Simulator (CRS) v1.0.0 CLI",
    )
    parser.add_argument("--json", action="store_true", default=False, help="Emit machine-readable JSON output.")
    sub = parser.add_subparsers(dest="command", required=True)

    # algorithms
    p_alg = sub.add_parser("algorithms", parents=[json_parent], help="List supported error-control algorithms.")
    p_alg.set_defaults(func=cmd_algorithms)

    # encode
    p_enc = sub.add_parser("encode", parents=[json_parent], help="Encode a payload with an error-control algorithm.")
    p_enc.add_argument("-a", "--algorithm", default="crc_edu", help="Algorithm ID (e.g., vrc, lrc, two_dim_parity, internet_checksum, crc_edu, crc_std, hamming74, secded).")
    p_enc.add_argument("-p", "--payload", required=True, help="Payload input.")
    p_enc.add_argument("-e", "--encoding", choices=["binary", "ascii", "utf8"], default="binary")
    p_enc.add_argument("--param", action="append", help="Algorithm parameter key=value (repeatable).")
    p_enc.add_argument("--trace", action="store_true", help="Include step-by-step educational trace.")
    p_enc.set_defaults(func=cmd_encode)

    # verify / decode
    for cname, chelp in [("verify", "Verify a received frame (isolated receiver)."), ("decode", "Decode/correct a received frame (isolated receiver).")]:
        p_vd = sub.add_parser(cname, parents=[json_parent], help=chelp)
        p_vd.add_argument("-a", "--algorithm", required=True)
        p_vd.add_argument("-f", "--frame", required=True, help="Received binary frame.")
        p_vd.add_argument("--original-length", type=int, default=None, help="Pre-negotiated original payload bit length.")
        p_vd.add_argument("--param", action="append", help="Algorithm parameter key=value.")
        p_vd.set_defaults(func=cmd_verify_or_decode)

    # simulate
    p_sim = sub.add_parser("simulate", parents=[json_parent], help="Simulate end-to-end transmission with isolated receiver and independent evaluator.")
    p_sim.add_argument("-a", "--algorithm", default="crc_edu")
    p_sim.add_argument("-p", "--payload", default="1011011011001100")
    p_sim.add_argument("-e", "--encoding", choices=["binary", "ascii", "utf8"], default="binary")
    p_sim.add_argument("-c", "--channel", default="single", help="Channel type (clean, manual, single, fixed_count, dense_burst, stochastic_burst, multiple_burst, bsc, gilbert_elliott, erasure).")
    p_sim.add_argument("--alg-param", action="append", help="Algorithm param key=value.")
    p_sim.add_argument("--ch-param", action="append", help="Channel param key=value.")
    p_sim.add_argument("--seed", type=int, default=42)
    p_sim.set_defaults(func=cmd_simulate)

    # compare
    p_cmp = sub.add_parser("compare", parents=[json_parent], help="Run fair algorithm comparison under Regimes A, B, C, or D.")
    p_cmp.add_argument("-p", "--payload", default="1011011011001100")
    p_cmp.add_argument("-e", "--encoding", choices=["binary", "ascii", "utf8"], default="binary")
    p_cmp.add_argument("-r", "--regime", choices=["a", "b", "c", "d"], default="b")
    p_cmp.add_argument("-c", "--channel", default="fixed_count")
    p_cmp.add_argument("--ch-param", action="append", help="Channel param key=value.")
    p_cmp.add_argument("--bit-budget", type=int, default=1024, help="Transmitted bit budget for Regime D.")
    p_cmp.add_argument("--seed", type=int, default=42)
    p_cmp.set_defaults(func=cmd_compare)

    # experiment
    p_exp = sub.add_parser("experiment", parents=[json_parent], help="Run or estimate configuration-driven experiments, or audit historical results.")
    p_exp.add_argument("--config", help="Path to JSON experiment configuration.")
    p_exp.add_argument("--output-dir", default=None)
    p_exp.add_argument("--estimate-only", action="store_true", help="Estimate trial workload without executing.")
    p_exp.add_argument("--plots", action="store_true", help="Generate reproducible charts after run.")
    p_exp.add_argument("--audit-historical", action="store_true", help="Audit preserved historical prototype artifacts.")
    p_exp.set_defaults(func=cmd_experiment)

    # protocol
    p_pro = sub.add_parser("protocol", parents=[json_parent], help="Simulate Stop-and-Wait ARQ or compare Strategies A/B/C/D.")
    p_pro.add_argument("-a", "--algorithm", default="crc_std")
    p_pro.add_argument("--payloads", nargs="*", default=None)
    p_pro.add_argument("-e", "--encoding", choices=["binary", "ascii", "utf8"], default="binary")
    p_pro.add_argument("--frames", type=int, default=5, help="Default number of frames when --payloads is omitted.")
    p_pro.add_argument("--forward-channel", default="bsc")
    p_pro.add_argument("--fwd-param", action="append", help="Forward channel param key=value.")
    p_pro.add_argument("--feedback-channel", default="clean")
    p_pro.add_argument("--fb-param", action="append", help="Feedback channel param key=value.")
    p_pro.add_argument("--link-rate", type=float, default=100_000.0)
    p_pro.add_argument("--prop-delay", type=float, default=0.010)
    p_pro.add_argument("--timeout", type=float, default=0.050)
    p_pro.add_argument("--max-retries", type=int, default=5)
    p_pro.add_argument("--compare-strategies", action="store_true", help="Compare Strategies A, B, C, and D.")
    p_pro.add_argument("--seed", type=int, default=42)
    p_pro.set_defaults(func=cmd_protocol)

    # pcap
    p_pc = sub.add_parser("pcap", parents=[json_parent], help="Inspect offline PCAP/PCAPNG captures with independent RFC 1071 checksum audits.")
    p_pc.add_argument("-f", "--file", default="samples/sample_capture.pcap")
    p_pc.add_argument("--max-packets", type=int, default=100)
    p_pc.add_argument("--packet", type=int, default=None, help="0-based packet index to inspect payload.")
    p_pc.set_defaults(func=cmd_pcap)

    # integrity
    p_int = sub.add_parser("integrity", parents=[json_parent], help="Run the 6-scenario Cryptographic Integrity Laboratory.")
    p_int.add_argument("--message", default="Transfer $100 to Account #4021")
    p_int.add_argument("--tampered", default="Transfer $999 to Account #9999")
    p_int.set_defaults(func=cmd_integrity)

    # benchmark
    p_bm = sub.add_parser("benchmark", parents=[json_parent], help="Run computational performance benchmarks.")
    p_bm.add_argument("--quick", action="store_true", help="Run faster reduced-size benchmark.")
    p_bm.set_defaults(func=cmd_benchmark)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
        return int(args.func(args))
    except (ValueError, TypeError, FileNotFoundError) as exc:
        print(f"Input Error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
