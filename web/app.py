"""Flask Web Application for Communication Reliability Simulator (CRS) v1.0.0.

Provides all 7 CRS Engineering Laboratories backed strictly by verified Python
core modules (Specification Sections 42 & 43):
1. Transmission Laboratory
2. Coding Theory Laboratory
3. Channel Laboratory
4. Reliable Communication (ARQ & Strategies) Laboratory
5. Experiment Laboratory (reproducible configs + historical audit)
6. Packet Analysis Laboratory (streaming PCAP/PCAPNG + independent RFC 1071 audit)
7. Cryptographic Integrity Laboratory

Security & Privacy Controls:
- Localhost binding (127.0.0.1) with debug=False.
- Bounded upload size (10 MB MAX_CONTENT_LENGTH) and bounded request payloads.
- Sanitized upload filenames & path traversal protection.
- Explicit temporary capture cleanup endpoint.
- No absolute filesystem paths exposed in API responses.
"""

from __future__ import annotations

import os
import sys
from flask import Flask, jsonify, render_template, request, send_file, session

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from core.traffic_analysis import (
    compare_all_traffic_techniques,
    evaluate_traffic_error_detection,
    extract_packet_payload_details,
    generate_sample_pcap,
    parse_pcap_file,
)
from experiments.theory import get_theoretical_detection
from traffic.capture_reader import (
    DEFAULT_MAX_CAPTURE_BYTES,
    cleanup_capture_file,
    resolve_safe_capture_path,
    sanitize_upload_filename,
)
from traffic.packet_parser import simulate_on_captured_payload
from web_integration.adapter import (
    get_algorithm_catalog,
    get_algorithm_working,
    get_available_crc_polynomials,
    get_overview_statistics,
    get_simulation_history,
    parse_input_data,
    run_comparison,
    run_crs_arq_lab,
    run_crs_channel_lab,
    run_crs_integrity_web,
    run_crs_strategy_comparison,
    run_crs_web_comparison,
    run_crs_web_simulation,
    run_crs_web_trace,
    run_simulation,
    text_to_binary,
)
from web_integration.experiment_service import experiment_service

app = Flask(
    __name__,
    template_folder=os.path.join(os.path.dirname(os.path.abspath(__file__)), "templates"),
    static_folder=os.path.join(os.path.dirname(os.path.abspath(__file__)), "static"),
)
app.secret_key = os.urandom(24)
app.config["MAX_CONTENT_LENGTH"] = DEFAULT_MAX_CAPTURE_BYTES

DEFAULT_DATA = "1011011011001100"
UPLOAD_FOLDER = os.path.join(PROJECT_ROOT, "uploads")
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
SAMPLE_PCAP_PATH = os.path.join(PROJECT_ROOT, "samples", "sample_capture.pcap")
if not os.path.exists(SAMPLE_PCAP_PATH):
    generate_sample_pcap(SAMPLE_PCAP_PATH)


@app.before_request
def validate_json_body():
    if request.is_json and not isinstance(request.get_json(silent=True), dict):
        return jsonify(success=False, error="Expected a JSON object."), 400


@app.errorhandler(ValueError)
@app.errorhandler(TypeError)
@app.errorhandler(OverflowError)
def invalid_parameter(_err):
    return jsonify(success=False, error="Invalid parameter value or type."), 400


@app.errorhandler(413)
def handle_oversized_upload(_err):
    return (
        jsonify(
            {
                "success": False,
                "error": f"Uploaded file exceeds maximum allowed size ({DEFAULT_MAX_CAPTURE_BYTES // (1024 * 1024)} MB).",
            }
        ),
        413,
    )


# ======================================================================
# MAIN PAGE
# ======================================================================


@app.route("/")
def index():
    current_data = session.get("session_data", DEFAULT_DATA)
    return render_template("index.html", default_data=current_data)


# ======================================================================
# OVERVIEW, HISTORY & SESSION API
# ======================================================================


@app.route("/api/overview-stats", methods=["GET"])
def api_overview_stats():
    return jsonify({"success": True, **get_overview_statistics()})


@app.route("/api/history", methods=["GET"])
def api_history():
    try:
        limit = min(max(int(request.args.get("limit", 50)), 1), 200)
    except ValueError:
        limit = 50
    records = get_simulation_history(limit=limit)
    return jsonify({"success": True, "history": records, "count": len(records)})


@app.route("/api/session", methods=["GET"])
def get_session():
    data = session.get("session_data", DEFAULT_DATA)
    return jsonify({"success": True, "data": data, "length": len(data)})


@app.route("/api/session", methods=["POST"])
def update_session():
    payload = request.get_json(silent=True) or {}
    raw_input = str(payload.get("data", ""))
    encoding = str(payload.get("encoding", "auto"))
    try:
        parsed = parse_input_data(raw_input, default=DEFAULT_DATA, encoding=encoding)
    except (TypeError, ValueError) as exc:
        return jsonify({"success": False, "error": str(exc)}), 400
    session["session_data"] = parsed["data"]
    return jsonify({"success": True, **parsed})


@app.route("/api/convert-text", methods=["POST"])
def api_convert_text():
    payload = request.get_json(silent=True) or {}
    text = str(payload.get("text", ""))
    mode = str(payload.get("mode", "ascii"))
    if not text:
        return jsonify({"success": False, "error": "Text input cannot be empty."}), 400
    try:
        binary_str = text_to_binary(text, mode=mode)
    except (TypeError, ValueError) as exc:
        return jsonify({"success": False, "error": str(exc)}), 400
    return jsonify(
        {
            "success": True,
            "text": text,
            "mode": mode,
            "binary": binary_str,
            "length": len(binary_str),
            "message": f"Converted {mode.upper()} text ({len(text)} chars) to {len(binary_str)} bits.",
        }
    )


# ======================================================================
# CRS v1.0 LABORATORIES API (LABS 1-5 & 7)
# ======================================================================


@app.route("/api/crs/algorithms", methods=["GET"])
def api_crs_algorithms():
    return jsonify(
        {
            "success": True,
            "algorithms": get_algorithm_catalog(),
            "crc_polynomials": get_available_crc_polynomials(),
        }
    )


@app.route("/api/crs/simulate", methods=["POST"])
def api_crs_simulate():
    payload = request.get_json(silent=True) or {}
    if not payload.get("data"):
        payload["data"] = session.get("session_data", DEFAULT_DATA)
    res = run_crs_web_simulation(payload)
    return jsonify(res), (200 if res.get("success") else 400)


@app.route("/api/crs/compare", methods=["POST"])
def api_crs_compare():
    payload = request.get_json(silent=True) or {}
    if not payload.get("data"):
        payload["data"] = session.get("session_data", DEFAULT_DATA)
    res = run_crs_web_comparison(payload)
    return jsonify(res), (200 if res.get("success") else 400)


@app.route("/api/crs/trace", methods=["POST"])
def api_crs_trace():
    payload = request.get_json(silent=True) or {}
    if not payload.get("data"):
        payload["data"] = session.get("session_data", DEFAULT_DATA)
    res = run_crs_web_trace(payload)
    return jsonify(res), (200 if res.get("success") else 400)


@app.route("/api/crs/channel-lab", methods=["POST"])
def api_crs_channel_lab():
    payload = request.get_json(silent=True) or {}
    res = run_crs_channel_lab(payload)
    return jsonify(res), (200 if res.get("success") else 400)


@app.route("/api/crs/arq", methods=["POST"])
def api_crs_arq():
    payload = request.get_json(silent=True) or {}
    res = run_crs_arq_lab(payload)
    return jsonify(res), (200 if res.get("success") else 400)


@app.route("/api/crs/strategies", methods=["POST"])
def api_crs_strategies():
    payload = request.get_json(silent=True) or {}
    res = run_crs_strategy_comparison(payload)
    return jsonify(res), (200 if res.get("success") else 400)


@app.route("/api/crs/integrity", methods=["POST"])
def api_crs_integrity():
    payload = request.get_json(silent=True) or {}
    res = run_crs_integrity_web(payload)
    return jsonify(res), (200 if res.get("success") else 400)


@app.route("/api/crs/experiments/configs", methods=["GET"])
def api_crs_exp_configs():
    return jsonify(
        {
            "success": True,
            "configurations": experiment_service.list_configurations(),
            "historical_audit": experiment_service.get_historical_audit(),
        }
    )


@app.route("/api/crs/experiments/run", methods=["POST"])
def api_crs_exp_run():
    payload = request.get_json(silent=True) or {}
    cfg_name = str(payload.get("config_name", "smoke_test.json"))
    trials_ov = payload.get("trials")
    seed_ov = payload.get("seed")
    res = experiment_service.run_crs_config(
        cfg_name,
        trials_override=int(trials_ov) if trials_ov is not None else None,
        seed_override=int(seed_ov) if seed_ov is not None else None,
    )
    return jsonify(res), (200 if res.get("success") else 400)


@app.route("/api/crs/experiments/plot/<experiment_id>/<filename>", methods=["GET"])
def api_crs_exp_plot(experiment_id: str, filename: str):
    path = experiment_service.get_crs_plot_path(experiment_id, filename)
    if not path:
        return jsonify({"success": False, "error": "Chart not found."}), 404
    return send_file(path, mimetype="image/png")


# ======================================================================
# LEGACY SIMULATION / EXPERIMENT ROUTES (PRESERVED FOR COMPATIBILITY)
# ======================================================================


@app.route("/api/simulate", methods=["POST"])
def api_simulate():
    payload = request.get_json(silent=True) or {}
    data = payload.get("data") or session.get("session_data", DEFAULT_DATA)
    res = run_simulation(
        data=data,
        technique=payload.get("technique", "CRC"),
        error_type=payload.get("error_type", "single"),
        error_amount=payload.get("error_amount", 1),
        crc_generator=payload.get("crc_generator", "100000111"),
        checksum_word_size=int(payload.get("checksum_word_size", 16)),
        positions=payload.get("positions"),
    )
    return jsonify(res), (200 if res.get("success") else 400)


@app.route("/api/compare", methods=["POST"])
def api_compare():
    payload = request.get_json(silent=True) or {}
    data = payload.get("data") or session.get("session_data", DEFAULT_DATA)
    res = run_comparison(
        data=data,
        error_type=payload.get("error_type", "single"),
        error_amount=payload.get("error_amount", 1),
    )
    return jsonify(res), (200 if res.get("success") else 400)


@app.route("/api/algorithm-working", methods=["GET"])
def api_algorithm_working():
    data = request.args.get("data") or session.get("session_data", DEFAULT_DATA)
    res = get_algorithm_working(
        data=data,
        technique=request.args.get("technique", "all"),
        crc_generator=request.args.get("crc_generator", "100000111"),
        checksum_word_size=int(request.args.get("checksum_word_size", 16)),
        parity_mode=request.args.get("parity_mode", "even"),
    )
    return jsonify(res)


@app.route("/api/crc-polynomials", methods=["GET"])
def api_crc_polynomials():
    return jsonify({"success": True, "polynomials": get_available_crc_polynomials()})


@app.route("/api/experiments/status", methods=["GET"])
def api_experiments_status():
    return jsonify(
        {
            "success": True,
            "baseline": experiment_service.get_baseline_status(),
            "has_staged_run": False,
        }
    )


@app.route("/api/graphs/<filename>", methods=["GET"])
def api_get_graph(filename: str):
    file_path = experiment_service.get_graph_file_path(filename)
    if not file_path:
        return jsonify({"error": "Graph not found"}), 404
    return send_file(file_path, mimetype="image/png")


@app.route("/api/metrics", methods=["GET"])
def api_get_metrics():
    return jsonify(experiment_service.get_metrics_table())


@app.route("/api/theory-compare", methods=["GET"])
def api_theory_compare():
    metrics_res = experiment_service.get_metrics_table()
    if not metrics_res.get("success"):
        return jsonify(metrics_res)
    comparison_records = []
    seen = set()
    for r in metrics_res.get("records", []):
        err_type = str(r.get("error_type", "")).strip().lower()
        if err_type in ("clean", "none", "0"):
            continue
        tech = str(r.get("technique", "")).strip()
        err_amt = r.get("error_amount")
        key = (tech, err_type, str(err_amt))
        if key in seen:
            continue
        seen.add(key)
        theory_res = get_theoretical_detection(tech, err_type, err_amt)
        theory_val = theory_res.get("value")
        measured_rate = float(r.get("detection_rate", 0.0) or 0.0)
        theory_pct = round(theory_val * 100.0, 2) if theory_val is not None else None
        diff = round(abs(measured_rate - theory_pct), 2) if theory_pct is not None else None
        comparison_records.append(
            {
                "technique": tech,
                "error_type": err_type,
                "error_amount": err_amt,
                "measured_pct": round(measured_rate, 2),
                "theoretical_pct": theory_pct,
                "difference": diff,
                "note": theory_res.get("note", ""),
            }
        )
    return jsonify({"success": True, "records": comparison_records, "total": len(comparison_records)})


# ======================================================================
# PACKET ANALYSIS LABORATORY (LAB 6 — READ-ONLY STREAMING PCAP/PCAPNG)
# ======================================================================


def _get_active_pcap_path() -> str:
    active_name = session.get("active_pcap_filename")
    if active_name:
        try:
            candidate = resolve_safe_capture_path(UPLOAD_FOLDER, active_name)
            if candidate.exists():
                return str(candidate)
        except ValueError:
            pass
    if not os.path.exists(SAMPLE_PCAP_PATH):
        generate_sample_pcap(SAMPLE_PCAP_PATH)
    return SAMPLE_PCAP_PATH


@app.route("/api/traffic/upload", methods=["POST"])
def api_traffic_upload():
    if "file" not in request.files:
        return jsonify({"success": False, "error": "No file part in upload request."}), 400
    file = request.files["file"]
    if not file or not file.filename:
        return jsonify({"success": False, "error": "No capture file selected."}), 400

    try:
        safe_name = sanitize_upload_filename(file.filename)
        safe_path = resolve_safe_capture_path(UPLOAD_FOLDER, safe_name)
    except ValueError as exc:
        return jsonify({"success": False, "error": str(exc)}), 400

    file.save(str(safe_path))
    res = parse_pcap_file(str(safe_path), max_packets=200)
    if not res.get("success"):
        cleanup_capture_file(safe_path, allowed_dir=UPLOAD_FOLDER)
        return jsonify(res), 400

    # Clean up previous user upload in session if any
    prev = session.get("active_pcap_filename")
    if prev and prev != safe_name:
        try:
            cleanup_capture_file(resolve_safe_capture_path(UPLOAD_FOLDER, prev), allowed_dir=UPLOAD_FOLDER)
        except ValueError:
            pass

    session["active_pcap_filename"] = safe_name
    return jsonify(
        {
            "success": True,
            "filename": os.path.basename(file.filename),
            "packets": res["packets"],
            "summary": res["summary"],
        }
    )


@app.route("/api/traffic/cleanup", methods=["POST"])
def api_traffic_cleanup():
    prev = session.pop("active_pcap_filename", None)
    removed = False
    if prev:
        try:
            removed = cleanup_capture_file(
                resolve_safe_capture_path(UPLOAD_FOLDER, prev),
                allowed_dir=UPLOAD_FOLDER,
            )
        except ValueError:
            removed = False
    return jsonify({"success": True, "removed": removed, "message": "Uploaded capture cleaned up."})


@app.route("/api/traffic/sample", methods=["POST", "GET"])
def api_traffic_sample():
    if not os.path.exists(SAMPLE_PCAP_PATH):
        generate_sample_pcap(SAMPLE_PCAP_PATH)
    api_traffic_cleanup()
    res = parse_pcap_file(SAMPLE_PCAP_PATH, max_packets=200)
    if not res.get("success"):
        return jsonify(res), 500
    return jsonify(
        {
            "success": True,
            "filename": "sample_capture.pcap (Synthetic RFC 5737/2606 Sample)",
            "packets": res["packets"],
            "summary": res["summary"],
            "is_sample": True,
        }
    )


@app.route("/api/traffic/select", methods=["POST"])
def api_traffic_select():
    payload = request.get_json(silent=True) or {}
    try:
        packet_index = int(payload.get("packet_index", 0))
    except (ValueError, TypeError):
        return jsonify({"success": False, "error": "Invalid packet_index."}), 400
    return jsonify(extract_packet_payload_details(_get_active_pcap_path(), packet_index))


@app.route("/api/traffic/detect", methods=["POST"])
def api_traffic_detect():
    payload = request.get_json(silent=True) or {}
    packet_index = int(payload.get("packet_index", 0))
    pkt_details = extract_packet_payload_details(_get_active_pcap_path(), packet_index)
    if not pkt_details.get("success") or not pkt_details.get("has_payload"):
        return jsonify({"success": False, "error": pkt_details.get("reason") or pkt_details.get("error", "No payload.")}), 400

    res = evaluate_traffic_error_detection(
        binary_payload=pkt_details["binary_string"],
        technique=payload.get("technique", "CRC"),
        inject_error=bool(payload.get("inject_error", False)),
        error_type=payload.get("error_type", "single"),
        error_amount=payload.get("error_amount", 1),
        crc_generator=payload.get("crc_generator", "100000111"),
        checksum_word_size=int(payload.get("checksum_word_size", 16)),
        positions=payload.get("positions"),
    )
    if res.get("success"):
        res["packet_metadata"] = pkt_details.get("metadata")
    return jsonify(res)


@app.route("/api/traffic/compare", methods=["POST"])
def api_traffic_compare():
    payload = request.get_json(silent=True) or {}
    packet_index = int(payload.get("packet_index", 0))
    pkt_details = extract_packet_payload_details(_get_active_pcap_path(), packet_index)
    if not pkt_details.get("success") or not pkt_details.get("has_payload"):
        return jsonify({"success": False, "error": pkt_details.get("reason") or pkt_details.get("error", "No payload.")}), 400

    res = compare_all_traffic_techniques(
        binary_payload=pkt_details["binary_string"],
        inject_error=bool(payload.get("inject_error", False)),
        error_type=payload.get("error_type", "single"),
        error_amount=payload.get("error_amount", 1),
        positions=payload.get("positions"),
    )
    if res.get("success"):
        res["packet_metadata"] = pkt_details.get("metadata")
    return jsonify(res)


@app.route("/api/traffic/simulate-crs", methods=["POST"])
def api_traffic_simulate_crs():
    payload = request.get_json(silent=True) or {}
    packet_index = int(payload.get("packet_index", 0))
    pkt_details = extract_packet_payload_details(_get_active_pcap_path(), packet_index)
    if not pkt_details.get("success") or not pkt_details.get("has_payload"):
        return jsonify({"success": False, "error": pkt_details.get("reason") or pkt_details.get("error", "No payload.")}), 400

    res = simulate_on_captured_payload(
        pkt_details["binary_string"],
        algorithm_id=str(payload.get("algorithm_id", "crc_std")),
        algorithm_params=dict(payload.get("algorithm_params") or {}),
        channel_type=str(payload.get("channel_type", "single")),
        channel_params=dict(payload.get("channel_params") or {}),
        seed=int(payload.get("seed", 42)),
    )
    return jsonify(res)


@app.route("/api/traffic/use-payload", methods=["POST"])
def api_traffic_use_payload():
    payload = request.get_json(silent=True) or {}
    packet_index = int(payload.get("packet_index", 0))
    pkt_details = extract_packet_payload_details(_get_active_pcap_path(), packet_index)
    if not pkt_details.get("success") or not pkt_details.get("has_payload"):
        return jsonify({"success": False, "error": "Cannot use empty payload."}), 400
    bin_data = pkt_details["binary_string"]
    session["session_data"] = bin_data
    return jsonify(
        {
            "success": True,
            "data": bin_data,
            "length": len(bin_data),
            "source_type": "traffic",
            "message": f"Copied Packet #{packet_index + 1} payload ({len(bin_data)} bits) into active session.",
        }
    )


def create_app() -> Flask:
    return app


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="127.0.0.1", port=port, debug=False)
