"""Thread-Safe Bounded Experiment Service for CRS Web Interface.

Preserves historical prototype CSVs (`experiment_results.csv`, `metrics_results.csv`)
strictly read-only and stores new CRS experiment runs under `experiments/results/`
with bounded web trial limits so the Flask server is never blocked indefinitely.
"""

from __future__ import annotations

import json
import os
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

import pandas as pd

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from experiments.experiment_runner import estimate_workload, run_experiment_from_config
from experiments.historical_audit import audit_historical_artifacts
from visualization.plot_results import generate_crs_experiment_plots

EXPECTED_CHARTS = [
    "detection_rate_by_error_type.png",
    "detection_rate_vs_error_magnitude.png",
    "processing_time_vs_data_size.png",
    "overhead_vs_data_size.png",
]

MAX_WEB_TRIALS_PER_CELL = 250


class ExperimentService:
    """Manages CRS reproducible experiments and historical dataset inspection."""

    def __init__(self, root_dir: str = PROJECT_ROOT):
        self.root_dir = root_dir
        self.lock = threading.Lock()
        self.is_running = False
        self.last_staged_run: Optional[Dict[str, Any]] = None
        self.configs_dir = Path(root_dir) / "experiments" / "configurations"
        self.results_dir = Path(root_dir) / "experiments" / "results"

    def list_configurations(self) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        if not self.configs_dir.exists():
            return out
        for p in sorted(self.configs_dir.glob("*.json")):
            try:
                cfg = json.loads(p.read_text(encoding="utf-8"))
                wl = estimate_workload(cfg)
                out.append(
                    {
                        "filename": p.name,
                        "experiment_id": cfg.get("experiment_id", p.stem),
                        "description": cfg.get("description", ""),
                        "trials_per_cell": wl["trials_per_cell"],
                        "total_trials": wl["total_trials"],
                        "web_runnable": wl["trials_per_cell"] <= MAX_WEB_TRIALS_PER_CELL,
                    }
                )
            except Exception:
                continue
        return out

    def run_crs_config(
        self,
        config_name: str = "smoke_test.json",
        *,
        trials_override: Optional[int] = None,
        seed_override: Optional[int] = None,
    ) -> Dict[str, Any]:
        if not self.lock.acquire(blocking=False):
            return {"success": False, "error": "Another experiment run is already in progress."}

        self.is_running = True
        try:
            safe_name = os.path.basename(config_name)
            cfg_path = (self.configs_dir / safe_name).resolve()
            if cfg_path.parent != self.configs_dir.resolve() or cfg_path.suffix != ".json" or not cfg_path.is_file():
                return {"success": False, "error": f"Experiment configuration '{safe_name}' not found."}

            cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
            if trials_override is not None:
                cfg["trials"] = min(max(int(trials_override), 5), MAX_WEB_TRIALS_PER_CELL)
            if int(cfg.get("trials", 50)) > MAX_WEB_TRIALS_PER_CELL:
                return {
                    "success": False,
                    "error": (
                        f"Configuration requests {cfg['trials']} trials/cell, which exceeds the web limit "
                        f"({MAX_WEB_TRIALS_PER_CELL}). Run large sweeps via CLI: "
                        f"python main.py experiment --config experiments/configurations/{safe_name} --plots"
                    ),
                }
            if seed_override is not None:
                cfg["master_seed"] = int(seed_override)

            from uuid import uuid4
            run_id = "web_" + uuid4().hex
            res = run_experiment_from_config(
                cfg, output_dir=self.results_dir / run_id, write_outputs=True, verbose=False
            )
            plots = generate_crs_experiment_plots(
                res["files"]["aggregated_metrics"],
                res["files"]["output_dir"],
            )
            plot_names = [os.path.basename(p) for p in plots]
            return {
                "success": True,
                "experiment_id": res["experiment_id"],
                "total_trials": res["total_trials"],
                "metadata": res["metadata"],
                "aggregated_metrics": res["aggregated_metrics"],
                "plots": plot_names,
                "run_id": run_id,
            }
        except Exception as exc:
            return {"success": False, "error": str(exc)}
        finally:
            self.is_running = False
            self.lock.release()

    def get_crs_plot_path(self, experiment_id: str, filename: str) -> Optional[str]:
        safe_exp = os.path.basename(experiment_id)
        safe_file = os.path.basename(filename)
        if not safe_file.endswith(".png"):
            return None
        target = (self.results_dir / safe_exp / safe_file).resolve()
        if target.parent.parent != self.results_dir.resolve():
            return None
        if target.exists() and target.is_file():
            return str(target)
        return None

    def get_historical_audit(self) -> Dict[str, Any]:
        return audit_historical_artifacts(Path(self.root_dir))

    # Backward-compatible legacy helpers
    def get_baseline_status(self) -> Dict[str, Any]:
        baseline_exp_csv = os.path.join(self.root_dir, "experiment_results.csv")
        baseline_metrics_csv = os.path.join(self.root_dir, "metrics_results.csv")
        baseline_viz_dir = os.path.join(self.root_dir, "visualization")

        has_exp_csv = os.path.exists(baseline_exp_csv) and os.path.getsize(baseline_exp_csv) > 0
        has_metrics_csv = os.path.exists(baseline_metrics_csv) and os.path.getsize(baseline_metrics_csv) > 0
        charts_status = {
            c: os.path.exists(os.path.join(baseline_viz_dir, c)) for c in EXPECTED_CHARTS
        }
        return {
            "baseline_ready": has_exp_csv and has_metrics_csv and all(charts_status.values()),
            "has_experiment_csv": has_exp_csv,
            "has_metrics_csv": has_metrics_csv,
            "charts_status": charts_status,
            "all_charts_exist": all(charts_status.values()),
            "last_modified": time.ctime(os.path.getmtime(baseline_metrics_csv)) if has_metrics_csv else None,
            "is_running": self.is_running,
        }

    def get_metrics_table(self, source: str = "baseline") -> Dict[str, Any]:
        csv_path = os.path.join(self.root_dir, "metrics_results.csv")
        if not os.path.exists(csv_path):
            return {"success": False, "error": "Historical metrics dataset not found."}
        try:
            df = pd.read_csv(csv_path)
            records = df.to_dict(orient="records")
            for r in records:
                r["latency_us"] = round(float(r.get("average_processing_time_us", 0.0) or 0.0), 2)
                r["overhead_pct"] = round(float(r.get("average_overhead_percentage", 0.0) or 0.0), 2)
            return {"success": True, "records": records, "rows": records, "total_rows": len(records), "source": "historical_baseline"}
        except Exception as exc:
            return {"success": False, "error": str(exc)}

    def get_graph_file_path(self, filename: str, source: str = "auto") -> Optional[str]:
        if filename not in EXPECTED_CHARTS:
            return None
        path = os.path.join(self.root_dir, "visualization", filename)
        return path if os.path.exists(path) else None


experiment_service = ExperimentService()
