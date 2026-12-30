"""Local Runtime Simulation History Manager for CRS.

Stores interactive simulation records in a local runtime directory (`runtime/`
by default, gitignored) rather than mutating tracked source files.
Never fabricates fake baseline experiments: starts empty until real
simulations are executed.
"""

from __future__ import annotations

import json
import os
import threading
from datetime import datetime
from typing import Any, Dict, List

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RUNTIME_DIR = os.path.join(PROJECT_ROOT, "runtime")
HISTORY_FILE = os.path.join(RUNTIME_DIR, "simulation_history.json")


class HistoryManager:
    """Thread-safe persistent manager for user-executed transmission simulations."""

    def __init__(self, storage_path: str = HISTORY_FILE):
        self.storage_path = storage_path
        self._lock = threading.Lock()
        self._history: List[Dict[str, Any]] = []
        self._load()

    def _load(self) -> None:
        with self._lock:
            if os.path.exists(self.storage_path):
                try:
                    with open(self.storage_path, "r", encoding="utf-8") as f:
                        data = json.load(f)
                        if isinstance(data, list):
                            self._history = data
                            return
                except Exception:
                    self._history = []
            # Honest empty initial history — no fabricated baseline simulations!
            self._history = []

    def _save_unlocked(self) -> None:
        try:
            os.makedirs(os.path.dirname(os.path.abspath(self.storage_path)), exist_ok=True)
            with open(self.storage_path, "w", encoding="utf-8") as f:
                json.dump(self._history, f, indent=2)
        except Exception:
            pass

    def add_simulation(self, sim: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            exp_id = f"SIM-{len(self._history) + 1:04d}"
            now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

            entry = {
                "id": exp_id,
                "timestamp": now_str,
                "data": sim.get("original_data", sim.get("original_payload", "")),
                "payload_length": sim.get("payload_length", len(sim.get("original_data", ""))),
                "technique": sim.get("technique", sim.get("algorithm_name", "CRC")),
                "error_type": sim.get("error_type", "single"),
                "errors_injected": sim.get("errors_injected", 0),
                "flipped_indices": sim.get("flipped_indices", []),
                "is_valid": sim.get("is_valid", False),
                "error_detected": sim.get("error_detected", False),
                "overhead_bits": sim.get("overhead_bits", 0),
                "overhead_percentage": sim.get("overhead_percentage", 0.0),
                "processing_time_us": round(sim.get("processing_time", 0.0) * 1e6, 2),
            }
            self._history.append(entry)
            if len(self._history) > 200:
                self._history = self._history[-200:]
            self._save_unlocked()
            return entry

    def get_summary(self) -> Dict[str, Any]:
        with self._lock:
            total_sims = len(self._history)
            total_errors = sum(item.get("errors_injected", 0) for item in self._history)
            corrupted_runs = [item for item in self._history if item.get("errors_injected", 0) > 0]
            if corrupted_runs:
                detected_runs = sum(1 for item in corrupted_runs if item.get("error_detected") is True)
                det_rate: Any = round((detected_runs / len(corrupted_runs)) * 100.0, 1)
            else:
                det_rate = None

            return {
                "total_simulations": total_sims,
                "total_injected_errors": total_errors,
                "avg_detection_rate": det_rate,
                "algorithms_count": 8,
                "recent_experiments": list(reversed(self._history[-10:])),
            }

    def get_all(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock:
            return list(reversed(self._history[-limit:]))

    def clear(self) -> None:
        with self._lock:
            self._history = []
            self._save_unlocked()


history_manager = HistoryManager()
