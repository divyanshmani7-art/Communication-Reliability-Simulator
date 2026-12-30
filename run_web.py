"""Localhost Launcher for Communication Reliability Simulator (CRS) Web Interface.

Binds strictly to localhost (127.0.0.1) with debug mode disabled by default
(CRS Specification Section 42). Flask's development server is intended for
single-user local academic/engineering demonstrations, NOT production deployment.

Usage:
    python run_web.py
    python run_web.py --no-browser
"""

from __future__ import annotations

import os
import socket
import sys
import threading
import time
import webbrowser

PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

try:
    import flask  # noqa: F401
except ImportError:
    print("\n[Error] Flask is not installed. Run: pip install -r requirements.txt\n")
    sys.exit(1)

from web.app import app


def get_available_port(preferred: int = 5000) -> int:
    for p in [preferred, 5001, 8080, 5050]:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            if s.connect_ex(("127.0.0.1", p)) != 0:
                return p
    return preferred


def auto_open_browser(url: str) -> None:
    time.sleep(1.2)
    try:
        webbrowser.open(url)
    except Exception:
        pass


if __name__ == "__main__":
    preferred_port = int(os.environ.get("PORT", 5000))
    port = get_available_port(preferred_port)
    url = f"http://127.0.0.1:{port}"

    print("\n" + "=" * 72)
    print("  COMMUNICATION RELIABILITY SIMULATOR (CRS) v1.0.0 — LOCAL WEB WORKBENCH")
    print("=" * 72)
    print(f"  * Bound Address : {url} (localhost only, debug=False)")
    print("  * Note          : Flask development server is for local use only (not production).")
    print("  * Laboratories  : 1) Transmission  2) Coding Theory  3) Channel")
    print("                    4) Reliable ARQ  5) Experiments    6) Packet Analysis")
    print("                    7) Cryptographic Integrity")
    print("  * Press Ctrl+C to stop.")
    print("=" * 72 + "\n")

    if "--no-browser" not in sys.argv:
        threading.Thread(target=auto_open_browser, args=(url,), daemon=True).start()

    app.run(host="127.0.0.1", port=port, debug=False)
