"""Visualization Suite for Communication Reliability Simulator (CRS).

Generates reproducible scientific charts with:
- Descriptive titles, axis labels, units, sample sizes (N), 95% Wilson CI error bars,
  algorithm parameters, and explicit Theory vs Measurement overlays.
- Non-interactive Agg backend so plotting is safe in headless CLI and Flask threads.
- Preserves backward-compatible `generate_all_plots(...)` for legacy metrics CSVs.
"""

from __future__ import annotations

import json
import os
from typing import Dict, List, Optional

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

OUTPUT_DIR = os.path.dirname(os.path.abspath(__file__))

TECH_COLORS = {
    "VRC / Parity": "#A84A48",
    "LRC": "#7F9078",
    "Checksum": "#B45309",
    "CRC": "#315C49",
    "vrc": "#A84A48",
    "lrc": "#7F9078",
    "two_dim_parity": "#4A6B82",
    "internet_checksum": "#B45309",
    "crc_edu": "#315C49",
    "crc_std": "#1D4E3E",
    "hamming74": "#7C5295",
    "secded": "#2D7D9A",
}

TECH_MARKERS = {
    "VRC / Parity": "o",
    "LRC": "s",
    "Checksum": "^",
    "CRC": "D",
    "vrc": "o",
    "lrc": "s",
    "two_dim_parity": "P",
    "internet_checksum": "^",
    "crc_edu": "D",
    "crc_std": "X",
    "hamming74": "v",
    "secded": "*",
}


def apply_academic_styling(ax, title: str, xlabel: str, ylabel: str) -> None:
    ax.set_facecolor("#FFFFFF")
    ax.figure.patch.set_facecolor("#FAF9F5")
    ax.set_title(title, fontsize=11.5, fontweight="bold", color="#244638", pad=12)
    ax.set_xlabel(xlabel, fontsize=10, fontweight="bold", color="#292D2A", labelpad=8)
    ax.set_ylabel(ylabel, fontsize=10, fontweight="bold", color="#292D2A", labelpad=8)
    ax.tick_params(colors="#292D2A", labelsize=9)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.spines["left"].set_color("#D5CFBF")
    ax.spines["bottom"].set_color("#D5CFBF")
    ax.grid(True, linestyle="--", alpha=0.45, color="#D5CFBF")


def generate_crs_experiment_plots(
    aggregated_csv: str,
    output_dir: str,
    *,
    payload_length_ref: int = 128,
) -> List[str]:
    """Generate CRS scientific charts from `aggregated_metrics.csv`."""
    if not os.path.exists(aggregated_csv):
        return []
    df = pd.read_csv(aggregated_csv)
    if df.empty:
        return []

    os.makedirs(output_dir, exist_ok=True)
    generated: List[str] = []

    ref_len = (
        payload_length_ref
        if payload_length_ref in df["payload_length"].values
        else int(df["payload_length"].max())
    )

    # Chart 1: RQ1 — Detection Rate vs Fixed Error Weight with 95% Wilson CI & VRC Theory
    fc = df[(df["channel_name"] == "fixed_count") & (df["payload_length"] == ref_len)].copy()
    if not fc.empty:
        fc["weight"] = fc["channel_config"].apply(lambda s: json.loads(s).get("count", 0))
        fc = fc.sort_values("weight")
        n_trials = int(fc["trials"].iloc[0])

        fig, ax = plt.subplots(figsize=(9.5, 5.5))
        apply_academic_styling(
            ax,
            title=f"RQ1: Detection Rate vs Fixed Error Weight (k={ref_len} bits, N={n_trials} trials/pt, 95% Wilson CI)",
            xlabel="Injected Error Weight (distinct flipped bits)",
            ylabel="Detection Rate Given Corruption (%)",
        )
        for alg_id in fc["algorithm_id"].unique():
            sub = fc[fc["algorithm_id"] == alg_id].sort_values("weight")
            y = sub["detection_rate_given_corruption"].astype(float) * 100.0
            lo = sub["detection_ci_lower"].astype(float) * 100.0
            hi = sub["detection_ci_upper"].astype(float) * 100.0
            yerr = np.vstack([np.maximum(0, y - lo), np.maximum(0, hi - y)])
            ax.errorbar(
                sub["weight"],
                y,
                yerr=yerr,
                label=f"{alg_id} (empirical)",
                color=TECH_COLORS.get(alg_id, "#333333"),
                marker=TECH_MARKERS.get(alg_id, "o"),
                linewidth=2.0,
                capsize=3,
            )
        # Overlay exact VRC theoretical curve (100% odd, 0% even)
        weights = sorted(fc["weight"].unique())
        vrc_theory = [100.0 if w % 2 == 1 else 0.0 for w in weights]
        ax.plot(
            weights,
            vrc_theory,
            linestyle=":",
            color="#000000",
            linewidth=1.5,
            label="VRC Theory (100% odd / 0% even)",
        )
        ax.set_ylim(-5, 108)
        ax.set_xticks(weights)
        ax.legend(loc="lower right", fontsize=8, framealpha=0.92, ncol=2)
        out1 = os.path.join(output_dir, "crs_rq1_detection_vs_weight.png")
        plt.tight_layout()
        plt.savefig(out1, dpi=220)
        plt.close()
        generated.append(out1)

    # Chart 2: RQ4 — Redundancy Overhead vs Detection Reliability on BSC / Burst
    sub_ch = df[(df["channel_name"].isin(["bsc", "stochastic_burst"])) & (df["payload_length"] == ref_len)].copy()
    if not sub_ch.empty:
        target_ch = "bsc" if "bsc" in sub_ch["channel_name"].values else "stochastic_burst"
        sc = sub_ch[sub_ch["channel_name"] == target_ch].copy()
        sc = sc.drop_duplicates(subset=["algorithm_id"])
        fig, ax = plt.subplots(figsize=(9.0, 5.2))
        apply_academic_styling(
            ax,
            title=f"RQ4: Redundancy Overhead vs Payload Recovery Rate ({target_ch.upper()}, k={ref_len} bits)",
            xlabel="Total Overhead Ratio ((n - k) / k, %)",
            ylabel="Correct Payload Recovery Rate (%)",
        )
        for _, row in sc.iterrows():
            aid = row["algorithm_id"]
            ovh_pct = float(row["mean_overhead_ratio"]) * 100.0
            rec_pct = float(row["payload_recovery_rate"]) * 100.0 if pd.notna(row["payload_recovery_rate"]) else 0.0
            ax.scatter(
                ovh_pct,
                rec_pct,
                s=110,
                color=TECH_COLORS.get(aid, "#315C49"),
                marker=TECH_MARKERS.get(aid, "o"),
                label=f"{aid} (R={row['mean_code_rate']:.2f})",
                zorder=5,
            )
            ax.annotate(aid, (ovh_pct, rec_pct), textcoords="offset points", xytext=(6, 4), fontsize=8.5)
        ax.set_ylim(-5, 108)
        ax.legend(loc="lower right", fontsize=8, framealpha=0.92, ncol=2)
        out2 = os.path.join(output_dir, "crs_rq4_overhead_vs_recovery.png")
        plt.tight_layout()
        plt.savefig(out2, dpi=220)
        plt.close()
        generated.append(out2)

    # Chart 3: RQ7 & RQ8 — Hamming (7,4) vs SECDED (8,4) Correction & Miscorrection Comparison
    fec = df[(df["algorithm_id"].isin(["hamming74", "secded"])) & (df["channel_name"] == "fixed_count") & (df["payload_length"] == ref_len)].copy()
    if not fec.empty:
        fec["weight"] = fec["channel_config"].apply(lambda s: json.loads(s).get("count", 0))
        weights = sorted(fec["weight"].unique())
        fig, ax = plt.subplots(figsize=(9.2, 5.2))
        apply_academic_styling(
            ax,
            title=f"RQ7/RQ8: Hamming (7,4) vs SECDED (8,4) Miscorrections & Uncorrectable Detections (k={ref_len} bits)",
            xlabel="Injected Error Weight (bits across full frame)",
            ylabel="Count of Trials (out of N)",
        )
        x = np.arange(len(weights))
        w = 0.20
        for idx, (aid, col, label, color) in enumerate(
            [
                ("hamming74", "miscorrections", "Hamming(7,4) Miscorrections", "#A84A48"),
                ("secded", "miscorrections", "SECDED(8,4) Miscorrections", "#B45309"),
                ("secded", "detected_uncorrectable", "SECDED(8,4) Detected Uncorrectable", "#2D7D9A"),
                ("secded", "successful_corrections", "SECDED(8,4) Successful Corrections", "#315C49"),
            ]
        ):
            sub = fec[fec["algorithm_id"] == aid].set_index("weight")
            vals = [int(sub.loc[wt, col]) if wt in sub.index else 0 for wt in weights]
            ax.bar(x + (idx - 1.5) * w, vals, width=w, label=label, color=color, alpha=0.9)
        ax.set_xticks(x)
        ax.set_xticklabels([str(wt) for wt in weights])
        ax.legend(loc="upper right", fontsize=8, framealpha=0.92)
        out3 = os.path.join(output_dir, "crs_rq7_rq8_hamming_vs_secded.png")
        plt.tight_layout()
        plt.savefig(out3, dpi=220)
        plt.close()
        generated.append(out3)

    # Chart 4: RQ5 — Independent BSC vs Correlated Gilbert-Elliott Frame Outcomes
    stoch = df[(df["channel_name"].isin(["bsc", "gilbert_elliott"])) & (df["payload_length"] == ref_len)].copy()
    if not stoch.empty and set(["bsc", "gilbert_elliott"]).issubset(set(stoch["channel_name"].unique())):
        algs = sorted(stoch["algorithm_id"].unique())
        fig, ax = plt.subplots(figsize=(9.5, 5.2))
        apply_academic_styling(
            ax,
            title=f"RQ5: Independent BSC vs Correlated Gilbert-Elliott Residual Payload Corruption (k={ref_len} bits)",
            xlabel="Error-Control Algorithm",
            ylabel="Residual Payload Corruption Rate (%)",
        )
        x = np.arange(len(algs))
        w = 0.35
        bsc_vals = []
        ge_vals = []
        for aid in algs:
            b_row = stoch[(stoch["algorithm_id"] == aid) & (stoch["channel_name"] == "bsc")]
            g_row = stoch[(stoch["algorithm_id"] == aid) & (stoch["channel_name"] == "gilbert_elliott")]
            bsc_vals.append(float(b_row["residual_payload_corruption_rate"].iloc[0]) * 100.0 if not b_row.empty else 0.0)
            ge_vals.append(float(g_row["residual_payload_corruption_rate"].iloc[0]) * 100.0 if not g_row.empty else 0.0)
        ax.bar(x - w / 2, bsc_vals, width=w, label="BSC (Independent)", color="#315C49")
        ax.bar(x + w / 2, ge_vals, width=w, label="Gilbert-Elliott (Correlated Bursts)", color="#B45309")
        ax.set_xticks(x)
        ax.set_xticklabels(algs, rotation=20, ha="right")
        ax.legend(loc="upper right", fontsize=9)
        out4 = os.path.join(output_dir, "crs_rq5_bsc_vs_gilbert_elliott.png")
        plt.tight_layout()
        plt.savefig(out4, dpi=220)
        plt.close()
        generated.append(out4)

    return generated


# ======================================================================
# BACKWARD-COMPATIBLE LEGACY PLOTS
# ======================================================================


def load_dataset(csv_path: str = "metrics_results.csv") -> Optional[pd.DataFrame]:
    if not os.path.exists(csv_path):
        alt_path = os.path.join(os.path.dirname(OUTPUT_DIR), csv_path)
        if os.path.exists(alt_path):
            csv_path = alt_path
        else:
            return None
    return pd.read_csv(csv_path)


def plot_detection_by_error_type(df: pd.DataFrame, output_dir: Optional[str] = None) -> str:
    corrupted_df = df[df["error_type"].isin(["single", "multiple", "burst"])].copy()
    if corrupted_df.empty:
        return ""
    corrupted_df["detection_rate"] = pd.to_numeric(corrupted_df["detection_rate"], errors="coerce")
    grouped = corrupted_df.groupby(["error_type", "technique"])["detection_rate"].mean().unstack("technique")
    order = [t for t in ["single", "multiple", "burst"] if t in grouped.index]
    grouped = grouped.reindex(order)
    grouped.index = [{"single": "Single-Bit Error", "multiple": "Multiple-Bit Errors", "burst": "Burst Errors"}.get(i, i) for i in grouped.index]

    fig, ax = plt.subplots(figsize=(9, 5.5))
    apply_academic_styling(ax, "Detection Rate by Error Type and Technique", "Error Model", "Detection Rate (%)")
    techs = [t for t in ["VRC / Parity", "LRC", "Checksum", "CRC"] if t in grouped.columns]
    x = np.arange(len(grouped.index))
    width = 0.18
    for i, tech in enumerate(techs):
        ax.bar(x + i * width - (len(techs) - 1) * width / 2, grouped[tech], width, label=tech, color=TECH_COLORS.get(tech, "#333"))
    ax.set_xticks(x)
    ax.set_xticklabels(grouped.index)
    ax.set_ylim(0, 115)
    ax.legend(loc="upper right", fontsize=9)
    out_file = os.path.join(output_dir or OUTPUT_DIR, "detection_rate_by_error_type.png")
    plt.tight_layout()
    plt.savefig(out_file, dpi=220)
    plt.close()
    return out_file


def plot_detection_vs_error_magnitude(df: pd.DataFrame, output_dir: Optional[str] = None) -> str:
    sub = df[df["error_type"] == "multiple"].copy()
    if sub.empty:
        return ""
    sub["detection_rate"] = pd.to_numeric(sub["detection_rate"], errors="coerce")
    ref_size = 128 if 128 in sub["data_size"].values else sub["data_size"].iloc[0]
    sub = sub[sub["data_size"] == ref_size].sort_values("error_amount")
    fig, ax = plt.subplots(figsize=(8.5, 5))
    apply_academic_styling(ax, f"Detection Rate vs Error Magnitude ({ref_size}-bit Payload)", "Number of Injected Bit Errors", "Detection Rate (%)")
    for tech in [t for t in ["VRC / Parity", "LRC", "Checksum", "CRC"] if t in sub["technique"].values]:
        t_data = sub[sub["technique"] == tech]
        ax.plot(t_data["error_amount"], t_data["detection_rate"], label=tech, color=TECH_COLORS.get(tech, "#333"), marker=TECH_MARKERS.get(tech, "o"), linewidth=2)
    ax.set_ylim(-5, 108)
    ax.legend(loc="lower right", fontsize=9)
    out_file = os.path.join(output_dir or OUTPUT_DIR, "detection_rate_vs_error_magnitude.png")
    plt.tight_layout()
    plt.savefig(out_file, dpi=220)
    plt.close()
    return out_file


def plot_processing_time_vs_data_size(df: pd.DataFrame, output_dir: Optional[str] = None) -> str:
    sub = df[df["error_type"] == "single"].copy().sort_values("data_size")
    if sub.empty:
        return ""
    fig, ax = plt.subplots(figsize=(8.5, 5))
    apply_academic_styling(ax, "Processing Time vs Data Size", "Payload Size (bits)", "Processing Latency (us)")
    for tech in [t for t in ["VRC / Parity", "LRC", "Checksum", "CRC"] if t in sub["technique"].values]:
        t_data = sub[sub["technique"] == tech]
        ax.plot(t_data["data_size"], t_data["average_processing_time"] * 1e6, label=tech, color=TECH_COLORS.get(tech, "#333"), marker=TECH_MARKERS.get(tech, "D"), linewidth=2)
    ax.legend(loc="upper left", fontsize=9)
    out_file = os.path.join(output_dir or OUTPUT_DIR, "processing_time_vs_data_size.png")
    plt.tight_layout()
    plt.savefig(out_file, dpi=220)
    plt.close()
    return out_file


def plot_overhead_vs_data_size(df: pd.DataFrame, output_dir: Optional[str] = None) -> str:
    sub = df[df["error_type"] == "single"].copy().sort_values("data_size")
    if sub.empty:
        return ""
    fig, ax = plt.subplots(figsize=(8.5, 5))
    apply_academic_styling(ax, "Transmission Overhead vs Data Size", "Payload Size (bits)", "Overhead Ratio (%)")
    for tech in [t for t in ["VRC / Parity", "LRC", "Checksum", "CRC"] if t in sub["technique"].values]:
        t_data = sub[sub["technique"] == tech]
        ax.plot(t_data["data_size"], t_data["average_overhead_percentage"], label=tech, color=TECH_COLORS.get(tech, "#333"), marker=TECH_MARKERS.get(tech, "^"), linewidth=2)
    ax.legend(loc="upper right", fontsize=9)
    out_file = os.path.join(output_dir or OUTPUT_DIR, "overhead_vs_data_size.png")
    plt.tight_layout()
    plt.savefig(out_file, dpi=220)
    plt.close()
    return out_file


def generate_all_plots(csv_path: str = "metrics_results.csv", output_dir: Optional[str] = None, verbose: bool = True) -> List[str]:
    df = load_dataset(csv_path)
    if df is None:
        return []
    target_dir = output_dir or OUTPUT_DIR
    os.makedirs(target_dir, exist_ok=True)
    generated = [
        f
        for f in (
            plot_detection_by_error_type(df, output_dir=target_dir),
            plot_detection_vs_error_magnitude(df, output_dir=target_dir),
            plot_processing_time_vs_data_size(df, output_dir=target_dir),
            plot_overhead_vs_data_size(df, output_dir=target_dir),
        )
        if f
    ]
    return generated
