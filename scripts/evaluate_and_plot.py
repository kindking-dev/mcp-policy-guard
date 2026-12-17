"""Generate a 2-panel comparison plot for Experiment A vs. Experiment B."""

from __future__ import annotations

import argparse
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Plot Held-Out TPR (%) and Stacked TDT (min) for Exp. A vs. Exp. B."
    )
    parser.add_argument("--tpr-a", type=float, required=True, help="Exp. A held-out TPR (%%).")
    parser.add_argument("--tpr-b", type=float, required=True, help="Exp. B held-out TPR (%%).")
    parser.add_argument(
        "--a-times",
        type=float,
        nargs=3,
        metavar=("IMPL", "VER", "COR"),
        required=True,
        help="Exp. A times in minutes: T_impl T_verif T_corr.",
    )
    parser.add_argument(
        "--b-times",
        type=float,
        nargs=3,
        metavar=("IMPL", "VER", "COR"),
        required=True,
        help="Exp. B times in minutes: T_impl T_verif T_corr.",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=Path("experiments/results/comparison.png"),
        help="Output PNG path.",
    )
    return parser


def main() -> None:
    args = build_parser().parse_args()

    labels = ["Exp. A\n(Minimal Context)", "Exp. B\n(Rich Context)"]
    x = np.arange(len(labels))

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.5, 4.5), dpi=150)

    # Panel 1: Held-Out Evaluation TPR (%)
    tprs = [args.tpr_a, args.tpr_b]
    bars = ax1.bar(x, tprs, width=0.5, color=["#4C72B0", "#55A868"], edgecolor="black")
    ax1.set_xticks(x)
    ax1.set_xticklabels(labels)
    ax1.set_ylim(0, 115)
    ax1.set_ylabel("TPR (%)")
    ax1.set_title("Held-Out Evaluation TPR (%)")
    ax1.grid(axis="y", linestyle="--", alpha=0.4)
    for bar, val in zip(bars, tprs):
        ax1.text(
            bar.get_x() + bar.get_width() / 2,
            val + 2.5,
            f"{val:.1f}%",
            ha="center",
            va="bottom",
            fontweight="bold",
        )

    # Panel 2: Automated Test Runtime (min)
    impl = np.array([args.a_times[0], args.b_times[0]])
    verif = np.array([args.a_times[1], args.b_times[1]])
    corr = np.array([args.a_times[2], args.b_times[2]])

    if np.any(impl > 0):
        ax2.bar(x, impl, width=0.5, label="Implementation", color="#4C72B0", edgecolor="black")
    ax2.bar(x, verif, width=0.5, bottom=impl, label="Raw Eval Run", color="#DD8452", edgecolor="black")
    ax2.bar(
        x,
        corr,
        width=0.5,
        bottom=impl + verif,
        label="Post-Fix Re-run",
        color="#C44E52",
        edgecolor="black",
    )

    totals = impl + verif + corr
    max_total = max(totals) if max(totals) > 0 else 1.0
    ax2.set_xticks(x)
    ax2.set_xticklabels(labels)
    ax2.set_ylim(0, max_total * 1.25)
    ax2.set_ylabel("Automated Test Runtime (min)")
    ax2.set_title("Automated Test Runtime (min)")
    ax2.legend(loc="upper right", frameon=True)
    ax2.grid(axis="y", linestyle="--", alpha=0.4)
    for idx, total in enumerate(totals):
        label_txt = f"{total:.4f} min" if total < 0.1 else f"{total:.1f} min"
        ax2.text(
            x[idx],
            total + max_total * 0.03,
            label_txt,
            ha="center",
            va="bottom",
            fontweight="bold",
        )

    fig.suptitle("MCP Tool-Call Policy Guard: Exp. A vs. Exp. B", fontsize=13, fontweight="bold")
    fig.text(
        0.5,
        0.01,
        "Note: T_impl (~8–9 s approx., no stopwatch) and human T_corr were not stopwatch-measured.",
        ha="center",
        fontsize=8.5,
        style="italic",
        color="#333333",
    )
    fig.tight_layout(rect=[0, 0.04, 1, 0.96])

    args.out.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(args.out, dpi=150)
    plt.close(fig)
    print(f"Saved comparison chart to {args.out}")


if __name__ == "__main__":
    main()
