import re
from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

root = Path(__file__).resolve().parents[1]
raw = (root / "docs/assets/benchmarks/apple-m5-2026-12-22.txt").read_text()


def value(label, unit):
    match = re.search(r"^" + re.escape(label) + r"\s+([0-9.]+)\s+" + re.escape(unit), raw, re.MULTILINE)
    if match is None:
        raise ValueError(f"missing benchmark: {label}")
    return float(match.group(1))


plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 11, "figure.facecolor": "#0d1627", "axes.facecolor": "#152238", "axes.edgecolor": "#41526d", "axes.labelcolor": "#e4edf9", "text.color": "#e4edf9", "xtick.color": "#c5d5e8", "ytick.color": "#c5d5e8", "grid.color": "#36465e", "savefig.facecolor": "#0d1627"})
fig, axes = plt.subplots(1, 3, figsize=(16, 5.8))
fig.subplots_adjust(left=0.07, right=0.98, bottom=0.20, top=0.72, wspace=0.26)
fig.suptitle("mtcore · Apple M5 benchmark", fontsize=20, fontweight="bold", x=0.055, ha="left")
fig.text(0.055, 0.84, "Local release build · 22 Dec 2026 · Single run · Lower is better for latency", fontsize=10, color="#a6bad2")
fig.text(0.055, 0.04, "Synthetic local workloads, not Telegram network latency or cross-product comparison. Raw output and methodology: docs/assets/benchmarks", fontsize=9, color="#a6bad2")

latency = [value("session seal 128B", "us/op"), value("session open 128B", "us/op")]
ax = axes[0]
bars = ax.bar(["Seal", "Open"], latency, color=["#64d6c3", "#6e9ff9"], width=0.58)
ax.set_title("Session · 128 B", loc="left", pad=15, fontweight="bold")
ax.set_ylabel("Microseconds per operation")
ax.set_ylim(0, max(latency) * 1.35)
ax.grid(axis="y", alpha=0.55)
ax.set_axisbelow(True)
ax.bar_label(bars, fmt="%.3f µs", padding=4, color="#e4edf9")

throughput = [value("session seal 4KiB", "MB/s"), value("session open 4KiB", "MB/s")]
ax = axes[1]
bars = ax.bar(["Seal", "Open"], throughput, color=["#64d6c3", "#6e9ff9"], width=0.58)
ax.set_title("Session · 4 KiB", loc="left", pad=15, fontweight="bold")
ax.set_ylabel("Throughput · MB/s")
ax.set_ylim(0, max(throughput) * 1.3)
ax.grid(axis="y", alpha=0.55)
ax.set_axisbelow(True)
ax.bar_label(bars, fmt="%.0f", padding=4, color="#e4edf9")

workers = [1, 2, 4, 8]
rates = [value(f"frames pooled {count} workers", "MB/s") for count in workers]
ax = axes[2]
ax.plot(range(len(workers)), rates, marker="o", linewidth=2.7, markersize=8, color="#ffcb76")
ax.fill_between(range(len(workers)), rates, color="#ffcb76", alpha=0.09)
ax.set_xticks(range(len(workers)), [str(n) for n in workers])
ax.set_title("Pooled decode · 64 × 4 KiB", loc="left", pad=15, fontweight="bold")
ax.set_xlabel("Requested workers")
ax.set_ylabel("Throughput · MB/s")
ax.set_ylim(0, max(rates) * 1.3)
ax.grid(axis="y", alpha=0.55)
for i, rate in enumerate(rates):
    ax.annotate(f"{rate:.0f}", (i, rate), xytext=(0, 9), textcoords="offset points", ha="center", fontsize=10)

fig.savefig(root / "docs/assets/benchmarks/apple-m5-overview.png", dpi=180, bbox_inches="tight")
