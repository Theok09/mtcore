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


plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10})
fig, axes = plt.subplots(1, 3, figsize=(12, 3.4), layout="constrained")
fig.suptitle("Apple M5 benchmark", fontsize=15, fontweight="bold")


def bars(ax, title, labels, values, unit, decimals):
    ax.set_title(title, fontsize=11, pad=10)
    positions = list(range(len(labels)))
    ax.barh(positions, values, color="#5683c2", height=0.55)
    ax.set_yticks(positions, labels)
    ax.invert_yaxis()
    ax.set_xlim(0, max(values) * 1.4)
    ax.set_xticks([])
    for spine in ax.spines.values():
        spine.set_visible(False)
    ax.tick_params(axis="y", length=0)
    for position, number in zip(positions, values):
        ax.text(number + max(values) * 0.03, position, f"{number:.{decimals}f} {unit}", va="center", fontsize=9)


bars(axes[0], "Session · 128 B", ["Seal", "Open"],
     [value("session seal 128B", "us/op"), value("session open 128B", "us/op")], "µs/op", 3)
bars(axes[1], "Session · 4 KiB", ["Seal", "Open"],
     [value("session seal 4KiB", "MB/s"), value("session open 4KiB", "MB/s")], "MB/s", 0)
bars(axes[2], "Frame decoding", ["1 worker", "2 workers", "4 workers", "8 workers"],
     [value(f"frames pooled {count} workers", "MB/s") for count in (1, 2, 4, 8)], "MB/s", 0)

fig.savefig(root / "docs/assets/benchmarks/apple-m5-overview.png", dpi=180, facecolor="white")
