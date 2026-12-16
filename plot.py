"""plot.py — success rate of recovering a tag byte vs. samples per candidate,
at several leak sizes (per_byte_work). usage: python3 plot.py success_rate.csv out.png"""
import csv, sys
from collections import defaultdict
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.ticker as mticker

src = sys.argv[1] if len(sys.argv) > 1 else "success_rate.csv"
out = sys.argv[2] if len(sys.argv) > 2 else "success_rate.png"

rows = defaultdict(list)                      # work -> [(samples, rate)]
for r in csv.DictReader(open(src)):
    rows[int(r["work"])].append((int(r["samples"]), float(r["rate"])))

# plot leak sizes light->dark so "bigger leak" reads as "darker"
plan = [(2, "#86b6ef", "leak = 2 (weak)"),
        (50, "#2a78d6", "leak = 50 (medium)"),
        (200, "#104281", "leak = 200 (strong)")]

fig, ax = plt.subplots(figsize=(8, 5), dpi=150)
for work, color, label in plan:
    if work not in rows:
        continue
    xs, ys = zip(*sorted(rows[work]))
    ax.plot(xs, ys, color=color, lw=2.2, marker="o", ms=6, label=label)

ax.axhline(1/256, color="#999", lw=1, ls=":")
ax.text(1, 1/256 + 0.015, "random guess (1/256)", fontsize=8, color="#666")

ax.set_xscale("log")
ax.set_xticks([1, 2, 5, 10, 20, 50, 100])
ax.xaxis.set_major_formatter(mticker.ScalarFormatter())
ax.set_ylim(-0.03, 1.05)
ax.set_yticks([0, .2, .4, .6, .8, 1.0])
ax.set_xlabel("timing samples per candidate byte value")
ax.set_ylabel("P(correct byte recovered)")
ax.set_title("Timing attack on HMAC verification:\nbyte-recovery success vs. number of samples")
ax.grid(True, color="#e9e9e9", lw=0.8)
for s in ("top", "right"):
    ax.spines[s].set_visible(False)
ax.legend(frameon=False, fontsize=9, loc="lower right")
fig.tight_layout()
fig.savefig(out)
print("wrote", out)