"""Produit les figures et le tableau 1 du rapport a partir de results/ et lots/.

    python -m bench.figures
"""
import json
import math
import os
import statistics
from collections import defaultdict

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

OUT = "figures"
INK, INK2, GRID, AXIS = "#191919", "#666666", "#e7e7e7", "#c2c2c2"
SERIES = {"lll": "#257de0", "bkz20": "#f47230", "bkz30": "#00b894",
          "maison": "#f47230", "flint": "#257de0"}
LABEL = {"lll": "LLL (FLINT)", "bkz20": "BKZ-20", "bkz30": "BKZ-30",
         "maison": "LLL maison", "flint": "LLL FLINT (référence)"}
RAMP = ["#84b9f3", "#519ced", "#2370cd", "#1757ac", "#0e3d7e"]   # ordinal, clair -> fonce

plt.rcParams.update({
    "font.family": ["Segoe UI", "DejaVu Sans"], "font.size": 10,
    "axes.edgecolor": AXIS, "axes.labelcolor": INK2, "xtick.color": INK2, "ytick.color": INK2,
    "axes.spines.top": False, "axes.spines.right": False, "axes.grid": True,
    "grid.color": GRID, "grid.linewidth": 0.8, "axes.axisbelow": True,
    "axes.titlecolor": INK, "axes.titlesize": 11, "axes.titleweight": "bold",
    "legend.frameon": False, "legend.labelcolor": INK2, "figure.dpi": 150,
})


def jsonl(path):
    with open(path) as f:
        return [json.loads(l) for l in f if l.strip()]


def save(fig, name):
    os.makedirs(OUT, exist_ok=True)
    fig.savefig(os.path.join(OUT, name), bbox_inches="tight", facecolor="white")
    plt.close(fig)
    print("figure :", os.path.join(OUT, name))


def end_label(ax, x, y, text, color_text=INK2):
    ax.annotate(text, (x, y), xytext=(6, 0), textcoords="offset points", va="center",
                color=color_text, fontsize=9)


def fig_lll():
    data = json.load(open("results/lll_compare.json"))
    by = defaultdict(lambda: defaultdict(list))
    for r in data:
        by[r["algo"]][r["n"]].append(r)
    # Figure 1 : facteur de Hermite racine
    fig, ax = plt.subplots(figsize=(6.4, 3.6))
    for algo in ("flint", "maison"):
        ns = sorted(by[algo])
        ys = [statistics.mean(x["root_hermite"] for x in by[algo][n]) for n in ns]
        ax.plot(ns, ys, color=SERIES[algo], lw=2, marker="o", ms=5, label=LABEL[algo],
                markeredgecolor="white", markeredgewidth=1.5)
    ax.axhline(1.0219, color=AXIS, lw=1, ls="--")
    ax.annotate("1,0219 : valeur asymptotique publiée pour LLL", (150, 1.0219), xytext=(0, -12), ha="right",
                textcoords="offset points", color=INK2, fontsize=8)
    ax.set_xlabel("dimension n du réseau q-aire")
    ax.set_ylabel("facteur de Hermite racine  (||b1|| / vol^(1/n))^(1/n)")
    ax.set_title("Fig. 1 - Qualité de la réduction : LLL maison et FLINT", loc="left")
    ax.legend(loc="lower right")
    save(fig, "fig1_hermite.png")
    # Figure 2 : temps (echelle log)
    fig, ax = plt.subplots(figsize=(6.4, 3.6))
    for algo in ("flint", "maison"):
        ns = sorted(by[algo])
        ys = [statistics.mean(x["seconds"] for x in by[algo][n]) for n in ns]
        ax.plot(ns, ys, color=SERIES[algo], lw=2, marker="o", ms=5, label=LABEL[algo],
                markeredgecolor="white", markeredgewidth=1.5)
        ax.annotate(f"{ys[-1]:.2f} s", (ns[-1], ys[-1]), xytext=(0, -14), textcoords="offset points", ha="center", color=INK2, fontsize=8)
    ax.set_yscale("log")
    ax.set_xlabel("dimension n du réseau q-aire")
    ax.set_ylabel("temps de réduction (s, échelle log)")
    ax.set_title("Fig. 2 - Temps de LLL selon la dimension", loc="left")
    ax.legend(loc="lower right")
    save(fig, "fig2_temps.png")


def success_table():
    rows = []
    for p in ("results/sweep_lll.jsonl", "results/sweep_bkz.jsonl"):
        if os.path.exists(p):
            rows += jsonl(p)
    agg = defaultdict(list)
    for r in rows:
        agg[(r["B"], r["algo"], r["m"])].append(r)
    return agg


def m_min(agg, B, algo, level):
    ms = sorted(m for (b, a, m) in agg if b == B and a == algo)
    for m in ms:
        oks = [r["ok"] for r in agg[(B, algo, m)]]
        if sum(oks) / len(oks) >= level:
            return m, max(ms)
    return None, (max(ms) if ms else None)


def table1(agg):
    lines = ["| B | 256/B | LLL : m (50 %) | LLL : m (100 %) | BKZ-20 : m (50 %) | BKZ-20 : m (100 %) "
             "| BKZ-30 : m (50 %) | BKZ-30 : m (100 %) |",
             "|---|---|---|---|---|---|---|---|"]
    for B in range(8, 1, -1):
        cells = [str(B), f"{256 / B:.0f}"]
        for algo in ("lll", "bkz20", "bkz30"):
            for lvl in (0.5, 1.0):
                m, mx = m_min(agg, B, algo, lvl)
                if mx is None:
                    cells.append("non mesure")
                elif m is None:
                    cells.append(f"echec (m <= {mx})")
                else:
                    cells.append(str(m))
        lines.append("| " + " | ".join(cells) + " |")
    txt = "\n".join(lines)
    os.makedirs("results", exist_ok=True)
    open("results/tableau1.md", "w", encoding="utf-8").write(txt + "\n")
    print(txt)


def fig3(agg, B=4, B2=5):
    fig, axes = plt.subplots(1, 2, figsize=(9.6, 3.6), sharey=True)
    for ax, b in zip(axes, (B2, B)):
        for algo in ("lll", "bkz20", "bkz30"):
            ms = sorted(m for (bb, a, m) in agg if bb == b and a == algo)
            if not ms:
                continue
            ys = [100 * sum(r["ok"] for r in agg[(b, algo, m)]) / len(agg[(b, algo, m)]) for m in ms]
            ax.plot(ms, ys, color=SERIES[algo], lw=2, marker="o", ms=5, label=LABEL[algo],
                    markeredgecolor="white", markeredgewidth=1.5)
        ax.axvline(256 / b, color=AXIS, lw=1, ls="--")
        ax.annotate(f"256/B = {256 / b:.0f}", (256 / b, 50), xytext=(4, 0), textcoords="offset points",
                    color=INK2, fontsize=8, rotation=90, va="center")
        ax.set_title(f"B = {b} bits", loc="left", fontsize=10)
        ax.set_xlabel("nombre de signatures m")
    axes[0].set_ylabel("clés retrouvées (%, sur 20)")
    axes[0].set_ylim(-3, 103)
    axes[0].legend(loc="center right")
    fig.suptitle("Fig. 3 - Taux de réussite selon m (nonces à bits de poids fort nuls)",
                 x=0.07, ha="left", fontweight="bold", color=INK, fontsize=11)
    save(fig, "fig3_reussite.png")


def fig4():
    if not os.path.exists("results/noise.jsonl"):
        return
    rows = jsonl("results/noise.jsonl")
    agg = defaultdict(list)
    for r in rows:
        agg[r["sigma"]].append(r["ok"])
    xs = sorted(agg)
    ys = [100 * sum(agg[s]) / len(agg[s]) for s in xs]
    fig, ax = plt.subplots(figsize=(6.4, 3.4))
    ax.plot(xs, ys, color=SERIES["lll"], lw=2, marker="o", ms=5, markeredgecolor="white",
            markeredgewidth=1.5)
    for x, y in zip(xs, ys):
        ax.annotate(f"{y:.0f} %", (x, y), xytext=(0, 7), textcoords="offset points", ha="center",
                    color=INK2, fontsize=8)
    ax.set_ylim(-3, 110)
    ax.set_xlabel("écart type du bruit (en durée d'une itération du double-and-add)")
    ax.set_ylabel("clés retrouvées (%, sur 20)")
    ax.set_title("Fig. 4 - Attaque temporelle sur durées simulées (4 000 signatures)", loc="left")
    save(fig, "fig4_bruit.png")


def fig5():
    panels = [("lots/lot_fuite.jsonl", "Avant : double-and-add qui s'arrête au bit de poids fort"),
              ("lots/lot_corrige.jsonl", "Après : échelle de Montgomery à itérations fixes + RFC 6979")]
    fig, axes = plt.subplots(2, 1, figsize=(7.2, 5.6))
    for ax, (path, title) in zip(axes, panels):
        durs = [json.loads(l)["t_ns"] / 1e3 for l in open(path) if '"t_ns"' in l]
        kb = json.load(open(path.replace(".jsonl", ".truth.json")))["kbits"]
        groups = defaultdict(list)
        for d, b in zip(durs, kb):
            groups[min(256 - b, 4)].append(d)
        med = statistics.median(durs)
        lo, hi = med - 90, med + 60
        bins = [lo + i * 3 for i in range(int((hi - lo) / 3) + 1)]
        for z in range(5):
            lab = f"{z} bit(s) de tête nul(s)" if z < 4 else "4 bits nuls ou plus"
            ax.hist(groups[z], bins=bins, density=True, histtype="step", lw=2, color=RAMP[z],
                    label=f"{lab} (n = {len(groups[z])})")
            m = statistics.median(groups[z])
            ax.axvline(m, color=RAMP[z], lw=1, ls=":")
        ax.set_title(title, loc="left", fontsize=10)
        ax.set_ylabel("densité")
        ax.set_yticklabels([])
        ax.grid(axis="y", visible=False)
    axes[1].set_xlabel("durée de la signature (µs) ; pointillés : médianes par groupe")
    axes[0].legend(fontsize=8, loc="upper left")
    fig.suptitle("Fig. 5 - Durées mesurées de 20 000 signatures, par longueur réelle du nonce",
                 x=0.02, ha="left", fontweight="bold", color=INK, fontsize=11)
    fig.tight_layout()
    save(fig, "fig5_histogrammes.png")


def main():
    if os.path.exists("results/lll_compare.json"):
        fig_lll()
    agg = success_table()
    if agg:
        table1(agg)
        fig3(agg)
    fig4()
    fig5()


if __name__ == "__main__":
    main()
