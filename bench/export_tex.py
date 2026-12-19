"""Exporte les mesures en tables pgfplots (rapport/data/) pour la version LaTeX du rapport.

Les figures du gabarit sont tracees par pgfplots, au trait et en noir et blanc : ce script ne
dessine rien, il ecrit seulement les points mesures.

    python -m bench.export_tex
"""
import json
import os
import statistics
from collections import defaultdict

from bench.figures import jsonl, m_min, success_table

OUT = os.path.join("rapport", "data")


def write(name, header, rows):
    os.makedirs(OUT, exist_ok=True)
    with open(os.path.join(OUT, name), "w", encoding="utf-8") as f:
        f.write(" ".join(header) + "\n")
        for r in rows:
            f.write(" ".join(str(x) for x in r) + "\n")
    print("table :", os.path.join(OUT, name), f"({len(rows)} lignes)")


def lll_compare():
    by = defaultdict(lambda: defaultdict(list))
    for r in json.load(open("results/lll_compare.json")):
        by[r["algo"]][r["n"]].append(r)
    for algo in by:
        rows = []
        for n in sorted(by[algo]):
            xs = by[algo][n]
            rows.append((n, f"{statistics.mean(x['root_hermite'] for x in xs):.5f}",
                         f"{statistics.mean(x['seconds'] for x in xs):.5g}"))
        write(f"lll_{algo}.dat", ("n", "rhf", "sec"), rows)


def sweeps():
    agg = success_table()
    for B in (5, 4):
        for algo in ("lll", "bkz20", "bkz30"):
            ms = sorted(m for (b, a, m) in agg if b == B and a == algo)
            rows = [(m, f"{100 * sum(r['ok'] for r in agg[(B, algo, m)]) / len(agg[(B, algo, m)]):.0f}")
                    for m in ms if m <= 200]
            write(f"reussite_B{B}_{algo}.dat", ("m", "pct"), rows)
    # Seuils (m a 50 %) selon B, pour la figure des seuils
    for algo in ("lll", "bkz20", "bkz30"):
        rows = []
        for B in range(8, 1, -1):
            m, _ = m_min(agg, B, algo, 0.5)
            if m is not None:
                rows.append((B, m))
        write(f"seuil_{algo}.dat", ("B", "m"), rows)
    # Tableau 1 en LaTeX
    lines = []
    for B in range(8, 1, -1):
        cells = [str(B), f"{256 / B:.0f}"]
        for algo in ("lll", "bkz20", "bkz30"):
            for lvl in (0.5, 1.0):
                m, mx = m_min(agg, B, algo, lvl)
                if mx is None:
                    cells.append("--")
                elif m is None:
                    cells.append(r"\textit{échec}")
                else:
                    cells.append(str(m))
        lines.append(" & ".join(cells) + r" \\")
    with open(os.path.join(OUT, "tableau1.tex"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    # Plus grand m essaye en cas d'echec, pour la legende
    for B in (5, 4, 3, 2):
        print(f"B={B} :", {a: m_min(agg, B, a, 0.5)[1] for a in ("lll", "bkz20", "bkz30")})


def noise():
    if not os.path.exists("results/noise.jsonl"):
        return
    agg = defaultdict(list)
    for r in jsonl("results/noise.jsonl"):
        agg[r["sigma"]].append(r["ok"])
    write("bruit.dat", ("sigma", "pct", "n"),
          [(s, f"{100 * sum(agg[s]) / len(agg[s]):.0f}", len(agg[s])) for s in sorted(agg)])


def lots():
    for tag, path in (("avant", "lots/lot_fuite.jsonl"), ("apres", "lots/lot_corrige.jsonl")):
        durs = [json.loads(l)["t_ns"] / 1e3 for l in open(path) if '"t_ns"' in l]
        kb = json.load(open(path.replace(".jsonl", ".truth.json")))["kbits"]
        groups = defaultdict(list)
        for d, b in zip(durs, kb):
            groups[256 - b].append(d)
        ref = statistics.median(groups[0])
        rows = [(z, f"{statistics.median(groups[z]) - ref:.2f}", len(groups[z]))
                for z in range(0, 9) if len(groups[z]) >= 20]
        write(f"medianes_{tag}.dat", ("z", "ecart", "n"), rows)
        # Histogrammes : nonces pleins (0 bit nul) et nonces courts (4 bits nuls ou plus)
        med = statistics.median(durs)
        lo, step, nb = med - 90, 3.0, 50
        for name, sel in (("plein", groups[0]),
                          ("court", [d for z, g in groups.items() if z >= 4 for d in g])):
            counts = [0] * nb
            for d in sel:
                i = int((d - lo) // step)
                if 0 <= i < nb:
                    counts[i] += 1
            tot = len(sel) * step
            rows = [(f"{lo + i * step - med:.1f}", f"{counts[i] / tot:.5f}") for i in range(nb)]
            rows.append((f"{lo + nb * step - med:.1f}", f"{counts[-1] / tot:.5f}"))
            write(f"hist_{tag}_{name}.dat", ("x", "dens"), rows)
        print(tag, "mediane", round(med, 1), "us ; nonces courts :",
              sum(len(g) for z, g in groups.items() if z >= 4))


def main():
    if os.path.exists("results/lll_compare.json"):
        lll_compare()
    sweeps()
    noise()
    lots()


if __name__ == "__main__":
    main()
