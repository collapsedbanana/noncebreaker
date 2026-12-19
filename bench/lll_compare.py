"""Figures 1 et 2 : LLL maison contre LLL de reference (FLINT).

Reseaux q-aires aleatoires de dimension n : base [[q I_k, 0], [A, I_(n-k)]], k = n/2,
q premier de 31 bits, A uniforme mod q. Trois reseaux (graines) par dimension.

    python -m bench.lll_compare --out results/lll_compare.json
"""
import argparse
import json
import random
import time

import numpy as np

from lattice.lll import lll
from lattice.bkz import flint_lll, gso

Q = 2147483647  # 2^31 - 1, premier


def qary(n, seed):
    rng = random.Random(seed)
    k = n // 2
    rows = []
    for i in range(k):
        r = [0] * n
        r[i] = Q
        rows.append(r)
    for i in range(n - k):
        r = [rng.randrange(Q) for _ in range(k)] + [0] * (n - k)
        r[k + i] = 1
        rows.append(r)
    return rows


def root_hermite(rows):
    n = len(rows)
    _, r = gso(rows)
    logvol = 0.5 * float(np.sum(np.log(r)))
    b1 = float(np.linalg.norm(np.array([float(x) for x in rows[0]])))
    return float(np.exp((np.log(b1) - logvol / n) / n))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--maison", type=int, nargs="+", default=[10, 16, 20, 24, 30, 36, 40, 46, 50])
    ap.add_argument("--flint", type=int, nargs="+",
                    default=[10, 16, 20, 24, 30, 36, 40, 46, 50, 60, 70, 80, 100, 120, 150])
    ap.add_argument("--seeds", type=int, default=3)
    a = ap.parse_args()
    out = []
    for name, dims, fn in (("maison", a.maison, lll), ("flint", a.flint, flint_lll)):
        for n in dims:
            for seed in range(a.seeds):
                B = qary(n, seed)
                t = time.perf_counter()
                R = fn(B)
                dt = time.perf_counter() - t
                rh = root_hermite(R)
                out.append(dict(algo=name, n=n, seed=seed, seconds=dt, root_hermite=rh))
                print(f"{name:6s} n={n:3d} graine={seed} : {dt:8.3f} s, facteur de Hermite racine {rh:.4f}",
                      flush=True)
    with open(a.out, "w") as f:
        json.dump(out, f, indent=1)


if __name__ == "__main__":
    main()
