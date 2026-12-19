"""Figure 4 : taux de reussite de l'attaque temporelle selon le bruit.

Durees simulees : t = (k.bit_length() - 1) + bruit gaussien d'ecart type sigma, en unites
d'iteration du double-and-add. Pour chaque cle, les signatures sont generees une fois ; seul
le bruit change d'un sigma a l'autre.

    python -m bench.noise_sweep --keys 20 --n 4000 --out results/noise.jsonl
"""
import argparse
import json
import os
import random
from multiprocessing import Pool

from victim.ecdsa import Signer
from attack.timing import timing_attack


def run(task):
    seed, sigma, n = task
    s = Signer(nonce="uniform", mult="naive", seed=7000 + seed)
    sigs = s.collect(n, prefix=b"noise")
    rng = random.Random(seed * 1000 + int(sigma * 100))
    for x in sigs:
        x.duration_ns = (x.k.bit_length() - 1) + rng.gauss(0, sigma)
    d, info = timing_attack(s.Q, sigs, seed=seed, log=lambda *_: None)
    return dict(seed=seed, sigma=sigma, n=n, ok=d == s.d, **{k: v for k, v in info.items()
                                                             if k in ("B", "m", "attempts", "seconds")})


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--keys", type=int, default=20)
    ap.add_argument("--seeds", type=int, nargs="+", default=None,
                    help="graines a lancer (par defaut 0 .. keys-1), pour completer un balayage interrompu")
    ap.add_argument("--n", type=int, default=4000)
    ap.add_argument("--sigmas", type=float, nargs="+", default=[0, 0.5, 1, 1.5, 2, 3, 4, 6])
    ap.add_argument("--procs", type=int, default=max(1, (os.cpu_count() or 2) - 2))
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    seeds = a.seeds if a.seeds is not None else range(a.keys)
    tasks = [(k, s, a.n) for s in a.sigmas for k in seeds]
    agg = {}
    with Pool(a.procs) as pool, open(a.out, "a") as f:
        for r in pool.imap_unordered(run, tasks):
            f.write(json.dumps(r) + "\n")
            f.flush()
            agg.setdefault(r["sigma"], []).append(r["ok"])
    for s in sorted(agg):
        print(f"sigma = {s:4.1f} iteration(s) : reussite {sum(agg[s]):2d}/{len(agg[s])}")


if __name__ == "__main__":
    main()
