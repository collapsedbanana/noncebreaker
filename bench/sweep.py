"""Balayage parallele : taux de reussite de l'attaque HNP selon (B, algorithme, m).

Chaque point de mesure utilise les memes cles (graines 0..keys-1) : les courbes sont donc
comparables d'un algorithme a l'autre. Les resultats sont ajoutes ligne par ligne a un
fichier JSONL, ce qui permet de reprendre un balayage interrompu.

    python -m bench.sweep --B 4 --algos lll bkz20 --m 60 70 80 --keys 20 --out results/sweep.jsonl
"""
import argparse
import json
import os
import time
from functools import lru_cache
from multiprocessing import Pool

from victim.ecdsa import Signer
from attack.hnp import to_hnp, attack

MAXSIG = 220


@lru_cache(maxsize=64)
def _key_material(model, B, seed):
    s = Signer(nonce=model, bias=B, seed=1000 * B + seed)
    sigs = s.collect(MAXSIG, prefix=b"sweep")
    return s.d, s.Q, to_hnp(sigs, model, B)


def run_one(task):
    model, B, algo, m, seed, max_tours = task
    d, Q, pairs = _key_material(model, B, seed)
    res = attack(pairs[:m], B, Q, algo, max_tours=max_tours)
    return dict(model=model, B=B, algo=algo, m=m, seed=seed, ok=res.d == d,
                seconds=round(res.seconds, 3), tours=res.tours, dim=res.dim)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="msb_zero")
    ap.add_argument("--B", type=int, nargs="+", required=True)
    ap.add_argument("--algos", nargs="+", default=["lll"])
    ap.add_argument("--m", type=int, nargs="+", required=True)
    ap.add_argument("--keys", type=int, default=20)
    ap.add_argument("--tours", type=int, default=8)
    ap.add_argument("--procs", type=int, default=max(1, (os.cpu_count() or 2) - 2))
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    tasks = [(a.model, B, algo, m, seed, a.tours)
             for B in a.B for algo in a.algos for m in a.m for seed in range(a.keys)]
    # les taches longues (BKZ, grand m) d'abord pour equilibrer la charge
    tasks.sort(key=lambda t: (t[2] != "lll", t[3]), reverse=True)
    os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
    t0 = time.time()
    agg = {}
    with Pool(a.procs) as pool, open(a.out, "a") as f:
        for r in pool.imap_unordered(run_one, tasks):
            f.write(json.dumps(r) + "\n")
            f.flush()
            key = (r["B"], r["algo"], r["m"])
            agg.setdefault(key, []).append(r["ok"])
    for key in sorted(agg):
        oks = agg[key]
        print("B=%d %-6s m=%3d  reussite %2d/%2d" % (key[0], key[1], key[2], sum(oks), len(oks)))
    print("duree totale : %.0f s" % (time.time() - t0))


if __name__ == "__main__":
    main()
