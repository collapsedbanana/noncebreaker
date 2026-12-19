"""Genere un lot de signatures chronometrees, au format attendu par l'attaque.

    python -m bench.make_lot --n 20000 --mult leaky  --nonce uniform --out lots/lot_fuite.jsonl
    python -m bench.make_lot --n 20000 --mult ladder --nonce rfc6979 --out lots/lot_corrige.jsonl

Le lot ne contient que ce que voit l'attaquant. La verite terrain (cle d, longueur de chaque
nonce) part dans un fichier .truth.json a cote, utilise seulement pour les figures.
"""
import argparse
import json
import os
import time

from victim.ecdsa import Signer
from attack.timing import save_lot


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=20000)
    ap.add_argument("--mult", default="leaky", choices=["naive", "leaky", "ladder"])
    ap.add_argument("--nonce", default="uniform", choices=["uniform", "rfc6979"])
    ap.add_argument("--seed", type=int, default=None)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    s = Signer(nonce=a.nonce, mult=a.mult, seed=a.seed)
    print(f"Victime : nonces {a.nonce}, multiplication scalaire '{a.mult}'")
    print(f"Cle publique Q = ({s.Q[0]:064x},\n                  {s.Q[1]:064x})")
    t0 = time.time()
    sigs = []
    step = max(1, a.n // 10)
    for i in range(0, a.n, step):
        sigs += s.collect(min(step, a.n - i), timed=True, prefix=b"lot-%d" % i)
        print(f"  {len(sigs):6d} signatures chronometrees ({time.time() - t0:.0f} s)")
    os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
    save_lot(a.out, s.Q, sigs)
    truth = a.out.replace(".jsonl", ".truth.json")
    with open(truth, "w") as f:
        json.dump({"d": "%064x" % s.d, "kbits": [x.k.bit_length() for x in sigs]}, f)
    print(f"Lot ecrit dans {a.out} ({len(sigs)} signatures) ; verite terrain dans {truth}")


if __name__ == "__main__":
    main()
