"""Attaque d'un lot de signatures chronometrees.

    python -m attack lots/lot_fuite.jsonl

N'utilise que le lot (messages, signatures, durees, cle publique) : c'est la commande a
lancer a la soutenance sur le lot fourni par l'enseignant.
"""
import argparse
import time

from attack.timing import load_lot, timing_attack
from victim.ec import scalar_mult


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("lot")
    ap.add_argument("--seed", type=int, default=0)
    a = ap.parse_args()
    Q, sigs = load_lot(a.lot)
    durs = sorted(s.duration_ns for s in sigs)
    print(f"Lot : {a.lot}")
    print(f"  {len(sigs)} signatures ; duree min {durs[0] / 1e3:.0f} us, mediane "
          f"{durs[len(durs) // 2] / 1e3:.0f} us, max {durs[-1] / 1e3:.0f} us")
    print("Tri par duree croissante et resolution du HNP (modele : bits de poids fort nuls)")
    t0 = time.time()
    d, info = timing_attack(Q, sigs, seed=a.seed)
    print("-" * 72)
    if d is None:
        print(f"ECHEC : aucune cle trouvee apres {info['attempts']} reseaux "
              f"({time.time() - t0:.1f} s).")
        return 1
    print(f"CLE PRIVEE TROUVEE : d = {d:064x}")
    print(f"  verification d.G == Q : {scalar_mult(d) == Q}")
    print(f"  signatures utilisees dans le reseau : {info['m']} (parmi les {info['pool']} plus rapides,"
          f" sur {info['collected']} collectees)")
    print(f"  biais suppose : B = {info['B']} bits, algorithme {info['algo'].upper()},"
          f" {info['attempts']} reseau(x) essaye(s)")
    print(f"  temps total de l'attaque : {info['seconds']:.1f} s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
