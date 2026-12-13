"""Seuils de l'attaque : nombre de signatures et taux de réussite selon B.

Pour chaque B, on cherche le nombre minimal de signatures qui permet de retrouver
la clé, et on mesure le taux de réussite, puis on compare à la borne m ~ 256/B.

Avec le LLL maison (exact, pur Python), la dimension praticable est limitée : on
couvre donc B de 12 à 20 bits (dimensions ~15 à ~28). Pour B plus petit
(dimensions 40 a 130), c'est le regime BKZ : il suffit de passer un reducteur
fpylll a attack(..., reducer=...). fpylll ne s'installe pas sous Windows, d'ou
le choix de regime ici.

Usage : python -u experiments/thresholds.py
"""
from __future__ import annotations
import json
import math
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from noncebreaker.ecdsa_victim import ECDSAVictim
from noncebreaker.attack import attack

OUT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "rapport")
os.makedirs(OUT, exist_ok=True)

# (B, liste des m testés). m autour de la borne theorique ceil(256/B).
PLAN = [
    (20, [14]),
    (16, [17]),
    (14, [20]),
    (12, [20, 24]),   # deux m au meme B : la reussite monte avec le nombre de signatures
]
KEYS = 3           # nombre de cles par point de mesure
MODEL = "msb_zero"


def run():
    results = []
    log = []

    def say(line):
        print(line, flush=True)
        log.append(line)

    say(f"Seuils ECDSA P-256, modele={MODEL}, {KEYS} cles par point")
    say(f"{'B':>3} {'m':>4} {'dim':>4} {'reussite':>9} {'borne 256/B':>12} {'t/attaque':>10}")
    for B, ms in PLAN:
        bound = math.ceil(256 / B)
        for m in ms:
            succ = 0
            t0 = time.time()
            for _ in range(KEYS):
                v = ECDSAVictim()
                sigs = v.sign_many(m, MODEL, B)
                if attack(sigs, v.Q, MODEL, B) == v.d:
                    succ += 1
            dt = (time.time() - t0) / KEYS
            rate = succ / KEYS
            say(f"{B:>3} {m:>4} {m+2:>4} {rate:>8.0%} {bound:>12} {dt:>9.1f}s")
            results.append({"B": B, "m": m, "dim": m + 2, "rate": rate,
                            "bound": bound, "time": dt})
    with open(os.path.join(OUT, "thresholds.json"), "w", encoding="utf-8") as fh:
        json.dump(results, fh, indent=2)
    with open(os.path.join(OUT, "thresholds_log.txt"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(log) + "\n")
    say("")
    say("Resultats -> rapport/thresholds.json")


if __name__ == "__main__":
    run()
