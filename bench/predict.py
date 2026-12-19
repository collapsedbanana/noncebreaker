"""Predictions theoriques pour le reseau HNP de attack/hnp.py.

Pour m signatures et B bits, dimension d = m + 1, volume n^(m-1) * K/2 avec K = 2^(256-B).
Vecteur cible : m coordonnees ~ uniformes dans [-K/2, K/2] (moyenne des carres (K/2)^2/3)
et la constante de plongement K/2, d'ou ||t||^2 ~ (K/2)^2 (m/3 + 1).

Deux criteres :
  - existence : ||t|| < GH = sqrt(d / (2 pi e)) * vol^(1/d)  (sinon la cible n'est pas le plus
    court vecteur et aucun algorithme ne peut la designer) ;
  - critere uSVP d'Alkim, Ducas, Poppelmann et Schwabe (2016) pour BKZ-beta :
        sqrt(beta/d) * ||t|| <= delta^(2 beta - d) * vol^(1/d)
    avec delta le facteur de Hermite racine de l'algorithme.

    python -m bench.predict
"""
import math

LOG2N = math.log2(0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551)
# facteurs de Hermite racine : LLL mesure (fig. 1, n ~ 100-150) ; BKZ-20 et BKZ-30 d'apres
# Gama et Nguyen (2008) et Chen et Nguyen (2011)
DELTA = {"lll": (2, 1.0205), "bkz20": (20, 1.0128), "bkz30": (30, 1.0109)}


def logs(B, m):
    d = m + 1
    logh = 255 - B
    logvol = (m - 1) * LOG2N + logh
    logt = logh + 0.5 * math.log2(m / 3 + 1)
    return d, logvol / d, logt


def gh_ok(B, m):
    d, lv, lt = logs(B, m)
    return lt < 0.5 * math.log2(d / (2 * math.pi * math.e)) + lv


def usvp_ok(B, m, algo):
    beta, delta = DELTA[algo]
    d, lv, lt = logs(B, m)
    return 0.5 * math.log2(beta / d) + lt <= (2 * beta - d) * math.log2(delta) + lv


def first(pred, lo=10, hi=400):
    for m in range(lo, hi):
        if pred(m):
            return m
    return None


def main():
    print("| B | 256/B | m min (cible < GH) | m min predit LLL | BKZ-20 | BKZ-30 |")
    print("|---|---|---|---|---|---|")
    for B in range(8, 1, -1):
        cells = [str(B), f"{256 / B:.0f}", str(first(lambda m: gh_ok(B, m)))]
        for algo in ("lll", "bkz20", "bkz30"):
            m = first(lambda m: usvp_ok(B, m, algo))
            cells.append(str(m) if m else "jamais (m < 400)")
        print("| " + " | ".join(cells) + " |")
    # ecart minimal au critere uSVP selon m (en bits), pour l'interpretation
    for B, algo in ((4, "lll"), (4, "bkz20"), (3, "bkz30"), (2, "bkz30")):
        beta, delta = DELTA[algo]
        best = max(((2 * beta - logs(B, m)[0]) * math.log2(delta) + logs(B, m)[1]
                    - 0.5 * math.log2(beta / logs(B, m)[0]) - logs(B, m)[2], m) for m in range(20, 400))
        print(f"B={B} {algo}: meilleure marge {best[0]:+.2f} bit a m={best[1]}")


if __name__ == "__main__":
    main()
