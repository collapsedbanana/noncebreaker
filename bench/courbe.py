"""Planche de la page de garde : les points de E(F_p), y^2 = x^3 - 3x + b,
la même forme que P-256 (a = -3) sur un petit corps, et le chemin P, 2P, 3P, ...
de la multiplication scalaire. Écrit rapport/data/courbe.tex.

    python -m bench.courbe
"""
from pathlib import Path

P_MOD = 101
A = -3
B = 6                     # ordre 109, premier comme celui de P-256
NB_MULTIPLES = 8          # P, 2P, ..., 8P reliés sur la planche
TAILLE = 9.5              # côté du cadre, en cm


def points(p, a, b):
    sq = {}
    for y in range(p):
        sq.setdefault(y * y % p, []).append(y)
    return [(x, y) for x in range(p) for y in sq.get((x ** 3 + a * x + b) % p, [])]


def add(P, Q, p, a):
    if P is None:
        return Q
    if Q is None:
        return P
    (x1, y1), (x2, y2) = P, Q
    if x1 == x2 and (y1 + y2) % p == 0:
        return None
    if P == Q:
        lam = (3 * x1 * x1 + a) * pow(2 * y1, -1, p) % p
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, p) % p
    x3 = (lam * lam - x1 - x2) % p
    return x3, (lam * (x1 - x3) - y1) % p


def ordre(P, p, a):
    Q, k = P, 1
    while Q is not None:
        Q, k = add(Q, P, p, a), k + 1
    return k


def main():
    pts = points(P_MOD, A, B)
    n = len(pts) + 1
    # générateur : ordre premier, donc tout point convient ; on prend celui dont les
    # premiers multiples restent loin des bords et les uns des autres, pour la lisibilité
    def score(g):
        m, Q = [], g
        for _ in range(NB_MULTIPLES):
            m.append(Q)
            Q = add(Q, g, P_MOD, A)
        if any(Q is None for Q in m):
            return -1
        bord = min(min(x, y, P_MOD - 1 - x, P_MOD - 1 - y) for x, y in m)
        ecart = min((u[0] - v[0]) ** 2 + (u[1] - v[1]) ** 2 for i, u in enumerate(m) for v in m[i + 1:])
        return min(bord, 12) * 1000 + ecart
    gen = max(pts, key=score)
    s = TAILLE / (P_MOD - 1)
    c = lambda q: f"({q[0] * s:.3f},{q[1] * s:.3f})"
    out = [f"% genere par bench/courbe.py : E(F_{P_MOD}) : y^2 = x^3 {A:+d}x + {B}, {n} points (avec l'infini)"]
    out.append(f"\\draw[cFrame] (0,0) rectangle ({TAILLE},{TAILLE});")
    for q in pts:
        out.append(f"\\fill[cPt] {c(q)} circle (1.5pt);")
    mult, Q = [], gen
    for _ in range(NB_MULTIPLES):
        mult.append(Q)
        Q = add(Q, gen, P_MOD, A)
    for u, v in zip(mult, mult[1:]):
        out.append(f"\\draw[cPath] {c(u)} -- {c(v)};")
    for k, q in enumerate(mult, 1):
        lab = "P" if k == 1 else f"{k}P"
        out.append(f"\\fill[cMul] {c(q)} circle (2.4pt);")
        out.append(f"\\node[cLab] at {c(q)} {{${lab}$}};")
    out.append(f"\\node[cAxe,anchor=north] at ({TAILLE / 2},-0.15) {{$x\\in\\mathbb F_{{{P_MOD}}}$}};")
    out.append(f"\\node[cAxe,anchor=south,rotate=90] at (-0.15,{TAILLE / 2}) {{$y\\in\\mathbb F_{{{P_MOD}}}$}};")
    dst = Path(__file__).resolve().parent.parent / "rapport" / "data" / "courbe.tex"
    dst.write_text("\n".join(out) + "\n", encoding="utf-8")
    print(f"{dst} : {len(pts)} points affines, ordre {n}, P = {gen}")


if __name__ == "__main__":
    main()
