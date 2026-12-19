"""Attaque par le probleme du nombre cache (HNP).

Chaque signature donne  k_i = t_i * d + u_i  (mod n)  avec t_i = s^-1 r, u_i = s^-1 h.
Les trois modeles de fuite se ramenent au meme probleme : 0 <= k_i < K = 2^(256-B).

Reseau (dimension m+1) apres recentrage k'_i = k_i - K/2 et elimination de d par la
premiere signature (A_i = t_i / t_0, E_i = u_i - A_i u_0 + (A_i - 1) K/2) :

        [ n                         0   0  ]
        [    n                      0   0  ]
        [       ...                 :   :  ]
        [            n              0   0  ]
        [ A_1  A_2  ...  A_{m-1}    1   0  ]
        [ E_1  E_2  ...  E_{m-1}    0  K/2 ]   <- ligne de plongement (Kannan)

Le vecteur  (k'_1, ..., k'_{m-1}, k'_0, K/2)  est dans le reseau, et toutes ses
coordonnees sont <= K/2 en valeur absolue : il est anormalement court.
"""
import time
from dataclasses import dataclass

from victim.ec import N, NBITS, scalar_mult
from victim.ecdsa import hash_int
from lattice.bkz import flint_lll, bkz
from lattice.lll import lll as lll_maison


def relation(sig, n=N, hash_fn=hash_int):
    """(t, u) tels que k = t*d + u mod n."""
    sinv = pow(sig.s, -1, n)
    return sinv * sig.r % n, sinv * hash_fn(sig.msg) % n


def to_hnp(sigs, model, B, n=N, nbits=NBITS, hash_fn=hash_int):
    """Ramene les signatures a des couples (t, u) avec 0 <= t*d+u mod n < 2^(nbits-B).
    Par defaut P-256 ; n, nbits et hash_fn permettent une autre courbe (extension P-521)."""
    N = n
    out = []
    shift = nbits - B
    inv2B = pow(1 << B, -1, N)
    for sg in sigs:
        t, u = relation(sg, n, hash_fn)
        if model == "msb_zero":
            pass
        elif model == "msb_known":          # k = a*2^(256-B) + k_bas
            u = (u - (sg.leak << shift)) % N
        elif model == "lsb_known":          # k = 2^B * k_haut + l
            t = t * inv2B % N
            u = (u - sg.leak) * inv2B % N
        else:
            raise ValueError(model)
        out.append((t, u))
    return out


def build_lattice(pairs, B, recenter=True, n=N, nbits=NBITS):
    """Base (liste de lignes) du reseau ci-dessus, et constantes utiles a l'extraction."""
    N = n
    K = 1 << (nbits - B)
    h = K // 2 if recenter else 0
    emb = K // 2 if recenter else K   # constante de plongement
    t0, u0 = pairs[0]
    t0inv = pow(t0, -1, N)
    m = len(pairs)
    rows = []
    for i in range(m - 1):
        row = [0] * (m + 1)
        row[i] = N
        rows.append(row)
    rowA = [0] * (m + 1)
    rowE = [0] * (m + 1)
    for i, (t, u) in enumerate(pairs[1:]):
        Ai = t * t0inv % N
        rowA[i] = Ai
        rowE[i] = (u - Ai * u0 + (Ai - 1) * h) % N
    rowA[m - 1] = 1
    rowE[m] = emb
    rows += [rowA, rowE]
    return rows, dict(h=h, emb=emb, t0=t0, u0=u0, n=N)


def extract_keys(rows, info):
    """Candidats pour d lus dans les vecteurs de la base reduite (dans les deux sens)."""
    cands = []
    emb, h = info["emb"], info["h"]
    N = info["n"]
    t0inv = pow(info["t0"], -1, N)
    for row in rows:
        if abs(row[-1]) != emb:
            continue
        sign = 1 if row[-1] == emb else -1
        k0 = sign * row[-2] + h
        cands.append((k0 - info["u0"]) * t0inv % N)
    return cands


def check_key(d, Q):
    return scalar_mult(d) == Q


@dataclass
class Result:
    d: int | None
    seconds: float
    dim: int
    algo: str
    tours: int = 0


def attack(pairs, B, Q, algo="lll", recenter=True, max_tours=8, n=N, nbits=NBITS, check=None):
    """algo : 'maison' (LLL maison), 'lll' (FLINT), 'bkz20', 'bkz30'.
    `check(d, Q)` verifie une cle candidate (par defaut d.G == Q sur P-256)."""
    t0 = time.time()
    check = check or check_key
    rows, info = build_lattice(pairs, B, recenter, n, nbits)
    found = []

    def cb(red):
        for d in extract_keys(red, info):
            if check(d, Q):
                found.append(d)
                return True
        return False

    tours = 0
    if algo == "maison":
        cb(lll_maison(rows))
    elif algo == "lll":
        cb(flint_lll(rows))
    elif algo.startswith("bkz"):
        _, tours = bkz(rows, int(algo[3:]), max_tours=max_tours, callback=cb)
    else:
        raise ValueError(algo)
    return Result(found[0] if found else None, time.time() - t0, len(rows), algo, tours)
