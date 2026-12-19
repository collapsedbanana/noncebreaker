"""LLL de reference (FLINT, via python-flint) et BKZ.

fpylll n'a pas de version Windows : la reference est donc le LLL de FLINT (fmpz_lll, meme
famille L^2 que fplll). Le BKZ est le notre : l'algorithme de Schnorr-Euchner, avec
  - une enumeration de Schnorr-Euchner compilee par numba pour le SVP de chaque bloc ;
  - le LLL de FLINT pour reintegrer le vecteur trouve dans la base.
"""
import time

import flint
import numpy as np
from numba import njit


def to_rows(M):
    return [[int(x) for x in row] for row in M.tolist()]


def flint_lll(rows, delta=0.99):
    return to_rows(flint.fmpz_mat(rows).lll(delta=delta))


def gso(rows):
    """Gram-Schmidt flottant : (mu, r) avec r[i] = ||b*_i||^2 et mu[j, i] = <b_j, b*_i>/r[i].
    Les coefficients sont divises par une puissance de 2 commune quand ils depassent 2^400,
    pour que les carres restent dans la plage des flottants (P-521) ; mu n'en depend pas et
    r est seulement multiplie par une constante, ce qui ne change pas l'enumeration."""
    top = max(abs(x).bit_length() for row in rows for x in row)
    shift = max(0, top - 400)
    Bf = np.array([[float(x >> shift) if x >= 0 else -float((-x) >> shift) for x in row]
                   for row in rows])
    _, R = np.linalg.qr(Bf.T)
    diag = np.diag(R).copy()
    r = diag ** 2
    mu = (R / diag[:, None]).T
    return mu, r


@njit(cache=True)
def enum_svp(mu, r, R2, prune):
    """Enumeration de Schnorr-Euchner dans le bloc (mu, r).
    Cherche x != 0 minimisant ||sum x_i b_i||^2 sous le rayon R2 ; `prune[k]` est la
    fraction du rayon autorisee quand les coordonnees k..n-1 sont fixees (1 = pas d'elagage).
    Renvoie (meilleur x, meilleure norme au carre, nombre de noeuds)."""
    n = r.shape[0]
    x = np.zeros(n, dtype=np.int64)
    dx = np.zeros(n, dtype=np.int64)
    ddx = np.zeros(n, dtype=np.int64)
    c = np.zeros(n)
    l = np.zeros(n + 1)
    best = np.zeros(n, dtype=np.int64)
    bestR = R2
    nodes = 0
    k = n - 1
    c[k] = 0.0
    x[k] = 0
    dx[k] = 1
    ddx[k] = 1
    while True:
        nodes += 1
        diff = x[k] - c[k]
        newl = l[k + 1] + diff * diff * r[k]
        if newl < bestR * prune[k]:
            if k > 0:
                l[k] = newl
                k -= 1
                s = 0.0
                for j in range(k + 1, n):
                    s -= x[j] * mu[j, k]
                c[k] = s
                x[k] = int(np.rint(s))
                if s >= x[k]:
                    dx[k] = 1
                    ddx[k] = 1
                else:
                    dx[k] = -1
                    ddx[k] = -1
                continue
            elif newl > 1e-9:
                bestR = newl
                for j in range(n):
                    best[j] = x[j]
        else:
            k += 1
            if k >= n:
                break
        # frere suivant au niveau k (zigzag autour du centre ; un seul sens au sommet)
        if l[k + 1] == 0.0:
            x[k] += 1
        else:
            x[k] += dx[k]
            ddx[k] = -ddx[k]
            dx[k] = ddx[k] - dx[k]
    return best, bestR, nodes


def bkz(rows, beta, max_tours=8, delta=0.99, callback=None, verbose=False):
    """BKZ-beta. `callback(rows)` peut renvoyer True pour arreter (par ex. cle trouvee).
    Renvoie (rows, nombre de tours effectues)."""
    rows = flint_lll(rows, delta)
    if callback and callback(rows):
        return rows, 0
    n = len(rows)
    tours = 0
    for tour in range(max_tours):
        tours += 1
        changed = False
        t0 = time.time()
        for k in range(n - 1):
            kend = min(k + beta, n)
            bs = kend - k
            mu, r = gso(rows)
            mub = np.ascontiguousarray(mu[k:kend, k:kend])
            rb = np.ascontiguousarray(r[k:kend])
            x, bestR, _ = enum_svp(mub, rb, 0.99 * rb[0], np.ones(bs))   # enumeration complete
            if bestR < 0.99 * rb[0] and np.any(x):
                # insertion de v = sum x_i b_{k+i} en position k, puis LLL du prefixe : la
                # famille b_0..b_kend + v est liee, FLINT renvoie une ligne nulle qu'on retire
                block = rows[k:kend]
                v = [0] * len(rows[0])
                for i, xi in enumerate(x):
                    xi = int(xi)
                    if xi:
                        v = [a + xi * b for a, b in zip(v, block[i])]
                head = rows[:k] + [v] + block
                red = [row for row in flint_lll(head, delta) if any(row)]
                rows = red + rows[kend:]
                assert len(rows) == n
                changed = True
        if verbose:
            print(f"  tour {tour + 1}: {time.time() - t0:.1f} s")
        if callback and callback(rows):
            return rows, tours
        if not changed:
            break
    return rows, tours


def hermite_factor(rows):
    """||b_1|| / vol^(1/n) pour un reseau de rang plein."""
    n = len(rows)
    _, r = gso(rows)
    logvol = 0.5 * np.sum(np.log(r))
    b1 = min(np.linalg.norm(np.array([float(x) for x in row])) for row in rows[:1])
    return float(np.exp(np.log(b1) - logvol / n))
