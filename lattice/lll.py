"""LLL maison, en Python pur et en arithmetique entiere exacte.

Version entiere de l'algorithme (Cohen, A Course in Computational Algebraic Number Theory,
algorithme 2.6.7) : au lieu des coefficients de Gram-Schmidt rationnels mu_ij et des normes
||b*_i||^2, on garde des entiers
    d[i+1]    = ||b*_0||^2 ... ||b*_i||^2   (determinant de Gram des i+1 premiers vecteurs)
    lam[k][j] = d[j+1] * mu_kj
Toutes les divisions qui apparaissent sont exactes : pas de flottants, donc pas de
probleme de precision, au prix d'entiers qui grossissent.
"""
from fractions import Fraction


def _dot(u, v):
    return sum(a * b for a, b in zip(u, v))


def lll(basis, delta=Fraction(99, 100)):
    """Reduit `basis` (liste de lignes entieres, lineairement independantes). Renvoie une
    nouvelle liste de lignes LLL-reduite pour le parametre delta."""
    delta = Fraction(delta)
    p, q = delta.numerator, delta.denominator
    b = [list(map(int, row)) for row in basis]
    n = len(b)
    if n <= 1:
        return b
    d = [0] * (n + 1)
    d[0] = 1
    d[1] = _dot(b[0], b[0])
    lam = [[0] * n for _ in range(n)]
    k, kmax = 1, 0

    def red(k, l):
        if 2 * abs(lam[k][l]) > d[l + 1]:
            # entier le plus proche de lam/d
            r = (2 * lam[k][l] + d[l + 1]) // (2 * d[l + 1])
            bl, bk = b[l], b[k]
            b[k] = [x - r * y for x, y in zip(bk, bl)]
            lam[k][l] -= r * d[l + 1]
            for i in range(l):
                lam[k][i] -= r * lam[l][i]

    def swap(k):
        b[k], b[k - 1] = b[k - 1], b[k]
        for j in range(k - 1):
            lam[k][j], lam[k - 1][j] = lam[k - 1][j], lam[k][j]
        lm = lam[k][k - 1]
        Bk = (d[k - 1] * d[k + 1] + lm * lm) // d[k]
        for i in range(k + 1, kmax + 1):
            t = lam[i][k]
            lam[i][k] = (d[k + 1] * lam[i][k - 1] - lm * t) // d[k]
            lam[i][k - 1] = (Bk * t + lm * lam[i][k]) // d[k + 1]
        d[k] = Bk

    while k < n:
        if k > kmax:
            kmax = k
            for j in range(k + 1):
                u = _dot(b[k], b[j])
                for i in range(j):
                    u = (d[i + 1] * u - lam[k][i] * lam[j][i]) // d[i]
                if j < k:
                    lam[k][j] = u
                else:
                    if u == 0:
                        raise ValueError("vecteurs lineairement dependants")
                    d[k + 1] = u
        red(k, k - 1)
        # condition de Lovasz : delta*d[k]^2 <= d[k+1]*d[k-1] + lam^2
        if q * (d[k + 1] * d[k - 1] + lam[k][k - 1] ** 2) < p * d[k] * d[k]:
            swap(k)
            k = max(1, k - 1)
        else:
            for l in range(k - 2, -1, -1):
                red(k, l)
            k += 1
    return b


def gram_schmidt(basis):
    """Gram-Schmidt exact (Fraction) : renvoie (mu, normes au carre de b*_i)."""
    n = len(basis)
    bstar = []
    mu = [[Fraction(0)] * n for _ in range(n)]
    norms = []
    for i in range(n):
        v = [Fraction(x) for x in basis[i]]
        for j in range(i):
            mu[i][j] = Fraction(_dot(basis[i], bstar[j])) / norms[j] if norms[j] else Fraction(0)
            v = [a - mu[i][j] * c for a, c in zip(v, bstar[j])]
        bstar.append(v)
        norms.append(_dot(v, v))
    return mu, norms


def is_lll_reduced(basis, delta=Fraction(99, 100), eta=Fraction(1, 2)):
    """Verifie exactement les conditions de taille et de Lovasz."""
    mu, norms = gram_schmidt(basis)
    n = len(basis)
    for i in range(n):
        for j in range(i):
            if abs(mu[i][j]) > eta:
                return False
    for k in range(1, n):
        if norms[k] < (Fraction(delta) - mu[k][k - 1] ** 2) * norms[k - 1]:
            return False
    return True
