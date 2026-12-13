"""LLL « maison » en arithmétique entière exacte.

On implémente l'algorithme 2.6.3 de Cohen (*A Course in Computational Algebraic
Number Theory*), dit « LLL entier » : il ne maintient que des entiers (les
déterminants de Gram d_i et les coefficients lambda_{i,j}), donc aucune perte de
précision sur des entrées de 256 bits, là où une orthogonalisation de
Gram-Schmidt en flottants (53 bits) exploserait.

Comme fpylll ne s'installe pas sous Windows, on valide ce LLL autrement
(voir validate_reduced et hermite_factor) :
  - on vérifie que la sortie satisfait bien les conditions de réduction LLL ;
  - on mesure le facteur de Hermite sur des réseaux aléatoires et on le compare
    à l'attendu théorique ~1,0219^n.
"""
from __future__ import annotations
from fractions import Fraction
from typing import List

Vector = List[int]
Matrix = List[Vector]


def _dot(u: Vector, v: Vector) -> int:
    return sum(a * b for a, b in zip(u, v))


def _nearest(num: int, den: int) -> int:
    """Entier le plus proche de num/den (den > 0)."""
    return round(Fraction(num, den))


def lll_reduce(basis: Matrix, delta: Fraction | float = Fraction(99, 100)) -> Matrix:
    """Retourne une base LLL-réduite (copie), paramètre delta dans (1/4, 1).

    delta = 0,99 donne une base plus courte (meilleure pour l'attaque) au prix
    d'un temps de calcul plus élevé."""
    if not isinstance(delta, Fraction):
        delta = Fraction(delta).limit_denominator(10**9)
    dnum, dden = delta.numerator, delta.denominator  # test de Lovász en entiers

    b = [list(map(int, row)) for row in basis]
    n = len(b)
    # Indexation 1..n à la Cohen : on décale avec des cases 0 inutilisées.
    b = [None] + b
    lam = [[0] * (n + 1) for _ in range(n + 1)]
    d = [0] * (n + 1)
    d[0] = 1
    d[1] = _dot(b[1], b[1])

    def red(k: int, l: int) -> None:
        if 2 * abs(lam[k][l]) <= d[l]:
            return
        q = _nearest(lam[k][l], d[l])
        b[k] = [x - q * y for x, y in zip(b[k], b[l])]
        lam[k][l] -= q * d[l]
        for i in range(1, l):
            lam[k][i] -= q * lam[l][i]

    def swap(k: int) -> None:
        b[k], b[k - 1] = b[k - 1], b[k]
        for j in range(1, k - 1):
            lam[k][j], lam[k - 1][j] = lam[k - 1][j], lam[k][j]
        mu = lam[k][k - 1]
        bb = (d[k - 2] * d[k] + mu * mu) // d[k - 1]
        for i in range(k + 1, kmax + 1):
            t = lam[i][k]
            lam[i][k] = (d[k] * lam[i][k - 1] - mu * t) // d[k - 1]
            lam[i][k - 1] = (bb * t + mu * lam[i][k]) // d[k]
        d[k - 1] = bb

    k = 2
    kmax = 1
    while k <= n:
        if k > kmax:
            kmax = k
            for j in range(1, k + 1):
                u = _dot(b[k], b[j])
                for i in range(1, j):
                    u = (d[i] * u - lam[k][i] * lam[j][i]) // d[i - 1]
                if j < k:
                    lam[k][j] = u
                else:
                    d[k] = u
            if d[k] == 0:
                raise ValueError("vecteurs linéairement dépendants")
        red(k, k - 1)
        # Condition de Lovász : échanger si  d_k d_{k-2} < delta d_{k-1}^2 - lam^2.
        # Forme entière (delta = dnum/dden) : dden*(d_k d_{k-2} + lam^2) < dnum*d_{k-1}^2
        if dden * (d[k] * d[k - 2] + lam[k][k - 1] ** 2) < dnum * d[k - 1] ** 2:
            swap(k)
            k = max(2, k - 1)
        else:
            for l in range(k - 2, 0, -1):
                red(k, l)
            k += 1
    return b[1:]


# --- validation sans fpylll ------------------------------------------------

def _gram_schmidt(basis: Matrix):
    """GSO exacte en Fraction : renvoie les carrés des normes ||b_i*||^2 et mu."""
    n = len(basis)
    bstar = [[Fraction(x) for x in row] for row in basis]
    mu = [[Fraction(0)] * n for _ in range(n)]
    norm2 = [Fraction(0)] * n
    for i in range(n):
        for j in range(i):
            mu[i][j] = (sum(Fraction(basis[i][t]) * bstar[j][t] for t in range(len(basis[i])))
                        / norm2[j]) if norm2[j] else Fraction(0)
            bstar[i] = [bstar[i][t] - mu[i][j] * bstar[j][t] for t in range(len(bstar[i]))]
        norm2[i] = sum(c * c for c in bstar[i])
    return norm2, mu


def validate_reduced(basis: Matrix, delta: Fraction | float = Fraction(99, 100)) -> bool:
    """Vrai si la base satisfait les deux conditions LLL (taille + Lovász)."""
    if not isinstance(delta, Fraction):
        delta = Fraction(delta).limit_denominator(10**9)
    norm2, mu = _gram_schmidt(basis)
    n = len(basis)
    for i in range(n):
        for j in range(i):
            if abs(mu[i][j]) > Fraction(1, 2):
                return False
    for i in range(1, n):
        if norm2[i] < (delta - mu[i][i - 1] ** 2) * norm2[i - 1]:
            return False
    return True


def hermite_factor(basis: Matrix) -> float:
    """Facteur de Hermite ||b_1|| / det(L)^(1/n), indicateur de qualité."""
    import math
    n = len(basis)
    norm2, _ = _gram_schmidt(basis)
    det = Fraction(1)
    for v in norm2:
        det *= v
    b1 = math.sqrt(float(_dot(basis[0], basis[0])))
    det_root = float(det) ** (1.0 / (2 * n))
    return b1 / det_root
