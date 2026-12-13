"""Attaque HNP complète : signatures défectueuses -> clé privée.

Enchaîne la transformation des signatures, la construction du réseau, la
réduction (LLL maison par défaut, ou un réducteur externe type BKZ passé en
argument) et la recherche de la clé dans la base réduite.
"""
from __future__ import annotations
from fractions import Fraction
from typing import Callable, List, Optional

from .curve import N, G, Point, scalar_mult
from .ecdsa_victim import Signature
from .hnp import reduce_signature, build_lattice, recover_from_reduced
from .lll import lll_reduce


def _default_reducer(matrix):
    return lll_reduce(matrix, Fraction(99, 100))


def attack(signatures: List[Signature], Q: Point, model: str, B: int,
           reducer: Optional[Callable] = None) -> Optional[int]:
    """Retourne la clé privée d si l'attaque réussit, sinon None.

    `reducer` : fonction matrice -> base réduite (défaut : LLL maison). On peut y
    brancher BKZ (fpylll) pour les cas difficiles (petit B)."""
    if reducer is None:
        reducer = _default_reducer
    samples = [reduce_signature(s, model, B) for s in signatures]
    matrix, _, _ = build_lattice(samples, B)
    reduced = reducer(matrix)

    def check(d: int) -> bool:
        if not (0 < d < N):
            return False
        return scalar_mult(d) == Q

    return recover_from_reduced(reduced, samples, B, Q, check)
