import random
from fractions import Fraction

from noncebreaker.lll import lll_reduce, validate_reduced, hermite_factor


def test_known_small_reduction():
    basis = [[1, 1, 1], [-1, 0, 2], [3, 5, 6]]
    reduced = lll_reduce(basis)
    assert validate_reduced(reduced)


def test_random_lattices_are_reduced():
    random.seed(0)
    for n in (8, 16):
        M = [[random.randint(-500, 500) for _ in range(n)] for _ in range(n)]
        reduced = lll_reduce(M, Fraction(99, 100))
        assert validate_reduced(reduced, Fraction(99, 100))


def test_hermite_factor_reasonable():
    random.seed(1)
    n = 20
    M = [[random.randint(-1000, 1000) for _ in range(n)] for _ in range(n)]
    hf = hermite_factor(lll_reduce(M))
    # Doit rester proche de l'attendu ~1.0219^n, jamais explosif.
    assert hf ** (1.0 / n) < 1.05
