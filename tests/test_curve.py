import secrets

from cryptography.hazmat.primitives.asymmetric import ec
from noncebreaker.curve import scalar_mult, is_on_curve, G, N
from noncebreaker.correction import montgomery_ladder


def test_scalar_mult_matches_library():
    sk = ec.generate_private_key(ec.SECP256R1())
    d = sk.private_numbers().private_value
    pub = sk.public_key().public_numbers()
    Q = scalar_mult(d)
    assert is_on_curve(Q)
    assert (Q.x, Q.y) == (pub.x, pub.y)


def test_ladder_equals_double_and_add():
    for _ in range(10):
        k = secrets.randbelow(N - 1) + 1
        assert montgomery_ladder(k) == scalar_mult(k)
