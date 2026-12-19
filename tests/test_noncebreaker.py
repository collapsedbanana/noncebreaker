import random

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec as cec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature, encode_dss_signature)
from cryptography.exceptions import InvalidSignature

from victim import ec
from victim.ecdsa import Signer, sign_with_nonce, verify, rfc6979_nonce, keygen
from lattice.lll import lll, is_lll_reduced
from lattice.bkz import flint_lll
from attack.hnp import to_hnp, attack, build_lattice, extract_keys, check_key


# ---------------- ECDSA ----------------

def _crypto_key(d):
    return cec.derive_private_key(d, cec.SECP256R1())


@pytest.mark.parametrize("seed", range(5))
def test_ecdsa_interop(seed):
    rng = random.Random(seed)
    d, Q = keygen(rng)
    priv = _crypto_key(d)
    pub = priv.public_key().public_numbers()
    assert (pub.x, pub.y) == Q
    msg = b"interop-%d" % seed
    # maison -> cryptography
    s = Signer(d=d, Q=Q, nonce="uniform", mult="ladder", seed=seed)
    sg = s.sign(msg)
    priv.public_key().verify(encode_dss_signature(sg.r, sg.s), msg, cec.ECDSA(hashes.SHA256()))
    # cryptography -> maison
    r, s_ = decode_dss_signature(priv.sign(msg, cec.ECDSA(hashes.SHA256())))
    assert verify(Q, msg, (r, s_))
    assert not verify(Q, msg + b"!", (r, s_))
    with pytest.raises(InvalidSignature):
        priv.public_key().verify(encode_dss_signature(sg.r, sg.s), msg + b"!", cec.ECDSA(hashes.SHA256()))


def test_rfc6979_vector():
    # RFC 6979, annexe A.2.5 (P-256, SHA-256, message "sample")
    d = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721
    k = rfc6979_nonce(d, b"sample")
    assert k == 0xA6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F24D6129493D8AAD60
    assert sign_with_nonce(d, b"sample", k) == (
        0xEFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716,
        0xF7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8)


@pytest.mark.parametrize("k", [1, 2, 3, 12345, ec.N - 1, ec.N - 2, 2 ** 200 + 7, 2 ** 255 + 3],
                         ids=["1", "2", "3", "12345", "n-1", "n-2", "2^200+7", "2^255+3"])
def test_scalar_mults_agree(k):
    ref = ec.double_and_add(k)
    assert ec.double_and_add_always(k) == ref
    assert ec.montgomery_ladder(k) == ref
    assert ec.is_on_curve(ref)


# ---------------- LLL ----------------

@pytest.mark.parametrize("seed", range(3))
def test_lll_reduced(seed):
    rng = random.Random(seed)
    n = 12
    basis = [[rng.randrange(-2 ** 40, 2 ** 40) for _ in range(n)] for _ in range(n)]
    red = lll(basis)
    assert is_lll_reduced(red)
    # meme reseau : |det| inchange
    import flint
    assert abs(flint.fmpz_mat(red).det()) == abs(flint.fmpz_mat(basis).det())


def test_lll_hnp_small_dimension():
    """Le LLL maison casse a lui seul un cas de petite dimension (B = 8)."""
    s = Signer(nonce="msb_zero", bias=8, seed=11)
    pairs = to_hnp(s.collect(38), "msb_zero", 8)
    assert attack(pairs, 8, s.Q, "maison").d == s.d


# ---------------- HNP ----------------

@pytest.mark.parametrize("model", ["msb_zero", "msb_known", "lsb_known"])
def test_hnp_models(model):
    s = Signer(nonce=model, bias=8, seed=21)
    pairs = to_hnp(s.collect(40), model, 8)
    assert attack(pairs, 8, s.Q, "lll").d == s.d


def test_hnp_bkz():
    s = Signer(nonce="msb_zero", bias=5, seed=5000)
    pairs = to_hnp(s.collect(60), "msb_zero", 5)
    assert attack(pairs, 5, s.Q, "bkz20").d == s.d


def test_no_bias_fails():
    """Avec des nonces uniformes, le meme reseau ne donne rien."""
    s = Signer(nonce="uniform", seed=31)
    pairs = to_hnp(s.collect(40), "msb_zero", 8)
    assert attack(pairs, 8, s.Q, "lll").d is None


def test_wrong_candidate():
    """Une cle candidate fausse est rejetee par la verification d.G == Q."""
    s = Signer(nonce="msb_zero", bias=8, seed=41)
    assert check_key(s.d, s.Q)
    assert not check_key(s.d + 1, s.Q)
    assert not check_key((s.d * 2) % ec.N, s.Q)
    # les vecteurs reduits d'un reseau construit sur des nonces uniformes ne donnent que
    # des candidats faux, tous rejetes
    u = Signer(nonce="uniform", seed=42)
    rows, info = build_lattice(to_hnp(u.collect(40), "msb_zero", 8), 8)
    cands = extract_keys(flint_lll(rows), info)
    assert all(not check_key(d, u.Q) for d in cands)


# ---------------- correction ----------------

def _count_ops(monkeypatch, mult, k):
    calls = {"n": 0}
    real_add, real_dbl = ec.jadd, ec.jdouble

    def add(a, b):
        calls["n"] += 1
        return real_add(a, b)

    def dbl(a):
        calls["n"] += 1
        return real_dbl(a)
    monkeypatch.setattr(ec, "jadd", add)
    monkeypatch.setattr(ec, "jdouble", dbl)
    mult(k)
    monkeypatch.undo()
    return calls["n"]


def test_fixed_ladder(monkeypatch):
    """Apres correction, le nombre d'operations ne depend plus du nonce."""
    ks = [1, 5, 2 ** 100 + 1, 2 ** 250 + 9, ec.N - 1, random.Random(0).randrange(1, ec.N)]
    ladder = {_count_ops(monkeypatch, ec.montgomery_ladder, k) for k in ks}
    assert len(ladder) == 1
    leaky = {_count_ops(monkeypatch, ec.double_and_add_always, k) for k in ks}
    assert len(leaky) > 1
