import hashlib

from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives import hashes

from noncebreaker.correction import rfc6979_nonce, FixedVictim


def test_rfc6979_official_vector():
    # RFC 6979 A.2.5, P-256 / SHA-256, message "sample".
    x = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721
    z = int.from_bytes(hashlib.sha256(b"sample").digest(), "big")
    expected = 0xA6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F24D6129493D8AAD60
    assert rfc6979_nonce(x, z) == expected


def test_fixed_signature_verifies():
    import random
    v = FixedVictim()
    sk = ec.derive_private_key(v.d, ec.SECP256R1())
    ts = v.sign_timed(b"bonjour", noise_sigma=0.0, rng=random.Random(0))
    der = utils.encode_dss_signature(ts.sig.r, ts.sig.s)
    sk.public_key().verify(der, b"bonjour", ec.ECDSA(hashes.SHA256()))
