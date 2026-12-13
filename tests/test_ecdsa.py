from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives import hashes

from noncebreaker.curve import N, ORDER_BITS
from noncebreaker.ecdsa_victim import ECDSAVictim


def _lib_key(d):
    return ec.derive_private_key(d, ec.SECP256R1())


def test_signature_verifies_with_library():
    v = ECDSAVictim()
    sk = _lib_key(v.d)
    for i in range(5):
        msg = f"message {i}".encode()
        sig = v.sign(msg, model="msb_zero", B=0)
        der = utils.encode_dss_signature(sig.r, sig.s)
        # Lève une exception si la signature est invalide.
        sk.public_key().verify(der, msg, ec.ECDSA(hashes.SHA256()))


def test_defective_nonce_shapes():
    v = ECDSAVictim()
    B = 20
    s = v.sign(b"x", model="msb_zero", B=B)
    assert s.k < (1 << (ORDER_BITS - B))
    s = v.sign(b"x", model="lsb_known", B=B)
    assert s.k % (1 << B) == s.leak
