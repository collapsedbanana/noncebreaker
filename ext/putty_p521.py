"""Extension : reproduction de CVE-2024-31497 (PuTTY, ECDSA P-521).

PuTTY 0.68 a 0.80 derivait le nonce de facon deterministe en prenant une sortie SHA-512
(512 bits) reduite modulo n. Comme n fait 521 bits, k < 2^512 : ses 9 bits de poids fort
sont toujours nuls. On reproduit ce defaut (la derivation exacte de PuTTY hache aussi la
cle privee ; ici k = SHA-512(d || SHA-512(message)), meme propriete) et on applique le meme
reseau HNP avec B = 9 sur une cle de 521 bits.

    python -m ext.putty_p521 --m 60
"""
import argparse
import hashlib
import random
import time

from attack.hnp import to_hnp, attack
from victim.ecdsa import Signature

# Parametres FIPS 186-4 de P-521
P = 2 ** 521 - 1
A = P - 3
N = int("01FF" + "FFFFFFFF" * 7 + "FFFFFFFA" + "51868783BF2F966B7FCC0148F709A5D0"
        "3BB5C9B8899C47AEBB6FB71E91386409", 16)
assert N.bit_length() == 521
GX = 0x00C6858E06B70404E9CD9E3ECB662395B4429C648139053FB521F828AF606B4D3DBAA14B5E77EFE75928FE1DC127A2FFA8DE3348B3C1856A429BF97E7E31C2E5BD66
GY = 0x011839296A789A3BC0045C8A5FB42C7D1BD998F54449579B446817AFBD17273E662C97EE72995EF42640C550B9013FAD0761353C7086A272C24088BE94769FD16650
G = (GX, GY)
NBITS = 521


def _add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    (x1, y1), (x2, y2) = p1, p2
    if x1 == x2:
        if (y1 + y2) % P == 0:
            return None
        lam = (3 * x1 * x1 + A) * pow(2 * y1, -1, P) % P
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, P) % P
    x3 = (lam * lam - x1 - x2) % P
    return x3, (lam * (x1 - x3) - y1) % P


def mul(k, pt=G):
    R = None
    for bit in bin(k)[2:]:
        R = _add(R, R)
        if bit == "1":
            R = _add(R, pt)
    return R


def h512(msg: bytes) -> int:
    # SHA-512 (512 bits) est plus court que n (521 bits) : pas de troncature
    return int.from_bytes(hashlib.sha512(msg).digest(), "big")


def putty_nonce(d: int, msg: bytes) -> int:
    k = int.from_bytes(hashlib.sha512(d.to_bytes(66, "big") + hashlib.sha512(msg).digest()).digest(), "big")
    return k % N     # k < 2^512 : la reduction ne change rien, les 9 bits de tete restent nuls


def sign(d, msg):
    k = putty_nonce(d, msg)
    r = mul(k)[0] % N
    s = pow(k, -1, N) * (h512(msg) + r * d) % N
    return Signature(msg, r, s, k=k)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--m", type=int, default=60)
    ap.add_argument("--seed", type=int, default=31497)
    ap.add_argument("--algo", default="lll")
    a = ap.parse_args()
    rng = random.Random(a.seed)
    d = rng.randrange(1, N)
    Q = mul(d)
    print(f"Victime : ECDSA P-521 / SHA-512, nonces facon PuTTY 0.80 (k = SHA-512(...) mod n)")
    print(f"  cle publique Q.x = {Q[0]:0132x}")
    t0 = time.time()
    sigs = [sign(d, b"ssh-auth-%d" % i) for i in range(a.m)]
    print(f"  {a.m} signatures en {time.time() - t0:.1f} s ; longueur maximale des nonces : "
          f"{max(s.k.bit_length() for s in sigs)} bits (sur 521)")
    pairs = to_hnp(sigs, "msb_zero", 9, n=N, nbits=NBITS, hash_fn=h512)
    res = attack(pairs, 9, Q, a.algo, n=N, nbits=NBITS, check=lambda dd, QQ: mul(dd) == QQ)
    print(f"Reseau HNP de dimension {res.dim}, {a.algo.upper()} : {res.seconds:.2f} s")
    if res.d:
        print(f"CLE PRIVEE TROUVEE : d = {res.d:0132x}")
        print(f"  identique a la cle de la victime : {res.d == d}")
    else:
        print(f"ECHEC avec {a.m} signatures")


if __name__ == "__main__":
    main()
