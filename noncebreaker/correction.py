"""Version corrigée : échelle de Montgomery (temps constant) + nonces RFC 6979.

Deux défauts corrigés ensemble :
  - l'échelle de Montgomery fait, à chaque bit, un doublement ET une addition,
    sur un nombre d'itérations fixe (ORDER_BITS). La durée ne dépend plus de k :
    la fuite temporelle disparaît.
  - RFC 6979 dérive le nonce de la clé et du message par HMAC-SHA256. Le nonce
    n'est plus ni rejoué ni biaisé.

Pourquoi RFC 6979 NE SUFFIT PAS seul : ses nonces restent ~uniformes sur [1, n),
donc un nonce court (bits de poids fort nuls) survient encore par hasard, à la
même fréquence qu'avec un RNG. Si la multiplication scalaire fuit par le temps,
l'attaquant peut toujours repérer ces nonces courts et monter le HNP. Il faut
donc AUSSI le temps constant. Réciproquement, le temps constant seul ne protège
pas d'un RNG biaisé. Les deux corrections sont nécessaires.
"""
from __future__ import annotations
import hashlib
import hmac
import random

from .curve import N, ORDER_BITS, INF, G, Point, point_add, scalar_mult
from .ecdsa_victim import Signature, hash_to_int
from .timing import TimedSignature, COST_DOUBLE, COST_ADD


def montgomery_ladder(k: int, pt: Point = G) -> Point:
    """Multiplication scalaire à temps constant : un doublement + une addition
    par bit, sur exactement ORDER_BITS itérations."""
    k %= N
    r0, r1 = INF, pt
    for i in range(ORDER_BITS - 1, -1, -1):
        bit = (k >> i) & 1
        if bit == 0:
            r1 = point_add(r0, r1)
            r0 = point_add(r0, r0)
        else:
            r0 = point_add(r0, r1)
            r1 = point_add(r1, r1)
    return r0


def ladder_duration(noise_sigma: float, rng: random.Random) -> float:
    """Durée du ladder : fixe (indépendante de k), plus le bruit de mesure."""
    base = ORDER_BITS * (COST_DOUBLE + COST_ADD)
    return base + rng.gauss(0.0, noise_sigma)


def rfc6979_nonce(d: int, z: int, qlen: int = ORDER_BITS) -> int:
    """Nonce déterministe RFC 6979 (HMAC-SHA256)."""
    hlen = 32
    rlen = (qlen + 7) // 8

    def int2octets(x: int) -> bytes:
        return x.to_bytes(rlen, "big")

    def bits2octets(b: bytes) -> bytes:
        z1 = int.from_bytes(b, "big") >> max(0, len(b) * 8 - qlen)
        z2 = z1 - N if z1 >= N else z1
        return int2octets(z2 % N)

    h1 = z.to_bytes(hlen, "big")
    v = b"\x01" * hlen
    key = b"\x00" * hlen
    key = hmac.new(key, v + b"\x00" + int2octets(d) + bits2octets(h1), hashlib.sha256).digest()
    v = hmac.new(key, v, hashlib.sha256).digest()
    key = hmac.new(key, v + b"\x01" + int2octets(d) + bits2octets(h1), hashlib.sha256).digest()
    v = hmac.new(key, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(key, v, hashlib.sha256).digest()
        cand = int.from_bytes(v, "big")
        if 1 <= cand < N:
            return cand
        key = hmac.new(key, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(key, v, hashlib.sha256).digest()


class FixedVictim:
    """Signataire corrigé : nonce RFC 6979 + ladder à temps constant."""

    def __init__(self, d: int | None = None):
        import secrets
        self.d = d if d is not None else secrets.randbelow(N - 1) + 1
        self.Q = scalar_mult(self.d)

    def sign_timed(self, msg: bytes, noise_sigma: float, rng: random.Random) -> TimedSignature:
        z = hash_to_int(msg)
        k = rfc6979_nonce(self.d, z)
        R = montgomery_ladder(k)
        r = R.x % N
        s = pow(k, -1, N) * (z + r * self.d) % N
        sig = Signature(r=r, s=s, msg=msg, k=k, leak=0)
        return TimedSignature(sig=sig, duration=ladder_duration(noise_sigma, rng))

    def collect(self, count: int, noise_sigma: float, seed: int = 0):
        rng = random.Random(seed)
        return [self.sign_timed(f"tmsg {i}".encode(), noise_sigma, rng)
                for i in range(count)]

    # --- chemin paresseux, comme la victime vulnérable ---
    def sample_traces(self, count: int, noise_sigma: float, seed: int = 0):
        """(index, nonce RFC 6979, durée constante + bruit) sans ECDSA."""
        rng = random.Random(seed)
        out = []
        for i in range(count):
            z = hash_to_int(f"tmsg {i}".encode())
            k = rfc6979_nonce(self.d, z)
            out.append((i, k, ladder_duration(noise_sigma, rng)))
        return out

    def sign_selected(self, traces, keep):
        fastest = sorted(traces, key=lambda tr: tr[2])[:keep]
        sigs = []
        for (i, k, _) in fastest:
            msg = f"tmsg {i}".encode()
            z = hash_to_int(msg)
            R = montgomery_ladder(k)
            r = R.x % N
            s = pow(k, -1, N) * (z + r * self.d) % N
            sigs.append(Signature(r=r, s=s, msg=msg, k=k, leak=0))
        return sigs
