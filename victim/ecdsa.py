"""ECDSA P-256 avec SHA-256, nonces volontairement defectueux et service de signature.

Modeles de nonce :
  uniform    : k uniforme dans [1, n-1] (os.urandom / secrets)
  msb_zero   : les B bits de poids fort de k sont nuls
  msb_known  : k uniforme, mais ses B bits de poids fort fuient
  lsb_known  : k uniforme, mais ses B bits de poids faible fuient
  rfc6979    : nonce deterministe (HMAC-DRBG, RFC 6979 section 3.2)
"""
import gc
import hashlib
import hmac
import random
import secrets
import time
from dataclasses import dataclass, field

from .ec import G, N, NBITS, MULTS, scalar_mult, point_add, INF


def hash_int(msg: bytes) -> int:
    # P-256 et SHA-256 ont la meme taille : pas de troncature
    return int.from_bytes(hashlib.sha256(msg).digest(), "big")


# ---------------- RFC 6979 ----------------

def _int2octets(x: int) -> bytes:
    return x.to_bytes(32, "big")


def rfc6979_nonce(d: int, msg: bytes) -> int:
    h1 = hashlib.sha256(msg).digest()
    x_oct = _int2octets(d)
    h_oct = _int2octets(int.from_bytes(h1, "big") % N)  # bits2octets
    V = b"\x01" * 32
    K = b"\x00" * 32
    K = hmac.new(K, V + b"\x00" + x_oct + h_oct, hashlib.sha256).digest()
    V = hmac.new(K, V, hashlib.sha256).digest()
    K = hmac.new(K, V + b"\x01" + x_oct + h_oct, hashlib.sha256).digest()
    V = hmac.new(K, V, hashlib.sha256).digest()
    while True:
        V = hmac.new(K, V, hashlib.sha256).digest()
        k = int.from_bytes(V, "big")
        if 1 <= k < N:
            return k
        K = hmac.new(K, V + b"\x00", hashlib.sha256).digest()
        V = hmac.new(K, V, hashlib.sha256).digest()


# ---------------- signature / verification ----------------

def sign_with_nonce(d: int, msg: bytes, k: int, mult=scalar_mult):
    h = hash_int(msg)
    R = mult(k, G)
    r = R[0] % N
    s = pow(k, -1, N) * (h + r * d) % N
    if r == 0 or s == 0:
        return None
    return r, s


def verify(Q, msg: bytes, sig) -> bool:
    r, s = sig
    if not (1 <= r < N and 1 <= s < N):
        return False
    h = hash_int(msg)
    w = pow(s, -1, N)
    X = point_add(scalar_mult(h * w % N), scalar_mult(r * w % N, Q))
    return X is not INF and X[0] % N == r


def keygen(rng=None):
    d = (rng.randrange(1, N) if rng else secrets.randbelow(N - 1) + 1)
    return d, scalar_mult(d)


# ---------------- service de signature ----------------

@dataclass
class Signature:
    msg: bytes
    r: int
    s: int
    leak: int | None = None      # bits fuites (modeles msb_known / lsb_known)
    duration_ns: int | None = None
    k: int | None = None         # verite terrain, jamais donnee a l'attaquant


@dataclass
class Signer:
    """Service de signature victime.

    nonce   : modele de nonce (voir en-tete)
    bias    : nombre de bits B du defaut
    mult    : 'naive', 'leaky' (double-and-add qui s'arrete au bit de poids fort) ou 'ladder'
    """
    nonce: str = "uniform"
    bias: int = 0
    mult: str = "leaky"
    seed: int | None = None
    d: int = 0
    Q: tuple = None
    _rng: random.Random = field(default=None, repr=False)

    def __post_init__(self):
        self._rng = random.Random(self.seed) if self.seed is not None else random.SystemRandom()
        if not self.d:
            self.d, self.Q = keygen(self._rng)

    def _nonce(self, msg):
        B = self.bias
        if self.nonce == "uniform" or self.nonce in ("msb_known", "lsb_known"):
            k = self._rng.randrange(1, N)
        elif self.nonce == "msb_zero":
            k = self._rng.randrange(1, 1 << (NBITS - B))
        elif self.nonce == "rfc6979":
            k = rfc6979_nonce(self.d, msg)
        else:
            raise ValueError(self.nonce)
        leak = None
        if self.nonce == "msb_known":
            leak = k >> (NBITS - B)
        elif self.nonce == "lsb_known":
            leak = k & ((1 << B) - 1)
        return k, leak

    def sign(self, msg: bytes, timed=False) -> Signature:
        mult = MULTS[self.mult]
        while True:
            k, leak = self._nonce(msg)
            if timed:
                t0 = time.perf_counter_ns()
                sig = sign_with_nonce(self.d, msg, k, mult)
                dt = time.perf_counter_ns() - t0
            else:
                sig, dt = sign_with_nonce(self.d, msg, k, mult), None
            if sig:
                return Signature(msg, sig[0], sig[1], leak, dt, k)

    def collect(self, count: int, timed=False, prefix=b"msg"):
        """Collecte `count` signatures sur des messages distincts."""
        out = []
        was = gc.isenabled()
        if timed:
            gc.disable()   # le ramasse-miettes ajouterait des pics de duree
        try:
            for i in range(count):
                out.append(self.sign(prefix + b"-%d" % i, timed=timed))
        finally:
            if was:
                gc.enable()
        return out
