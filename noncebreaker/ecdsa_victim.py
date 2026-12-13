"""Service de signature ECDSA P-256 à nonces défectueux.

Trois modèles de fuite, chacun réglé par un paramètre B (nombre de bits qui
fuient), avec le point commun suivant : après transformation, le nonce effectif
tient sur ell = 256 - B bits. C'est ce que l'attaque HNP exploite.

    - "msb_zero"  : les B bits de poids fort du nonce sont nuls.
    - "msb_known" : les B bits de poids fort sont fixés à une valeur connue.
    - "lsb_known" : les B bits de poids faible sont fixés à une valeur connue.
"""
from __future__ import annotations
import hashlib
import secrets
from dataclasses import dataclass

from .curve import N, ORDER_BITS, G, scalar_mult

LEAK_MODELS = ("msb_zero", "msb_known", "lsb_known")


def hash_to_int(msg: bytes) -> int:
    """z = les ORDER_BITS bits de poids fort de SHA-256(msg). SHA-256 fait
    exactement 256 bits, donc z est l'entier du condensé entier."""
    return int.from_bytes(hashlib.sha256(msg).digest(), "big")


@dataclass
class Signature:
    r: int
    s: int
    msg: bytes
    k: int          # nonce réellement utilisé (connu de la victime, pas de l'attaquant)
    leak: int       # partie connue du nonce selon le modèle


class ECDSAVictim:
    """Signataire ECDSA qui fabrique volontairement des nonces biaisés."""

    def __init__(self, d: int | None = None):
        self.d = d if d is not None else secrets.randbelow(N - 1) + 1
        self.Q = scalar_mult(self.d)

    # -- fabrication du nonce défectueux -----------------------------------
    def _defective_nonce(self, model: str, B: int) -> tuple[int, int]:
        """Retourne (k, leak) : le nonce et sa partie connue de l'attaquant."""
        ell = ORDER_BITS - B
        if model == "msb_zero":
            k = secrets.randbelow(1 << ell) or 1
            return k, 0
        if model == "msb_known":
            # B bits de poids fort fixés à une constante connue (non nulle).
            high = 0b101 % (1 << B) if B > 0 else 0
            low = secrets.randbelow(1 << ell)
            k = (high << ell) | low
            k %= N
            if k == 0:
                k = 1
            return k, high
        if model == "lsb_known":
            # B bits de poids faible fixés à une constante connue.
            low = 0b011 % (1 << B) if B > 0 else 0
            high = secrets.randbelow(1 << ell)
            k = (high << B) | low
            k %= N
            if k == 0:
                k = 1
            return k, low
        raise ValueError(f"modèle inconnu : {model}")

    def sign_with_nonce(self, msg: bytes, k: int, leak: int = 0) -> Signature:
        """Signe avec un nonce imposé (utile pour ne signer que les signatures
        retenues par l'attaque temporelle, après sélection)."""
        z = hash_to_int(msg)
        R = scalar_mult(k)
        r = R.x % N
        s = pow(k, -1, N) * (z + r * self.d) % N
        return Signature(r=r, s=s, msg=msg, k=k, leak=leak)

    def sign(self, msg: bytes, model: str = "msb_zero", B: int = 0) -> Signature:
        z = hash_to_int(msg)
        while True:
            k, leak = self._defective_nonce(model, B)
            R = scalar_mult(k)
            r = R.x % N
            if r == 0:
                continue
            s = pow(k, -1, N) * (z + r * self.d) % N
            if s == 0:
                continue
            return Signature(r=r, s=s, msg=msg, k=k, leak=leak)

    def sign_many(self, count: int, model: str = "msb_zero", B: int = 0):
        return [self.sign(f"message numero {i}".encode(), model, B)
                for i in range(count)]
