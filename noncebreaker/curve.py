"""Courbe P-256 (secp256r1) et multiplication scalaire du cours.

La multiplication scalaire est un double-and-add simple, écrit à la main pour
que l'attaque temporelle (séance 1) ait quelque chose à mesurer. Elle est
validée indirectement : on signe avec elle, puis on fait vérifier la signature
par la bibliothèque `cryptography` (voir ecdsa_victim.py et les tests).
"""
from __future__ import annotations
from dataclasses import dataclass

# Paramètres de la courbe NIST P-256 / secp256r1.
P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
A = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
ORDER_BITS = N.bit_length()  # 256


@dataclass(frozen=True)
class Point:
    """Point affine, ou le point à l'infini quand inf vaut True."""
    x: int
    y: int
    inf: bool = False


INF = Point(0, 0, inf=True)
G = Point(GX, GY)


def is_on_curve(pt: Point) -> bool:
    if pt.inf:
        return True
    return (pt.y * pt.y - (pt.x * pt.x * pt.x + A * pt.x + B)) % P == 0


def point_add(pt1: Point, pt2: Point) -> Point:
    if pt1.inf:
        return pt2
    if pt2.inf:
        return pt1
    if pt1.x == pt2.x and (pt1.y + pt2.y) % P == 0:
        return INF
    if pt1.x == pt2.x and pt1.y == pt2.y:
        # doublement
        lam = (3 * pt1.x * pt1.x + A) * pow(2 * pt1.y % P, -1, P) % P
    else:
        lam = (pt2.y - pt1.y) * pow((pt2.x - pt1.x) % P, -1, P) % P
    x3 = (lam * lam - pt1.x - pt2.x) % P
    y3 = (lam * (pt1.x - x3) - pt1.y) % P
    return Point(x3, y3)


def scalar_mult(k: int, pt: Point = G) -> Point:
    """Double-and-add « manuel », parcouru du bit de poids fort au bit de poids
    faible. Le nombre d'additions dépend du poids de Hamming de k ; c'est la
    source de fuite que l'attaque temporelle exploite."""
    k %= N
    if k == 0:
        return INF
    result = INF
    # On parcourt les bits de k de haut en bas, à partir du bit de poids fort.
    for bit in bin(k)[2:]:
        result = point_add(result, result)  # doublement
        if bit == "1":
            result = point_add(result, pt)  # addition conditionnelle
    return result
