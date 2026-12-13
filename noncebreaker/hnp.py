"""Problème du nombre caché (HNP) et plongement de Kannan.

À partir de signatures ECDSA (r, s) dont le nonce tient sur ell = 256 - B bits,
on écrit  k_i = a_i + t_i * d  (mod n)  avec  0 <= k_i < 2^ell, où
    t_i = s_i^{-1} r_i   (mod n)
    a_i = s_i^{-1} z_i   (mod n).
Retrouver d est un HNP, qu'on résout en cherchant un vecteur court dans un réseau
(plongement de Kannan).

Équilibrage : le vecteur cible vaut (f*(k_i - K/2), d, f*K). Sans mise à
l'échelle, la coordonnée d (~2^255) écraserait les autres (~2^ell) et casserait
justement les cas faciles (B grand). On multiplie donc les colonnes « courtes »
par f = n // K ~ 2^B pour que toutes les coordonnées soient de taille ~2^255.
"""
from __future__ import annotations
from dataclasses import dataclass
from typing import List

from .curve import N, ORDER_BITS, G, scalar_mult
from .ecdsa_victim import Signature, hash_to_int


@dataclass
class HNPSample:
    t: int   # t_i = s^{-1} r  mod n
    a: int   # a_i = s^{-1} z  mod n  (déjà transformé selon le modèle)


def reduce_signature(sig: Signature, model: str, B: int) -> HNPSample:
    """Transforme une signature en échantillon HNP canonique (nonce effectif
    dans [0, 2^(256-B))) selon le modèle de fuite."""
    z = hash_to_int(sig.msg)
    sinv = pow(sig.s, -1, N)
    t = sinv * sig.r % N
    a = sinv * z % N
    ell = ORDER_BITS - B
    if model == "msb_zero":
        return HNPSample(t=t, a=a)
    if model == "msb_known":
        # k - (high << ell) est dans [0, 2^ell) ; high = sig.leak.
        a = (a - (sig.leak << ell)) % N
        return HNPSample(t=t, a=a)
    if model == "lsb_known":
        # high = (k - low) * 2^-B est dans [0, 2^ell) ; low = sig.leak.
        inv2B = pow(1 << B, -1, N)
        t = t * inv2B % N
        a = (a - sig.leak) * inv2B % N
        return HNPSample(t=t, a=a)
    raise ValueError(f"modèle inconnu : {model}")


def build_lattice(samples: List[HNPSample], B: int):
    """Construit la matrice (m+2)x(m+2) du plongement de Kannan.

    Retourne (matrice, K, f) où K = 2^(256-B) borne le nonce effectif et f est le
    facteur d'équilibrage des colonnes courtes."""
    m = len(samples)
    ell = ORDER_BITS - B
    K = 1 << ell
    f = max(1, N // K)          # ~ 2^B
    half = K // 2
    size = m + 2
    M = [[0] * size for _ in range(size)]
    for i in range(m):
        M[i][i] = N * f
    for j, smp in enumerate(samples):
        M[m][j] = smp.t * f
        M[m + 1][j] = (smp.a - half) % N * f
    M[m][m] = 1                 # colonne qui porte d (non mise à l'échelle)
    M[m + 1][m + 1] = K * f     # colonne d'ancrage du plongement
    return M, K, f


def recover_from_reduced(reduced, samples, B, Q, check):
    """Cherche d dans les lignes de la base réduite. `check(d)` doit renvoyer
    vrai si d*G == Q."""
    m = len(samples)
    ell = ORDER_BITS - B
    K = 1 << ell
    f = max(1, N // K)
    anchor = K * f
    for row in reduced:
        for sign in (1, -1):
            if sign * row[m + 1] != anchor:
                continue
            # Candidat direct : la coordonnée d.
            d_cand = (sign * row[m]) % N
            if check(d_cand):
                return d_cand
            # Candidat via le nonce reconstruit (plus robuste au signe).
            for j in range(m):
                kj = sign * row[j]
                if kj % f:
                    continue
                k_centered = kj // f
                k_eff = k_centered + K // 2
                t, a = samples[j].t, samples[j].a
                try:
                    d_cand = (k_eff - a) * pow(t, -1, N) % N
                except ValueError:
                    continue
                if check(d_cand):
                    return d_cand
    return None
