"""Fuite temporelle (type Minerva) et attaque qui l'exploite.

La multiplication scalaire double-and-add s'arrête au bit de poids fort de k :
sa durée dépend donc de la longueur du nonce (nombre de doublements) et, plus
faiblement, de son poids de Hamming (additions conditionnelles). L'attaquant ne
voit que des triplets (message, signature, durée). Il garde les signatures les
plus rapides (nonces les plus courts, donc à bits de poids fort nuls) et résout
le HNP en tolérant quelques fausses sélections.

La durée est simulée par un modèle de fuite réglable (bruit gaussien) pour que le
projet tourne sans oscilloscope ; le socle « vraies mesures » reste une extension.
"""
from __future__ import annotations
import random
import secrets
from dataclasses import dataclass
from typing import List, Tuple

from .curve import N, ORDER_BITS
from .ecdsa_victim import ECDSAVictim, Signature


@dataclass
class TimedSignature:
    sig: Signature
    duration: float     # durée observée (unités arbitraires)


# Coûts relatifs dans le double-and-add. Le distingueur de Minerva est le NOMBRE
# d'itérations de la boucle, c'est-à-dire la longueur du nonce (un doublement par
# bit). Les additions conditionnelles (poids de Hamming) ne sont qu'une
# modulation secondaire : on la garde petite pour que la longueur domine.
COST_DOUBLE = 1.0
COST_ADD = 0.05


def simulate_duration(k: int, noise_sigma: float, rng: random.Random) -> float:
    doubles = k.bit_length()
    adds = bin(k).count("1")
    base = COST_DOUBLE * doubles + COST_ADD * adds
    return base + rng.gauss(0.0, noise_sigma)


class TimingVictim(ECDSAVictim):
    """Victime dont chaque signature expose une durée (nonce uniforme complet)."""

    def sign_timed(self, msg: bytes, noise_sigma: float, rng: random.Random) -> TimedSignature:
        # Nonces uniformes sur [1, n) : aucun biais imposé, la fuite vient du temps.
        sig = self.sign(msg, model="msb_zero", B=0)
        return TimedSignature(sig=sig, duration=simulate_duration(sig.k, noise_sigma, rng))

    def collect(self, count: int, noise_sigma: float, seed: int = 0) -> List[TimedSignature]:
        rng = random.Random(seed)
        return [self.sign_timed(f"tmsg {i}".encode(), noise_sigma, rng)
                for i in range(count)]

    # --- chemin « paresseux » : on mesure sans signer, on ne signe que les gardées.
    @staticmethod
    def sample_traces(count: int, noise_sigma: float,
                      seed: int = 0) -> List[Tuple[int, int, float]]:
        """Échantillonne (index, nonce k, durée) sans faire d'ECDSA : seule la
        durée (longueur du nonce + bruit) est nécessaire pour la sélection."""
        rng = random.Random(seed)
        out = []
        for i in range(count):
            k = secrets.randbelow(N - 1) + 1
            out.append((i, k, simulate_duration(k, noise_sigma, rng)))
        return out

    def sign_selected(self, traces: List[Tuple[int, int, float]],
                      keep: int) -> List[Signature]:
        """Garde les `keep` traces les plus rapides puis ne signe que celles-là."""
        fastest = sorted(traces, key=lambda tr: tr[2])[:keep]
        return [self.sign_with_nonce(f"tmsg {i}".encode(), k) for (i, k, _) in fastest]


def select_fastest(timed: List[TimedSignature], keep: int) -> List[Signature]:
    """Garde les `keep` signatures les plus rapides : celles dont le nonce est le
    plus court, donc à bits de poids fort nuls."""
    ordered = sorted(timed, key=lambda ts: ts.duration)
    return [ts.sig for ts in ordered[:keep]]


def false_selection_rate(signatures: List[Signature], B: int) -> float:
    """Proportion de signatures sélectionnées dont le nonce n'a PAS ses B bits de
    poids fort nuls (fausses sélections à cause du bruit)."""
    bound = 1 << (ORDER_BITS - B)
    bad = sum(1 for s in signatures if s.k >= bound)
    return bad / len(signatures) if signatures else 0.0
