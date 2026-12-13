"""Tests de l'attaque (socle, point 5).

On utilise B=24 avec peu de signatures pour garder une petite dimension (donc un
LLL maison rapide).
"""
import pytest

from noncebreaker.curve import scalar_mult
from noncebreaker.ecdsa_victim import ECDSAVictim
from noncebreaker.attack import attack

B = 24
M = 14


@pytest.mark.parametrize("model", ["msb_zero", "msb_known", "lsb_known"])
def test_key_recovered_each_model(model):
    v = ECDSAVictim()
    sigs = v.sign_many(M, model=model, B=B)
    assert attack(sigs, v.Q, model, B) == v.d


def test_fails_without_bias():
    # B=0 : nonces pleine taille, aucune fuite -> pas de recuperation.
    v = ECDSAVictim()
    sigs = v.sign_many(M, model="msb_zero", B=0)
    assert attack(sigs, v.Q, "msb_zero", 0) != v.d


def test_rejects_wrong_candidate():
    # La verification dG == Q n'accepte que la vraie cle.
    v = ECDSAVictim()
    assert scalar_mult(v.d) == v.Q
    assert scalar_mult((v.d + 1)) != v.Q
    # L'attaque ne renvoie jamais une fausse cle : soit la bonne, soit None.
    sigs = v.sign_many(M, model="msb_zero", B=B)
    result = attack(sigs, v.Q, "msb_zero", B)
    assert result is None or result == v.d
