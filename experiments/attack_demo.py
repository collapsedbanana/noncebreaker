"""Attaque sur bits connus, sur les trois modeles de fuite.

On fait signer la victime avec des nonces defectueux (B bits connus), on monte le
HNP, on reduit le reseau et on retrouve la cle privee, verifiee par d*G == Q.
Le dernier essai, sans fuite (B=0), doit echouer.

Usage : python -u experiments/attack_demo.py
"""
from __future__ import annotations
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from noncebreaker.ecdsa_victim import ECDSAVictim
from noncebreaker.attack import attack


def main(B=24, m=14):
    print(f"=== Attaque sur bits connus : B={B}, m={m} ===")
    for model in ("msb_zero", "msb_known", "lsb_known"):
        v = ECDSAVictim()
        sigs = v.sign_many(m, model, B)
        t0 = time.time()
        d = attack(sigs, v.Q, model, B)
        dt = time.time() - t0
        tag = "CLE RETROUVEE" if d == v.d else "echec"
        print(f"{model:10s} B={B} m={m} -> {tag:13s} ({dt:.1f}s)")

    print()
    print("Verification sans fuite (B=0, aucun bit connu) :")
    v = ECDSAVictim()
    sigs = v.sign_many(m, "msb_zero", 0)
    d = attack(sigs, v.Q, "msb_zero", 0)
    ok = (d == v.d)
    print("  cle", "trouvee (probleme!)" if ok else "NON trouvee (echec attendu)")


if __name__ == "__main__":
    main()
