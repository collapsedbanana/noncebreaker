"""Démonstration de l'attaque temporelle et de son échec après correction.

On échantillonne beaucoup de durées sans signer (seule la longueur du nonce
compte pour la sélection), on ne signe que les signatures les plus rapides, puis
on monte le HNP. C'est fidèle à Minerva : l'attaquant filtre d'abord par le
temps, puis attaque un petit lot.

Usage : python -u experiments/timing_demo.py
"""
from __future__ import annotations
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from noncebreaker.curve import ORDER_BITS
from noncebreaker.timing import TimingVictim, select_fastest, false_selection_rate
from noncebreaker.correction import FixedVictim
from noncebreaker.attack import attack

OUT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "rapport")
os.makedirs(OUT, exist_ok=True)


def main(n_collect=60000, keep=30, noise=0.5):
    log = []

    def say(line):
        print(line, flush=True)
        log.append(line)

    say("=== Attaque temporelle (victime vulnerable) ===")
    v = TimingVictim()
    t0 = time.time()
    traces = TimingVictim.sample_traces(n_collect, noise_sigma=noise, seed=1)
    say(f"{n_collect} durees echantillonnees en {time.time()-t0:.1f}s "
        f"(nonce uniforme ; fuite = nombre d'iterations du double-and-add)")
    sel = v.sign_selected(traces, keep)
    B = ORDER_BITS - max(s.k.bit_length() for s in sel)
    fsr = false_selection_rate(sel, B)
    say(f"On garde les {keep} signatures les plus rapides, puis on ne signe "
        f"que celles-la.")
    say(f"B deduit (conservateur) = {B} bits ; borne 256/B = {-(-256//max(B,1))} ; "
        f"fausses selections = {fsr:.0%}")
    t0 = time.time()
    d = attack(sel, v.Q, "msb_zero", B)
    ok = (d == v.d)
    say(f"Resultat : {'CLE RETROUVEE' if ok else 'echec'} en {time.time()-t0:.1f}s")
    if ok:
        say(f"  d retrouve = {hex(d)}")

    say("")
    say("=== Meme attaque apres correction (ladder temps constant + RFC 6979) ===")
    fv = FixedVictim()
    tf = fv.sample_traces(2000, noise_sigma=noise, seed=1)
    durations_fixed = [tr[2] for tr in tf]
    spread = max(durations_fixed) - min(durations_fixed)
    say(f"2000 durees : ecart = {spread:.1f} (uniquement le bruit, independant de k)")
    fsel = fv.sign_selected(tf, keep)
    Bf = ORDER_BITS - max(s.k.bit_length() for s in fsel)
    say(f"B deduit du timing = {Bf} (nonces pleine longueur : aucun signal)")
    df = attack(fsel, fv.Q, "msb_zero", max(Bf, 1))
    say(f"Resultat : {'CLE RETROUVEE (probleme!)' if df == fv.d else 'ECHEC (attendu)'}")

    data = {
        "vulnerable_durations": [tr[2] for tr in traces[:4000]],
        "vulnerable_bitlens": [tr[1].bit_length() for tr in traces[:4000]],
        "selected_bitlens": [s.k.bit_length() for s in sel],
        "fixed_durations": durations_fixed,
        "B_timing": B, "keep": keep, "n_collect": n_collect,
        "recovered": bool(ok),
    }
    with open(os.path.join(OUT, "timing_data.json"), "w", encoding="utf-8") as fh:
        json.dump(data, fh)
    with open(os.path.join(OUT, "timing_log.txt"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(log) + "\n")
    say("")
    say("Journal -> rapport/timing_log.txt ; donnees -> rapport/timing_data.json")


if __name__ == "__main__":
    main()
