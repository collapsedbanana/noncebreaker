"""Demonstration pas a pas de l'attaque HNP sur des nonces biaises.

    python -m demo.socle --model msb_zero --B 8 --m 40 --algo lll
    python -m demo.socle --model msb_zero --B 8 --m 38 --algo maison
"""
import argparse
import time

from victim.ecdsa import Signer
from victim.ec import N, scalar_mult
from attack.hnp import relation, to_hnp, build_lattice, extract_keys
from lattice.lll import lll
from lattice.bkz import flint_lll, bkz


def short(x, w=16):
    s = "%x" % abs(x)
    if len(s) > w + 6:
        s = s[:w] + "..." + s[-6:]
    return ("-" if x < 0 else "") + s


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="msb_zero", choices=["msb_zero", "msb_known", "lsb_known"])
    ap.add_argument("--B", type=int, default=8)
    ap.add_argument("--m", type=int, default=40)
    ap.add_argument("--algo", default="lll", choices=["maison", "lll", "bkz20", "bkz30"])
    ap.add_argument("--seed", type=int, default=7)
    a = ap.parse_args()

    print(f"== 1. Victime : ECDSA P-256, nonces '{a.model}', B = {a.B} bits")
    v = Signer(nonce=a.model, bias=a.B, seed=a.seed)
    print(f"   cle publique Q.x = {v.Q[0]:064x}")
    sigs = v.collect(a.m, prefix=b"demo")
    print(f"   {len(sigs)} signatures collectees ; l'attaquant voit (message, r, s"
          + (", bits fuites)" if a.model != "msb_zero" else ")"))
    for sg in sigs[:2]:
        leak = f", fuite = {sg.leak:#x}" if sg.leak is not None else ""
        print(f"     msg={sg.msg.decode():8s} r={short(sg.r)} s={short(sg.s)}{leak}")

    print("== 2. Relations k_i = t_i*d + u_i mod n  (t_i = s^-1 r, u_i = s^-1 h)")
    for sg in sigs[:2]:
        t, u = relation(sg)
        print(f"     t={short(t)}  u={short(u)}")
    pairs = to_hnp(sigs, a.model, a.B)
    print(f"   modele ramene a : 0 <= k_i < 2^{256 - a.B}")

    print(f"== 3. Reseau HNP (recentrage k' = k - 2^{255 - a.B}, plongement de Kannan)")
    rows, info = build_lattice(pairs, a.B)
    print(f"   dimension {len(rows)} ; coefficients jusqu'a {max(abs(x) for r in rows for x in r).bit_length()} bits")

    print(f"== 4. Reduction : {a.algo.upper()}")
    t0 = time.time()
    if a.algo == "maison":
        red = lll(rows)
    elif a.algo == "lll":
        red = flint_lll(rows)
    else:
        red, _ = bkz(rows, int(a.algo[3:]), callback=lambda r: any(
            scalar_mult(d) == v.Q for d in extract_keys(r, info)))
    print(f"   termine en {time.time() - t0:.2f} s")
    hits = [i for i, r in enumerate(red) if abs(r[-1]) == info["emb"]]
    print(f"   vecteurs dont la derniere coordonnee vaut +-2^{255 - a.B} : lignes {hits[:5]}")
    if hits:
        r0 = red[hits[0]]
        print(f"   ligne {hits[0]} : ({short(r0[0], 10)}, {short(r0[1], 10)}, ..., {short(r0[-2], 10)}, {short(r0[-1], 10)})")
        print(f"   norme ~ 2^{sum(x * x for x in r0).bit_length() / 2:.1f}  (borne 2^{255 - a.B} par coordonnee)")

    print("== 5. Extraction et verification")
    found = None
    for d in extract_keys(red, info):
        ok = scalar_mult(d) == v.Q
        print(f"   candidat d = {d:064x}  d.G == Q ? {ok}")
        if ok:
            found = d
            break
    print("-" * 78)
    if found:
        print(f"CLE RETROUVEE avec {a.m} signatures ; identique a la cle de la victime : {found == v.d}")
    else:
        print(f"ECHEC avec {a.m} signatures")


if __name__ == "__main__":
    main()
