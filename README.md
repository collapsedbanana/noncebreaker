# NonceBreaker

Casser ECDSA P-256 par réduction de réseau quand les nonces fuient, puis corriger.
Projet 6, Cryptographie avancée (Master CDSI). Le rapport est dans [`rapport/rapport.pdf`](rapport/rapport.pdf).

## Installation

Python 3.12. Sous Windows, placer l'environnement virtuel dans un chemin court
(numba charge des DLL et échoue au-delà de 260 caractères).

```
python -m venv venv
venv\Scripts\pip install -r requirements.txt
```

Toutes les commandes se lancent depuis la racine du dépôt (`PYTHONPATH` = racine).

## Commandes

| Commande | Rôle |
|---|---|
| `python -m pytest tests` | 25 tests (interopérabilité, LLL, HNP, correction) |
| `python -m demo.socle --B 8 --m 40 --algo lll` | attaque pas à pas sur des nonces biaisés |
| `python -m demo.socle --B 8 --m 38 --algo maison` | même attaque avec notre LLL |
| `python -m bench.make_lot --n 20000 --mult leaky --out lots/lot.jsonl` | lot de signatures chronométrées |
| `python -m attack lots/lot_fuite.jsonl` | attaque temporelle sur un lot (celui de l'enseignant à la soutenance) |
| `.\bench\run_all.ps1` | toutes les mesures du rapport |
| `python -m bench.export_tex` | données des graphiques du rapport (`rapport/data/`) |

Le rapport se compile depuis `rapport/` avec `pdflatex rapport.tex` (deux passes).

## Organisation

```
victim/    ec.py (P-256, multiplications scalaires), ecdsa.py (signature, nonces, RFC 6979)
lattice/   lll.py (notre LLL exact), bkz.py (LLL FLINT, BKZ)
attack/    hnp.py (réseau, extraction de la clé), timing.py (attaque temporelle), __main__.py
ext/       extension PuTTY P-521
bench/     mesures, lots, export des données
demo/      démonstration pas à pas
tests/     pytest
lots/      lots chronométrés (la vérité terrain .truth.json n'est jamais lue par l'attaque)
results/   mesures brutes
captures/  captures d'écran de la démonstration
rapport/   rapport LaTeX et PDF
```
