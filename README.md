# NonceBreaker — casser ECDSA par réduction de réseau

Projet 6 du cours de cryptographie avancée (Master CDSI, INSA Hauts-de-France / UPHF).
On construit un service de signature ECDSA P-256 aux nonces défectueux, un attaquant
qui retrouve la clé privée par le problème du nombre caché (HNP) et réduction de
réseau, puis la version corrigée.

## Installation

```bash
python -m pip install cryptography numpy pytest matplotlib
```

Python 3.12. `fpylll` n'est pas requis : le LLL est écrit à la main. Pour le
régime BKZ (petit B, dimension élevée), on peut brancher fpylll sur un système
où il s'installe (Linux) via l'argument `reducer` de `attack()`.

## Organisation

```
noncebreaker/
  curve.py          courbe P-256 + multiplication scalaire double-and-add du cours
  ecdsa_victim.py   signataire ECDSA aux nonces défectueux (3 modèles de fuite)
  lll.py            LLL maison, entier exact (Cohen 2.6.3) + validation
  hnp.py            réduction HNP + réseau (plongement de Kannan)
  attack.py         attaque complète : signatures -> clé privée
  timing.py         fuite temporelle (type Minerva) + sélection des nonces courts
  correction.py     échelle de Montgomery (temps constant) + nonces RFC 6979
experiments/
  thresholds.py     seuils : signatures et taux de réussite selon B
  timing_demo.py    démonstration de l'attaque temporelle et de son échec corrigé
  figures.py        figures du rapport
  run_all.py        enchaîne les expériences longues
tests/              tests pytest (socle, point 5)
rapport/            RAPPORT.pdf, journaux, figures
```

## Utilisation

```bash
# Tests du socle
python -m pytest

# Attaque en une ligne
python -c "from noncebreaker.ecdsa_victim import ECDSAVictim; \
from noncebreaker.attack import attack; \
v=ECDSAVictim(); s=v.sign_many(14,'msb_zero',24); \
print('cle retrouvee :', attack(s,v.Q,'msb_zero',24)==v.d)"

# Expériences + figures (long : réduction de réseau en Python pur)
python -u experiments/run_all.py
```

## Résultats en bref

- Arithmétique de courbe et ECDSA validés contre la bibliothèque `cryptography`.
- LLL maison validé : base réduite conforme, facteur de Hermite ~1,02 (cf. fpylll).
- Clé P-256 retrouvée dans les trois modèles de fuite ; échec sans biais.
- Fuite temporelle : la clé tombe à partir des signatures les plus rapides ;
  après échelle de Montgomery + RFC 6979, l'attaque échoue.

Détails, mesures et figures : [rapport/RAPPORT.pdf](rapport/RAPPORT.pdf).
