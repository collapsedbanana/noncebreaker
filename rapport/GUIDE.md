# NonceBreaker : ce qu'on a fait

Projet 6, cryptographie avancée (Master CDSI, INSA Hauts-de-France / UPHF).

Ce document raconte le travail qu'on a mené, étape par étape. C'est un projet de
recherche : on ne maîtrise pas tout dans le détail, alors on décrit ce qu'on a
construit, ce qu'on a mesuré et ce qui reste à finir, plutôt que de refaire toute
la théorie. Le rapport court est dans [RAPPORT.md](RAPPORT.md).

Sommaire :

1. [Le sujet](#1-le-sujet)
2. [Comment on a organisé le code](#2-comment-on-a-organisé-le-code)
3. [La victime ECDSA](#3-la-victime-ecdsa)
4. [Passer de la fuite à des équations](#4-passer-de-la-fuite-à-des-équations)
5. [Le LLL écrit à la main](#5-le-lll-écrit-à-la-main)
6. [Le réseau de l'attaque](#6-le-réseau-de-lattaque)
7. [Monter l'attaque complète](#7-monter-lattaque-complète)
8. [Combien de signatures : les seuils](#8-combien-de-signatures--les-seuils)
9. [L'attaque par le temps](#9-lattaque-par-le-temps)
10. [La correction](#10-la-correction)
11. [Les tests](#11-les-tests)
12. [Ce qu'on a lancé et mesuré](#12-ce-quon-a-lancé-et-mesuré)
13. [Ce qui marche et ce qu'on n'a pas fini](#13-ce-qui-marche-et-ce-quon-na-pas-fini)
14. [Comment lancer le projet](#14-comment-lancer-le-projet)
15. [Références](#15-références)

---

## 1. Le sujet

ECDSA est l'algorithme de signature utilisé par Bitcoin, par le HTTPS et par SSH.
Pour signer, il tire un nombre secret à usage unique, le nonce `k`. Si ce nonce est
tiré correctement et reste secret, on ne peut pas remonter à la clé privée. Mais
s'il fuit un peu, par exemple si on connaît quelques bits de chaque nonce, alors on
peut reconstruire la clé privée avec quelques dizaines de signatures.

Le sujet demandait de faire cette attaque en entier sur la courbe P-256, puis de
corriger la victime pour que l'attaque ne marche plus. On devait aussi écrire
nous-mêmes l'algorithme de réduction de réseau (LLL), pas juste appeler une
bibliothèque.

On a donc trois parties :

- une victime ECDSA qu'on a rendue faible exprès, avec un réglage sur la taille de
  la fuite ;
- l'attaque, qui transforme la fuite en équations et les résout ;
- la correction, qu'on vérifie en relançant l'attaque pour la voir échouer.

## 2. Comment on a organisé le code

On a coupé le travail en petits modules, chacun avec son rôle et ses tests. Ça nous
a aidés à avancer sans tout casser à chaque changement. Tout est dans le dossier
`noncebreaker/` :

- `curve.py` : la courbe P-256 et les calculs de points.
- `ecdsa_victim.py` : la victime qui signe, avec ses nonces faibles.
- `lll.py` : notre LLL maison.
- `hnp.py` : la mise en équations et la construction du réseau.
- `attack.py` : le chef d'orchestre qui enchaîne tout.
- `timing.py` : l'attaque par le temps.
- `correction.py` : la version corrigée de la victime.

Les tests sont dans `tests/`, et les scripts d'expérience dans `experiments/`.

## 3. La victime ECDSA

On a d'abord codé la signature ECDSA « normale », celle du cours. La
multiplication d'un point par un nombre (le cœur du calcul) est faite en
double-and-add : on lit le nombre bit par bit, en doublant et en ajoutant. C'est
important pour la suite, parce que le nombre d'étapes dépend de la taille du nonce.

Pour être sûrs qu'on n'avait pas fait d'erreur, on a comparé notre code à la
bibliothèque `cryptography` de Python. La clé publique qu'on calcule est la même
que la sienne, et nos signatures sont acceptées par sa vérification. Ça nous a
rassurés avant d'attaquer.

Ensuite on a rendu la victime faible. Elle sait produire trois sortes de nonces
troués, avec un paramètre `B` qui dit combien de bits fuient :

- `msb_zero` : les `B` bits du haut valent zéro (nonce trop court) ;
- `msb_known` : les `B` bits du haut sont connus (un format à en-tête fixe) ;
- `lsb_known` : les `B` bits du bas sont connus (une fuite d'implémentation).

## 4. Passer de la fuite à des équations

L'idée de l'attaque, c'est de transformer chaque signature en une équation sur la
clé privée.

On part de la formule de signature et on isole le nonce. On tombe sur quelque
chose de la forme :

```
k = a + t·d   (mod n)
```

Ici `a` et `t` se calculent à partir de la signature publique, `d` est la clé
privée qu'on cherche, et `k` est le nonce. Le nonce, on ne le connaît pas, mais la
fuite nous dit qu'il est **petit** (il tient sur peu de bits). C'est ce qui rend
l'attaque possible : chaque équation contient une inconnue `d` et un bout inconnu
mais petit.

Ce genre de problème porte un nom, le « problème du nombre caché ». On a un secret
à retrouver à partir de plein d'équations où il reste à chaque fois une petite
quantité inconnue. Seul, ça ne suffit pas. Avec assez d'équations, il ne reste
qu'une seule valeur possible pour `d`.

Les trois modèles de fuite se ramènent tous à cette même forme avant l'attaque. Le
cas `msb_zero` est direct. Pour `msb_known`, on retranche la partie connue. Pour
`lsb_known`, on divise par une puissance de deux pour faire remonter l'inconnue en
haut. On a mis ces trois transformations dans `reduce_signature` (fichier
`noncebreaker/hnp.py`).

## 5. Le LLL écrit à la main

Pour résoudre le système, on utilise la réduction de réseau. Un réseau, c'est
l'ensemble des points qu'on obtient en combinant des vecteurs de base avec des
nombres entiers. Selon la base qu'on choisit, les vecteurs sont courts et bien
rangés, ou longs et de travers. LLL prend une base quelconque et la range pour
sortir un vecteur court. Ce vecteur court, dans notre cas, contiendra la clé.

Le sujet demandait d'écrire LLL nous-mêmes. On a suivi l'algorithme 2.6.3 du livre
de Cohen. On ne prétend pas comprendre chaque ligne de la preuve, mais on a suivi
l'algorithme de près et on a vérifié que notre sortie est correcte.

Un point qu'on a dû gérer : la précision. Si on travaille avec des nombres à
virgule, on perd en précision sur des valeurs de 256 bits, et le résultat est faux.
La version de Cohen reste en nombres entiers, donc exacte. Le paramètre `δ` demandé
était `0,99` ; on l'applique sous forme de comparaison d'entiers, sans fraction,
pour aller plus vite.

Le revers, c'est que cette version entière devient lente quand le réseau grossit
(au-delà d'une trentaine de dimensions). On a vécu ça en direct : un cas a mis plus
de deux minutes avant qu'on le coupe. C'est normal, et c'est là qu'une vraie
bibliothèque (BKZ, écrite en C) prendrait le relais. On en reparle dans les
limites.

Pour vérifier que notre LLL marche, on mesure le « facteur de Hermite », qui dit si
la base de sortie est bien courte. Le nôtre reste proche de la valeur attendue
(environ 1,0219) et ne part pas dans tous les sens. Donc notre LLL fait bien son
travail, même sans bibliothèque.

## 6. Le réseau de l'attaque

Une fois les équations prêtes, on les range dans une matrice pour fabriquer le
réseau. On a utilisé ce qu'on appelle le plongement de Kannan : on met les
coefficients `t` et `a` des équations dans une grande matrice, de façon à ce que le
vecteur contenant la clé soit le plus court du réseau. LLL le fait alors remonter.

On a buté sur un point au début, et c'est celui qui nous a pris le plus de temps.
Sans précaution, la coordonnée qui porte la clé est énorme par rapport aux autres.
Du coup le vecteur qui contient la clé n'est plus le plus court, et l'attaque rate,
justement dans les cas qui devraient être les plus faciles. On a corrigé en
multipliant certaines colonnes par un facteur pour remettre toutes les coordonnées
à la même échelle. Après ça, l'attaque marche dans les cas faciles comme prévu.

Deux autres détails : on recentre les valeurs autour de zéro, ce qui fait gagner un
bit, et surtout on **vérifie** toujours la clé trouvée en recalculant la clé
publique. On n'accepte une clé que si elle redonne bien la clé publique de départ.
C'est notre garde-fou contre les fausses solutions. (Code dans `build_lattice` et
`recover_from_reduced`, fichier `noncebreaker/hnp.py`.)

## 7. Monter l'attaque complète

La fonction `attack()` (fichier `noncebreaker/attack.py`) enchaîne tout : elle
transforme les signatures en équations, construit le réseau, le réduit avec notre
LLL, lit la clé dans le résultat et la vérifie. Elle renvoie la clé ou rien.

On a prévu de pouvoir brancher une autre réduction que la nôtre (par exemple BKZ
d'une bibliothèque) sans changer le reste, grâce à un paramètre `reducer`. Comme ça
le jour où on a BKZ sous la main, on le branche et on couvre les cas plus durs.

## 8. Combien de signatures : les seuils

Chaque signature apporte `B` bits d'information sur la clé. La clé fait 256 bits.
Il faut donc au moins `256 / B` signatures, avec une petite marge. On a voulu
vérifier ça pour de vrai.

On a écrit un script (`experiments/thresholds.py`) qui lance l'attaque pour
plusieurs tailles de fuite et plusieurs nombres de signatures, et qui compte combien
de fois elle réussit. Les résultats collent à la règle `256 / B`. Le cas le plus
parlant : pour `B = 12`, la règle donne environ 22 signatures. Avec 20 signatures
l'attaque rate à tous les coups, avec 24 elle réussit à tous les coups. Donc la
bascule se fait bien autour de la valeur prévue.

On a aussi vu que plus la fuite est petite, plus le réseau est grand, et plus notre
LLL rame. Vers la trentaine de dimensions, il décroche. C'est là qu'il faudrait
BKZ.

Pour l'instant on a couvert les tailles de fuite de 20 à 12 bits. Le sujet demande
d'aller jusqu'à 2 bits et de comparer avec BKZ ; cette partie-là n'est pas finie
(voir les limites).

## 9. L'attaque par le temps

C'est le scénario que le sujet voulait qu'on démontre, et aussi le plus réaliste.
Ici l'attaquant ne connaît aucun bit à l'avance. Il mesure juste le **temps** que
met chaque signature.

Comme la multiplication se fait bit par bit en partant du bit du haut, un nonce
court demande moins d'étapes, donc moins de temps. En regardant les durées,
l'attaquant devine quels nonces sont courts (ceux dont les bits du haut sont nuls).
C'est l'idée de l'attaque Minerva de 2020.

Dans notre démo (`experiments/timing_demo.py`), l'attaquant mesure beaucoup de
durées, garde les 30 signatures les plus rapides, puis monte l'attaque avec
celles-là. On a dû ruser pour que ce soit rapide : on échantillonne les durées sans
signer pour de vrai, et on ne signe que les 30 retenues. Résultat : la clé privée
est retrouvée à partir des seules durées, sans qu'on ait donné le moindre bit. Sur
la victime corrigée, la même attaque échoue.

À la soutenance, l'enseignant donne un lot de mesures, et le groupe annonce la clé
et le nombre de signatures utilisées. Notre code sait traiter un lot fourni comme
ça.

## 10. La correction

On corrige la victime sur deux points en même temps, parce qu'un seul ne suffit pas
(fichier `noncebreaker/correction.py`).

D'un côté, on rend la multiplication à temps constant avec l'échelle de Montgomery :
elle fait le même nombre d'étapes quelle que soit la valeur du nonce. La durée ne
trahit plus rien. De l'autre, on tire les nonces de façon déterministe avec la
norme RFC 6979 : le nonce est calculé à partir de la clé et du message, donc plus de
rejeu ni de biais de tirage. On a vérifié notre version contre l'exemple officiel
de la RFC, et ça correspond.

Pourquoi les deux ensemble ? Si on ne corrige que le nonce (RFC 6979), il arrive
quand même qu'un nonce soit court de temps en temps, par hasard ; et si la durée
fuit encore, l'attaquant s'en sert. Si on ne corrige que le temps, un tirage biaisé
reste exploitable. Il faut donc traiter les deux causes. Une fois les deux en place,
l'attaque ne retrouve plus rien.

## 11. Les tests

On a écrit un test par étape, pour vérifier chaque brique à part. En tout, 15 tests,
qui passent en une quarantaine de secondes. Ce qu'ils vérifient :

- notre courbe et nos signatures correspondent à la bibliothèque `cryptography` ;
- notre LLL sort bien une base réduite correcte ;
- la mise en équations est juste pour les trois modèles ;
- l'attaque retrouve la clé dans chaque modèle, échoue quand il n'y a pas de fuite,
  et refuse une fausse clé ;
- la correction donne bien le nonce de l'exemple officiel RFC 6979, et ses
  signatures sont acceptées.

## 12. Ce qu'on a lancé et mesuré

Tous ces chiffres viennent de nos scripts, sous Python 3.12, avec notre LLL maison.

Recouvrement de la clé selon la fuite :

| Modèle    | B (bits) | Signatures | Résultat    | Temps |
|-----------|----------|------------|-------------|-------|
| msb_zero  | 32       | 12         | clé trouvée | ~2 s  |
| msb_zero  | 16       | 22         | clé trouvée | ~27 s |
| msb_zero  | 12       | 28         | clé trouvée | ~71 s |
| lsb_known | 24       | 14         | clé trouvée | ~5 s  |

Seuils (modèle msb_zero, 3 clés par ligne) :

| B (bits) | Signatures | Réussite | Règle 256/B | Temps par attaque |
|----------|------------|----------|-------------|-------------------|
| 20       | 14         | 100 %    | 13          | 7,8 s             |
| 16       | 17         | 100 %    | 16          | 16,0 s            |
| 14       | 20         | 100 %    | 19          | 32,2 s            |
| 12       | 20         | 0 %      | 22          | 31,2 s            |
| 12       | 24         | 100 %    | 22          | 69,4 s            |

Attaque par le temps : 60 000 durées mesurées, 30 signatures gardées, clé retrouvée
en environ 177 s, sans aucun bit connu d'avance.

Les figures `figures/seuils.png`, `figures/timing.png` et `figures/hermite.png`
montrent ces résultats.

## 13. Ce qui marche et ce qu'on n'a pas fini

Ce qui marche :

- la victime ECDSA et ses trois modèles de fuite ;
- notre LLL maison, vérifié par le facteur de Hermite ;
- l'attaque qui retrouve la clé dans les trois modèles ;
- l'attaque par le temps de bout en bout ;
- la correction, avec la preuve que l'attaque échoue ensuite ;
- les 15 tests.

Ce qu'on n'a pas fini, et pourquoi :

- Les seuils ne vont que de 20 à 12 bits de fuite, avec 3 clés, et avec notre LLL
  seul. Le sujet demande d'aller jusqu'à 2 bits, sur 20 clés, et de comparer avec
  BKZ. Pour les petites fuites il faut BKZ, qui vient de la bibliothèque fpylll, et
  fpylll ne s'installe pas sous Windows. Il nous faudrait Linux ou WSL.
- Du coup, on a vérifié notre LLL avec le facteur de Hermite plutôt qu'en le
  comparant directement à fpylll.
- L'attaque par le temps marche en prenant une marge de sécurité (on garde peu de
  signatures très rapides). On n'a pas codé la version qui tolère quelques erreurs
  de tri.
- Le dépôt Git et la répartition du travail restent à faire par le groupe.

## 14. Comment lancer le projet

Il faut Python 3.12 et les paquets `cryptography`, `numpy`, `pytest`, `matplotlib`.

Les tests :

```
python -m pytest
```

Les seuils :

```
python -u experiments/thresholds.py
```

L'attaque par le temps :

```
python -u experiments/timing_demo.py
```

Les figures :

```
python experiments/figures.py
```

## 15. Références

- Boneh, Venkatesan, « Hardness of computing the most significant bits of secret
  keys in Diffie-Hellman… », CRYPTO 1996 (le problème du nombre caché).
- Nguyen, Shparlinski, « The insecurity of the Digital Signature Algorithm with
  partially known nonces », J. Cryptology 2002.
- Moghimi et al., « TPM-Fail », USENIX Security 2020 ; Jancar et al., « Minerva »,
  2020 ; CVE-2024-31497 (PuTTY).
- RFC 6979, « Deterministic Usage of DSA and ECDSA ».
- H. Cohen, *A Course in Computational Algebraic Number Theory*, algorithme 2.6.3.
- Dépôt de référence : https://github.com/daedalus/BreakingECDSAwithLLL
