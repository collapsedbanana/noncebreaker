# NonceBreaker : rapport technique

Projet 6, cryptographie avancée (Master CDSI, INSA Hauts-de-France / UPHF).
On casse ECDSA P-256 quand quelques bits du nonce fuient, grâce à la réduction de
réseau.

> Note : tous les chiffres de ce rapport viennent de notre code, sous Python 3.12,
> avec notre LLL maison (sans fpylll). Les commandes sont données au fil du texte.
> Les valeurs marquées « (mesuré) » sortent du dossier `experiments/`.

## 1. Contexte et modèle de menace

ECDSA signe avec un nombre secret à usage unique, le nonce `k`. Toute la sécurité
tient à ce nonce. S'il est rejoué, la clé privée se retrouve avec deux signatures
(la faille de la PS3 en 2010). S'il est seulement **biaisé** ou **en partie
connu**, elle se retrouve en quelques dizaines de signatures par réduction de
réseau. Des attaques réelles l'ont montré : TPM-Fail (2019), Minerva (2020) et
PuTTY (CVE-2024-31497).

Ce qu'on protège : la clé privée `d` du signataire.

L'attaquant : il voit des signatures valides `(r, s)` sur des messages connus. Il
ne voit jamais `d` ni le nonce `k`. Selon le scénario, il connaît en plus quelques
bits de chaque nonce :

| Modèle       | Ce qui fuit                              | Exemple réaliste |
|--------------|------------------------------------------|------------------|
| `msb_zero`   | les B bits de poids fort sont nuls       | RNG tronqué, nonce trop court |
| `msb_known`  | les B bits de poids fort sont connus     | format de nonce à en-tête fixe |
| `lsb_known`  | les B bits de poids faible sont connus   | fuite d'implémentation |

Dans l'attaque par le temps (partie 4.3), l'attaquant ne connaît aucun bit
d'avance. Il mesure la **durée** de chaque signature et en déduit que certains
nonces sont courts (bits de poids fort nuls). C'est le cas le plus réaliste, celui
qui suppose le moins de choses.

## 2. Conception

### 2.1 De la fuite à des équations (le problème du nombre caché)

On part de la formule de signature et on isole le nonce. On tombe sur une équation
de la forme :

```
k = a + t·d   (mod n)
```

Ici `a` et `t` se calculent à partir de la signature publique, `d` est la clé qu'on
cherche, et `k` est le nonce. On ne connaît pas `k`, mais la fuite nous dit qu'il
est **petit** (il tient sur `256 − B` bits). On a donc, pour chaque signature, une
équation avec l'inconnue commune `d` et un bout inconnu mais petit.

Retrouver `d` à partir de plusieurs équations comme ça, c'est le **problème du
nombre caché** (Boneh et Venkatesan, 1996). Une seule équation ne suffit pas, mais
avec assez d'équations il ne reste qu'une valeur possible pour `d`.

Les trois modèles se ramènent tous à cette forme avant l'attaque. Le cas
`msb_zero` est direct. Pour `msb_known`, on retranche la partie haute connue. Pour
`lsb_known`, on divise par `2^B` pour faire remonter l'inconnue en haut. (Code :
`reduce_signature` dans `noncebreaker/hnp.py`.)

### 2.2 Transformer les équations en recherche d'un vecteur court

On range les équations dans une matrice pour fabriquer un **réseau** (l'ensemble des
points obtenus en combinant des vecteurs de base avec des entiers). On utilise le
**plongement de Kannan** : la matrice est construite de façon à ce que le vecteur
contenant la clé soit le plus court du réseau. Un algorithme de réduction le fait
alors remonter.

Un point nous a pris du temps. Sans précaution, la coordonnée qui porte la clé est
beaucoup plus grande que les autres. Du coup le vecteur qui contient la clé n'est
plus le plus court, et l'attaque rate, justement dans les cas qui devraient être les
plus faciles (B grand). On a corrigé en multipliant certaines colonnes par un
facteur `f ≈ 2^B` pour remettre toutes les coordonnées à la même échelle. On recentre
aussi les valeurs autour de zéro, ce qui fait gagner un bit. Enfin, on lit la clé
dans le résultat et on la **vérifie** en recalculant la clé publique : on n'accepte
`d` que si `d·G == Q`.

### 2.3 La réduction : notre LLL, BKZ en extension

LLL trouve un vecteur court. Plus la fuite est petite, plus le réseau est grand, et
plus il faut un algorithme puissant (BKZ). On a écrit LLL nous-mêmes, comme demandé.
Pour les cas difficiles, notre attaque peut recevoir une autre réduction de
l'extérieur (`attack(..., reducer=...)`), là où l'on brancherait BKZ de fpylll.

## 3. Implémentation et tests

### 3.1 Organisation du code

Voir le README. On a coupé le travail en petits modules, chacun avec ses tests.

### 3.2 Les points délicats

- **Multiplication scalaire du cours** (`curve.py`) : on lit le nonce bit par bit,
  en doublant et en ajoutant, du bit de poids fort au bit de poids faible. Le nombre
  de doublements égale la longueur du nonce : c'est la fuite qu'exploite l'attaque
  par le temps.
- **LLL en nombres entiers** (`lll.py`) : on suit l'algorithme 2.6.3 de Cohen. On
  reste en entiers pour ne pas perdre en précision sur des valeurs de 256 bits. Le
  revers, c'est que le calcul grossit vite avec la taille du réseau.
- **Le paramètre δ = 0,99** : on l'applique sous forme de comparaison d'entiers, sans
  fraction, pour aller plus vite.
- **L'équilibrage du réseau** : voir 2.2.

### 3.3 Ce que couvrent les tests

`python -m pytest` (dossier `tests/`) :

- `test_curve` : notre `d·G` est identique à celui de `cryptography` ; l'échelle de
  Montgomery donne le même résultat que le double-and-add.
- `test_ecdsa` : nos signatures sont acceptées par `cryptography` ; les nonces
  défectueux ont la bonne forme.
- `test_lll` : la base réduite respecte les conditions de LLL ; le facteur de
  Hermite est borné.
- `test_hnp` : la mise en équations `a + t·d == k (mod n)` est juste dans les trois
  modèles.
- `test_attack` : la clé est retrouvée dans chaque modèle, l'attaque échoue sans
  fuite, et une fausse clé est refusée (seul `d·G == Q` est accepté).
- `test_correction` : le nonce de l'exemple officiel RFC 6979 est reproduit ; la
  signature corrigée est acceptée par `cryptography`.

Résultat : **15 tests passés en ~42 s** _(mesuré)_.

### 3.4 Les vérifications qu'on a faites

- **Courbe et ECDSA.** Notre `d·G` donne la même clé publique que `cryptography`,
  et nos signatures y passent la vérification (5/5). _(mesuré)_
- **RFC 6979.** Le nonce qu'on calcule pour (clé de test, message « sample ») est
  exactement celui de l'exemple A.2.5 de la RFC. _(mesuré)_
- **Échelle de Montgomery.** Même résultat que le double-and-add sur 20 tirages au
  hasard. _(mesuré)_

## 4. Attaque

### 4.1 Retrouver la clé à partir de bits connus

Pour `B` bits connus et `m` signatures : on met en équations, on construit le
réseau, on le réduit, on lit `d`, on vérifie `d·G == Q`.

Ce qu'on a retrouvé (avec notre LLL) _(mesuré)_ :

| Modèle      | B  | m  | dim | résultat    | temps |
|-------------|----|----|-----|-------------|-------|
| msb_zero    | 32 | 12 | 14  | clé trouvée | ~2 s  |
| msb_zero    | 16 | 22 | 24  | clé trouvée | ~27 s |
| msb_zero    | 12 | 28 | 30  | clé trouvée | ~71 s |
| lsb_known   | 24 | 14 | 16  | clé trouvée | ~5 s  |

Les **trois** modèles sont vérifiés à `B = 24, m = 14` dans `tests/test_attack.py`.
Pour `B = 8` (dim 47), notre LLL devient trop lent en Python : c'est là qu'il
faudrait BKZ (voir §7).

### 4.2 Les seuils : combien de signatures et quel taux de réussite

Commande : `python -u experiments/thresholds.py` (modèle `msb_zero`, 3 clés par
ligne, notre LLL). _(mesuré)_

| B  | m  | dim | taux de réussite | règle 256/B | temps/attaque |
|----|----|-----|------------------|-------------|---------------|
| 20 | 14 | 16  | 100 %            | 13          | 7,8 s         |
| 16 | 17 | 19  | 100 %            | 16          | 16,0 s        |
| 14 | 20 | 22  | 100 %            | 19          | 32,2 s        |
| 12 | 20 | 22  | **0 %**          | 22          | 31,2 s        |
| 12 | 24 | 26  | 100 %            | 22          | 69,4 s        |

![Seuils](figures/seuils.png)

Deux choses ressortent. Le nombre de signatures qu'il faut suit la règle
`m ≈ 256/B` : il faut récupérer assez d'information pour fixer les 256 bits de `d`.
Et à `B = 12`, avec 20 signatures (moins que 22) l'attaque rate, avec 24 (plus que
22) elle réussit : la bascule se fait bien autour de la règle. On voit aussi que
notre LLL décroche quand le réseau devient trop grand, et que le temps grimpe vite :
c'est là que BKZ prendrait le relais.

### 4.3 L'attaque par le temps (le scénario à démontrer)

La signature se calcule bit par bit en partant du bit de poids fort du nonce. Sa
durée révèle donc la longueur du nonce (comme l'attaque Minerva). L'attaquant ne
voit que des triplets `(message, signature, durée)`, avec un bruit réglable. Il
garde les signatures les plus rapides (les nonces les plus courts, donc à bits de
poids fort nuls) et monte l'attaque avec celles-là.

Commande : `python -u experiments/timing_demo.py`. Pour aller vite, l'attaquant
mesure 60 000 durées sans signer pour de vrai (seule la longueur du nonce compte
pour trier), garde les 30 signatures les plus rapides, puis ne signe que
celles-là. _(mesuré)_

```
60000 durees echantillonnees en 0.2s (fuite = nombre d'iterations du double-and-add)
On garde les 30 signatures les plus rapides.
B deduit (conservateur) = 10 bits ; borne 256/B = 26 ; fausses selections = 0%
Resultat : CLE RETROUVEE en 177.1s
  d retrouve = 0xd585f723b3c2c87f6ca26023b11bae42602b12573a1654d0615c5c26e8769540
```

La clé privée est retrouvée à partir des seules durées de signature, sans qu'aucun
bit ne soit connu d'avance. Les 30 signatures gardées ont toutes leurs 10 bits de
poids fort nuls (0 % de fausse sélection), et 30 > 26 = la règle.

![Timing](figures/timing.png)

À gauche : le tri par la durée isole bien les nonces courts (en rouge, à gauche de
la distribution). À droite : les durées avant correction (elles s'étalent, donc
elles fuient) et après (resserrées sur le bruit seul).

## 5. Correction

On corrige deux défauts **en même temps** (`noncebreaker/correction.py`) :

1. **Multiplication à temps constant (échelle de Montgomery).** À chaque bit, un
   doublement ET une addition, sur un nombre d'étapes fixe. La durée ne dépend plus
   du nonce, donc la fuite par le temps disparaît.
2. **Nonces déterministes (RFC 6979).** Le nonce est calculé à partir de la clé et
   du message par HMAC-SHA256 : plus de rejeu, plus de biais de tirage.

Vérification : sur la victime corrigée, les durées ne varient plus que du bruit de
mesure, le tri des « plus rapides » ne donne que des nonces pleine longueur, et
l'attaque échoue. _(mesuré, voir §4.3)_

Pourquoi RFC 6979 seul ne suffit pas : ses nonces restent répartis à peu près
uniformément, donc un nonce court arrive encore par hasard de temps en temps. Si la
durée fuit toujours, l'attaquant repère ces nonces courts et monte l'attaque. Il
faut **aussi** le temps constant. Et l'inverse est vrai : le temps constant seul ne
protège pas d'un tirage biaisé. Les deux corrections sont nécessaires.

## 6. Mesures

- **Facteur de Hermite** (`figures/hermite.png`) : il reste proche de la valeur
  attendue (environ 1,0219) et ne part pas dans tous les sens. Donc notre LLL est
  correct sans fpylll.
  ![Hermite](figures/hermite.png)
- **Temps selon la taille du réseau** _(mesuré)_ : dim 16 ≈ 5 s, dim 24 ≈ 27 s,
  dim 30 ≈ 71 s. La montée rapide explique pourquoi notre LLL s'arrête vers la
  dimension 30 et pourquoi il faut passer à BKZ au-delà.
- **Seuils** : voir §4.2.
- **Temps** : voir §4.3.
- **Tests** : `15 passed in ~42s`.

## 7. Limites et pistes

- **La partie BKZ n'est pas couverte en Python pur.** Pour `B ≤ ~10` (réseau de
  dimension 40 à 130), notre LLL est trop lent ; il faudrait BKZ.
  `attack(..., reducer=...)` est prêt à recevoir fpylll, qui ne s'installe pas sous
  Windows ici. C'est la première chose à brancher (sous Linux ou WSL).
- **Extensions du sujet non traitées** : reproduire CVE-2024-31497 (P-521, 9 bits
  nuls), l'attaque de Bleichenbacher par Fourier pour 1 ou 2 bits, l'étude fine de
  la robustesse au bruit, et la comparaison de la taille de bloc BKZ avec
  l'estimateur de réseau.
- **La fuite par le temps est simulée.** Les durées viennent d'un modèle (longueur
  du nonce plus un bruit), pas d'un vrai oscilloscope. Mesurer de vraies durées
  reste une piste.
- **La tolérance aux erreurs de tri.** Notre attaque par le temps demande que tous
  les nonces gardés respectent la borne. Une version qui écarte les équations
  aberrantes serait plus robuste au bruit.

## 8. Répartition du travail et références

_(Répartition à remplir par le groupe.)_

**Références** (on cite la séance concernée, pas de copie du cours) :

- Boneh, Venkatesan, « Hardness of computing the most significant bits of secret
  keys in Diffie-Hellman… », CRYPTO 1996 (le problème du nombre caché).
- Nguyen, Shparlinski, « The insecurity of the Digital Signature Algorithm with
  partially known nonces », J. Cryptology 2002.
- Moghimi et al., « TPM-Fail », USENIX Security 2020 ; Jancar et al., « Minerva »,
  2020 ; CVE-2024-31497 (PuTTY).
- RFC 6979, « Deterministic Usage of DSA and ECDSA ».
- H. Cohen, *A Course in Computational Algebraic Number Theory*, algorithme 2.6.3
  (LLL entier). Séances 2 et 4 du cours (réseaux, LLL/BKZ, ECDSA).
- Dépôt de référence : https://github.com/daedalus/BreakingECDSAwithLLL
