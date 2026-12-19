"""Arithmetique de la courbe P-256 (coordonnees jacobiennes) et multiplications scalaires.

Trois multiplications scalaires :
  - double_and_add        : version naive du cours, nombre d'additions = poids de Hamming ;
  - double_and_add_always : une addition a chaque bit (factice si le bit vaut 0), mais la boucle
                            s'arrete au bit de poids fort de k : la duree revele la longueur de k ;
  - montgomery_ladder     : echelle de Montgomery a nombre d'iterations fixe (correction).
"""

# Parametres FIPS 186-4 / SEC 2 de P-256
P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
A = P - 3
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
G = (GX, GY)
NBITS = 256

INF = None  # point a l'infini (affine)


def is_on_curve(pt):
    if pt is INF:
        return True
    x, y = pt
    return (y * y - (x * x * x + A * x + B)) % P == 0


# ---- coordonnees jacobiennes : (X, Y, Z) represente (X/Z^2, Y/Z^3) ; Z = 0 pour l'infini ----

def to_jac(pt):
    if pt is INF:
        return (1, 1, 0)
    return (pt[0], pt[1], 1)


def from_jac(J):
    X, Y, Z = J
    if Z == 0:
        return INF
    zi = pow(Z, -1, P)
    zi2 = zi * zi % P
    return (X * zi2 % P, Y * zi2 * zi % P)


def jdouble(J):
    X, Y, Z = J
    if Z == 0 or Y == 0:
        return (1, 1, 0)
    # a = -3 : M = 3(X - Z^2)(X + Z^2)
    Z2 = Z * Z % P
    M = 3 * (X - Z2) * (X + Z2) % P
    Y2 = Y * Y % P
    S = 4 * X * Y2 % P
    X3 = (M * M - 2 * S) % P
    Y3 = (M * (S - X3) - 8 * Y2 * Y2) % P
    Z3 = 2 * Y * Z % P
    return (X3, Y3, Z3)


def jadd(J1, J2):
    X1, Y1, Z1 = J1
    X2, Y2, Z2 = J2
    if Z1 == 0:
        return J2
    if Z2 == 0:
        return J1
    Z1s = Z1 * Z1 % P
    Z2s = Z2 * Z2 % P
    U1 = X1 * Z2s % P
    U2 = X2 * Z1s % P
    S1 = Y1 * Z2s * Z2 % P
    S2 = Y2 * Z1s * Z1 % P
    if U1 == U2:
        if S1 != S2:
            return (1, 1, 0)
        return jdouble(J1)
    H = (U2 - U1) % P
    R = (S2 - S1) % P
    H2 = H * H % P
    H3 = H * H2 % P
    U1H2 = U1 * H2 % P
    X3 = (R * R - H3 - 2 * U1H2) % P
    Y3 = (R * (U1H2 - X3) - S1 * H3) % P
    Z3 = H * Z1 * Z2 % P
    return (X3, Y3, Z3)


def point_add(p1, p2):
    return from_jac(jadd(to_jac(p1), to_jac(p2)))


# ---- multiplications scalaires ----

def double_and_add(k, pt=G):
    """Version naive : une addition seulement quand le bit vaut 1."""
    if k == 0 or pt is INF:
        return INF
    Pj = to_jac(pt)
    R = Pj
    for i in range(k.bit_length() - 2, -1, -1):
        R = jdouble(R)
        if (k >> i) & 1:
            R = jadd(R, Pj)
    return from_jac(R)


def double_and_add_always(k, pt=G):
    """Une addition a chaque bit, mais la boucle part du bit de poids fort de k.
    Nombre d'iterations = k.bit_length() - 1 : c'est la fuite exploitee (Minerva)."""
    if k == 0 or pt is INF:
        return INF
    Pj = to_jac(pt)
    R = Pj
    for i in range(k.bit_length() - 2, -1, -1):
        R = jdouble(R)
        T = jadd(R, Pj)
        if (k >> i) & 1:
            R = T
    return from_jac(R)


def montgomery_ladder(k, pt=G, n=N):
    """Echelle de Montgomery a nombre d'iterations fixe.

    On remplace k par k + n ou k + 2n pour que le scalaire ait toujours exactement
    NBITS + 1 bits : k.(pt) ne change pas (n.pt = O), et la boucle fait toujours NBITS tours.
    Sans cette etape, les premiers tours manipuleraient le point a l'infini, plus rapide a
    traiter, et la longueur de k fuirait encore."""
    if pt is INF:
        return INF
    kk = k + n
    if kk.bit_length() <= NBITS:
        kk += n
    assert kk.bit_length() == NBITS + 1
    R0 = to_jac(pt)
    R1 = jdouble(R0)
    for i in range(NBITS - 1, -1, -1):
        if (kk >> i) & 1:
            R0 = jadd(R0, R1)
            R1 = jdouble(R1)
        else:
            R1 = jadd(R0, R1)
            R0 = jdouble(R0)
    return from_jac(R0)


def scalar_mult(k, pt=G):
    """Multiplication rapide de reference (pour la verification et l'attaquant)."""
    return double_and_add(k % N, pt)


MULTS = {
    "naive": double_and_add,
    "leaky": double_and_add_always,
    "ladder": montgomery_ladder,
}
