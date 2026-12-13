from noncebreaker.curve import N, ORDER_BITS
from noncebreaker.ecdsa_victim import ECDSAVictim
from noncebreaker.hnp import reduce_signature


def _effective_nonce(sig, model, B):
    ell = ORDER_BITS - B
    if model == "msb_zero":
        return sig.k
    if model == "msb_known":
        return sig.k - (sig.leak << ell)
    if model == "lsb_known":
        return (sig.k - sig.leak) * pow(1 << B, -1, N) % N


def test_reduction_is_consistent_all_models():
    v = ECDSAVictim()
    B = 16
    for model in ("msb_zero", "msb_known", "lsb_known"):
        sig = v.sign(b"hello", model=model, B=B)
        smp = reduce_signature(sig, model, B)
        k_eff = _effective_nonce(sig, model, B)
        # a + t d == k_eff (mod n), et k_eff tient sur ell bits.
        assert (smp.a + smp.t * v.d) % N == k_eff % N
        assert k_eff < (1 << (ORDER_BITS - B))
