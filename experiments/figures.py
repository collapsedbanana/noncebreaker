"""Génère les figures du rapport à partir des JSON produits par les expériences.

Usage : python -u experiments/figures.py
"""
from __future__ import annotations
import json
import math
import os
import random
import sys

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from fractions import Fraction
from noncebreaker.lll import lll_reduce, hermite_factor

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RAP = os.path.join(ROOT, "rapport")
FIG = os.path.join(RAP, "figures")
os.makedirs(FIG, exist_ok=True)


def _load(name):
    path = os.path.join(RAP, name)
    if not os.path.exists(path):
        return None
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def fig_thresholds():
    data = _load("thresholds.json")
    if not data:
        print("pas de thresholds.json, figure sautee")
        return
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11, 4.2))
    # Gauche : taux de reussite par (B, m).
    labels = [f"B={d['B']}\nm={d['m']}" for d in data]
    rates = [d["rate"] * 100 for d in data]
    ax1.bar(range(len(data)), rates, color="#3b6ea5")
    ax1.set_xticks(range(len(data)))
    ax1.set_xticklabels(labels, fontsize=8)
    ax1.set_ylabel("taux de reussite (%)")
    ax1.set_ylim(0, 105)
    ax1.set_title("Reussite de l'attaque (LLL maison)")
    for i, r in enumerate(rates):
        ax1.text(i, r + 2, f"{r:.0f}%", ha="center", fontsize=8)
    # Droite : m utilise vs borne 256/B.
    Bs = sorted({d["B"] for d in data})
    succ_m = []
    for B in Bs:
        ok = [d["m"] for d in data if d["B"] == B and d["rate"] >= 0.5]
        succ_m.append(min(ok) if ok else None)
    ax2.plot(Bs, [math.ceil(256 / B) for B in Bs], "o--", label="borne 256/B", color="#aa3939")
    xs = [B for B, m in zip(Bs, succ_m) if m]
    ys = [m for m in succ_m if m]
    ax2.plot(xs, ys, "s-", label="m suffisant (>=50%)", color="#3b6ea5")
    ax2.set_xlabel("B (bits qui fuient)")
    ax2.set_ylabel("nombre de signatures m")
    ax2.set_title("Signatures necessaires vs borne theorique")
    ax2.legend()
    ax2.grid(alpha=0.3)
    fig.tight_layout()
    fig.savefig(os.path.join(FIG, "seuils.png"), dpi=130)
    plt.close(fig)
    print("figure -> rapport/figures/seuils.png")


def fig_timing():
    data = _load("timing_data.json")
    if not data:
        print("pas de timing_data.json, figure sautee")
        return
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11, 4.2))
    # Gauche : distribution des longueurs de nonce, tout vs selectionne.
    ax1.hist(data["vulnerable_bitlens"], bins=40, color="#cccccc",
             label="tous les nonces")
    ax1.hist(data["selected_bitlens"], bins=20, color="#aa3939",
             label="selectionnes (plus rapides)")
    ax1.set_xlabel("longueur du nonce (bits)")
    ax1.set_ylabel("effectif")
    ax1.set_title("La fuite temporelle isole les nonces courts")
    ax1.legend(fontsize=8)
    # Droite : durees vulnerable vs corrige.
    ax2.hist(data["vulnerable_durations"], bins=50, alpha=0.7, color="#3b6ea5",
             label="double-and-add (fuit)")
    fixed = data.get("fixed_durations")
    if fixed:
        ax2.hist(fixed, bins=50, alpha=0.7, color="#2e8b57",
                 label="ladder Montgomery (constant)")
    ax2.set_xlabel("duree observee")
    ax2.set_ylabel("effectif")
    ax2.set_title("Duree : avant / apres correction")
    ax2.legend(fontsize=8)
    fig.tight_layout()
    fig.savefig(os.path.join(FIG, "timing.png"), dpi=130)
    plt.close(fig)
    print("figure -> rapport/figures/timing.png")


def fig_hermite():
    random.seed(7)
    dims = [5, 10, 15, 20, 25]
    roots = []
    for n in dims:
        hs = []
        for _ in range(2):
            M = [[random.randint(-1000, 1000) for _ in range(n)] for _ in range(n)]
            hs.append(hermite_factor(lll_reduce(M, Fraction(99, 100))))
        roots.append((sum(hs) / len(hs)) ** (1.0 / n))
    fig, ax = plt.subplots(figsize=(6, 4))
    ax.plot(dims, roots, "o-", color="#3b6ea5", label="LLL maison")
    ax.axhline(1.0219, color="#aa3939", ls="--", label="heuristique 1.0219")
    ax.set_xlabel("dimension n")
    ax.set_ylabel("facteur de Hermite ^ (1/n)")
    ax.set_title("Validation du LLL maison (sans fpylll)")
    ax.legend()
    ax.grid(alpha=0.3)
    fig.tight_layout()
    fig.savefig(os.path.join(FIG, "hermite.png"), dpi=130)
    plt.close(fig)
    print("figure -> rapport/figures/hermite.png")


def build_all():
    fig_thresholds()
    fig_timing()
    fig_hermite()


if __name__ == "__main__":
    build_all()
