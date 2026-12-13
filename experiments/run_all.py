"""Lance les deux expériences longues l'une après l'autre (pour un seul run en
arrière-plan), puis génère les figures.

Usage : python -u experiments/run_all.py
"""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import experiments.thresholds as thresholds
import experiments.timing_demo as timing_demo
import experiments.figures as figures

if __name__ == "__main__":
    t0 = time.time()
    print(">>> Seuils", flush=True)
    thresholds.run()
    print(f">>> Seuils finis en {time.time()-t0:.0f}s\n", flush=True)
    t1 = time.time()
    print(">>> Attaque temporelle", flush=True)
    timing_demo.main()
    print(f">>> Timing fini en {time.time()-t1:.0f}s\n", flush=True)
    print(">>> Figures", flush=True)
    figures.build_all()
    print(f">>> TOUT fini en {time.time()-t0:.0f}s", flush=True)
