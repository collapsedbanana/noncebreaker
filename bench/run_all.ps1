# Relance toutes les mesures du rapport (tableau 1, figures 3 et 4).
# Usage : depuis la racine du depot, avec l'environnement Python actif
#   $env:PYTHONPATH = (Get-Location).Path ; .\bench\run_all.ps1
$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force results | Out-Null
$lllm = 30,32,34,36,38,40,42,44,46,48,50,55,60,65,70,75,80,90,100,120,150,200
python -u -m bench.sweep --B 8 7 6 5 4 3 2 --algos lll --m $lllm --keys 20 --out results/sweep_lll.jsonl
python -u -m bench.sweep --B 8 --algos bkz20 bkz30 --m 30 32 33 34 35 36 --keys 20 --out results/sweep_bkz.jsonl
python -u -m bench.sweep --B 7 --algos bkz20 bkz30 --m 34 36 38 40 42 --keys 20 --out results/sweep_bkz.jsonl
python -u -m bench.sweep --B 6 --algos bkz20 bkz30 --m 40 42 44 46 48 50 --keys 20 --out results/sweep_bkz.jsonl
python -u -m bench.sweep --B 5 --algos bkz20 bkz30 --m 46 50 55 60 65 70 --keys 20 --out results/sweep_bkz.jsonl
python -u -m bench.sweep --B 4 --algos bkz20 bkz30 --m 70 80 90 100 110 --keys 20 --out results/sweep_bkz.jsonl
python -u -m bench.sweep --B 3 --algos bkz20 bkz30 --m 100 130 --keys 20 --out results/sweep_bkz.jsonl
python -u -m bench.sweep --B 2 --algos bkz20 bkz30 --m 140 --keys 20 --out results/sweep_bkz.jsonl
python -u -m bench.noise_sweep --keys 20 --n 4000 --out results/noise.jsonl
