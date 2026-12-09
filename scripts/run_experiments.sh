#!/usr/bin/env bash
# Lance toute la campagne : 4 configurations x N repetitions (defaut 3).
# Usage : bash scripts/run_experiments.sh [N]
set -euo pipefail
cd "$(dirname "$0")/.."
N="${1:-3}"
rm -f results/metrics/generation_log.csv
for r in $(seq 1 "$N"); do
  bash scripts/run_all.sh zero_shot   "zero_shot_r$r"      0
  bash scripts/run_all.sh few_shot    "few_shot_r$r"       0
  bash scripts/run_all.sh constrained "constrained_r$r"    0
  bash scripts/run_all.sh constrained "constrained_fb_r$r" 3
done
echo "Campagne terminee. Lancez : python src/plot_results.py"
