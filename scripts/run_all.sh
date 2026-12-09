#!/usr/bin/env bash
# Usage : bash scripts/run_all.sh <strategie> <nom_du_run> <max_iter>
# Ex.   : bash scripts/run_all.sh constrained constrained_fb_r1 3
set -euo pipefail
cd "$(dirname "$0")/.."
[ $# -eq 3 ] || { echo "Usage : $0 <zero_shot|few_shot|constrained> <run> <max_iter>"; exit 1; }
python src/run_all.py --strategy "$1" --run "$2" --max-iter "$3"
