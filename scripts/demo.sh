#!/usr/bin/env bash
# Demo de soutenance (~1 min) : une regle generee en direct, validee, corrigee
# si besoin, puis evaluee sur les PCAP.
set -euo pipefail
cd "$(dirname "$0")/.."
TYPE="${1:-sql_injection}"
DESC=$(python3 -c "import json;print(json.load(open('data/attacks.json'))['$TYPE']['description'])")
PCAP=$(python3 -c "import json;print(json.load(open('data/attacks.json'))['$TYPE']['pcap'])")
echo "== 1. Resume du trafic ($PCAP) envoye au LLM"
python src/extract_features.py "data/pcap/attack/$PCAP" | head -30
echo; echo "== 2. Generation + validation + correction (strategie constrained)"
python src/feedback_loop.py --attack-type "$TYPE" --description "$DESC" \
  --pcap "data/pcap/attack/$PCAP" --strategy constrained --run demo --max-iter 3
echo; echo "== 3. Evaluation sur tous les PCAP (attaques + trafic normal)"
python src/evaluate.py --rules-dir rules/generated/demo --run demo
