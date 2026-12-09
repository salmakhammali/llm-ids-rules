#!/usr/bin/env bash
# Installe les outils systeme et l'environnement Python (Ubuntu/Debian/Kali).
set -euo pipefail
cd "$(dirname "$0")/.."
sudo apt-get update
sudo apt-get install -y suricata tshark nmap tcpdump curl openssh-client python3-venv
python3 -m venv .venv
. .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
[ -f .env ] || cp .env.example .env
suricata -V
echo "OK. Pensez a renseigner GEMINI_API_KEY dans .env puis : source .venv/bin/activate"
