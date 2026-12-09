#!/usr/bin/env bash
# Telecharge les regles publiques Emerging Threats Open pour la version de
# Suricata installee, dans rules/et_open/ (non versionne : voir .gitignore).
set -euo pipefail
cd "$(dirname "$0")/.."
VER=$(suricata -V | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)
URL="https://rules.emergingthreats.net/open/suricata-${VER}/emerging.rules.tar.gz"
echo "Telechargement : $URL"
TMP=$(mktemp -d)
curl -fsSL "$URL" -o "$TMP/et.tar.gz" || {
  echo "Version $VER introuvable, essai avec suricata-7.0.0"
  curl -fsSL "https://rules.emergingthreats.net/open/suricata-7.0.0/emerging.rules.tar.gz" -o "$TMP/et.tar.gz"; }
tar -xzf "$TMP/et.tar.gz" -C "$TMP"
rm -f rules/et_open/*.rules
cp "$TMP"/rules/emerging-*.rules rules/et_open/
date -u +"%Y-%m-%dT%H:%MZ $URL" > rules/et_open/SOURCE.txt
echo "$(ls rules/et_open/*.rules | wc -l) fichiers, $(cat rules/et_open/*.rules | grep -c '^alert') regles actives"
