# Generation de signatures IDS Suricata assistee par LLM

A partir d'un PCAP et d'une description d'un comportement reseau, un LLM
(Gemini) propose une regle Suricata. La regle est validee par le moteur
(`suricata -T`), corrigee automatiquement par le LLM en cas d'erreur, puis
evaluee par rejeu de PCAP d'attaque et de trafic normal (TPR, FPR, precision).
On compare 3 strategies de prompt a des regles ecrites a la main et aux regles
publiques ET Open.

## Pipeline

```
PCAP -> extract_features (tshark -> JSON) -> prompt -> LLM -> suricata -T
     -> boucle de correction (max 3) -> rejeu des PCAP -> TPR / FPR -> graphiques
```

## Installation (Ubuntu / Debian / Kali)

```bash
bash scripts/setup_env.sh        # suricata, tshark, nmap, tcpdump + .venv
nano .env                        # renseigner GEMINI_API_KEY
source .venv/bin/activate
```

## Reproduire les resultats

```bash
bash scripts/make_pcaps.sh                                   # 13 PCAP etiquetes (data/labels.csv)
python src/evaluate.py --rules-dir rules/manual --run manual # baseline humaine
bash scripts/run_experiments.sh 3                            # 4 configurations x 3 repetitions
bash scripts/get_et_open.sh                                  # regles ET Open
python src/evaluate.py --rules-dir rules/et_open --run et_open --global
python src/plot_results.py                                   # results/summary.* + results/figures/
pytest -q                                                    # tests unitaires
```

Demo courte : `bash scripts/demo.sh sql_injection`

## Configurations comparees

| Run | Prompt | Corrections |
|---|---|---|
| zero_shot | tache seule | 0 |
| few_shot | + 3 exemples de regles | 0 |
| constrained | + exemples + liste blanche de mots-cles, pas d'IP en dur | 0 |
| constrained_fb | idem | jusqu'a 3 |
| manual | regles ecrites a la main | - |
| et_open | regles publiques Emerging Threats (mode global) | - |

## Structure

- `src/` extraction, generation, validation, boucle, evaluation, graphiques
- `prompts/` strategies de prompt
- `data/labels.csv` etiquettes des PCAP ; `data/attacks.json` descriptions donnees au LLM
- `rules/manual/` baseline ; `rules/generated/<run>/` regles generees ; `rules/et_open/` (non versionne)
- `results/metrics/` CSV par run + `generation_log.csv` ; `results/figures/` graphiques
- `tests/` tests unitaires

## Notes de methode

- Une regle rejetee par Suricata apres les corrections est sauvee en
  `.rules.invalid` et comptee comme detection ratee (TP = 0).
- Le rejeu force `HOME_NET` a inclure 127.0.0.0/8 et `EXTERNAL_NET=any`,
  sinon les regles ET Open ne peuvent pas matcher le trafic local.
- En mode `--global`, toutes les regles sont chargees ensemble : une alerte
  sur un PCAP benin est un faux positif pour tous les types.
- Les PCAP de generation (`data/attacks.json`) servent aussi au test ; les
  variantes `sqli_union_all`, `sqli_boolean`, `sqli_comment_bypass` et
  `nmap_connect_scan` ne sont jamais montrees au LLM (test de generalisation).

## Avertissement

Les attaques sont generees uniquement en local (127.0.0.1) a des fins
pedagogiques.
