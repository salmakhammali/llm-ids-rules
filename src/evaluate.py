"""Rejoue les PCAP avec des regles Suricata et calcule TPR / FPR / precision.

Deux modes :
  - par type (defaut) : chaque fichier <type>.rules est rejoue SEUL contre les
    PCAP d'attaque de ce type (positifs) et tous les PCAP benins (negatifs).
    Un fichier <type>.rules.invalid (regle rejetee par Suricata) compte comme
    une detection ratee : TP=0, FN=nb de positifs.
  - global (--global) : tous les fichiers .rules du dossier sont charges
    ENSEMBLE (cas d'un vrai capteur, ex. ET Open). Pour chaque type d'attaque,
    un PCAP est detecte s'il declenche au moins une alerte ; les PCAP benins
    qui declenchent une alerte sont des faux positifs.
"""
import argparse
import csv
import json
import shutil
import tempfile
from collections import Counter
from pathlib import Path

from utils import ROOT, SURICATA_YAML, pcap_path, read_labels, run

COLS = ["run", "attack_type", "rules_file", "valid", "tp", "fn", "fp", "tn",
        "tpr", "fpr", "precision", "alerts_on_benign"]

# Variables reseau pour le rejeu : le trafic du labo est sur 127.0.0.1, qui
# n'appartient pas au HOME_NET par defaut. Sans ces valeurs, les regles du type
# "$EXTERNAL_NET any -> $HOME_NET any" (ET Open) ne pourraient jamais matcher.
NET_VARS = [
    "vars.address-groups.HOME_NET=[127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16]",
    "vars.address-groups.EXTERNAL_NET=any",
    "vars.port-groups.HTTP_PORTS=[80,8000,8080]",
]


def safe_div(a, b):
    return round(a / b, 3) if b else ""


def compute_metrics(tp, fn, fp, tn):
    return {
        "tpr": safe_div(tp, tp + fn),
        "fpr": safe_div(fp, fp + tn),
        "precision": safe_div(tp, tp + fp),
    }


def replay(pcap, rules_file, workdir):
    """Rejoue un PCAP avec UNIQUEMENT ce fichier de regles ; renvoie les signatures declenchees."""
    shutil.rmtree(workdir, ignore_errors=True)
    workdir.mkdir(parents=True)
    cmd = ["suricata", "-c", SURICATA_YAML, "-S", str(rules_file),
           "-r", str(pcap), "-l", str(workdir), "-k", "none"]
    for v in NET_VARS:
        cmd += ["--set", v]
    run(cmd, timeout=600)
    sigs = Counter()
    eve = workdir / "eve.json"
    if eve.exists():
        with open(eve, encoding="utf-8") as f:
            for line in f:
                try:
                    event = json.loads(line)
                except ValueError:
                    continue
                if event.get("event_type") == "alert":
                    sigs[event["alert"].get("signature", "?")] += 1
    return sigs


def count_alerts(pcap, rules_file, workdir):
    return sum(replay(pcap, rules_file, workdir).values())


def present_rows(rows):
    present = [r for r in rows if pcap_path(r).exists()]
    for r in rows:
        if r not in present:
            print(f"! PCAP absent (ignore) : {r['filename']}")
    return present


def evaluate_rules_file(rules_file, rows, workdir):
    attack_type = rules_file.name.split(".")[0]
    valid = not rules_file.name.endswith(".invalid")
    positives = [r for r in rows if r["label"] == "attack" and r["type"] == attack_type]
    negatives = [r for r in rows if r["label"] == "benign"]
    if not positives:
        print(f"! Aucun PCAP d'attaque de type '{attack_type}' dans labels.csv")
        return None
    tp = fn = fp = tn = benign_alerts = 0
    if not valid:
        fn, tn = len(positives), len(negatives)   # regle inutilisable = rien detecte
    else:
        for r in positives:
            n = count_alerts(pcap_path(r), rules_file, workdir)
            tp += int(n > 0)
            fn += int(n == 0)
        for r in negatives:
            n = count_alerts(pcap_path(r), rules_file, workdir)
            fp += int(n > 0)
            tn += int(n == 0)
            benign_alerts += n
    row = {"attack_type": attack_type, "rules_file": rules_file.name, "valid": valid,
           "tp": tp, "fn": fn, "fp": fp, "tn": tn, "alerts_on_benign": benign_alerts}
    row.update(compute_metrics(tp, fn, fp, tn))
    return row


def evaluate_global(rules_dir, rows, workdir, run_name):
    """Charge toutes les regles ensemble ; une ligne par type d'attaque."""
    files = sorted(Path(rules_dir).glob("*.rules"))
    if not files:
        raise SystemExit(f"Aucun fichier .rules dans {rules_dir}")
    with tempfile.NamedTemporaryFile("w", suffix=".rules", delete=False,
                                     encoding="utf-8") as tmp:
        for f in files:
            tmp.write(f.read_text(encoding="utf-8", errors="replace") + "\n")
        merged = Path(tmp.name)

    detail = []   # quelles signatures ont sonne sur quel PCAP
    fired = {}
    for r in rows:
        sigs = replay(pcap_path(r), merged, workdir)
        fired[r["filename"]] = sum(sigs.values())
        for sig, n in sigs.most_common():
            detail.append([run_name, r["filename"], r["label"], sig, n])
        print(f"  {r['filename']:<28} {sum(sigs.values()):>5} alertes")
    merged.unlink()

    negatives = [r for r in rows if r["label"] == "benign"]
    fp = sum(fired[r["filename"]] > 0 for r in negatives)
    tn = len(negatives) - fp
    benign_alerts = sum(fired[r["filename"]] for r in negatives)
    results = []
    for t in sorted({r["type"] for r in rows if r["label"] == "attack"}):
        pos = [r for r in rows if r["label"] == "attack" and r["type"] == t]
        tp = sum(fired[r["filename"]] > 0 for r in pos)
        row = {"run": run_name, "attack_type": t, "rules_file": f"{rules_dir} (global)",
               "valid": True, "tp": tp, "fn": len(pos) - tp, "fp": fp, "tn": tn,
               "alerts_on_benign": benign_alerts}
        row.update(compute_metrics(tp, len(pos) - tp, fp, tn))
        results.append(row)

    out = ROOT / "results" / "metrics" / f"{run_name}_signatures.csv"
    with open(out, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["run", "pcap", "label", "signature", "alerts"])
        w.writerows(detail)
    print("Detail des signatures :", out)
    return results


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--rules-dir", required=True)
    p.add_argument("--run", required=True, help="nom du run (nom du CSV de sortie)")
    p.add_argument("--global", dest="global_mode", action="store_true",
                   help="charger toutes les regles ensemble (ex. ET Open)")
    a = p.parse_args()

    rows = present_rows(read_labels())
    workdir = ROOT / "results" / "tmp" / "eval"
    if a.global_mode:
        results = evaluate_global(a.rules_dir, rows, workdir, a.run)
    else:
        results = []
        files = sorted(Path(a.rules_dir).glob("*.rules")) + \
            sorted(Path(a.rules_dir).glob("*.rules.invalid"))
        for rules_file in files:
            res = evaluate_rules_file(rules_file, rows, workdir)
            if res:
                res["run"] = a.run
                results.append(res)
    for res in results:
        print({k: res[k] for k in ("attack_type", "valid", "tp", "fn", "fp", "tn", "tpr", "fpr")})

    out = ROOT / "results" / "metrics" / f"{a.run}.csv"
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=COLS)
        writer.writeheader()
        writer.writerows(results)
    print("Resultats ecrits dans", out)
