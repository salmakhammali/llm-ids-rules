"""Lance la boucle generer -> valider -> corriger pour chaque type d'attaque
(data/attacks.json), puis evalue les regles obtenues.

Exemple : python src/run_all.py --strategy constrained --run constrained_fb_r1 --max-iter 3
"""
import argparse
import json
import shutil
import subprocess
import sys
import time

from extract_features import summarize
from feedback_loop import log_row, run_loop
from utils import PCAP_DIR, ROOT

if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--strategy", required=True, choices=["zero_shot", "few_shot", "constrained"])
    p.add_argument("--run", required=True)
    p.add_argument("--max-iter", type=int, default=3)
    p.add_argument("--pause", type=float, default=5.0,
                   help="secondes entre deux types (limite de debit de l'API gratuite)")
    p.add_argument("--no-eval", action="store_true")
    a = p.parse_args()

    attacks = json.loads((ROOT / "data" / "attacks.json").read_text(encoding="utf-8"))
    out_dir = ROOT / "rules" / "generated" / a.run
    shutil.rmtree(out_dir, ignore_errors=True)      # repartir d'un dossier propre
    out_dir.mkdir(parents=True)

    for i, (attack_type, spec) in enumerate(attacks.items()):
        pcap = PCAP_DIR / "attack" / spec["pcap"]
        features = summarize(pcap) if pcap.exists() else None
        if features is None:
            print(f"! {pcap} absent : generation sans resume de trafic")
        t0 = time.time()
        rule, ok, iters, err = run_loop(a.strategy, features, spec["description"],
                                        spec["sid"], a.max_iter)
        suffix = ".rules" if ok else ".rules.invalid"
        (out_dir / f"{attack_type}{suffix}").write_text(rule + "\n", encoding="utf-8")
        log_row([a.run, attack_type, a.strategy, ok, iters, rule])
        print(f"[{a.run}] {attack_type:<15} valide={ok} corrections={iters} "
              f"({time.time() - t0:.0f}s)\n   {rule}")
        if err and not ok:
            print("   derniere erreur :", err.splitlines()[-1] if err else "")
        if i < len(attacks) - 1:
            time.sleep(a.pause)

    if not a.no_eval:
        subprocess.run([sys.executable, str(ROOT / "src" / "evaluate.py"),
                        "--rules-dir", str(out_dir), "--run", a.run], check=True)
