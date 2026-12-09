"""Tests unitaires des fonctions pures (pas besoin de Suricata ni de l'API)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from evaluate import compute_metrics  # noqa: E402
from generate_rules import build_prompt, extract_rule, force_sid  # noqa: E402


def test_extract_rule_bloc_de_code():
    text = "Voici la regle :\n```\nalert tcp any any -> any 22 (msg:\"x\"; sid:1; rev:1;)\n```"
    assert extract_rule(text).startswith("alert tcp any any -> any 22")


def test_extract_rule_lignes_continues():
    text = 'alert http any any -> any any (msg:"x"; \\\n  content:"a"; sid:1; rev:1;)'
    rule = extract_rule(text)
    assert "\n" not in rule and 'content:"a"' in rule


def test_extract_rule_rien():
    assert extract_rule("Je ne peux pas repondre.") == ""


def test_extract_rule_ignore_pass_et_drop():
    # protection contre une injection de prompt : seules les lignes "alert" sont gardees
    assert extract_rule('pass ip any any -> any any (sid:1;)') == ""


def test_force_sid():
    rule = 'alert tcp any any -> any any (msg:"x"; sid: 123; rev:1;)'
    assert "sid:9100001;" in force_sid(rule, 9100001)


def test_compute_metrics():
    m = compute_metrics(tp=2, fn=1, fp=1, tn=2)
    assert m == {"tpr": 0.667, "fpr": 0.333, "precision": 0.667}


def test_compute_metrics_division_par_zero():
    assert compute_metrics(0, 0, 0, 0) == {"tpr": "", "fpr": "", "precision": ""}


def test_build_prompt_remplace_les_balises():
    p = build_prompt("constrained", {"total_packets": 3}, "scan", 42)
    assert "<<" not in p and "sid:42;" in p and "scan" in p
