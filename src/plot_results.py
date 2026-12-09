"""Agrege les CSV de results/metrics/ et trace les graphiques de comparaison.

Sorties :
  results/summary.csv            une ligne par famille de run (moyennes)
  results/summary_by_type.csv    TPR / FPR par type d'attaque et par famille
  results/summary.md             tableau Markdown pret a coller dans le rapport
  results/figures/*.png          graphiques

Les repetitions d'un meme run (ex. zero_shot_r1, zero_shot_r2) sont regroupees
dans une famille (zero_shot) et moyennees.
"""
import re

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd

from utils import ROOT

METRICS = ROOT / "results" / "metrics"
FIG = ROOT / "results" / "figures"
OUT = ROOT / "results"

ORDER = ["manual", "et_open", "zero_shot", "few_shot", "constrained", "constrained_fb"]
LABELS = {"manual": "Manuel (humain)", "et_open": "ET Open",
          "zero_shot": "Zero-shot", "few_shot": "Few-shot",
          "constrained": "Contraint", "constrained_fb": "Contraint\n+ correction"}
BLUE, AQUA, ORANGE = "#257de0", "#00b894", "#f47230"
GRAY_TXT, GRID, AXIS = "#444444", "#e7e7e7", "#c2c2c2"

plt.rcParams.update({
    "font.size": 10, "axes.edgecolor": AXIS, "axes.labelcolor": GRAY_TXT,
    "xtick.color": GRAY_TXT, "ytick.color": GRAY_TXT, "axes.spines.top": False,
    "axes.spines.right": False, "figure.dpi": 150,
})


def family(run):
    return re.sub(r"_r\d+$", "", str(run))


def ordered(fams):
    known = [f for f in ORDER if f in fams]
    return known + sorted(f for f in fams if f not in known)


def load_metrics():
    frames = []
    for f in sorted(METRICS.glob("*.csv")):
        if f.name == "generation_log.csv" or f.name.endswith("_signatures.csv"):
            continue
        df = pd.read_csv(f)
        if df.empty:
            continue
        if "valid" not in df.columns:
            df["valid"] = True
        frames.append(df)
    if not frames:
        raise SystemExit("Aucun CSV de metriques dans results/metrics/")
    df = pd.concat(frames, ignore_index=True)
    df["family"] = df["run"].map(family)
    for c in ("tpr", "fpr", "precision"):
        df[c] = pd.to_numeric(df[c], errors="coerce")
    return df


def load_log():
    f = METRICS / "generation_log.csv"
    if not f.exists():
        return None
    log = pd.read_csv(f)
    log["family"] = log["run"].map(family)
    log["valid"] = log["valid"].astype(str).str.lower() == "true"
    return log


def summarize(df, log):
    g = df.groupby("family")
    s = pd.DataFrame({
        "runs": g["run"].nunique(),
        "tpr_moyen": g["tpr"].mean().round(3),
        "fpr_moyen": g["fpr"].mean().round(3),
        "precision_moyenne": g["precision"].mean().round(3),
        "regles_evaluees": g.size(),
    })
    if log is not None:
        lg = log.groupby("family")
        s["validite_1er_essai"] = (lg.apply(lambda x: ((x["valid"]) & (x["iterations"] == 0)).mean())).round(3)
        s["validite_finale"] = lg["valid"].mean().round(3)
        s["corrections_moyennes"] = lg["iterations"].mean().round(2)
    s = s.reindex(ordered(s.index))
    return s


def bar_panel(ax, fams, values, title, color, ymax=1.0):
    x = range(len(fams))
    bars = ax.bar(x, values, width=0.55, color=color, zorder=2)
    for b, v in zip(bars, values):
        if pd.notna(v):
            ax.text(b.get_x() + b.get_width() / 2, v + 0.02, f"{v:.2f}",
                    ha="center", va="bottom", fontsize=9, color=GRAY_TXT)
    ax.set_xticks(list(x))
    ax.set_xticklabels([LABELS.get(f, f) for f in fams], fontsize=8.5)
    ax.set_ylim(0, ymax * 1.12)
    ax.set_title(title, loc="left", fontsize=11, color="#111111")
    ax.yaxis.grid(True, color=GRID, zorder=0)
    ax.set_axisbelow(True)


def plot_tpr_fpr(s):
    fams = list(s.index)
    fig, axes = plt.subplots(1, 2, figsize=(11, 4))
    bar_panel(axes[0], fams, s["tpr_moyen"].values, "Taux de détection moyen (TPR, plus haut = mieux)", BLUE)
    bar_panel(axes[1], fams, s["fpr_moyen"].values, "Taux de faux positifs moyen (FPR, plus bas = mieux)", ORANGE)
    fig.tight_layout()
    fig.savefig(FIG / "tpr_fpr_par_strategie.png")
    plt.close(fig)


def plot_heatmap(df):
    piv = df.groupby(["attack_type", "family"])["tpr"].mean().unstack()
    piv = piv[ordered(piv.columns)]
    fig, ax = plt.subplots(figsize=(1.4 * len(piv.columns) + 2.5, 0.6 * len(piv) + 1.6))
    im = ax.imshow(piv.values, cmap="Blues", vmin=0, vmax=1, aspect="auto")
    ax.set_xticks(range(len(piv.columns)))
    ax.set_xticklabels([LABELS.get(c, c).replace("\n", " ") for c in piv.columns],
                       rotation=20, ha="right", fontsize=9)
    ax.set_yticks(range(len(piv.index)))
    ax.set_yticklabels(piv.index, fontsize=9)
    for i in range(piv.shape[0]):
        for j in range(piv.shape[1]):
            v = piv.values[i, j]
            if pd.notna(v):
                ax.text(j, i, f"{v:.2f}", ha="center", va="center", fontsize=9,
                        color="white" if v > 0.6 else "#111111")
    ax.set_title("TPR par type d'attaque et par stratégie", loc="left", fontsize=11)
    for sp in ax.spines.values():
        sp.set_visible(False)
    fig.colorbar(im, ax=ax, fraction=0.03, pad=0.02)
    fig.tight_layout()
    fig.savefig(FIG / "tpr_par_type.png")
    plt.close(fig)
    return piv


def plot_validity(s):
    if "validite_1er_essai" not in s.columns:
        return
    v = s.dropna(subset=["validite_1er_essai"])
    if v.empty:
        return
    fams = list(v.index)
    first = v["validite_1er_essai"].values
    final = v["validite_finale"].values
    fixed = final - first
    invalid = 1 - final
    fig, ax = plt.subplots(figsize=(7.5, 4))
    x = range(len(fams))
    ax.bar(x, first, width=0.55, color=BLUE, label="Valide du 1er coup", zorder=2)
    ax.bar(x, fixed, width=0.55, bottom=first, color=AQUA, label="Valide après correction",
           zorder=2, edgecolor="white", linewidth=2)
    ax.bar(x, invalid, width=0.55, bottom=final, color="#d9d9d9", label="Toujours invalide",
           zorder=2, edgecolor="white", linewidth=2)
    for i, f in enumerate(final):
        ax.text(i, 1.03, f"{f:.0%}", ha="center", fontsize=9, color=GRAY_TXT)
    ax.set_xticks(list(x))
    ax.set_xticklabels([LABELS.get(f, f) for f in fams], fontsize=9)
    ax.set_ylim(0, 1.15)
    ax.set_ylabel("Part des règles générées")
    ax.set_title("Validité syntaxique des règles générées (suricata -T)", loc="left", fontsize=11)
    ax.legend(frameon=False, fontsize=8.5, loc="upper center", bbox_to_anchor=(0.5, -0.12), ncol=3)
    ax.yaxis.grid(True, color=GRID, zorder=0)
    fig.tight_layout()
    fig.savefig(FIG / "validite_syntaxique.png")
    plt.close(fig)


def to_markdown(s):
    cols = list(s.columns)
    lines = ["| Strategie | " + " | ".join(cols) + " |",
             "|---|" + "---|" * len(cols)]
    for fam, row in s.iterrows():
        vals = ["" if pd.isna(row[c]) else str(row[c]) for c in cols]
        lines.append(f"| {LABELS.get(fam, fam).replace(chr(10), ' ')} | " + " | ".join(vals) + " |")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    FIG.mkdir(parents=True, exist_ok=True)
    df = load_metrics()
    log = load_log()
    s = summarize(df, log)
    s.to_csv(OUT / "summary.csv")
    piv = plot_heatmap(df)
    piv.to_csv(OUT / "summary_by_type.csv")
    plot_tpr_fpr(s)
    plot_validity(s)
    (OUT / "summary.md").write_text(to_markdown(s), encoding="utf-8")
    print(s.to_string())
    print("\nTPR par type :\n", piv.round(2).to_string())
    print("\nFigures ecrites dans", FIG)
