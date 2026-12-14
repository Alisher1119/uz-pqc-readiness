"""Figures for scan_v1 from the public aggregate tables in results/analysis/ (no per-domain data).

Run:  python -I src/analysis/figures.py
Out:  results/figures/fig{1..4}_*.png and .svg
  1. PQ key exchange by sector, Wilson 95% CIs
  2. Security posture by hosting group (PQ, TLS 1.0, RSA leaf certificate, DNSSEC)
  3. Provider leverage curve (upper bound)
  4. Odds ratios of PQ adoption, logit on sector + hosting (SE clustered by ASN)
"""
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[2]
IN = ROOT / "results" / "analysis"
OUT = ROOT / "results" / "figures"

# Reference palette (light). Hosting groups use the first three categorical slots, which validate all-pairs.
SURFACE, INK, INK2, MUTED, GRID, AXIS = "#fcfcfb", "#0b0b0b", "#52514e", "#898781", "#e1e0d9", "#c3c2b7"
HOSTING = {"Uzbek": "#2a78d6", "foreign": "#eb6834", "Cloudflare": "#1baf7a"}
HOSTING_LABEL = {"Uzbek": "Uzbek networks", "foreign": "Other foreign networks", "Cloudflare": "Cloudflare"}
SERIES = "#2a78d6"
SECTOR_LABEL = {
    "bank": "Banks", "government": "Government", "payments_fintech": "Payments & fintech",
    "telecom_isp_hosting": "Telecom, ISP & hosting", "university": "Universities", "school_edtech": "Schools & edtech",
    "media_news": "Media & news", "ecommerce_retail": "E-commerce & retail", "health": "Health",
    "other_business": "Other business", "ngo_other": "NGO & other", "unclear": "Sector unclear",
}
SOURCE = "Source: TLS probes of 772 .uz domains, 12 Dec 2026 (scan_v1). Bars and whiskers: Wilson 95% intervals."

plt.rcParams.update({
    "font.family": "sans-serif", "font.sans-serif": ["Segoe UI", "Arial", "DejaVu Sans"], "font.size": 9,
    "figure.facecolor": SURFACE, "axes.facecolor": SURFACE, "savefig.facecolor": SURFACE,
    "axes.edgecolor": AXIS, "axes.labelcolor": INK2, "axes.titlecolor": INK, "axes.titlesize": 10,
    "xtick.color": MUTED, "ytick.color": INK2, "xtick.labelcolor": INK2, "ytick.labelcolor": INK2,
    "axes.spines.top": False, "axes.spines.right": False, "axes.grid": False,
    "grid.color": GRID, "grid.linewidth": 0.6, "svg.fonttype": "none",
})


def _clip(s):
    return s.clip(lower=0, upper=100)  # Wilson bounds are written with float noise, e.g. -0.0


def _finish(fig, name, title, subtitle, source=SOURCE):
    fig.suptitle(title, x=0.01, ha="left", y=0.995, fontsize=12, fontweight="semibold", color=INK)
    fig.text(0.01, 0.935, subtitle, ha="left", va="top", fontsize=9, color=INK2)
    fig.text(0.01, 0.01, source, ha="left", va="bottom", fontsize=7.5, color=MUTED)
    OUT.mkdir(parents=True, exist_ok=True)
    for ext in ("png", "svg"):
        fig.savefig(OUT / f"{name}.{ext}", dpi=200)
    plt.close(fig)
    print("wrote", OUT / f"{name}.png")


def _xgrid(ax, ticks):
    ax.set_xticks(ticks)
    ax.grid(axis="x")
    ax.set_axisbelow(True)
    ax.tick_params(axis="y", length=0)
    ax.spines["left"].set_visible(False)


def fig1_sector():
    t = pd.read_csv(IN / "by_sector.csv")
    allrow = t[t.sector == "All"].iloc[0]
    t = t[(t.sector != "All") & (t.n_reachable >= 10)].sort_values("pq_pct")
    y = np.arange(len(t))
    fig, ax = plt.subplots(figsize=(7.2, 4.6))
    fig.subplots_adjust(left=0.27, right=0.88, top=0.84, bottom=0.14)
    ax.axvline(allrow.pq_pct, color=MUTED, lw=1, ls=(0, (3, 3)), zorder=1)
    ax.text(allrow.pq_pct + 1, len(t) - 0.35, f"All reachable: {allrow.pq_pct:.0f}%", color=INK2, fontsize=8,
            ha="left", va="bottom")
    ax.hlines(y, _clip(t.pq_lo), _clip(t.pq_hi), color=SERIES, lw=2, alpha=0.45, zorder=2)
    ax.scatter(t.pq_pct, y, s=34, color=SERIES, edgecolor=SURFACE, linewidth=1.5, zorder=3, clip_on=False)
    ax.set_yticks(y, [f"{SECTOR_LABEL.get(s, s)}  (n={n})" for s, n in zip(t.sector, t.n_reachable)])
    ax.set_xlim(0, 100)
    ax.set_ylim(-0.6, len(t) - 0.1)
    _xgrid(ax, range(0, 101, 20))
    ax.set_xlabel("Sites that negotiate X25519MLKEM768 (%)")
    for yi, (p, k, n) in enumerate(zip(t.pq_pct, t.pq_k, t.n_reachable)):  # value column at the right, table-like
        ax.text(1.02, yi, f"{p:.0f}%  ({k}/{n})", transform=ax.get_yaxis_transform(), va="center", fontsize=8, color=INK2)
    _finish(fig, "fig1_pq_by_sector", "Post-quantum key exchange by sector",
            "Share of reachable .uz sites that negotiate hybrid ML-KEM. Sectors with fewer than 10 reachable sites are omitted.",
            SOURCE.replace("Bars and whiskers", "Lines"))


def fig2_hosting():
    t = pd.read_csv(IN / "by_hosting.csv").set_index("hosting")
    order = ["Uzbek", "foreign", "Cloudflare"]
    metrics = [("pq", "Post-quantum\nkey exchange"), ("tls10", "Accepts\nTLS 1.0"), ("rsa", "RSA leaf\ncertificate"),
               ("dnssec", "DNSSEC\nsigned")]
    fig, axes = plt.subplots(1, 4, figsize=(9.6, 3.5), sharey=True)
    fig.subplots_adjust(left=0.2, right=0.985, top=0.74, bottom=0.17, wspace=0.12)
    y = np.arange(len(order))[::-1]
    for ax, (m, title) in zip(axes, metrics):
        v = t.loc[order, f"{m}_pct"]
        lo, hi = _clip(t.loc[order, f"{m}_lo"]), _clip(t.loc[order, f"{m}_hi"])
        ax.barh(y, v, height=0.56, color=[HOSTING[h] for h in order], edgecolor=SURFACE, linewidth=2, zorder=2)
        ax.errorbar(v, y, xerr=[v - lo, hi - v], fmt="none", ecolor=INK2, elinewidth=1, capsize=2.5, zorder=3)
        for yi, vi, hii in zip(y, v, hi):  # value just past the whisker; axis runs to 118 so 100% labels fit
            ax.text(hii + 2.5, yi, f"{vi:.0f}%", va="center", ha="left", fontsize=8, color=INK, zorder=4)
        ax.set_title(title, loc="left", fontsize=9.5, color=INK, pad=6)
        ax.set_xlim(0, 118)
        ax.spines["bottom"].set_bounds(0, 100)
        _xgrid(ax, [0, 50, 100])
    axes[0].set_yticks(y, [f"{HOSTING_LABEL[h]}  (n={t.loc[h, 'n_reachable']})" for h in order])
    _finish(fig, "fig2_posture_by_hosting", "Hosting network and TLS posture",
            "Share of reachable sites per hosting group (origin ASN of the first A record).")


def fig3_leverage():
    t = pd.read_csv(IN / "leverage_curve.csv")
    t = t[t.scope == "Uzbek ASNs"].sort_values("k")
    fig, ax = plt.subplots(figsize=(7.2, 4.2))
    fig.subplots_adjust(left=0.1, right=0.96, top=0.8, bottom=0.17)
    ax.plot(t.k, t.coverage_pct, color=SERIES, lw=2, zorder=2)
    ax.scatter(t.k, t.coverage_pct, s=30, color=SERIES, edgecolor=SURFACE, linewidth=1.5, zorder=3)
    first, one, last = t.iloc[0], t.iloc[1], t.iloc[-1]
    ax.annotate(f"Today: {first.coverage_pct:.0f}%", (first.k, first.coverage_pct), xytext=(8, -4),
                textcoords="offset points", fontsize=8.5, color=INK, va="top")
    ax.annotate(f"+{one.provider}: {one.coverage_pct:.1f}%\n({one.added:.0f} more sites)", (one.k, one.coverage_pct),
                xytext=(10, -2), textcoords="offset points", fontsize=8.5, color=INK, va="top")
    ax.annotate(f"Top {last.k:.0f}: {last.coverage_pct:.0f}%", (last.k, last.coverage_pct), xytext=(0, 9),
                textcoords="offset points", fontsize=8.5, color=INK, ha="right")
    ax.set_xticks(t.k)
    ax.set_xlim(-0.3, t.k.max() + 0.3)
    lo = int(first.coverage_pct // 10 * 10) - 10  # room for the "Today" label under the first point
    ax.set_ylim(lo, 85)
    ax.set_yticks(range(lo, 86, 10))
    ax.grid(axis="y")
    ax.set_axisbelow(True)
    ax.spines["left"].set_visible(False)
    ax.tick_params(axis="y", length=0)
    ax.set_xlabel("Uzbek hosting networks that switch post-quantum on (largest non-PQ first)")
    ax.set_ylabel("National PQ coverage (%)")
    _finish(fig, "fig3_provider_leverage", "A few Uzbek hosting networks hold most of the gap",
            "PQ coverage of reachable .uz sites if the k largest Uzbek networks enabled X25519MLKEM768.\n"
            "Upper bound: assumes TLS ends at the provider, which is not true for self-managed servers.",
            "Source: scan_v1 (12 Dec 2026). Providers other than global CDNs are pseudonymised.")


def fig4_logit():
    t = pd.read_csv(IN / "logit_pq.csv")
    r2_sector = t[t.model == "sector_only"].pseudo_r2.iloc[0]
    t = t[(t.model == "sector_hosting") & (t.term != "Intercept")].copy()
    t["group"] = np.where(t.term.str.startswith("C(hosting"),"Hosting (vs Uzbek networks)", "Sector (vs other or unclear)")
    t["name"] = t.term.str.extract(r"\[T\.(.+)\]")[0].map(lambda s: HOSTING_LABEL.get(s) or SECTOR_LABEL.get(s, s))
    t = pd.concat([g.sort_values("odds_ratio") for _, g in t.groupby("group", sort=False)])
    groups = list(dict.fromkeys(t.group))
    rows, labels, ypos, y = [], [], [], 0
    heads = []
    for g in groups:
        heads.append((y, g))
        y += 1
        for _, r in t[t.group == g].iterrows():
            rows.append(r); labels.append(r["name"]); ypos.append(y); y += 1
        y += 0.5
    ypos = np.array(ypos)
    r = pd.DataFrame(rows)
    sig = r.p < 0.05
    fig, ax = plt.subplots(figsize=(7.2, 5.0))
    fig.subplots_adjust(left=0.3, right=0.82, top=0.85, bottom=0.14)
    ax.axvline(1, color=AXIS, lw=1, zorder=1)
    ax.hlines(ypos, r.or_lo, r.or_hi, color=SERIES, lw=2, alpha=0.45, zorder=2)
    ax.scatter(r.odds_ratio[sig], ypos[sig.values], s=34, color=SERIES, edgecolor=SURFACE, linewidth=1.5, zorder=3,
               label="p < 0.05")
    ax.scatter(r.odds_ratio[~sig], ypos[~sig.values], s=34, facecolor=SURFACE, edgecolor=SERIES, linewidth=1.5,
               zorder=3, label="not significant")
    ax.set_xscale("log")
    ticks = [x for x in (0.125, 0.25, 0.5, 1, 2, 4, 8, 16, 32, 64, 128)
             if r.or_lo.min() / 2 <= x <= r.or_hi.max() * 2]
    ax.minorticks_off()
    ax.set_xlim(min(r.or_lo.min() * 0.8, 0.8), max(r.or_hi.max() * 1.25, 1.25))
    ax.set_yticks(ypos, labels)
    for hy, g in heads:
        ax.text(-0.02, hy, g, transform=ax.get_yaxis_transform(), ha="right", va="center", fontsize=9,
                fontweight="semibold", color=INK)
    for yi, (o, lo, hi) in zip(ypos, zip(r.odds_ratio, r.or_lo, r.or_hi)):
        ax.text(1.02, yi, f"{o:.2f}  ({lo:.2f}–{hi:.2f})", transform=ax.get_yaxis_transform(), va="center",
                fontsize=8, color=INK2)
    ax.set_ylim(max(ypos) + 0.6, -0.6)
    _xgrid(ax, ticks)
    ax.set_xticks(ticks, [f"{x:g}" for x in ticks])
    ax.set_xlabel("Odds ratio of negotiating X25519MLKEM768 (log scale), 95% CI")
    ax.legend(loc="upper right", frameon=True, facecolor=SURFACE, edgecolor="none", framealpha=1, fontsize=8,
              labelcolor=INK2)
    n, r2 = int(t.n.iloc[0]), t.pseudo_r2.iloc[0]
    _finish(fig, "fig4_logit_odds_ratios", "Hosting, not sector, predicts post-quantum adoption",
            f"Logistic regression of PQ on sector and hosting group, n = {n} reachable sites, pseudo-R² = {r2:.3f}\n"
            f"(sector alone: {r2_sector:.3f}). Standard errors clustered by hosting ASN.",
            "Source: scan_v1 (12 Dec 2026), results/analysis/logit_pq.csv.")


if __name__ == "__main__":
    fig1_sector()
    fig2_hosting()
    fig3_leverage()
    fig4_logit()
