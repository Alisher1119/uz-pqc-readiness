"""Agreement of each model's sector labels with the source-based sectors (Central Bank list, Wikipedia,
gov.uz portal, manual list). Only those domains count as ground truth.

Run:  python -I src/analysis/check_sector_labels.py     Output: results/analysis/sector_label_agreement.csv
"""
from pathlib import Path

import sys

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))

import sector_tables as st

ROOT = Path(__file__).resolve().parents[2]

# Consensus of the two v2 label sets: keep a model label only where both models give it with high/medium confidence.
CONF = {"high", "medium"}
qa = pd.read_csv(ROOT / "data/lists/sectors_llm_qwen3-14b_v2.csv", keep_default_na=False)
gb = pd.read_csv(ROOT / "data/lists/sectors_llm_gemma3-27b_v2.csv", keep_default_na=False)[["domain", "llm_sector", "confidence"]]
m = qa.merge(gb, on="domain", suffixes=("_q", "_g"))
both = (m.llm_sector_q == m.llm_sector_g) & m.confidence_q.isin(CONF) & m.confidence_g.isin(CONF)
m["llm_sector"] = m.llm_sector_q.where(both, "unclear")
m["confidence"] = ["medium" if b else "low" for b in both]
m[["domain", "source_sectors", "sources", "tranco_rank", "llm_sector", "confidence", "llm_sector_q", "llm_sector_g"]].to_csv(
    ROOT / "data/lists/sectors_llm_consensus_v2.csv", index=False)

rows = []
for f in sorted((ROOT / "data/lists").glob("sectors_llm_*.csv")):
    tag = f.stem.removeprefix("sectors_llm_")
    d = pd.read_csv(f, keep_default_na=False)
    d["truth"] = [st.trusted_sector(x, y) for x, y in zip(d.source_sectors, d.sources)]
    k = d[d.truth != ""]
    ok = k.truth == k.llm_sector
    lo, hi = st.wilson(int(ok.sum()), len(k))
    row = {"labels": tag, "n_truth": len(k), "agree": int(ok.sum()), "agree_pct": round(100 * ok.mean(), 1),
           "lo": round(100 * lo, 1), "hi": round(100 * hi, 1)}
    for s, sub in k.groupby("truth"):
        row[f"{s}"] = f"{int((sub.truth == sub.llm_sector).sum())}/{len(sub)}"
    hc = k[k.confidence.isin(["high", "medium"])]
    row["agree_pct_high_medium"] = round(100 * (hc.truth == hc.llm_sector).mean(), 1)
    row["n_high_medium"] = len(hc)
    rows.append(row)
    print(tag, "misses:", k[~ok][["domain", "truth", "llm_sector"]].values.tolist()[:20])
out = pd.DataFrame(rows)
(ROOT / "results/analysis").mkdir(parents=True, exist_ok=True)
out.to_csv(ROOT / "results/analysis/sector_label_agreement.csv", index=False)
print(out.to_string(index=False))
