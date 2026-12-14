"""Does the hosting provider decide PQ adoption? Three views on scan_v1 (aggregates only).

1. Shared IPs: domains served from the same IP address (shared hosting / CDN edge). If the provider decides,
   all domains on one IP should get the same answer.
2. Leverage curve: national PQ coverage if the k hosting networks (ASNs) with the most non-PQ sites switched PQ on.
   Upper bound: it assumes TLS ends at the provider, which is not true for self-managed servers in colocation.
3. Logistic regression: PQ ~ sector + hosting group (+ server software), standard errors clustered by ASN.

Run:  python -I src/analysis/provider_leverage.py [--labels consensus_v2]
Out:  results/analysis/leverage_curve.csv (providers pseudonymised; real names in results/analysis/local/),
      shared_ip_consistency.csv, logit_pq.csv, pq_by_server.csv
Reads runs/scan_v1.jsonl (read only) for A records.
"""
import argparse
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import statsmodels.formula.api as smf

sys.path.insert(0, str(Path(__file__).resolve().parent))
import anonymise  # noqa: E402
import sector_tables as st  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "results" / "analysis"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--labels", default="consensus_v2")
    a = ap.parse_args()

    flat = pd.read_csv(ROOT / "results/scan_v1_flat.csv", keep_default_na=False)
    lab = pd.read_csv(ROOT / f"data/lists/sectors_llm_{a.labels}.csv", keep_default_na=False)
    lab["trusted"] = [st.trusted_sector(x, y) for x, y in zip(lab.source_sectors, lab.sources)]
    df = flat.merge(lab[["domain", "trusted", "llm_sector", "confidence"]], on="domain", how="left")
    df["sector"] = [t if t else (s if c in ("high", "medium") else "unclear")
                    for t, s, c in zip(df.trusted, df.llm_sector, df.confidence)]
    df["hosting"] = df.as_name.map(lambda x: "Cloudflare" if "CLOUDFLARE" in x else ("Uzbek" if x.endswith(", UZ") else "foreign"))
    ips = {}
    for l in (ROOT / "runs/scan_v1.jsonl").open(encoding="utf-8"):
        r = json.loads(l)
        ips[r["domain"]] = ((r.get("dns") or {}).get("a") or [None])[0]
    df["ip"] = df.domain.map(ips)
    r = df[df.label != "no_https"].copy()
    r["pq"] = (r.label == "pq_hybrid").astype(int)
    OUT.mkdir(parents=True, exist_ok=True)

    # 1. shared IPs
    g = r.groupby("ip").agg(n=("pq", "size"), pq=("pq", "sum"), hosting=("hosting", "first"))
    multi = g[g.n >= 2].copy()
    multi["homogeneous"] = (multi.pq == 0) | (multi.pq == multi.n)
    rows = []
    for h, sub in list(multi.groupby("hosting")) + [("All", multi)]:
        lo, hi = st.wilson(int(sub.homogeneous.sum()), len(sub))
        rows.append({"hosting": h, "shared_ips": len(sub), "domains_on_shared_ips": int(sub.n.sum()),
                     "ips_all_same_answer": int(sub.homogeneous.sum()),
                     "pct": round(100 * sub.homogeneous.mean(), 1), "lo": round(100 * lo, 1), "hi": round(100 * hi, 1)})
    ipc = pd.DataFrame(rows)
    ipc.to_csv(OUT / "shared_ip_consistency.csv", index=False)
    print(f"domains on shared IPs: {int(multi.n.sum())}/{len(r)}  (IPs with >=2 reachable domains: {len(multi)})")
    print(ipc.to_string(index=False), "\n")

    # 2. leverage curve
    def curve(sub, name):
        asn = sub.groupby("as_name").agg(n=("pq", "size"), pq=("pq", "sum"))
        asn["non_pq"] = asn.n - asn.pq
        asn = asn.sort_values("non_pq", ascending=False)
        base = r.pq.sum()
        out = [{"scope": name, "k": 0, "as_name": "(none)", "added": 0, "coverage_pct": round(100 * base / len(r), 1)}]
        cum = base
        for k, (nm, row) in enumerate(asn.head(10).iterrows(), 1):
            cum += row.non_pq
            out.append({"scope": name, "k": k, "as_name": nm, "added": int(row.non_pq), "coverage_pct": round(100 * cum / len(r), 1)})
        return out
    lev = pd.DataFrame(curve(r[r.hosting == "Uzbek"], "Uzbek ASNs") + curve(r[r.hosting != "Cloudflare"], "all non-Cloudflare ASNs"))
    key = anonymise.build_key(r.as_name)
    anonymise.save_key(key)
    lev.to_csv(anonymise.LOCAL / "leverage_curve_named.csv", index=False)
    lev.assign(as_name=lev.as_name.map(lambda x: key.get(x, x))).rename(columns={"as_name": "provider"}).to_csv(OUT / "leverage_curve.csv", index=False)
    print(lev[lev.scope == "Uzbek ASNs"].assign(provider=lev.as_name.map(lambda x: key.get(x, x)))[["k", "provider", "added", "coverage_pct"]].to_string(index=False), "\n")

    # server software
    r["server_family"] = r.server.str.extract(r"^([A-Za-z]+)", expand=False).str.lower().fillna("none")
    top = r.server_family.value_counts()
    r["server_family"] = r.server_family.where(r.server_family.isin(top[top >= 15].index), "other")
    sv = r.groupby("server_family").agg(n=("pq", "size"), pq_k=("pq", "sum"))
    sv["pq_pct"] = (100 * sv.pq_k / sv.n).round(1)
    sv.to_csv(OUT / "pq_by_server.csv")
    print(sv.sort_values("n", ascending=False).to_string(), "\n")

    # 3. regression (sectors with < 15 reachable sites pooled into "other")
    cnt = r.sector.value_counts()
    r["sector_g"] = r.sector.where(r.sector.isin(cnt[cnt >= 15].index) & (r.sector != "unclear"), "other_or_unclear")
    r["asn_id"] = r.as_name.astype("category").cat.codes
    res = []
    for name, f in [("sector_only", "pq ~ C(sector_g, Treatment('other_or_unclear'))"),
                    ("sector_hosting", "pq ~ C(sector_g, Treatment('other_or_unclear')) + C(hosting, Treatment('Uzbek'))"),
                    ("sector_hosting_server", "pq ~ C(sector_g, Treatment('other_or_unclear')) + C(hosting, Treatment('Uzbek')) + C(server_family, Treatment('nginx'))")]:
        m = smf.logit(f, data=r).fit(disp=0, cov_type="cluster", cov_kwds={"groups": r.asn_id})
        ci = m.conf_int()
        for term in m.params.index:
            res.append({"model": name, "term": term, "odds_ratio": round(float(np.exp(m.params[term])), 2),
                        "or_lo": round(float(np.exp(ci.loc[term, 0])), 2), "or_hi": round(float(np.exp(ci.loc[term, 1])), 2),
                        "p": round(float(m.pvalues[term]), 4), "n": int(m.nobs), "pseudo_r2": round(float(m.prsquared), 3)})
    lg = pd.DataFrame(res)
    lg.to_csv(OUT / "logit_pq.csv", index=False)
    pd.set_option("display.width", 200)
    print(lg[lg.model == "sector_hosting"].to_string(index=False))
    print(lg.groupby("model").pseudo_r2.first().to_string())


if __name__ == "__main__":
    main()
