"""Aggregate tables of scan_v1 by sector and hosting, with Wilson 95% CIs. Aggregates only: no per-domain rows.

Sector of a domain: the source-based sector (Central Bank list, Wikipedia, gov.uz portal, manual list) if there is one,
otherwise the author's manual override (data/lists/sector_overrides.csv), otherwise the local model's label
(data/lists/sectors_llm_<tag>.csv) when its confidence is high or medium, otherwise "unclear". See sectors().
Sector guesses that build_domain_list.py made from Tranco names alone are not trusted.
Hosting group from the origin ASN of the first A record: Cloudflare / foreign (other non-UZ ASN) / Uzbek (ASN registered in UZ).

Run:  python -I src/analysis/sector_tables.py [--labels gemma3-27b_v2]      Output: results/analysis/*.csv
"""
import argparse
import math
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "results" / "analysis"
SOURCE_MAP = {"telecom": "telecom_isp_hosting", "payments": "payments_fintech"}
TRUSTED = ("cbu", "wikipedia", "govuz_portal", "manual")


def trusted_sector(source_sectors: str, sources: str) -> str:
    if source_sectors and any(t in sources for t in TRUSTED):
        s = source_sectors.split(";")[0]
        return SOURCE_MAP.get(s, s)
    return ""


OVERRIDES = ROOT / "data/lists/sector_overrides.csv"


def sectors(lab: pd.DataFrame) -> pd.DataFrame:
    """Final sector per domain, in this order: source-based sector; the author's manual override
    (data/lists/sector_overrides.csv, reviewed 2026-12-16); the model label when its confidence is high or medium;
    else "unclear". lab: a sectors_llm_<tag>.csv table. Returns domain, sector, sector_from."""
    ov = (pd.read_csv(OVERRIDES, keep_default_na=False).set_index("domain").sector
          if OVERRIDES.exists() else pd.Series(dtype=str))
    out = []
    for d, ss, src, llm, conf in zip(lab.domain, lab.source_sectors, lab.sources, lab.llm_sector, lab.confidence):
        t = trusted_sector(ss, src)
        if t:
            out.append((d, t, "source"))
        elif d in ov.index:
            out.append((d, ov[d], "override"))
        elif llm and conf in ("high", "medium"):
            out.append((d, llm, "model"))
        else:
            out.append((d, "unclear", "model"))
    return pd.DataFrame(out, columns=["domain", "sector", "sector_from"])


def wilson(k, n, z=1.96):
    if n == 0:
        return float("nan"), float("nan")
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return c - h, c + h


def rate(df, mask_col, name):
    k, n = int(df[mask_col].sum()), len(df)
    lo, hi = wilson(k, n)
    return {f"{name}_k": k, f"{name}_pct": round(100 * k / n, 1) if n else None,
            f"{name}_lo": round(100 * lo, 1), f"{name}_hi": round(100 * hi, 1)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--labels", default="gemma3-27b_v2")
    a = ap.parse_args()
    flat = pd.read_csv(ROOT / "results/scan_v1_flat.csv", keep_default_na=False)
    lab = pd.read_csv(ROOT / f"data/lists/sectors_llm_{a.labels}.csv", keep_default_na=False)
    df = flat.drop(columns=["sectors", "sources", "tranco_rank"], errors="ignore").merge(
        sectors(lab), on="domain", how="left")
    df["hosting"] = df.as_name.map(lambda a: "Cloudflare" if "CLOUDFLARE" in a else ("Uzbek" if a.endswith(", UZ") else ("foreign" if a else "unknown")))
    df["reachable"] = df.label != "no_https"
    r = df[df.reachable].copy()
    r["pq"] = r.label == "pq_hybrid"
    r["tls10_on"] = r.tls10.astype(str) == "True"
    r["tls12_max"] = r.label == "tls12_or_older"
    r["cert_invalid"] = r.verify_ok.astype(str) != "True"
    r["dnssec_on"] = r.dnssec.astype(str) == "True"
    r["rsa_cert"] = r.cert_key.str.startswith("RSA")

    OUT.mkdir(parents=True, exist_ok=True)

    def table(group):
        rows = []
        for g, sub in list(r.groupby(group)) + [("All", r)]:
            row = {group: g, "n_listed": int((df[group] == g).sum()) if g != "All" else len(df), "n_reachable": len(sub)}
            for col, name in [("pq", "pq"), ("tls10_on", "tls10"), ("tls12_max", "tls12max"), ("cert_invalid", "certinvalid"),
                              ("dnssec_on", "dnssec"), ("rsa_cert", "rsa")]:
                row.update(rate(sub, col, name))
            rows.append(row)
        return pd.DataFrame(rows).sort_values("n_reachable", ascending=False)

    t1 = table("sector"); t1.to_csv(OUT / "by_sector.csv", index=False)
    t2 = table("hosting"); t2.to_csv(OUT / "by_hosting.csv", index=False)
    # sector x hosting: PQ share, to separate the sector effect from the hosting effect
    rows = []
    for (s, h), sub in r.groupby(["sector", "hosting"]):
        k, n = int(sub.pq.sum()), len(sub)
        lo, hi = wilson(k, n)
        rows.append({"sector": s, "hosting": h, "n": n, "pq_k": k, "pq_pct": round(100 * k / n, 1),
                     "pq_lo": round(100 * lo, 1), "pq_hi": round(100 * hi, 1)})
    t3 = pd.DataFrame(rows); t3.to_csv(OUT / "pq_by_sector_and_hosting.csv", index=False)
    # hosting mix per sector
    t4 = pd.crosstab(r.sector, r.hosting, margins=True); t4.to_csv(OUT / "hosting_mix_by_sector.csv")
    # sector label provenance
    t5 = pd.crosstab(df.sector, df.sector_from, margins=True); t5.to_csv(OUT / "sector_label_source.csv")

    pd.set_option("display.width", 200)
    print(t1[["sector", "n_listed", "n_reachable", "pq_k", "pq_pct", "pq_lo", "pq_hi", "tls10_pct", "certinvalid_pct", "dnssec_pct"]].to_string(index=False))
    print()
    print(t2[["hosting", "n_reachable", "pq_k", "pq_pct", "pq_lo", "pq_hi", "tls10_pct"]].to_string(index=False))
    print()
    print(t4.to_string())


if __name__ == "__main__":
    main()
