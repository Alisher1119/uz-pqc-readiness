"""Mail: who runs the mail servers of the listed domains, and what that implies for PQ (no new scanning).

Uses the MX names already recorded in runs/scan_v1.jsonl (read only). Large mail providers were probed
directly as non-.uz controls (2026-12-15): Google and Cloudflare = PQ hybrid; Microsoft and Yandex = TLS 1.3
classical; mail.ru = TLS 1.2 only. For domains on those providers the PQ answer follows from the provider.
Self-hosted and other servers need the STARTTLS scan (runs/mail_v1.jsonl, port 25) to be known.

Run:  python -I src/analysis/mail_providers.py
Out:  results/analysis/mail_by_provider.csv, mail_provider_by_sector.csv  (aggregates only)
"""
import json
import sys
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sector_tables as st  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "results" / "analysis"

# (substring in MX host, provider, PQ status as measured on its MX)
PROVIDERS = [
    ("google.com", "Google", "pq_hybrid"), ("googlemail.com", "Google", "pq_hybrid"),
    ("cf-emailsecurity.net", "Cloudflare", "pq_hybrid"),
    ("mx.cloudflare.net", "Cloudflare", "pq_hybrid"),  # Cloudflare Email Routing (route1/2/3.mx.cloudflare.net)
    ("outlook.com", "Microsoft", "tls13_classical"),
    ("yandex", "Yandex", "tls13_classical"),
    ("mail.ru", "Mail.ru", "tls12_or_older"),
]


def provider(mx: str, domain: str):
    for key, name, status in PROVIDERS:
        if key in mx:
            return name, status
    if mx == domain or mx.endswith("." + domain):
        return "self-hosted (own domain)", "unknown"
    if mx.endswith(".uz"):
        return "other .uz host", "unknown"
    return "other foreign host", "unknown"


def main():
    rows = []
    for l in (ROOT / "runs/scan_v1.jsonl").open(encoding="utf-8"):
        r = json.loads(l)
        mx = [m for m in ((r.get("dns") or {}).get("mx") or []) if m != "(null MX)"]
        if not mx:
            rows.append({"domain": r["domain"], "provider": "no MX", "pq_status": "n/a"})
            continue
        # scan_v1 stored MX names without preference; use the provider most of the names point to
        provs = [provider(m.lower(), r["domain"]) for m in mx]
        name, status = max(set(provs), key=provs.count)
        rows.append({"domain": r["domain"], "provider": name, "pq_status": status})
    df = pd.DataFrame(rows)
    lab = pd.read_csv(ROOT / "data/lists/sectors_llm_consensus_v2.csv", keep_default_na=False)
    lab["trusted"] = [st.trusted_sector(x, y) for x, y in zip(lab.source_sectors, lab.sources)]
    lab["sector"] = [t if t else (s if c in ("high", "medium") else "unclear")
                     for t, s, c in zip(lab.trusted, lab.llm_sector, lab.confidence)]
    df = df.merge(lab[["domain", "sector"]], on="domain", how="left").fillna({"sector": "unclear"})

    with_mx = df[df.provider != "no MX"]
    t = df.groupby(["provider", "pq_status"]).size().rename("domains").reset_index()
    t["pct_of_domains_with_mx"] = (100 * t.domains / len(with_mx)).round(1)
    t.loc[t.provider == "no MX", "pct_of_domains_with_mx"] = None
    t = t.sort_values("domains", ascending=False)
    t.to_csv(OUT / "mail_by_provider.csv", index=False)
    known = with_mx[with_mx.pq_status != "unknown"]
    k = int((known.pq_status == "pq_hybrid").sum())
    lo, hi = st.wilson(k, len(known))
    print(t.to_string(index=False))
    print(f"\ndomains with MX: {len(with_mx)}; PQ status known from provider: {len(known)} "
          f"({100*len(known)/len(with_mx):.0f}%); of those PQ hybrid {k}/{len(known)} = {100*k/len(known):.1f}% "
          f"[{100*lo:.1f}, {100*hi:.1f}]")

    sec = pd.crosstab(with_mx.sector, with_mx.provider, margins=True, margins_name="All")
    sec.to_csv(OUT / "mail_provider_by_sector.csv")
    print("\n", sec.to_string())


if __name__ == "__main__":
    main()
