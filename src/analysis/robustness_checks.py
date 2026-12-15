"""Two robustness checks for the paper (aggregates only).

1. Cloudflare: is PQ on Cloudflare-fronted sites a per-site setting? Splits Cloudflare sites by whether the
   server accepts TLS 1.3 (scan_v1 versions probe). Also re-reads the one shared Cloudflare IP.
2. Mail non-response: are the mail servers that gave no usable STARTTLS answer different from the ones that did?
   Non-response by mail provider type, and the PQ share re-weighted so that each provider type counts with all of
   its domains (non-respondents assumed to behave like respondents of the same provider type).

Run:  python -I src/analysis/robustness_checks.py
Out:  results/analysis/cloudflare_tls13.csv, mail_nonresponse.csv
Reads runs/scan_v1.jsonl and the mail inputs of mail_tables.py (read only).
"""
import json
import sys
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import mail_tables as mt  # noqa: E402
import pqscan  # noqa: E402
import sector_tables as st  # noqa: E402
from mail_providers import provider  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "results" / "analysis"


def cloudflare():
    rows, shared = [], {}
    for l in (ROOT / "runs/scan_v1.jsonl").open(encoding="utf-8"):
        r = json.loads(l)
        if not r.get("reachable") or "CLOUDFLARE" not in (r["dns"].get("as_name") or ""):
            continue
        tls13 = (r.get("versions") or {}).get("TLSv1.3") is True
        pq = pqscan.classify(r) == "pq_hybrid"
        rows.append({"tls13": tls13, "pq": pq})
        ip = (r["dns"].get("a") or [None])[0]
        shared.setdefault(ip, []).append((tls13, pq))
    d = pd.DataFrame(rows)
    out = []
    for name, sub in [("all Cloudflare sites", d), ("TLS 1.3 enabled", d[d.tls13]), ("TLS 1.3 disabled", d[~d.tls13])]:
        k, n = int(sub.pq.sum()), len(sub)
        lo, hi = st.wilson(k, n)
        out.append({"group": name, "sites": n, "pq_k": k, "pq_pct": round(100 * k / n, 1) if n else None,
                    "pq_lo": round(100 * lo, 1) if n else None, "pq_hi": round(100 * hi, 1) if n else None})
    for ip, v in shared.items():
        if len(v) > 1:
            consistent = all(pq == t13 for t13, pq in v)
            out.append({"group": f"shared Cloudflare IP ({len(v)} sites): PQ exactly where TLS 1.3 is on",
                        "sites": len(v), "pq_k": sum(pq for _, pq in v), "pq_pct": None, "pq_lo": None,
                        "pq_hi": None, "consistent": consistent})
    t = pd.DataFrame(out)
    t.to_csv(OUT / "cloudflare_tls13.csv", index=False)
    print(t.to_string(index=False), "\n")


def mail_nonresponse():
    m = mt.load_mail()
    m["provider"] = [provider(x.lower(), d)[0] for x, d in zip(m.mx, m.domain)]
    m["answered"] = m.mail.isin(mt.ANSWERED)
    rows, expected = [], 0.0
    for p, sub in m.groupby("provider"):
        ans = sub[sub.answered]
        share = (ans.mail == "pq_hybrid").mean() if len(ans) else 0.0
        expected += len(sub) * share
        rows.append({"provider": p, "domains_with_mx": len(sub), "answered": len(ans),
                     "no_answer": len(sub) - len(ans), "no_answer_pct": round(100 * (len(sub) - len(ans)) / len(sub), 1),
                     "pq_k": int((ans.mail == "pq_hybrid").sum()),
                     "pq_pct_of_answered": round(100 * share, 1) if len(ans) else None})
    t = pd.DataFrame(rows).sort_values("domains_with_mx", ascending=False)
    n, a = len(m), int(m.answered.sum())
    k = int((m.mail == "pq_hybrid").sum())
    t = pd.concat([t, pd.DataFrame([
        {"provider": "All (answered only)", "domains_with_mx": n, "answered": a, "no_answer": n - a,
         "no_answer_pct": round(100 * (n - a) / n, 1), "pq_k": k, "pq_pct_of_answered": round(100 * k / a, 1)},
        {"provider": "All, re-weighted by provider type", "domains_with_mx": n, "pq_pct_of_answered": round(100 * expected / n, 1)},
        {"provider": "All, bound if no non-respondent is PQ", "domains_with_mx": n, "pq_pct_of_answered": round(100 * k / n, 1)},
        {"provider": "All, bound if every non-respondent is PQ", "domains_with_mx": n,
         "pq_pct_of_answered": round(100 * (k + n - a) / n, 1)},
    ])])
    t.to_csv(OUT / "mail_nonresponse.csv", index=False)
    print(t.to_string(index=False))


if __name__ == "__main__":
    cloudflare()
    mail_nonresponse()
