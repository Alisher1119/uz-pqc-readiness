"""Mail: measured PQ key exchange on each domain's primary mail server (SMTP STARTTLS), aggregates only.

Inputs (read only, per-domain data stays local):
  runs/mail_v1.jsonl         one record per primary MX host (fixed probe, e4699ef), with the domains it serves
  runs/mail_v1_retry1.jsonl  one retry of the unreachable hosts; a retry answer replaces "unreachable"
  runs/mail_dns_v1.jsonl     origin AS of each domain's primary MX (DNS only)
  results/scan_v1_flat.csv   the web label of each domain, for the web-vs-mail comparison

Run:  python -I src/analysis/mail_tables.py [--labels consensus_v2]
Out:  results/analysis/mail_overall.csv, mail_by_provider_measured.csv, mail_by_sector.csv,
      mail_by_hosting.csv, web_vs_mail.csv   (aggregates; local mail providers are not named)
"""
import argparse
import json
import sys
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sector_tables as st  # noqa: E402
from mail_providers import provider  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "results" / "analysis"
ANSWERED = ("pq_hybrid", "tls13_classical", "tls12_or_older")  # the server completed STARTTLS and chose a group
GLOBAL = {"Google", "Microsoft", "Yandex", "Mail.ru", "Cloudflare"}


def load_mail() -> pd.DataFrame:
    recs = {json.loads(l)["mx"]: json.loads(l) for l in (ROOT / "runs/mail_v1.jsonl").open(encoding="utf-8")}
    retry = ROOT / "runs/mail_v1_retry1.jsonl"
    n_rec = 0
    if retry.exists():
        for l in retry.open(encoding="utf-8"):
            r = json.loads(l)
            if r["mx"] in recs and recs[r["mx"]]["label"] == "unreachable" and r["label"] != "unreachable":
                recs[r["mx"]] = r
                n_rec += 1
    print(f"mail hosts: {len(recs)}; recovered by retry: {n_rec}")
    return pd.DataFrame([{"domain": d, "mx": m["mx"], "ip": m.get("ip") or "", "mail": m["label"],
                          "mail_group": (m.get("pq_pref") or {}).get("group")}
                         for m in recs.values() for d in m["domains"]])


def mx_as() -> dict:
    out = {}
    for l in (ROOT / "runs/mail_dns_v1.jsonl").open(encoding="utf-8"):
        r = json.loads(l)
        if r.get("mx_primary"):
            out.setdefault(r["mx_primary"].lower(), r.get("as_name") or "")
    return out


def hosting(prov: str, as_name: str) -> str:
    if prov in GLOBAL:
        return "global mail provider"
    if as_name.endswith(", UZ"):
        return "Uzbek network"
    return "other foreign network" if as_name else "unknown network"


def share(df: pd.DataFrame, by: str | None) -> pd.DataFrame:
    rows = []
    groups = [("All", df)] + (list(df.groupby(by)) if by else [])
    for g, sub in groups:
        ans = sub[sub.mail.isin(ANSWERED)]
        k, n = int((ans.mail == "pq_hybrid").sum()), len(ans)
        lo, hi = st.wilson(k, n)
        rows.append({by or "scope": g, "domains_with_mx": len(sub), "answered": n,
                     "pq_k": k, "pq_pct": round(100 * k / n, 1) if n else None,
                     "pq_lo": round(100 * lo, 1) if n else None, "pq_hi": round(100 * hi, 1) if n else None,
                     "tls12_max": int((sub.mail == "tls12_or_older").sum()),
                     "no_starttls": int((sub.mail == "no_starttls").sum()),
                     "unreachable": int(sub.mail.isin(["unreachable", "mx_unresolved"]).sum()),
                     "smtp_or_tls_error": int((sub.mail == "tls_error").sum())})
    return pd.DataFrame(rows)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--labels", default="consensus_v2")
    a = ap.parse_args()
    m = load_mail()
    asn = mx_as()
    m["as_name"] = m.mx.str.lower().map(asn).fillna("")
    # MX hosts the DNS-only scan did not record as primary: origin AS of the IP the probe connected to.
    # Looked up once via Team Cymru DNS and cached in runs/ (local), so reruns need no network.
    cache_p = ROOT / "runs/mail_v1_ip_asn.json"
    ip_as = json.loads(cache_p.read_text(encoding="utf-8")) if cache_p.exists() else {}
    miss = sorted({ip for ip, s in zip(m.ip, m.as_name) if ip and not s} - set(ip_as))
    if miss:
        sys.path.insert(0, str(ROOT / "src"))
        import pqscan  # noqa: E402
        for i, ip in enumerate(miss, 1):
            ip_as[ip] = pqscan.asn_of(ip).get("as_name") or ""
            cache_p.write_text(json.dumps(ip_as, indent=0), encoding="utf-8")
            print(f"  AS lookup {i}/{len(miss)}", flush=True)
    m["as_name"] = [s or ip_as.get(ip, "") for s, ip in zip(m.as_name, m.ip)]
    miss = ip_as  # for the summary line below
    print(f"origin AS looked up for {len(miss)} mail-server IPs; still unknown: {int((m.as_name == '').sum())} domains")
    m["provider"] = [provider(x.lower(), d)[0] for x, d in zip(m.mx, m.domain)]
    m["hosting"] = [hosting(p, s) for p, s in zip(m.provider, m.as_name)]

    lab = pd.read_csv(ROOT / f"data/lists/sectors_llm_{a.labels}.csv", keep_default_na=False)
    lab["trusted"] = [st.trusted_sector(x, y) for x, y in zip(lab.source_sectors, lab.sources)]
    lab["sector"] = [t if t else (s if c in ("high", "medium") else "unclear")
                     for t, s, c in zip(lab.trusted, lab.llm_sector, lab.confidence)]
    m = m.merge(lab[["domain", "sector"]], on="domain", how="left").fillna({"sector": "unclear"})
    web = pd.read_csv(ROOT / "results/scan_v1_flat.csv", keep_default_na=False)[["domain", "label"]]
    m = m.merge(web.rename(columns={"label": "web"}), on="domain", how="left")

    overall = m.mail.value_counts().rename_axis("mail_label").reset_index(name="domains")
    overall["pct"] = (100 * overall.domains / len(m)).round(1)
    overall.to_csv(OUT / "mail_overall.csv", index=False)

    prov = m.groupby(["provider", "mail"]).size().unstack(fill_value=0)
    prov["domains"] = prov.sum(axis=1)
    prov = prov.sort_values("domains", ascending=False)
    prov.to_csv(OUT / "mail_by_provider_measured.csv")

    sec = share(m, "sector").sort_values("domains_with_mx", ascending=False)
    sec.to_csv(OUT / "mail_by_sector.csv", index=False)
    hos = share(m, "hosting")
    hos.to_csv(OUT / "mail_by_hosting.csv", index=False)

    def webcat(x):
        return "web PQ" if x == "pq_hybrid" else ("no HTTPS" if x == "no_https" else "web classical")

    def mailcat(x):
        return "mail PQ" if x == "pq_hybrid" else ("mail classical" if x in ANSWERED else "mail no answer")

    wm = pd.crosstab(m.web.map(webcat), m.mail.map(mailcat), margins=True, margins_name="All")
    wm.to_csv(OUT / "web_vs_mail.csv")

    print(overall.to_string(index=False), "\n")
    print(prov.to_string(), "\n")
    print(hos.to_string(index=False), "\n")
    print(sec.to_string(index=False), "\n")
    print(wm.to_string())


if __name__ == "__main__":
    main()
