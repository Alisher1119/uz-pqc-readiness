"""Sector labels for all 772 domains with a local model (Ollama, temperature 0). No network access to the sites.

Input per domain (all public, already collected): the domain name, the certificate subject's O and CN,
the HTTP Server header and the hosting network name from runs/scan_v1.jsonl (read only).
The 129 domains with a source-based sector are labelled too, blind, to measure agreement.

Run:     python -I src/analysis/label_sectors.py [--model qwen3:14b]
Cache:   data/lists/sector_llm_cache.jsonl (one line per domain and model; rerun only fills gaps)
Output:  data/lists/sectors_llm_<model>_<prompt>.csv  (v2 = domain and certificate organisation only)
"""
import argparse, json, re
from pathlib import Path

import ollama
import pandas as pd

ROOT = Path(__file__).resolve().parents[2]
SECTORS = ["government", "bank", "payments_fintech", "telecom_isp_hosting", "university", "school_edtech",
           "media_news", "ecommerce_retail", "health", "other_business", "ngo_other", "unclear"]
PROMPT = """You classify websites in Uzbekistan by the sector of the organisation that runs them.
Use only what is given and your general knowledge of the domain name. Do not guess: if the name gives
no clear sign, answer "unclear".

Sectors:
- government: ministries, agencies, state committees, regional administrations (hokimiyat), courts, state registries, e-government services
- bank: commercial or central banks
- payments_fintech: payment systems, card processing, e-wallets, microfinance, insurance, exchanges
- telecom_isp_hosting: mobile operators, internet providers, hosting and data-centre companies, domain registrars
- university: universities, institutes, academies of higher education
- school_edtech: schools, colleges, lyceums, training centres, online learning platforms, e-diaries
- media_news: news sites, TV, radio, magazines, video and entertainment portals
- ecommerce_retail: online shops, marketplaces, classifieds, delivery, retail chains
- health: hospitals, clinics, pharmacies, medical services
- other_business: other companies (industry, transport, energy, real estate, jobs, IT, tourism, ...)
- ngo_other: non-profits, international organisations, personal sites, other
- unclear: not enough information

{website}
{hint}Answer as JSON: {{"sector": "<one of the sectors>", "confidence": "high" | "medium" | "low"}}"""


HINT_V2 = """Note: Uzbek university and institute sites often use short Uzbek abbreviations, e.g. ending in
-du (davlat universiteti, state university), -tu (technical university), -pi / -pu (pedagogical institute or
university), -mi / -tma (medical institute or academy), -iu or -univer (university).

"""


def website(ctx, prompt):
    if prompt == "v1":  # v1 also showed hosting network and web server: they pulled labels towards telecom
        return (f"Website:\ndomain: {ctx['domain']}\ncertificate organisation: {ctx['org']}\n"
                f"certificate name: {ctx['cn']}\nhosting network: {ctx['asn']}\nweb server: {ctx['server']}\n")
    org = f"\ncertificate organisation: {ctx['org']}" if ctx["org"] != "-" else ""
    return f"Website:\ndomain: {ctx['domain']}{org}\n"


def field(subject: str, key: str) -> str:
    m = re.search(rf"(?:^|,){key}=([^,]+)", subject or "")
    return m.group(1) if m else "-"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="qwen3:14b")
    ap.add_argument("--prompt", default="v2", choices=["v1", "v2"])
    a = ap.parse_args()
    recs = {json.loads(l)["domain"]: json.loads(l) for l in (ROOT / "runs/scan_v1.jsonl").open(encoding="utf-8")}
    doms = pd.read_csv(ROOT / "data/lists/domains_v1.csv", keep_default_na=False)
    cache_p = ROOT / "data/lists/sector_llm_cache.jsonl"
    cache = {}
    if cache_p.exists():
        for l in cache_p.open(encoding="utf-8"):
            r = json.loads(l)
            cache[(r["domain"], r["model"], r.get("prompt", "v1"))] = r
    client = ollama.Client(host="http://127.0.0.1:11434")
    todo = [d for d in doms.domain if (d, a.model, a.prompt) not in cache]
    print(len(todo), "to label with", a.model, a.prompt, flush=True)
    with cache_p.open("a", encoding="utf-8") as f:
        for i, d in enumerate(todo, 1):
            r = recs.get(d, {})
            leaf = ((r.get("tls") or {}).get("leaf") or {})
            ctx = dict(domain=d, org=field(leaf.get("subject"), "O"), cn=field(leaf.get("subject"), "CN"),
                       asn=(r.get("dns") or {}).get("as_name") or "-", server=(r.get("tls") or {}).get("server_header") or "-")
            resp = client.chat(model=a.model, messages=[{"role": "user", "content": PROMPT.format(website=website(ctx, a.prompt), hint=HINT_V2 if a.prompt == "v2" else "")}],
                               format="json", think=False, options={"temperature": 0, "seed": 0})
            raw = resp["message"]["content"]
            try:
                j = json.loads(raw)
                sector = j.get("sector") if j.get("sector") in SECTORS else "unclear"
                conf = j.get("confidence", "low")
            except json.JSONDecodeError:
                sector, conf = "unclear", "parse_error"
            row = {"domain": d, "model": a.model, "prompt": a.prompt, "sector": sector, "confidence": conf, "raw": raw, **{k: v for k, v in ctx.items() if k != "domain"}}
            cache[(d, a.model, a.prompt)] = row
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
            f.flush()
            if i % 50 == 0:
                print(i, "/", len(todo), flush=True)

    out = pd.DataFrame([r for (d, m, pr), r in cache.items() if m == a.model and pr == a.prompt])[["domain", "sector", "confidence", "org"]]
    out = doms.merge(out, on="domain", how="left").rename(columns={"sector": "llm_sector", "sectors": "source_sectors"})
    tag = f"{a.model.replace(':', '-')}_{a.prompt}"
    out.to_csv(ROOT / f"data/lists/sectors_llm_{tag}.csv", index=False)
    print(out.llm_sector.value_counts().to_string())


if __name__ == "__main__":
    main()
