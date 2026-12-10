"""Build the list of Uzbek domains to measure, from public sources saved in data/raw/.

Re-run:  python -I src/build_domain_list.py  (from the project folder)
Output:  data/lists/domains_v1.csv  (domain, sectors, sources, tranco_rank)

Sources (downloaded 2026-12-10, kept unchanged in data/raw/):
- tranco/tranco_382KL.csv      Tranco top-1M, list 382KL (2026-11-10..2026-12-09), all *.uz entries
- probe/cbu_banks.html         Central Bank of Uzbekistan, head offices of commercial banks
- wiki/externallinks.json      English Wikipedia external links: universities, banks
- govuz/authorities.json       api-portal.gov.uz authority lists (all hosted under gov.uz)
- MANUAL below                 well-known public services not found in the sources above
"""
import csv, json, re, sys
from pathlib import Path
from bs4 import BeautifulSoup

ROOT = Path(__file__).resolve().parents[1]
RAW, OUT = ROOT / "data" / "raw", ROOT / "data" / "lists" / "domains_v1.csv"

# Second-level public suffixes under .uz (registrable domain sits one label below these).
UZ_SUFFIXES = {"com.uz", "co.uz", "net.uz", "org.uz", "gov.uz", "edu.uz", "ac.uz"}
# Subdomains that are services in their own right: keep them as-is.
KEEP_SUBDOMAINS = {"my.gov.uz", "id.egov.uz", "parliament.gov.uz", "senat.gov.uz", "murojaat.gov.uz"}

MANUAL = {  # domain: sector  (public, well-known; source = "manual")
    "soliq.uz": "government", "stat.uz": "government", "lex.uz": "government",
    "president.uz": "government", "egov.uz": "government", "my.gov.uz": "government",
    "id.egov.uz": "government", "parliament.gov.uz": "government", "senat.gov.uz": "government",
    "murojaat.gov.uz": "government", "reestr.uz": "government", "openinfo.uz": "government",
    "cbu.uz": "government",
    "beeline.uz": "telecom", "ucell.uz": "telecom", "uztelecom.uz": "telecom",
    "mobi.uz": "telecom", "uzmobile.uz": "telecom",
    "click.uz": "payments", "payme.uz": "payments", "uzcard.uz": "payments", "humocard.uz": "payments",
}
UNI_PAT = re.compile(r"(edu|univer|institut|akadem|academ|tuit|samdu|nuu|tdtu|tsue|polito|tma\.uz)")


def norm(host: str) -> str:
    host = host.lower().strip().rstrip(".")
    host = re.sub(r"^www\d?\.", "", host)
    if host in KEEP_SUBDOMAINS:
        return host
    parts = host.split(".")
    if ".".join(parts[-2:]) in UZ_SUFFIXES and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


rows = {}  # domain -> dict


def add(domain, sector=None, source=None, rank=None):
    d = norm(domain)
    if not d.endswith(".uz"):
        return
    r = rows.setdefault(d, {"domain": d, "sectors": set(), "sources": set(), "tranco_rank": ""})
    if sector:
        r["sectors"].add(sector)
    if source:
        r["sources"].add(source)
    if rank and not r["tranco_rank"]:
        r["tranco_rank"] = rank


# Tranco: every .uz entry, sector guessed only for universities and gov names
for line in (RAW / "tranco" / "tranco_382KL.csv").read_text().splitlines():
    rank, d = line.split(",")
    if d.endswith(".uz"):
        sec = "university" if UNI_PAT.search(d) else ("government" if "gov" in d else None)
        add(d, sec, "tranco", int(rank))

# Central Bank bank list (domains appear as text on the page)
txt = BeautifulSoup((RAW / "probe" / "cbu_banks.html").read_bytes(), "html.parser").get_text(" ")
skip = {"narxtahlil.uz"}  # price-monitoring site linked in the page footer, not a bank
for d in set(re.findall(r"\b(?:www\.)?[a-z0-9-]+\.uz\b", txt.lower())):
    if norm(d) not in skip:
        add(d, "bank", "cbu")

# Wikipedia external links
wiki = json.loads((RAW / "wiki" / "externallinks.json").read_text(encoding="utf-8"))
for page, sector in [("List_of_universities_in_Uzbekistan", "university"), ("List_of_banks_in_Uzbekistan", "bank")]:
    for l in wiki[page]:
        m = re.match(r"https?://([^/:]+)", l)
        if m and m.group(1).lower().endswith(".uz"):
            d = norm(m.group(1))
            if d in {"gazeta.uz"}:  # news citation, not a university
                continue
            if d == "cbu.uz":
                add(d, "government", "wikipedia")
            else:
                add(d, sector, "wikipedia")

# gov.uz portal: all authorities are pages under gov.uz
auth = json.loads((RAW / "govuz" / "authorities.json").read_text(encoding="utf-8"))
add("gov.uz", "government", f"govuz_portal({len(auth)} authorities)")

for d, s in MANUAL.items():
    add(d, s, "manual")

OUT.parent.mkdir(parents=True, exist_ok=True)
with OUT.open("w", newline="", encoding="utf-8") as f:
    w = csv.DictWriter(f, fieldnames=["domain", "sectors", "sources", "tranco_rank"])
    w.writeheader()
    for r in sorted(rows.values(), key=lambda r: (r["tranco_rank"] or 10**7, r["domain"])):
        w.writerow({**r, "sectors": ";".join(sorted(r["sectors"])), "sources": ";".join(sorted(r["sources"]))})

from collections import Counter
c = Counter(s for r in rows.values() for s in (r["sectors"] or {"unlabelled"}))
print(f"{len(rows)} domains -> {OUT}")
print(dict(c))
