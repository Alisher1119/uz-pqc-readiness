"""Standalone scan runner: for running the .uz scan on another machine/network.

Needs Python 3.10+ and:  pip install dnspython cryptography
Usage (from the bundle folder):
    python run_scan.py                      # scans domains_v1.csv -> scan_v1.jsonl (resumes if interrupted)
    python run_scan.py --controls           # quick check on 5 non-.uz hosts -> controls.jsonl
    python run_scan.py --tag scan_v2        # a later repeat of the web scan (monthly panel) -> scan_v2.jsonl
    python run_scan.py --mail               # mail servers (MX) of every domain, STARTTLS on port 25 -> mail_v1.jsonl
    python run_scan.py --mail --controls    # quick check on 5 non-.uz mail servers -> mail_controls.jsonl
    python run_scan.py --mail-dns           # DNS only: where each domain's mail server is hosted (no port 25 needed) -> mail_dns_v1.jsonl
From a git clone: python src/run_scan.py  (writes runs/scan_v1.jsonl). From the bundle: writes next to the script.
Bring the .jsonl file back to the project's runs/ folder unchanged.
"""
import argparse, csv, json, socket, sys, time, datetime as dt, concurrent.futures as cf
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import pqscan  # noqa: E402

CONTROLS = ["cloudflare.com", "google.com", "example.com", "github.com", "amazon.com"]
# mail controls (2026-12-14): Google and Cloudflare MX = pq_hybrid; Microsoft, Yandex, iCloud = tls13_classical
MAIL_CONTROLS = ["gmail-smtp-in.l.google.com", "mxa.global.inbound.cf-emailsecurity.net",
                 "microsoft-com.mail.protection.outlook.com", "mx.yandex.net", "mx01.mail.icloud.com"]


def out_path(a, name):
    if a.out:
        return Path(a.out)
    p = HERE.parent / "runs" / name if HERE.name == "src" else HERE / name
    p.parent.mkdir(exist_ok=True)
    return p


def mx_of(domain):
    import dns.resolver
    for _ in range(2):
        try:
            ans = sorted(dns.resolver.resolve(domain, "MX", lifetime=pqscan.TIMEOUT), key=lambda r: r.preference)
            return [str(r.exchange).rstrip(".").lower() for r in ans if str(r.exchange).rstrip(".")]
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return []
        except Exception:
            time.sleep(1)
    return None


def run_mail_dns(a, domains):
    """DNS only (no connection to any mail server): primary MX of each domain, its IP and origin AS."""
    out = out_path(a, "mail_dns_v1.jsonl")
    done = {json.loads(l)["domain"] for l in out.open(encoding="utf-8") if l.strip()} if out.exists() else set()
    todo = [d for d in domains if d not in done]
    print(f"host={socket.gethostname()}  {len(done)} done, {len(todo)} domains -> {out}", flush=True)
    import dns.resolver

    def one(d):
        rec = {"domain": d, "scanned_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
               "scanner_host": socket.gethostname()}
        mx = mx_of(d)
        rec["mx"] = mx
        if mx:
            rec["mx_primary"] = mx[0]
            for _ in range(2):
                try:
                    rec["mx_a"] = sorted(r.address for r in dns.resolver.resolve(mx[0], "A", lifetime=pqscan.TIMEOUT))
                    break
                except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
                    rec["mx_a"] = []
                    break
                except Exception:
                    rec["mx_a"] = None
                    time.sleep(1)
            if rec.get("mx_a"):
                for _ in range(2):
                    asn = pqscan.asn_of(rec["mx_a"][0])
                    if asn:
                        rec.update(asn)
                        break
                    time.sleep(1)
        return rec

    with cf.ThreadPoolExecutor(a.workers) as ex, out.open("a", encoding="utf-8") as f:
        for i, rec in enumerate(ex.map(one, todo), 1):
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
            f.flush()
            if i % 50 == 0 or i == len(todo):
                print(f"{i}/{len(todo)}", flush=True)


def run_mail(a, domains):
    """Probe the most-preferred MX of each domain once (MX hosts shared by many domains are probed once)."""
    out = out_path(a, "mail_controls.jsonl" if a.controls else "mail_v1.jsonl")
    done = {json.loads(l)["mx"] for l in out.open(encoding="utf-8") if l.strip()} if out.exists() else set()
    if a.controls:
        by_mx = {m: [] for m in MAIL_CONTROLS}
    else:
        with cf.ThreadPoolExecutor(a.workers) as ex:
            mxs = dict(zip(domains, ex.map(mx_of, domains)))
        by_mx = {}
        for d, m in mxs.items():
            if m:
                by_mx.setdefault(m[0], []).append(d)
        nomx = [d for d, m in mxs.items() if m == []]
        failed = [d for d, m in mxs.items() if m is None]
        print(f"{len(by_mx)} distinct primary MX hosts; {len(nomx)} domains without MX; {len(failed)} MX lookups failed", flush=True)
    todo = [m for m in by_mx if m not in done]
    print(f"host={socket.gethostname()}  {len(done)} done, {len(todo)} MX to probe -> {out}", flush=True)

    def one(mx):
        rec = pqscan.smtp_probe(mx)
        rec.update(domains=by_mx[mx], scanned_at=dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
                   scanner_host=socket.gethostname(), label=pqscan.classify_mail(rec))
        return rec

    with cf.ThreadPoolExecutor(a.workers) as ex, out.open("a", encoding="utf-8") as f:
        for i, rec in enumerate(ex.map(one, todo), 1):
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
            f.flush()
            if i % 25 == 0 or i == len(todo):
                print(f"{i}/{len(todo)}", flush=True)
    labels = [json.loads(l)["label"] for l in out.open(encoding="utf-8")]
    print({k: labels.count(k) for k in sorted(set(labels))})
    if all(l == "unreachable" for l in labels):
        print("All unreachable: outgoing port 25 is probably blocked on this network.")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--controls", action="store_true")
    ap.add_argument("--list", default=None, help="domain CSV (default: domains_v1.csv next to this script, else ../data/lists/)")
    ap.add_argument("--out", default=None)
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--mail", action="store_true", help="probe mail servers instead of websites")
    ap.add_argument("--mail-dns", action="store_true", help="DNS only: hosting of each domain's mail server")
    ap.add_argument("--tag", default="scan_v1", help="name of the web-scan output file (scan_v2 for a repeat scan)")
    a = ap.parse_args()
    if a.mail_dns:
        lst = Path(a.list) if a.list else next(p for p in [HERE / "domains_v1.csv", HERE.parent / "data/lists/domains_v1.csv"] if p.exists())
        with lst.open(encoding="utf-8") as f:
            return run_mail_dns(a, [r["domain"] for r in csv.DictReader(f)])
    if a.mail:
        domains = []
        if not a.controls:
            lst = Path(a.list) if a.list else next(p for p in [HERE / "domains_v1.csv", HERE.parent / "data/lists/domains_v1.csv"] if p.exists())
            with lst.open(encoding="utf-8") as f:
                domains = [r["domain"] for r in csv.DictReader(f)]
        return run_mail(a, domains)

    if a.controls:
        domains = CONTROLS
        out = Path(a.out or (HERE.parent / "runs" / "controls.jsonl" if HERE.name == "src" else HERE / "controls.jsonl"))
        out.parent.mkdir(exist_ok=True)
    else:
        lst = Path(a.list) if a.list else next(p for p in [HERE / "domains_v1.csv", HERE.parent / "data/lists/domains_v1.csv"] if p.exists())
        with lst.open(encoding="utf-8") as f:
            domains = [r["domain"] for r in csv.DictReader(f)]
        # inside the repo (src/): write to ../runs/; inside the bundle: next to this script
        default = HERE.parent / "runs" / f"{a.tag}.jsonl" if HERE.name == "src" else HERE / f"{a.tag}.jsonl"
        out = Path(a.out or default)
        out.parent.mkdir(exist_ok=True)

    done = set()
    if out.exists():
        done = {json.loads(l)["domain"] for l in out.open(encoding="utf-8") if l.strip()}
    todo = [d for d in domains if d not in done]
    print(f"host={socket.gethostname()}  {len(done)} done, {len(todo)} to scan -> {out}", flush=True)
    t0 = time.time()
    with cf.ThreadPoolExecutor(a.workers) as ex, out.open("a", encoding="utf-8") as f:
        for i, rec in enumerate(ex.map(pqscan.scan_domain, todo), 1):
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
            f.flush()
            if i % 25 == 0 or i == len(todo):
                print(f"{i}/{len(todo)}  {time.time() - t0:.0f}s", flush=True)
    if a.controls:
        for l in out.open(encoding="utf-8"):
            r = json.loads(l)
            print(f"  {r['domain']:16} {pqscan.classify(r)}")
        print("expected: first three pq_hybrid, github.com/amazon.com tls13_classical (as of 2026-12-10)")


if __name__ == "__main__":
    main()
