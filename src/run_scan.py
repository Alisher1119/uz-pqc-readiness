"""Standalone scan runner: for running the .uz scan on another machine/network.

Needs Python 3.10+ and:  pip install dnspython cryptography
Usage (from the bundle folder):
    python run_scan.py                      # scans domains_v1.csv -> scan_v1.jsonl (resumes if interrupted)
    python run_scan.py --controls           # quick check on 5 non-.uz hosts -> controls.jsonl
From a git clone: python src/run_scan.py  (writes runs/scan_v1.jsonl). From the bundle: writes next to the script.
Bring the .jsonl file back to the project's runs/ folder unchanged.
"""
import argparse, csv, json, socket, sys, time, concurrent.futures as cf
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import pqscan  # noqa: E402

CONTROLS = ["cloudflare.com", "google.com", "example.com", "github.com", "amazon.com"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--controls", action="store_true")
    ap.add_argument("--list", default=None, help="domain CSV (default: domains_v1.csv next to this script, else ../data/lists/)")
    ap.add_argument("--out", default=None)
    ap.add_argument("--workers", type=int, default=8)
    a = ap.parse_args()

    if a.controls:
        domains = CONTROLS
        out = Path(a.out or (HERE.parent / "runs" / "controls.jsonl" if HERE.name == "src" else HERE / "controls.jsonl"))
        out.parent.mkdir(exist_ok=True)
    else:
        lst = Path(a.list) if a.list else next(p for p in [HERE / "domains_v1.csv", HERE.parent / "data/lists/domains_v1.csv"] if p.exists())
        with lst.open(encoding="utf-8") as f:
            domains = [r["domain"] for r in csv.DictReader(f)]
        # inside the repo (src/): write to ../runs/; inside the bundle: next to this script
        default = HERE.parent / "runs" / "scan_v1.jsonl" if HERE.name == "src" else HERE / "scan_v1.jsonl"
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
