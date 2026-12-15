"""Everything to run on the home PC, in one command (never on the work network).

    git pull
    python src/run_home.py            # mail: port-25 check, then the STARTTLS scan if port 25 is open,
                                      #       otherwise the DNS-only mail hosting scan
    python src/run_home.py --web      # also the monthly repeat web scan (scan_v2; from ~2027-01-12)
    python src/run_home.py --web --tag scan_v3   # later months

Each step resumes if interrupted, and skips work already done. Results go to runs/ (git-ignored on purpose:
per-domain data stays off GitHub). Analysis also runs on this PC; back up runs/ privately (backups/, then off disk).
"""
import argparse
import socket
import subprocess
import sys
import datetime as dt
from pathlib import Path

HERE = Path(__file__).resolve().parent
RUNS = HERE.parent / "runs"
PORT25_TEST = ["gmail-smtp-in.l.google.com", "mxa.global.inbound.cf-emailsecurity.net"]


def port25_open() -> bool:
    for host in PORT25_TEST:
        try:
            with socket.create_connection((host, 25), timeout=10) as s:
                s.settimeout(10)
                if s.recv(100).startswith(b"220"):
                    print(f"port 25: open ({host} answered)")
                    return True
        except OSError as e:
            print(f"port 25: {host} -> {type(e).__name__}")
    print("port 25: blocked on this network")
    return False


def step(title, *args):
    print(f"\n=== {title}: python src/run_scan.py {' '.join(args)}", flush=True)
    r = subprocess.run([sys.executable, str(HERE / "run_scan.py"), *args])
    if r.returncode:
        sys.exit(f"step failed: {title}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--web", action="store_true", help="run the repeat web scan")
    ap.add_argument("--tag", default="scan_v2", help="name of the repeat web scan (default scan_v2)")
    ap.add_argument("--skip-mail", action="store_true")
    a = ap.parse_args()
    if (HERE.parent / ".work_pc").exists():  # git-ignored marker file, present only on the work PC
        sys.exit("This is the work PC (.work_pc found). .uz scans run only from the home network (project rule).")
    print(f"host={socket.gethostname()}  {dt.datetime.now():%Y-%m-%d %H:%M}")

    if not a.skip_mail:
        step("mail hosting via DNS (no port 25 needed)", "--mail-dns")
        if port25_open():
            step("mail controls", "--mail", "--controls")
            step("mail STARTTLS scan", "--mail")
        else:
            print("Skipping the STARTTLS mail scan. Try a phone hotspot or another network, then rerun.")
    if a.web:
        step("web controls", "--controls")
        step(f"web scan {a.tag}", "--tag", a.tag)

    print("\nDone. Files in runs/ (per-domain data: back up privately, never to GitHub):")
    for p in sorted(RUNS.glob("*.jsonl")):
        print(f"  {p.name:28} {sum(1 for _ in p.open(encoding='utf-8')):5} lines  {dt.datetime.fromtimestamp(p.stat().st_mtime):%Y-%m-%d %H:%M}")


if __name__ == "__main__":
    main()
