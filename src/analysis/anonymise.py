"""Replace hosting-provider (ASN) names with stable pseudonyms in tables that go to the public repo.

Global providers in KEEP stay named (methodological reference points, not local organisations).
Every other ASN becomes "<CC> provider <letter>", lettered by number of reachable domains (most first),
separately per country code. The key (real name -> pseudonym) is written only to results/analysis/local/,
which is git-ignored.
"""
import string
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[2]
LOCAL = ROOT / "results" / "analysis" / "local"
KEEP = ("CLOUDFLARENET", "AMAZON", "GOOGLE", "MICROSOFT", "AKAMAI", "FASTLY")


def _letters(i: int) -> str:
    s, i = "", i + 1
    while i:
        i, r = divmod(i - 1, 26)
        s = string.ascii_uppercase[r] + s
    return s


def build_key(as_names: pd.Series) -> dict:
    """as_names: one entry per reachable domain (so counts decide the lettering)."""
    counts = as_names[as_names != ""].value_counts()
    key, per_cc = {}, {}
    for name, _ in counts.items():
        if any(name.startswith(k) for k in KEEP):
            key[name] = name.split(" - ")[-1].split(",")[0].strip()
            continue
        cc = name.rsplit(",", 1)[-1].strip() if "," in name else "??"
        i = per_cc.get(cc, 0)
        per_cc[cc] = i + 1
        key[name] = f"{cc} provider {_letters(i)}"
    key[""] = "unknown"
    return key


def save_key(key: dict) -> None:
    LOCAL.mkdir(parents=True, exist_ok=True)
    pd.DataFrame(sorted(key.items(), key=lambda kv: kv[1]), columns=["as_name", "pseudonym"]).to_csv(
        LOCAL / "provider_key.csv", index=False)
