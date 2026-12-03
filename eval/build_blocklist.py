"""Build api/config/blocklist_snapshot.txt from PhishVN phishing domains in the TRAIN split only (val = dev set, test = held-out set; both unseen by the snapshot).

Test-split domains are deliberately excluded: the snapshot plays the role of "what public blocklists
already knew", and the test set (newest domains, grouped by registrable domain) measures detection of
domains no list has seen yet. Sources: NCSC Tin Nhiem Mang, ChongLuaDao, OpenPhish (via PhishVN, CC BY 4.0).
"""
import csv
import sys
from pathlib import Path

import tldextract

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "eval/datasets/raw/phishvn/data/dataset_url.csv"
OUT = ROOT / "api/config/blocklist_snapshot.txt"
_tld = tldextract.TLDExtract(suffix_list_urls=())


def main():
    sys.path.insert(0, str(ROOT))
    from api.registry import get_registry
    official = {d for o in get_registry().orgs for d in o.domains}
    doms = set()
    for r in csv.DictReader(open(SRC, encoding="utf-8")):
        if r["label"] == "phishing" and r["split"] == "train":
            e = _tld(r["domain"].lower())
            if e.domain and e.suffix:
                # Free hosting / shared platforms: block the exact host, never the whole platform.
                shared = e.suffix in ("github.io", "web.app", "firebaseapp.com", "vercel.app", "netlify.app", "pages.dev") \
                    or f"{e.domain}.{e.suffix}" in ("blogspot.com", "weebly.com", "wixsite.com", "google.com", "000webhostapp.com", "glitch.me", "sites.google.com")
                reg = f"{e.domain}.{e.suffix}"
                if reg in official:
                    continue  # abused official platforms (zalo.me links etc.) are never blocklisted wholesale
                doms.add(r["domain"].lower() if shared else reg)
    OUT.write_text("# PhishVN v3.1.1 train phishing domains (CC BY 4.0). Regenerate: python eval/build_blocklist.py\n"
                   + "\n".join(sorted(doms)) + "\n", encoding="utf-8")
    print(f"wrote {len(doms)} domains -> {OUT}", file=sys.stderr)


if __name__ == "__main__":
    main()
