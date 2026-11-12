"""Download raw sources into data/raw (one folder per source).

Run once. The cutoff date is written the first time and never overwritten.
EPSS is deferred to Phase 5 (benchmark only).
"""
import json
import shutil
import sys
import zipfile
from datetime import date
from pathlib import Path
from urllib.request import Request, urlopen

RAW = Path(__file__).resolve().parents[1] / "data" / "raw"
CVE_ZIP = "https://github.com/CVEProject/cvelistV5/archive/refs/heads/main.zip"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_BASE = "https://github.com/fkie-cad/nvd-json-data-feeds/releases/latest/download"
NVD_YEARS = range(2020, 2027)  # H2 coverage check only
NVD_API = "https://api.github.com/repos/fkie-cad/nvd-json-data-feeds/releases/latest"


def fetch(url, dest):
    """Stream a URL to a file."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    req = Request(url, headers={"User-Agent": "bug-risk-radar-student-project"})
    with urlopen(req) as r, open(dest, "wb") as f:
        shutil.copyfileobj(r, f, 1024 * 1024)
    print(f"saved {dest.name}: {dest.stat().st_size / 1e6:.1f} MB")


def main():
    cutoff_file = RAW / "cutoff.json"
    if cutoff_file.exists():
        sys.exit(f"{cutoff_file} exists. Do not re-download mid-project (log in CLAUDE.md section 14).")
    RAW.mkdir(parents=True, exist_ok=True)
    info = {"cutoff_date": date.today().isoformat()}

    fetch(KEV_URL, RAW / "kev" / "known_exploited_vulnerabilities.json")

    zpath = RAW / "cvelistV5" / "main.zip"
    fetch(CVE_ZIP, zpath)
    with zipfile.ZipFile(zpath) as z:
        z.extractall(RAW / "cvelistV5" / "unzipped")
    zpath.unlink()  # keep disk use down; extracted files stay

    with urlopen(Request(NVD_API, headers={"User-Agent": "bug-risk-radar-student-project"})) as r:
        info["nvd_release_tag"] = json.load(r)["tag_name"]
    for y in NVD_YEARS:
        fetch(f"{NVD_BASE}/CVE-{y}.json.xz", RAW / "nvd" / f"CVE-{y}.json.xz")

    cutoff_file.write_text(json.dumps(info, indent=2))
    print("cutoff:", info)


if __name__ == "__main__":
    main()
