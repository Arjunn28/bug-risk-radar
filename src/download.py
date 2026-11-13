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


# ---------------------------------------------------------------------------
# Phase 5 downloads: NVD 2010 to 2019 (H2 training years only) and EPSS daily files (benchmark only)
# ---------------------------------------------------------------------------
def download_phase5():
    from concurrent.futures import ThreadPoolExecutor
    from datetime import timedelta
    from urllib.error import HTTPError
    info = {"downloaded_on": date.today().isoformat()}
    with urlopen(Request(NVD_API, headers={"User-Agent": "bug-risk-radar-student-project"})) as r:
        info["nvd_release_tag"] = json.load(r)["tag_name"]
    for y in range(2010, 2020):
        dest = RAW / "nvd" / f"CVE-{y}.json.xz"
        if not dest.exists():
            fetch(f"{NVD_BASE}/CVE-{y}.json.xz", dest)
    epss_dir = RAW / "epss"
    epss_dir.mkdir(parents=True, exist_ok=True)
    cutoff = date.fromisoformat(json.loads((RAW / "cutoff.json").read_text())["cutoff_date"])
    days = [date(2025, 1, 1) + timedelta(d) for d in range((cutoff - date(2025, 1, 1)).days + 1)]

    def one(day):
        dest = epss_dir / f"epss_scores-{day.isoformat()}.csv.gz"
        if dest.exists():
            return None
        try:
            req = Request(f"https://epss.cyentia.com/epss_scores-{day.isoformat()}.csv.gz",
                          headers={"User-Agent": "bug-risk-radar-student-project"})
            with urlopen(req) as r, open(dest, "wb") as f:
                shutil.copyfileobj(r, f, 1024 * 1024)
            return None
        except HTTPError as e:
            return f"{day.isoformat()}: HTTP {e.code}"

    with ThreadPoolExecutor(8) as ex:
        missing = [m for m in ex.map(one, days) if m]
    info.update(epss_first_day=days[0].isoformat(), epss_last_day=days[-1].isoformat(), epss_days=len(days),
                epss_missing=missing, nvd_years_added="2010 to 2019")
    (RAW / "phase5_downloads.json").write_text(json.dumps(info, indent=2))
    print(info)


if __name__ == "__main__":
    # python -m src.download          Phase 1: cvelistV5, KEV and NVD 2020 to 2026 (writes the cutoff date once)
    # python -m src.download phase5   Phase 5: NVD 2010 to 2019 and EPSS daily files (run on the cutoff day)
    download_phase5() if sys.argv[1:] == ["phase5"] else main()
