"""Parse cvelistV5 JSON into one Parquet table. CNA container only (never reads adp).

Run from the repo root: python -m src.parse_cves
"""
import json
import re
from multiprocessing import Pool
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
CVE_DIR = ROOT / "data" / "raw" / "cvelistV5" / "unzipped"
OUT = ROOT / "data" / "interim" / "cna_all.parquet"

# compared AFTER punctuation is stripped, so "n/a" appears here as "n a"
MISSING_NAMES = {"", "n a", "na", "none", "unknown", "unspecified", "not applicable", "not available", "undefined", "tbd"}
# newest CVSS version first
CVSS_KEYS = [("cvssV4_0", "4.0"), ("cvssV3_1", "3.1"), ("cvssV3_0", "3.0"), ("cvssV2_0", "2.0")]


LEGAL_SUFFIXES = {"inc", "corp", "corporation", "ltd", "llc", "co", "gmbh", "se", "software",
                  "systems", "incorporated", "technologies", "technology", "international"}


def norm(name, vendor=False):
    """Lowercase, strip punctuation. Placeholder names become None.

    For vendors, trailing legal words are also stripped (never emptying the name).
    """
    if not isinstance(name, str):
        return None
    s = re.sub(r"\s+", " ", re.sub(r"[^a-z0-9 ]", " ", name.lower())).strip()
    if s in MISSING_NAMES:
        return None
    if vendor:
        words = s.split()
        while len(words) > 1 and words[-1] in LEGAL_SUFFIXES:
            words.pop()
        s = " ".join(words)
    return s


def parse_vector(vec):
    """Split 'CVSS:3.1/AV:N/AC:L/...' into a dict of parts."""
    parts = {}
    for item in (vec or "").split("/"):
        if ":" in item and not item.startswith("CVSS"):
            k, v = item.split(":", 1)
            parts[k] = v
    return parts


def pick_cvss(metrics):
    """Keep the newest CVSS version present in the CNA metrics."""
    for key, ver in CVSS_KEYS:
        for m in metrics or []:
            c = m.get(key) if isinstance(m, dict) else None
            if isinstance(c, dict) and (c.get("baseScore") is not None or c.get("vectorString")):
                p = parse_vector(c.get("vectorString"))
                is4 = ver == "4.0"
                return {
                    "cvss_version": ver,
                    "cvss_base_score": c.get("baseScore"),
                    "cvss_severity": c.get("baseSeverity"),
                    "cvss_vector": c.get("vectorString"),
                    "cvss_av": p.get("AV"), "cvss_ac": p.get("AC"), "cvss_at": p.get("AT"),
                    "cvss_pr": p.get("PR"), "cvss_ui": p.get("UI"), "cvss_s": p.get("S"),
                    "cvss_au": p.get("Au"),
                    "cvss_c": p.get("VC" if is4 else "C"),
                    "cvss_i": p.get("VI" if is4 else "I"),
                    "cvss_a": p.get("VA" if is4 else "A"),
                }
    return {}


def get_cwes(problem_types):
    found = []
    for pt in problem_types or []:
        for d in pt.get("descriptions", []) if isinstance(pt, dict) else []:
            for txt in (d.get("cweId"), d.get("description")):
                found += re.findall(r"CWE-\d+", txt or "")
    return "|".join(dict.fromkeys(found)) or None


def get_description(descs):
    for d in descs or []:
        if str(d.get("lang", "")).lower().startswith("en") and d.get("value"):
            return d["value"]
    return None


def parse_affected(affected):
    vendors, products, n_versions = [], [], 0
    first_v = first_p = None
    for a in affected or []:
        if not isinstance(a, dict):
            continue
        v, p = a.get("vendor"), a.get("product")
        if first_v is None and first_p is None:
            first_v, first_p = v, p
        vendors.append(norm(v, vendor=True))
        products.append((norm(v, vendor=True), norm(p)))
        n_versions += len(a.get("versions") or [])
    return {
        "vendor_raw": first_v, "product_raw": first_p,
        "vendor": norm(first_v, vendor=True), "product": norm(first_p),
        "n_vendors": len({v for v in vendors if v}),
        "n_products": len({p for p in products if p[1]}),
        "n_versions": n_versions,
    }


def parse_file(path):
    try:
        rec = json.loads(Path(path).read_text(encoding="utf-8"))
        meta = rec.get("cveMetadata", {})
        cna = rec.get("containers", {}).get("cna", {})  # adp is never read
        pm = cna.get("providerMetadata", {})
        refs = cna.get("references") or []
        row = {
            "cve_id": meta.get("cveId"),
            "state": meta.get("state"),
            "assigner_org_id": meta.get("assignerOrgId"),
            "assigner": meta.get("assignerShortName") or pm.get("shortName"),
            "date_reserved": meta.get("dateReserved"),
            "date_published": meta.get("datePublished"),
            "date_updated_record": meta.get("dateUpdated"),   # record level, bumped by ADP
            "date_updated_cna": pm.get("dateUpdated"),         # CNA's own update date
            "description": get_description(cna.get("descriptions")),
            "cna_cwe": get_cwes(cna.get("problemTypes")),
            # reference columns: NOT for the main model (leakage rule 6)
            "ref_count": len(refs),
            "ref_has_exploit_tag": any("exploit" in (r.get("tags") or []) for r in refs if isinstance(r, dict)),
        }
        row.update(parse_affected(cna.get("affected")))
        row.update(pick_cvss(cna.get("metrics")))
        return row
    except Exception as e:  # parse defensively, keep going
        return {"cve_id": Path(path).stem, "parse_error": repr(e)}


def main():
    files = sorted(CVE_DIR.glob("*/cves/*/*/CVE-*.json"))
    print(f"{len(files):,} CVE files")
    with Pool() as pool:
        rows = pool.map(parse_file, files, chunksize=2000)
    df = pd.DataFrame(rows)
    for c in ["date_reserved", "date_published", "date_updated_record", "date_updated_cna"]:
        df[c] = pd.to_datetime(df[c], utc=True, errors="coerce")
    OUT.parent.mkdir(parents=True, exist_ok=True)
    df.to_parquet(OUT, index=False)
    errs = df["parse_error"].notna().sum() if "parse_error" in df else 0
    print(f"saved {OUT.name}: {df.shape}, parse errors: {errs}")
    print(df["state"].value_counts(dropna=False).to_string())


if __name__ == "__main__":
    main()
