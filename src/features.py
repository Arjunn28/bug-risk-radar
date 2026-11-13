"""Features. Static features need no fitting. FoldFeaturizer fits only on the rows given to fit().

Leakage rules in force: CNA container only, no references, no NIST fields, no adp, no EPSS.
`declared_exploited` is for reporting only and is never a model input.
"""
import re

import numpy as np
import pandas as pd
import scipy.sparse as sp
from sklearn.compose import ColumnTransformer
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, OneHotEncoder, StandardScaler

KEV_LAUNCH = pd.Timestamp("2021-11-03")  # vendor KEV history is zero for CVEs published before this

# ---- hindsight phrases: wording that is usually written after exploitation is known
STRICT_PATTERNS = [
    r"(?:(?:actively )?exploited )?in the wild",
    r"actively (?:being )?(?:exploited|used|attacked)",
    r"active exploitation",
    r"aware of (?:an? |the |some |several |multiple )?(?:\w+ ){0,3}(?:reports?|attacks?|exploit\w*)",
    r"may have been (?:actively )?exploited",          # "could/might have been" is hypothetical vendor boilerplate
    r"(?<!could )(?<!might )(?<!would )(?<!should )(?:has|have|had) been (?:actively )?exploited",
    r"exploitation (?:was |has been |is |of this \w+ )?(?:detected|observed|reported|seen)",
]
# past-tense or in-progress forms only; "can be exploited" and "could be exploited" are NOT masked
PAST_PATTERN = r"(?:was|were|is being|are being|being) (?:actively )?exploited"
# word boundaries on both ends: "in the wild" must not match "in the wildcard"
STRICT_RE = re.compile("|".join(rf"\b(?:{p})\b" for p in STRICT_PATTERNS), re.I)
HIND_RE = re.compile("|".join(rf"\b(?:{p})\b" for p in STRICT_PATTERNS + [PAST_PATTERN]), re.I)

# ---- manual vendor aliases: true duplicates only (same company or product line under another name)
# Only pairs with a KEV entry in 2010 to 2024 are kept (2025 to 2026 labels must not shape features).
# Applied when features are built; cves.parquet and the group keys keep the parsed vendor.
VENDOR_ALIASES = {
    "apache": "apache software foundation", "apache http server project": "apache software foundation",
    "samsung": "samsung mobile", "samsung electronics": "samsung mobile",
    "linux kernel": "linux", "the linux kernel organization": "linux", "the linux foundation": "linux foundation",
    "palo alto": "palo alto networks", "zyxel networks": "zyxel",
    "solarwinds platform command injection vulnerability": "solarwinds",
    "vmware by broadcom": "vmware", "vmware tanzu": "vmware",
    "spring by pivotal": "spring by vmware", "spring by vmware tanzu": "spring by vmware",
    "sap successfactors": "sap", "citrix netscaler": "citrix", "citrix session recording": "citrix",
    "juniper": "juniper networks", "progress software coproration": "progress", "papercut mf ng": "papercut",
    "f5 networks": "f5", 
    "php": "php group", "drupal org": "drupal", "drupal core": "drupal", 
    "jenkins": "jenkins project", "jenkins credentials binding plugin": "jenkins project",
    "d link japan k k": "d link", "barracuda": "barracuda networks", "versa networks": "versa",
    "tp link system": "tp link", "tp link corporation limited": "tp link",
    "red hat bootloader team": "red hat", "red hat satellite 6": "red hat",
    "grafana labs": "grafana", "grafana cold storage": "grafana", "grafana plugin sdk go": "grafana",
    "dell emc": "dell", "asus japan": "asus", 
    "symantec a division of broadcom": "symantec", 
    "mcafee lcc": "mcafee", "kingsoft japan": "kingsoft", 
    "joomla": "joomla project", 
    "fatpipe networks": "fatpipe",
    "delta industrial automation": "delta electronics", "debian gnu linux": "debian",
    "crestron electronics": "crestron", "check point zonealarm": "check point",
    
    "cisco ai defense": "cisco",
}

# ---- column groups used by the structured model
NUM_LOG = ["n_vendors", "n_products", "n_versions", "desc_len", "vendor_kev_365d", "vendor_cve_365d"]
NUM_STD = ["cvss_score_f"]  # no year column: validation and test years fall outside the training range
BINARY = ["has_cna_score", "has_vendor", "flag_remote", "flag_unauth", "flag_arbitrary_code",
          "flag_vpn", "flag_firewall", "flag_gateway"]
CAT = ["assigner_f", "vendor_f", "cwe_first", "cvss_version_f", "cvss_av_f", "cvss_ac_f", "cvss_pr_f",
       "cvss_ui_f", "cvss_s_f", "cvss_c_f", "cvss_i_f", "cvss_a_f", "pub_month_s"]
STRUCT_COLS = NUM_LOG + NUM_STD + BINARY + CAT
FORBIDDEN = {"y", "kev_date_added", "days_to_kev", "days_to_kev_raw", "kev_before_publish",
             "declared_exploited", "declared_strict", "description"}


def _day(s):
    """Timezone-naive calendar day."""
    return pd.to_datetime(s, utc=True).dt.tz_localize(None).dt.normalize()


def vendor_history(vendor, pub_day, kev_day, window_days=365):
    """Trailing-window vendor counts from dates only.

    vendor: array of normalized vendor (None = missing). pub_day, kev_day: datetime64 days (NaT if not on KEV).
    Returns (kev_count, cve_count) over the window [publish day - window_days, publish day):
      kev_count = the vendor's KEV entries added in the window (strictly before the publish day), excluding the CVE itself.
      cve_count = the vendor's CVEs published in the window (strictly before the publish day). No labels.
    Missing vendor gives 0 and 0. kev_count is zero for CVEs published before the KEV launch (2021-11-03).
    """
    vendor = pd.Series(vendor).reset_index(drop=True)
    pub = np.asarray(pub_day, dtype="datetime64[ns]")
    kev = np.asarray(kev_day, dtype="datetime64[ns]")
    lo_all = pub - np.timedelta64(window_days, "D")
    kev_cnt = np.zeros(len(vendor), dtype=int)
    cve_cnt = np.zeros(len(vendor), dtype=int)
    has = vendor.notna().to_numpy()
    sub = np.flatnonzero(has)
    for _, loc in vendor.iloc[sub].groupby(vendor.iloc[sub], sort=False).indices.items():
        rows = sub[loc]
        p, k, lo = pub[rows], kev[rows], lo_all[rows]
        ps = np.sort(p)
        cve_cnt[rows] = np.searchsorted(ps, p, side="left") - np.searchsorted(ps, lo, side="left")
        listed = ~np.isnat(k)
        if listed.any():
            ks = np.sort(k[listed])
            c = np.searchsorted(ks, p, side="left") - np.searchsorted(ks, lo, side="left")
            own = listed & (k < p) & (k >= lo)                              # never count the CVE itself
            kev_cnt[rows] = c - own
    return kev_cnt, cve_cnt


SENT_SPLIT = re.compile(r"(?<=[.!?])\s+")


def _drop_hindsight_sentences(s):
    return " ".join(p for p in SENT_SPLIT.split(s) if not HIND_RE.search(p))


EMPTY_FALLBACK = True  # decision 39: rows that sentence removal would empty lose only the hindsight clause
CONNECTOR_RE = re.compile(r"\b(?:as|which|and|that|where|when)\b", re.I)


def _drop_hindsight_clauses(s):
    """Remove each clause holding a hindsight phrase: from the comma or connector before it to the next comma,
    semicolon, closing bracket or sentence end. Takes the connector ("as") and trailing dates with it."""
    for _ in range(10):
        m = HIND_RE.search(s)
        if not m:
            break
        left = max(s.rfind(c, 0, m.start()) for c in ",;(")
        if left == -1:                                     # no punctuation before: cut from a nearby connector
            cons = [c for c in CONNECTOR_RE.finditer(s, 0, m.start()) if m.start() - c.start() <= 40]
            left = cons[-1].start() if cons else 0
        right, depth = len(s), 0                           # next clause end, skipping brackets opened inside the clause
        for j in range(m.end(), len(s)):
            ch = s[j]
            if ch == "(":
                depth += 1
            elif ch == ")" and depth:
                depth -= 1
            elif depth == 0 and (ch in ",;)" or (ch in ".!?" and (j + 1 == len(s) or s[j + 1].isspace()))):
                right = j
                break
        if right < len(s) and s[right] == ")" and s[left:left + 1] == "(":
            right += 1                                     # drop the whole bracketed aside
        keep = s[left + 1] if s[left:left + 1] == "," and s[left + 1:left + 2] in ('"', "'", "\u201d") else ""
        s = s[:left] + keep + " " + s[right:]              # keep a closing quote that sat after the comma
    s = re.sub(r"\s+", " ", s)
    s = re.sub(r"\s+([,.;:)])(?=\s|$)", r"\1", s)        # close gaps before punctuation only at clause ends
    s = re.sub(r",\s*([.;])", r"\1", s)
    s = re.sub(r"^[\s,;:.]+", "", s).strip()
    return s if re.search(r"[A-Za-z0-9]", s) else ""


def mask_hindsight(texts, empty_fallback=None):
    """Remove every sentence that contains a hindsight phrase (decision 33).

    Uses the same rule as declared_exploited and touches only rows where that rule fires.
    With empty_fallback, a row whose whole text would be removed keeps its text minus the matched phrases.
    """
    empty_fallback = EMPTY_FALLBACK if empty_fallback is None else empty_fallback
    s = pd.Series(texts)
    flag = s.str.contains(HIND_RE)
    out = s.copy()
    out[flag] = s[flag].map(_drop_hindsight_sentences)
    if empty_fallback:
        gone = flag & (out.str.strip() == "")
        out[gone] = s[gone].map(_drop_hindsight_clauses)
    return out


def add_static_features(df, mask=True):
    """Add engineered columns. mask=False keeps hindsight phrases (sensitivity run)."""
    d = df.copy()
    d["vendor"] = d["vendor"].replace(VENDOR_ALIASES)
    desc = d["description"]
    d["declared_exploited"] = desc.str.contains(HIND_RE).astype(int)   # reporting only
    d["declared_strict"] = desc.str.contains(STRICT_RE).astype(int)    # reporting only
    d["text_main"] = mask_hindsight(desc).to_numpy() if mask else desc
    low = d["text_main"].str.lower()
    d["desc_len"] = d["text_main"].str.len()   # masked text: the removed sentence must not show through length
    d["flag_remote"] = low.str.contains(r"\bremote(?:ly)?\b").astype(int)
    d["flag_unauth"] = low.str.contains(r"unauthenticated|without authentication|no authentication").astype(int)
    d["flag_arbitrary_code"] = low.str.contains(r"arbitrary (?:code|commands?)").astype(int)
    d["flag_vpn"] = low.str.contains(r"\bvpn\b").astype(int)
    d["flag_firewall"] = low.str.contains("firewall").astype(int)
    d["flag_gateway"] = low.str.contains("gateway").astype(int)

    d["cvss_score_f"] = pd.to_numeric(d["cvss_base_score"], errors="coerce").fillna(0.0)  # flag below says it was missing
    d["has_cna_score"] = pd.to_numeric(d["cvss_base_score"], errors="coerce").notna().astype(int)
    for src, dst in [("cvss_version", "cvss_version_f"), ("cvss_av", "cvss_av_f"), ("cvss_ac", "cvss_ac_f"),
                     ("cvss_pr", "cvss_pr_f"), ("cvss_ui", "cvss_ui_f"), ("cvss_s", "cvss_s_f"),
                     ("cvss_c", "cvss_c_f"), ("cvss_i", "cvss_i_f"), ("cvss_a", "cvss_a_f")]:
        d[dst] = d[src].fillna("missing").astype(str)
    d["cwe_first"] = d["cna_cwe"].str.split("|").str[0].fillna("missing")
    d["assigner_f"] = d["assigner"].fillna("missing")
    d["vendor_f"] = d["vendor"].fillna("unknown")
    d["has_vendor"] = d["vendor"].notna().astype(int)
    d["pub_month_s"] = d["pub_month"].astype(int).astype(str)

    d["pub_day"] = _day(d["date_published"])
    kev_day = _day(d["kev_date_added"]) if "kev_date_added" in d else pd.Series(pd.NaT, index=d.index)
    d["vendor_kev_365d"], d["vendor_cve_365d"] = vendor_history(
        d["vendor"].to_numpy(), d["pub_day"].to_numpy(), kev_day.to_numpy())
    return d


def _struct_transformer(extra_log=(), extra_bin=()):
    log = Pipeline([("log", FunctionTransformer(np.log1p, feature_names_out="one-to-one")), ("scale", StandardScaler())])
    return ColumnTransformer([
        ("log", log, NUM_LOG + list(extra_log)),
        ("std", StandardScaler(), NUM_STD),
        ("bin", "passthrough", BINARY + list(extra_bin)),
        ("cat", OneHotEncoder(handle_unknown="ignore", min_frequency=30), CAT),
    ], sparse_threshold=1.0)


class FoldFeaturizer:
    """Fits scaler, encoder and (optionally) TF-IDF on the rows given to fit() and nothing else."""

    def __init__(self, use_text=False, tfidf_params=None, extra_log=(), extra_bin=()):
        """extra_log / extra_bin add columns for sensitivity runs only (for example reference features)."""
        assert not (set(STRUCT_COLS) & FORBIDDEN), "forbidden column in feature list"
        self.use_text = use_text
        self.extra_log, self.extra_bin = list(extra_log), list(extra_bin)
        self.cols = STRUCT_COLS + self.extra_log + self.extra_bin
        self.tfidf_params = tfidf_params or dict(ngram_range=(1, 2), min_df=5, sublinear_tf=True, dtype=np.float32)

    def fit(self, df):
        self.fit_years_ = sorted(int(y) for y in df["pub_year"].unique())   # audit trail
        self.struct_ = _struct_transformer(self.extra_log, self.extra_bin).fit(df[self.cols])
        if self.use_text:
            self.tfidf_ = TfidfVectorizer(**self.tfidf_params).fit(df["text_main"])
        return self

    def transform_struct(self, df):
        return sp.csr_matrix(self.struct_.transform(df[getattr(self, "cols", STRUCT_COLS)]))   # objects pickled before extras existed

    def transform_text(self, df):
        return self.tfidf_.transform(df["text_main"])

    def transform(self, df):
        X = self.transform_struct(df)
        if self.use_text:
            X = sp.hstack([X, self.transform_text(df)], format="csr")
        return X

    def fit_transform(self, df):
        return self.fit(df).transform(df)
