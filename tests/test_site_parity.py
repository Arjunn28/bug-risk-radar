"""Website parity: the JS text demo must match the Python reference (decision 74)."""
import json
import shutil
import subprocess
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "docs" / "assets" / "lasso_text.json"
MODEL = ROOT / "data" / "interim" / "final_models.joblib"
CVES = ROOT / "data" / "processed" / "cves.parquet"

needs = pytest.mark.skipif(not (shutil.which("node") and DATA.exists() and MODEL.exists() and CVES.exists()),
                           reason="node, the exported JSON, the saved model or the data is missing")


@needs
def test_js_text_score_matches_python(tmp_path):
    from src.features import HIND_RE
    from src.site_export import reference_score, text_model
    tfidf, coef, df, idf64 = text_model()
    d = pd.read_parquet(CVES, columns=["description"])
    flagged = d[d.description.str.contains(HIND_RE)].sample(50, random_state=42)
    other = d.drop(flagged.index).sample(150, random_state=42)
    texts = pd.concat([flagged, other]).description.tolist()
    assert len(texts) == 200 and sum(any(ord(ch) > 127 for ch in t) for t in texts) > 0   # some non-ASCII text
    py = [reference_score(t, tfidf, coef, idf64) for t in texts]
    f = tmp_path / "texts.json"
    f.write_text(json.dumps(texts))
    js = json.loads(subprocess.run(["node", str(ROOT / "tests" / "js" / "score_cli.js"), str(DATA), str(f)],
                                   capture_output=True, text=True, check=True).stdout)
    assert [r["masked"] for r in js] == [m for _, m in py]                       # identical masking
    diff = np.abs(np.array([r["score"] for r in js]) - np.array([s for s, _ in py]))
    assert diff.max() <= 1e-6, f"max |JS - Python| = {diff.max():.2e}"
    # the float64 reference is the model: compare with sklearn's own float32 transform
    sk = np.asarray(tfidf.transform([m for _, m in py]) @ coef).ravel()
    assert np.abs(sk - np.array([s for s, _ in py])).max() <= 1e-4
    print(f"\nJS vs Python max diff {diff.max():.2e}; Python reference vs sklearn float32 {np.abs(sk - np.array([s for s, _ in py])).max():.2e}")
