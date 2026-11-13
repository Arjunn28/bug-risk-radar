"""Sentence embeddings for every CVE description, cached to disk.

Run from the repo root: python -m src.embed
Uses no labels, so embedding all years once is safe. Rows follow cves.parquet order.
"""
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
CACHE = ROOT / "data" / "interim" / "embeddings_minilm.npy"
IDS = ROOT / "data" / "interim" / "embeddings_minilm_ids.parquet"
MODEL = "sentence-transformers/all-MiniLM-L6-v2"


MASKED = ROOT / "data" / "interim" / "embeddings_minilm_masked.npy"


def load_embeddings(df, masked=True):
    """Embeddings for the rows of df, looked up by cve_id (float32).

    masked=True (main model): embeddings of the hindsight-masked text. masked=False: raw text (sensitivity run only).
    """
    ids = pd.read_parquet(IDS)["cve_id"]
    pos = pd.Series(np.arange(len(ids)), index=ids.to_numpy()).loc[df["cve_id"].to_numpy()].to_numpy()
    return np.load(MASKED if masked else CACHE, mmap_mode="r")[pos].astype(np.float32)


def build_masked():
    """Copy the raw cache and re-encode only the rows whose text the hindsight mask changes."""
    import torch
    from sentence_transformers import SentenceTransformer
    from src.features import mask_hindsight
    df = pd.read_parquet(ROOT / "data" / "processed" / "cves.parquet", columns=["cve_id", "description"])
    ids = pd.read_parquet(IDS)["cve_id"].to_numpy()
    assert (ids == df["cve_id"].to_numpy()).all()
    masked = mask_hindsight(df["description"])
    changed = np.flatnonzero((masked != df["description"]).to_numpy())
    emb = np.load(CACHE).copy()
    model = SentenceTransformer(MODEL, device="mps" if torch.backends.mps.is_available() else "cpu")
    model.max_seq_length = 256
    emb[changed] = model.encode(masked.iloc[changed].tolist(), batch_size=64, normalize_embeddings=True).astype(np.float16)
    np.save(MASKED, emb)
    print(f"re-encoded {len(changed)} masked rows; saved {MASKED.name}")


def main():
    import torch
    from sentence_transformers import SentenceTransformer

    df = pd.read_parquet(ROOT / "data" / "processed" / "cves.parquet", columns=["cve_id", "description"])
    if CACHE.exists() and IDS.exists():
        print("cache exists, nothing to do")
        return
    device = "mps" if torch.backends.mps.is_available() else "cpu"
    model = SentenceTransformer(MODEL, device=device)
    model.max_seq_length = 256
    print(f"encoding {len(df):,} descriptions on {device}")
    emb = model.encode(df["description"].tolist(), batch_size=128, normalize_embeddings=True,
                       show_progress_bar=True, convert_to_numpy=True)
    np.save(CACHE, emb.astype(np.float16))
    df[["cve_id"]].to_parquet(IDS, index=False)
    print("saved", CACHE.name, emb.shape)


if __name__ == "__main__":
    import sys
    build_masked() if "--masked" in sys.argv else main()
