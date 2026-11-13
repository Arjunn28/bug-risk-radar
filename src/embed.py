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


def load_embeddings(df):
    """Embeddings for the rows of df, looked up by cve_id (float32). Reads only the rows asked for."""
    ids = pd.read_parquet(IDS)["cve_id"]
    pos = pd.Series(np.arange(len(ids)), index=ids.to_numpy()).loc[df["cve_id"].to_numpy()].to_numpy()
    return np.load(CACHE, mmap_mode="r")[pos].astype(np.float32)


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
    main()
