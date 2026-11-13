"""Phase 4 runner. Resumable: every (model, setting, fold) result is saved as soon as it finishes.

  python -m src.run_core --prepare              build the 2010 to 2024 feature table and the fold caches
  python -m src.run_core --model lasso          tune on CV3 to CV5, then run the chosen setting on CV1 and CV2
  python -m src.run_core --summary              write the tuning and per-fold tables
"""
import argparse
import json
import time
from pathlib import Path

import numpy as np
import pandas as pd
from joblib import Parallel, delayed

from src.cv import TUNE_FOLDS, build_fold_cache, load_fold, load_static, prepare_static
from src.evaluate import fold_metrics, sigmoid
from src.models import CORE, EDGE_EXTENSIONS

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "data" / "interim" / "tuning"
ALL_FOLDS = ["CV1", "CV2", "CV3", "CV4", "CV5"]


def cid(base, variant):
    return "_".join(f"{k}={v}" for k, v in {**base, **variant}.items())


def _paths(model, c, fold):
    d = OUT / model
    d.mkdir(parents=True, exist_ok=True)
    return d / f"{c}__{fold}.json", d / f"{c}__{fold}.npy"


def task(model, base, variants, fold):
    """Fit one setting on one fold and save metrics and validation scores."""
    spec = CORE[model]
    if all(_paths(model, cid(base, v), fold)[0].exists() for v in variants):
        return 0.0
    fd = load_fold(fold)
    val = load_static().iloc[fd["va_idx"]]
    t0 = time.time()
    scores = spec["run"](fd, base, variants)
    secs = time.time() - t0
    for v, s in zip(variants, scores):
        c = cid(base, v)
        mj, mn = _paths(model, c, fold)
        res = {"model": model, "config": c, "fold": fold, "seconds": secs / len(variants), "params": {**base, **v}}
        info = getattr(spec["run"], "last", None)
        if info:
            res["info"] = info
        has = val["has_cna_score"].to_numpy() == 1
        res["all"] = fold_metrics(val, s, prob=sigmoid(s))
        res["cna_score_only"] = fold_metrics(val[has], s[has], prob=sigmoid(s[has]))
        np.save(mn, s.astype(np.float32))
        mj.write_text(json.dumps(res, default=float))
    return secs


def configs(model):
    """Grid settings, plus any grid extension that has already been run."""
    groups = [(b, vs) for b, vs in CORE[model]["groups"]]
    ext = CORE[model].get("extend")
    if ext:
        for v in ext["add"]:
            g = ({ext["key"]: v}, [{}])
            if all(_paths(model, cid(*g[0:1], {}), f)[0].exists() for f in TUNE_FOLDS):
                groups.append(g)
    for b, vs in EDGE_EXTENSIONS.get(model, []):           # edge extensions, once they have been run
        if all(_paths(model, cid(b, v), f)[0].exists() for v in vs for f in TUNE_FOLDS):
            groups.append((b, vs))
    return groups


def edge_extension(model, margin=0.003):
    """Run the edge extension on CV3 to CV5; switch only if it beats the current choice by >= margin."""
    best = json.loads((OUT / model / "_best.json").read_text())
    jobs = [(b, vs, f) for b, vs in EDGE_EXTENSIONS[model] for f in TUNE_FOLDS]
    t0 = time.time()
    for b, vs, f in jobs:
        task(model, b, vs, f)
    tried = {cid(b, v): float(np.mean([load_result(model, cid(b, v), f)["all"]["pr_auc"] for f in TUNE_FOLDS]))
             for b, vs in EDGE_EXTENSIONS[model] for v in vs}
    top_c = max(tried, key=tried.get)
    gain = tried[top_c] - best["tune_mean_pr_auc"]
    adopt = gain >= margin
    print(f"[{model}] edge extension: current {best['best_config']} = {best['tune_mean_pr_auc']:.4f}; "
          + "; ".join(f"{c} = {v:.4f}" for c, v in tried.items()) + f" | best gain {gain:+.4f} -> {'ADOPT' if adopt else 'keep original'}", flush=True)
    best["edge_extension"] = {"tried": tried, "best_tried": top_c, "gain": gain, "margin": margin, "adopted": adopt,
                              "seconds": time.time() - t0}
    if adopt:
        b, v = next((b, v) for b, vs in EDGE_EXTENSIONS[model] for v in vs if cid(b, v) == top_c)
        for f in ["CV1", "CV2"]:
            task(model, b, [v], f)
        best.update(best_config=top_c, best_params={**b, **v}, tune_mean_pr_auc=tried[top_c])
    (OUT / model / "_best.json").write_text(json.dumps(best, default=float))
    return best


def _select(model):
    rows = []
    for b, vs in configs(model):
        for v in vs:
            c = cid(b, v)
            rows.append((np.mean([load_result(model, c, f)["all"]["pr_auc"] for f in TUNE_FOLDS]), c, b, v))
    return sorted(rows, key=lambda r: -r[0])


def load_result(model, c, fold):
    return json.loads(_paths(model, c, fold)[0].read_text())


def run_model(model):
    spec = CORE[model]
    t_wall = time.time()
    jobs = [(b, vs, f) for b, vs in configs(model) for f in TUNE_FOLDS]
    print(f"[{model}] tuning: {len(jobs)} fits on {TUNE_FOLDS}", flush=True)
    secs = Parallel(n_jobs=spec["jobs"], backend="loky")(delayed(task)(model, b, vs, f) for b, vs, f in jobs)
    rows = _select(model)
    ext = spec.get("extend")
    if ext and rows[0][2].get(ext["key"]) == ext["if_best"]:          # best sits on the grid edge: extend once
        print(f"[{model}] best is at the grid edge ({ext['key']}={ext['if_best']}), adding {ext['add']}", flush=True)
        extra = [({ext["key"]: v}, [{}], f) for v in ext["add"] for f in TUNE_FOLDS]
        secs += Parallel(n_jobs=spec["jobs"], backend="loky")(delayed(task)(model, b, vs, f) for b, vs, f in extra)
        rows = _select(model)
    best_pr, best_c, best_b, best_v = rows[0]
    print(f"[{model}] best {best_c} mean PR-AUC on CV3 to CV5 = {best_pr:.4f}", flush=True)
    Parallel(n_jobs=spec["jobs"], backend="loky")(
        delayed(task)(model, best_b, [best_v], f) for f in ["CV1", "CV2"])
    wall = time.time() - t_wall
    meta = {"model": model, "best_config": best_c, "best_params": {**best_b, **best_v},
            "tune_mean_pr_auc": best_pr, "wall_seconds": wall, "fit_seconds_total": float(sum(secs))}
    (OUT / model / "_best.json").write_text(json.dumps(meta, default=float))
    print(f"[{model}] done in {wall/60:.1f} min wall", flush=True)
    return meta


def summary():
    """Tuning table (all settings) and per-fold table (chosen setting on all five folds)."""
    tune, chosen = [], []
    for model in CORE:
        bj = OUT / model / "_best.json"
        if not bj.exists():
            continue
        best = json.loads(bj.read_text())
        for b, vs in configs(model):
            for v in vs:
                c = cid(b, v)
                prs = [load_result(model, c, f)["all"]["pr_auc"] for f in TUNE_FOLDS]
                secs = sum(load_result(model, c, f)["seconds"] for f in TUNE_FOLDS)
                tune.append({"model": model, "config": c, "mean_pr_auc_cv3_5": np.mean(prs), "fit_seconds_cv3_5": secs,
                             "chosen": c == best["best_config"]})
        for f in ALL_FOLDS:
            r = load_result(model, best["best_config"], f)
            chosen.append({"model": model, "config": best["best_config"], "fold": f, "seconds": r["seconds"],
                           **{k: v for k, v in r["all"].items()},
                           **{f"cna_{k}": v for k, v in r["cna_score_only"].items() if k in ("pr_auc", "roc_auc")}})
    tune, chosen = pd.DataFrame(tune), pd.DataFrame(chosen)
    tune.to_csv(ROOT / "reports" / "tables" / "core_tuning_results.csv", index=False)
    chosen.to_csv(ROOT / "reports" / "tables" / "core_cv_results_per_fold.csv", index=False)
    return tune, chosen


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--prepare", action="store_true")
    ap.add_argument("--model", nargs="*")
    ap.add_argument("--summary", action="store_true")
    ap.add_argument("--edge", nargs="*")
    ap.add_argument("--smoke-mlp", action="store_true")
    ap.add_argument("--margin", type=float, default=0.003)
    a = ap.parse_args()
    if a.prepare:
        t0 = time.time()
        prepare_static()
        print(f"static features saved in {time.time()-t0:.0f}s", flush=True)
        Parallel(n_jobs=2)(delayed(build_fold_cache)(f) for f in ALL_FOLDS)
        print(f"fold caches built in {(time.time()-t0)/60:.1f} min", flush=True)
    if a.smoke_mlp:                                    # one fold, two epochs, result saved then removed
        base = {"hidden": 128, "dropout": 0.2, "epochs": 2}
        t0 = time.time()
        task("mlp", base, [{}], "CV3")
        mj, mn = _paths("mlp", cid(base, {}), "CV3")
        r = json.loads(mj.read_text())
        print(f"SMOKE OK in {time.time()-t0:.0f}s: PR-AUC {r['all']['pr_auc']:.4f}, scores saved {mn.exists()}", flush=True)
        mj.unlink(); mn.unlink()
    for m in a.model or []:
        run_model(m)
    for m in a.edge or []:
        edge_extension(m, margin=a.margin)
    if a.summary:
        print(summary()[1].round(4).to_string())
