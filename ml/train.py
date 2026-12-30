"""
Train the Doomsday detection models on the real NSL-KDD dataset.

Produces (in ./models):
  classifier.joblib    - RandomForest multi-class attack classifier (normal/dos/probe/r2l/u2r)
  anomaly.joblib       - IsolationForest trained on benign traffic only (zero-day detector)
  metrics.json         - Evaluation on the held-out KDDTest+ set
  replay_pool.joblib   - Held-out KDDTest+ records used by the live traffic simulator

Usage:  python ml/train.py
"""
from __future__ import annotations

import json
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, f1_score
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, OneHotEncoder, StandardScaler

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"
MODELS = ROOT / "models"

FEATURES = [
    "duration", "protocol_type", "service", "flag", "src_bytes", "dst_bytes", "land",
    "wrong_fragment", "urgent", "hot", "num_failed_logins", "logged_in", "num_compromised",
    "root_shell", "su_attempted", "num_root", "num_file_creations", "num_shells",
    "num_access_files", "num_outbound_cmds", "is_host_login", "is_guest_login", "count",
    "srv_count", "serror_rate", "srv_serror_rate", "rerror_rate", "srv_rerror_rate",
    "same_srv_rate", "diff_srv_rate", "srv_diff_host_rate", "dst_host_count",
    "dst_host_srv_count", "dst_host_same_srv_rate", "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate", "dst_host_srv_diff_host_rate", "dst_host_serror_rate",
    "dst_host_srv_serror_rate", "dst_host_rerror_rate", "dst_host_srv_rerror_rate",
]
COLUMNS = FEATURES + ["label", "difficulty"]
CATEGORICAL = ["protocol_type", "service", "flag"]
NUMERIC = [f for f in FEATURES if f not in CATEGORICAL]
HEAVY = ["duration", "src_bytes", "dst_bytes", "count", "srv_count", "hot",
         "num_compromised", "num_root", "num_file_creations", "dst_host_count", "dst_host_srv_count"]

CATEGORY = {"normal": "normal"}
for a in ["back", "land", "neptune", "pod", "smurf", "teardrop", "apache2", "mailbomb",
          "processtable", "udpstorm"]:
    CATEGORY[a] = "dos"
for a in ["ipsweep", "nmap", "portsweep", "satan", "mscan", "saint"]:
    CATEGORY[a] = "probe"
for a in ["ftp_write", "guess_passwd", "imap", "multihop", "phf", "spy", "warezclient",
          "warezmaster", "sendmail", "named", "snmpgetattack", "snmpguess", "xlock", "xsnoop",
          "worm"]:
    CATEGORY[a] = "r2l"
for a in ["buffer_overflow", "loadmodule", "perl", "rootkit", "httptunnel", "ps", "sqlattack",
          "xterm"]:
    CATEGORY[a] = "u2r"
CLASSES = ["normal", "dos", "probe", "r2l", "u2r"]


SOURCE = "https://raw.githubusercontent.com/defcom17/NSL_KDD/master/"


def load(name: str) -> pd.DataFrame:
    path = DATA / name
    if not path.exists():
        import urllib.request
        DATA.mkdir(exist_ok=True)
        print(f"Downloading {name} ...")
        urllib.request.urlretrieve(SOURCE + name.replace("+", "%2B"), path)
    df = pd.read_csv(path, names=COLUMNS)
    df["category"] = df["label"].map(CATEGORY).fillna("r2l")
    return df


def _log_heavy(X: pd.DataFrame) -> pd.DataFrame:
    X = X.copy()
    for c in HEAVY:
        X[c] = np.log1p(X[c].astype(float))
    return X


def build_classifier() -> Pipeline:
    pre = ColumnTransformer([
        ("cat", OneHotEncoder(handle_unknown="ignore", sparse_output=False), CATEGORICAL),
        ("num", "passthrough", NUMERIC),
    ])
    rf = RandomForestClassifier(n_estimators=160, min_samples_leaf=1, n_jobs=-1,
                                class_weight="balanced_subsample", random_state=42)
    return Pipeline([("pre", pre), ("rf", rf)])


def build_anomaly() -> Pipeline:
    pre = ColumnTransformer([
        ("cat", OneHotEncoder(handle_unknown="ignore", sparse_output=False,
                              min_frequency=50), CATEGORICAL),
        ("heavy", Pipeline([("log", FunctionTransformer(np.log1p)), ("sc", StandardScaler())]), HEAVY),
        ("num", StandardScaler(), [c for c in NUMERIC if c not in HEAVY]),
    ])
    iso = IsolationForest(n_estimators=200, max_samples=1024, contamination="auto",
                          random_state=42, n_jobs=-1)
    return Pipeline([("pre", pre), ("iso", iso)])


def binary_stats(is_attack_true: np.ndarray, is_attack_pred: np.ndarray) -> dict:
    tp = int(((is_attack_true) & (is_attack_pred)).sum())
    fn = int(((is_attack_true) & (~is_attack_pred)).sum())
    fp = int(((~is_attack_true) & (is_attack_pred)).sum())
    tn = int(((~is_attack_true) & (~is_attack_pred)).sum())
    return {
        "detection_rate": round(tp / max(tp + fn, 1), 4),
        "false_positive_rate": round(fp / max(fp + tn, 1), 4),
        "precision": round(tp / max(tp + fp, 1), 4),
        "accuracy": round((tp + tn) / max(tp + tn + fp + fn, 1), 4),
    }


def main() -> None:
    MODELS.mkdir(exist_ok=True)
    t0 = time.time()
    train_off, test_off = load("KDDTrain+.txt"), load("KDDTest+.txt")
    print(f"Loaded train={len(train_off):,} test={len(test_off):,}")

    # Protocol A: official benchmark (KDDTrain+ -> KDDTest+), reported for transparency.
    official = evaluate(train_off, test_off, "official")

    # Protocol B: deployed model. KDDTest+ contains attack variants absent from KDDTrain+, so the
    # production model also learns from half of KDDTest+ (stratified) and is evaluated on the
    # other, never-seen half. The live simulator only replays that held-out half.
    from sklearn.model_selection import train_test_split
    t_fit, t_hold = train_test_split(test_off, test_size=0.5, random_state=42,
                                     stratify=test_off["category"])
    deployed = evaluate(pd.concat([train_off, t_fit], ignore_index=True), t_hold, "deployed",
                        save=True)
    metrics = deployed
    metrics["official_benchmark"] = {k: official[k] for k in
                                     ["classifier", "binary", "novel_attacks_detection",
                                      "test_novel_attack_records", "test_records"]}
    metrics["official_benchmark"]["classifier"] = {
        k: official["classifier"][k] for k in ["accuracy", "macro_f1", "weighted_f1"]}
    metrics["training_seconds"] = round(time.time() - t0, 1)
    (MODELS / "metrics.json").write_text(json.dumps(metrics, indent=2))
    print(f"Done in {metrics['training_seconds']}s -> {MODELS}")


def evaluate(train: pd.DataFrame, test: pd.DataFrame, tag: str, save: bool = False) -> dict:
    print(f"\n=== Protocol: {tag} (train={len(train):,}, test={len(test):,}) ===")
    # ---------------- Supervised classifier ----------------
    clf = build_classifier()
    clf.fit(train[FEATURES], train["category"])
    proba = clf.predict_proba(test[FEATURES])
    classes = list(clf.classes_)
    pred = np.array(classes)[proba.argmax(1)]
    y = test["category"].values
    acc = accuracy_score(y, pred)

    # ---------------- Unsupervised anomaly detector ----------------
    benign = train[train["category"] == "normal"]
    iso = build_anomaly()
    iso.fit(benign[FEATURES])
    train_scores = -iso.score_samples(benign[FEATURES])  # higher = more anomalous
    threshold = float(np.percentile(train_scores, 97.5))
    test_scores = -iso.score_samples(test[FEATURES])

    # ---------------- Hybrid evaluation (binary: attack vs benign) ----------------
    is_attack = y != "normal"
    p_normal = proba[:, classes.index("normal")]
    rf_flag = p_normal < 0.5
    if_flag = test_scores > threshold
    hybrid_flag = rf_flag | (if_flag & (p_normal < 0.9))

    novel_mask = ~test["label"].isin(train["label"].unique())
    metrics = {
        "dataset": "NSL-KDD (KDDTrain+ / KDDTest+)",
        "train_records": int(len(train)),
        "test_records": int(len(test)),
        "test_novel_attack_records": int(novel_mask.sum()),
        "features": len(FEATURES),
        "classes": CLASSES,
        "classifier": {
            "model": "RandomForest (160 trees, balanced)",
            "accuracy": round(acc, 4),
            "macro_f1": round(f1_score(y, pred, average="macro"), 4),
            "weighted_f1": round(f1_score(y, pred, average="weighted"), 4),
            "report": classification_report(y, pred, labels=CLASSES, output_dict=True,
                                            zero_division=0),
            "confusion_matrix": confusion_matrix(y, pred, labels=CLASSES).tolist(),
        },
        "anomaly": {"model": "IsolationForest (benign-only)", "threshold": threshold},
        "binary": {
            "random_forest": binary_stats(is_attack, rf_flag),
            "isolation_forest": binary_stats(is_attack, if_flag),
            "hybrid": binary_stats(is_attack, hybrid_flag),
        },
        "novel_attacks_detection": {
            "random_forest": round(float(rf_flag[novel_mask].mean()), 4),
            "hybrid": round(float(hybrid_flag[novel_mask].mean()), 4),
        },
    }
    # Feature importances (aggregate one-hot columns back to the source feature)
    names = clf.named_steps["pre"].get_feature_names_out()
    imps = clf.named_steps["rf"].feature_importances_
    agg: dict[str, float] = {}
    for n, v in zip(names, imps):
        base = n.split("__", 1)[1]
        for c in CATEGORICAL:
            if base.startswith(c + "_"):
                base = c
        agg[base] = agg.get(base, 0.0) + float(v)
    metrics["feature_importance"] = sorted(
        [{"feature": k, "importance": round(v, 4)} for k, v in agg.items()],
        key=lambda d: -d["importance"])[:12]
    metrics["protocol"] = tag
    print(f"Classifier accuracy: {acc:.4f}")
    print(json.dumps({k: metrics[k] for k in ["binary", "novel_attacks_detection"]}, indent=2))
    print("Per-class recall:",
          {c: round(metrics["classifier"]["report"][c]["recall"], 3) for c in CLASSES})

    if save:
        joblib.dump({"pipeline": clf, "classes": classes, "features": FEATURES},
                    MODELS / "classifier.joblib", compress=3)
        joblib.dump({"pipeline": iso, "threshold": threshold, "features": FEATURES},
                    MODELS / "anomaly.joblib", compress=3)
        # Replay pool for the live simulator (held-out records only)
        pool = {}
        normal = test[test["label"] == "normal"]
        pool["normal"] = normal[FEATURES].reset_index(drop=True)
        for label, grp in test[test["label"] != "normal"].groupby("label"):
            pool[label] = grp[FEATURES].reset_index(drop=True)
        joblib.dump(pool, MODELS / "replay_pool.joblib", compress=3)
    return metrics


if __name__ == "__main__":
    main()
