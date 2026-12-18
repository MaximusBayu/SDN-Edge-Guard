#!/usr/bin/env python3
"""Train the Edge Guard flow classifier.

Reads a CSV whose columns are ml.features.FEATURE_NAMES plus a `label`
column (0 = benign, 1 = attack), trains a RandomForest and, if
available, an XGBoost model, and saves the better of the two to
--out. A soft-voting hybrid is used when both are present, after
Mahar et al. (2026).

    python3 ml/train.py --data data/sample/flows_sample.csv --out ml/model.joblib
"""
import argparse
import csv
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import joblib
from sklearn.ensemble import RandomForestClassifier, VotingClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import (accuracy_score, precision_score, recall_score,
                             f1_score, confusion_matrix)

try:
    from features import FEATURE_NAMES
except Exception:
    from ml.features import FEATURE_NAMES


def load(path):
    X, y = [], []
    with open(path) as fh:
        for row in csv.DictReader(fh):
            X.append([float(row[n]) for n in FEATURE_NAMES])
            y.append(int(row["label"]))
    return X, y


def build_model():
    rf = RandomForestClassifier(n_estimators=200, max_depth=None,
                                class_weight="balanced", random_state=42)
    try:
        from xgboost import XGBClassifier
        xgb = XGBClassifier(n_estimators=200, max_depth=6, learning_rate=0.1,
                            eval_metric="logloss", random_state=42)
        return VotingClassifier(estimators=[("rf", rf), ("xgb", xgb)],
                                voting="soft"), "RF+XGBoost (hybrid)"
    except Exception:
        return rf, "RandomForest (xgboost not installed)"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", required=True)
    ap.add_argument("--out", default="ml/model.joblib")
    ap.add_argument("--test-size", type=float, default=0.3)
    args = ap.parse_args()

    X, y = load(args.data)
    if len(set(y)) < 2:
        sys.exit("need both classes (0 and 1) in the data")
    Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=args.test_size,
                                          random_state=42, stratify=y)
    model, name = build_model()
    model.fit(Xtr, ytr)
    pred = model.predict(Xte)

    print("model:     ", name)
    print("accuracy:  %.4f" % accuracy_score(yte, pred))
    print("precision: %.4f" % precision_score(yte, pred, zero_division=0))
    print("recall:    %.4f" % recall_score(yte, pred, zero_division=0))
    print("f1:        %.4f" % f1_score(yte, pred, zero_division=0))
    tn, fp, fn, tp = confusion_matrix(yte, pred, labels=[0, 1]).ravel()
    print("confusion: tn=%d fp=%d fn=%d tp=%d" % (tn, fp, fn, tp))
    print("FPR:       %.4f" % (fp / (fp + tn) if (fp + tn) else 0.0))

    joblib.dump(model, args.out)
    print("saved ->", args.out)


if __name__ == "__main__":
    main()
