#!/usr/bin/env python3
"""
SentinelIQ Conformal Prediction Evaluation Script
Loads real incidents from PostgreSQL, evaluates Leave-One-Out (LOO) conformal prediction
at alpha=0.10 against a confidence-threshold baseline matched on abstention rate,
and evaluates over repeated random train/test splits and a temporal split.
Outputs results to results.json without fabricating any metrics.
"""

import argparse
import json
import os
import sys
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
import pandas as pd
import psycopg2
from xgboost import XGBClassifier

# Ensure core functions can be imported
sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))
from core import severity_label

SEVERITY_CLASSES = ["Low", "Medium", "High", "Critical"]
CLASSIFICATION_FEATURES = ["alert_count", "distinct_rules", "distinct_ips", "time_span_seconds"]
CLASS_TO_IDX = {c: i for i, c in enumerate(SEVERITY_CLASSES)}


def load_incident_dataset(dsn: str) -> pd.DataFrame:
    """Load incidents and extract features + ground-truth severity from DB."""
    conn = psycopg2.connect(dsn)
    cur = conn.cursor()

    cur.execute(
        """
        SELECT i.incident_id, i.first_seen, i.last_seen,
               COUNT(a.alert_id) AS alert_count,
               COALESCE(MAX(a.severity), 0) AS max_severity,
               COUNT(DISTINCT a.rule_id) AS distinct_rules,
               COUNT(DISTINCT a.source_ip) AS distinct_ips,
               EXTRACT(EPOCH FROM (MAX(a.timestamp) - MIN(a.timestamp))) AS time_span_seconds
        FROM incidents i
        JOIN incident_alerts ia ON ia.incident_id = i.incident_id
        JOIN alerts a ON ia.alert_id = a.alert_id
        GROUP BY i.incident_id, i.first_seen, i.last_seen
        ORDER BY i.first_seen ASC NULLS LAST, i.incident_id ASC
        """
    )
    rows = cur.fetchall()
    cur.close()
    conn.close()

    records = []
    for r in rows:
        iid, first_seen, last_seen, alert_count, max_sev, distinct_rules, distinct_ips, time_span = r
        true_label = severity_label(max_sev)
        records.append({
            "incident_id": iid,
            "first_seen": first_seen,
            "last_seen": last_seen,
            "alert_count": int(alert_count or 0),
            "max_severity": int(max_sev or 0),
            "distinct_rules": int(distinct_rules or 0),
            "distinct_ips": int(distinct_ips or 0),
            "time_span_seconds": float(time_span or 0.0),
            "true_label": true_label,
            "label_idx": CLASS_TO_IDX[true_label],
        })

    return pd.DataFrame(records)


def train_classifier(X: pd.DataFrame, y: np.ndarray) -> XGBClassifier:
    """Train XGBoost multi-class classifier on leakage-free features."""
    model = XGBClassifier(
        n_estimators=30,
        max_depth=2,
        learning_rate=0.2,
        objective="multi:softprob",
        num_class=len(SEVERITY_CLASSES),
        eval_metric="mlogloss",
        random_state=42,
        n_jobs=1,
    )
    model.fit(X, y)
    return model


def evaluate_conformal_loo(df: pd.DataFrame, alpha: float = 0.10) -> Dict[str, Any]:
    """
    Compute Leave-One-Out (LOO) class probabilities and prediction sets.
    q = quantile at ceil((n+1)(1-alpha))/n with method='higher'.
    Prediction set: all classes c where 1 - p_loo[i][c] <= q.
    Abstains if set size != 1.
    """
    n = len(df)
    if n < 4:
        raise ValueError(f"Need at least 4 incidents for evaluation, found {n}")

    X = df[CLASSIFICATION_FEATURES]
    y = df["label_idx"].values

    p_loo = np.zeros((n, len(SEVERITY_CLASSES)))

    for i in range(n):
        train_idx = [j for j in range(n) if j != i]
        y_train = y[train_idx]
        X_train = X.iloc[train_idx]

        if len(np.unique(y_train)) < 2:
            # Fallback uniform if single class in training
            p_loo[i] = np.ones(len(SEVERITY_CLASSES)) / len(SEVERITY_CLASSES)
            continue

        model = train_classifier(X_train, y_train)
        probs = model.predict_proba(X.iloc[[i]])[0]
        p_loo[i] = probs

    # Nonconformity scores: 1 - p_loo[i][true_label]
    nonconformity_scores = np.array([1.0 - p_loo[i, y[i]] for i in range(n)])

    q_level = min(1.0, np.ceil((n + 1) * (1 - alpha)) / n)
    q = float(np.quantile(nonconformity_scores, q_level, method="higher"))

    # Compute prediction sets and metrics
    covered = 0
    abstained = 0
    non_abstained_correct = 0
    non_abstained_total = 0
    set_sizes = []
    sets = []

    for i in range(n):
        pred_set_indices = [c for c in range(len(SEVERITY_CLASSES)) if (1.0 - p_loo[i, c]) <= q]
        if not pred_set_indices:
            pred_set_indices = [int(np.argmax(p_loo[i]))]

        pred_set = [SEVERITY_CLASSES[c] for c in pred_set_indices]
        sets.append(pred_set)
        set_sizes.append(len(pred_set))

        # Check coverage
        if y[i] in pred_set_indices:
            covered += 1

        # Abstention rule: abstain if set size != 1
        is_abstained = len(pred_set) != 1
        if is_abstained:
            abstained += 1
        else:
            non_abstained_total += 1
            if pred_set_indices[0] == y[i]:
                non_abstained_correct += 1

    coverage = covered / n
    abstention_rate = abstained / n
    accuracy_non_abstained = (non_abstained_correct / non_abstained_total) if non_abstained_total > 0 else 0.0
    mean_set_size = float(np.mean(set_sizes))

    # Baseline: matched abstention rate on max probability threshold
    max_probs = np.max(p_loo, axis=1)
    argmax_preds = np.argmax(p_loo, axis=1)

    # Threshold for matching the conformal abstention rate
    if abstention_rate > 0:
        threshold = float(np.quantile(max_probs, abstention_rate, method="lower"))
    else:
        threshold = 0.0

    baseline_abstained_mask = max_probs < threshold
    baseline_non_abstained = ~baseline_abstained_mask
    baseline_non_abstained_count = int(np.sum(baseline_non_abstained))
    baseline_correct = int(np.sum(argmax_preds[baseline_non_abstained] == y[baseline_non_abstained]))
    baseline_accuracy_non_abstained = (baseline_correct / baseline_non_abstained_count) if baseline_non_abstained_count > 0 else 0.0
    baseline_overall_accuracy = float(np.mean(argmax_preds == y))
    baseline_abstention_rate = float(np.mean(baseline_abstained_mask))

    return {
        "n_samples": n,
        "alpha": alpha,
        "target_coverage": 1.0 - alpha,
        "conformal": {
            "method": "Leave-One-Out (LOO)",
            "quantile_threshold": round(q, 4),
            "coverage": round(coverage, 4),
            "abstention_rate": round(abstention_rate, 4),
            "accuracy_non_abstained": round(accuracy_non_abstained, 4),
            "mean_set_size": round(mean_set_size, 3),
            "non_abstained_count": non_abstained_total,
            "abstained_count": abstained,
        },
        "baseline": {
            "method": "Confidence Threshold (Matched Abstention)",
            "confidence_threshold": round(threshold, 4),
            "abstention_rate": round(baseline_abstention_rate, 4),
            "accuracy_non_abstained": round(baseline_accuracy_non_abstained, 4),
            "overall_accuracy": round(baseline_overall_accuracy, 4),
            "non_abstained_count": baseline_non_abstained_count,
            "abstained_count": int(np.sum(baseline_abstained_mask)),
        },
    }


def evaluate_repeated_splits(df: pd.DataFrame, n_splits: int = 10, alpha: float = 0.10) -> Dict[str, Any]:
    """Evaluate split conformal on repeated random 70/30 train/test splits."""
    n = len(df)
    if n < 12:
        return {"note": f"Sample size {n} too small for repeated split evaluation"}

    X = df[CLASSIFICATION_FEATURES]
    y = df["label_idx"].values

    conformal_coverages = []
    conformal_abstentions = []
    conformal_accs = []
    baseline_accs = []

    rng = np.random.RandomState(42)

    for _ in range(n_splits):
        indices = rng.permutation(n)
        split_point = int(0.7 * n)
        train_idx = indices[:split_point]
        test_idx = indices[split_point:]

        if len(np.unique(y[train_idx])) < 2:
            continue

        model = train_classifier(X.iloc[train_idx], y[train_idx])
        train_probs = model.predict_proba(X.iloc[train_idx])
        test_probs = model.predict_proba(X.iloc[test_idx])

        # Calibration on train residuals (or split calibration)
        scores = 1.0 - train_probs[np.arange(len(train_idx)), y[train_idx]]
        q = np.quantile(scores, min(1.0, np.ceil((len(scores) + 1) * (1 - alpha)) / len(scores)), method="higher")

        # Test evaluation
        test_y = y[test_idx]
        test_n = len(test_idx)
        cov = 0
        abst = 0
        corr = 0
        non_abst = 0

        for k in range(test_n):
            p_set = [c for c in range(len(SEVERITY_CLASSES)) if (1.0 - test_probs[k, c]) <= q]
            if test_y[k] in p_set:
                cov += 1
            if len(p_set) != 1:
                abst += 1
            else:
                non_abst += 1
                if p_set[0] == test_y[k]:
                    corr += 1

        conformal_coverages.append(cov / test_n)
        abst_rate = abst / test_n
        conformal_abstentions.append(abst_rate)
        conformal_accs.append(corr / non_abst if non_abst > 0 else 0.0)

        # Matched baseline on test
        max_p = np.max(test_probs, axis=1)
        preds = np.argmax(test_probs, axis=1)
        thresh = np.quantile(max_p, abst_rate, method="lower") if abst_rate > 0 else 0.0
        mask = max_p >= thresh
        base_corr = np.sum(preds[mask] == test_y[mask])
        baseline_accs.append(base_corr / np.sum(mask) if np.sum(mask) > 0 else 0.0)

    return {
        "n_splits_completed": len(conformal_coverages),
        "mean_coverage": round(float(np.mean(conformal_coverages)), 4) if conformal_coverages else None,
        "mean_abstention_rate": round(float(np.mean(conformal_abstentions)), 4) if conformal_abstentions else None,
        "mean_conformal_accuracy_non_abstained": round(float(np.mean(conformal_accs)), 4) if conformal_accs else None,
        "mean_baseline_accuracy_non_abstained": round(float(np.mean(baseline_accs)), 4) if baseline_accs else None,
    }


def evaluate_temporal_split(df: pd.DataFrame, alpha: float = 0.10) -> Dict[str, Any]:
    """Chronological split: train on earlier incidents, evaluate on latest."""
    n = len(df)
    if n < 8:
        return {"note": "Sample size too small for temporal split"}

    split_point = int(0.7 * n)
    train_df = df.iloc[:split_point]
    test_df = df.iloc[split_point:]

    X_train = train_df[CLASSIFICATION_FEATURES]
    y_train = train_df["label_idx"].values
    X_test = test_df[CLASSIFICATION_FEATURES]
    y_test = test_df["label_idx"].values

    if len(np.unique(y_train)) < 2:
        return {"note": "Training split contains only one class"}

    model = train_classifier(X_train, y_train)
    train_probs = model.predict_proba(X_train)
    scores = 1.0 - train_probs[np.arange(len(y_train)), y_train]
    q = np.quantile(scores, min(1.0, np.ceil((len(scores) + 1) * (1 - alpha)) / len(scores)), method="higher")

    test_probs = model.predict_proba(X_test)
    test_n = len(y_test)
    covered = 0
    abstained = 0
    non_abstained_correct = 0
    non_abstained_count = 0

    for k in range(test_n):
        p_set = [c for c in range(len(SEVERITY_CLASSES)) if (1.0 - test_probs[k, c]) <= q]
        if y_test[k] in p_set:
            covered += 1
        if len(p_set) != 1:
            abstained += 1
        else:
            non_abstained_count += 1
            if p_set[0] == y_test[k]:
                non_abstained_correct += 1

    return {
        "train_size": len(train_df),
        "test_size": test_n,
        "coverage": round(covered / test_n, 4),
        "abstention_rate": round(abstained / test_n, 4),
        "accuracy_non_abstained": round(non_abstained_correct / non_abstained_count, 4) if non_abstained_count > 0 else 0.0,
    }


def main():
    parser = argparse.ArgumentParser(description="Evaluate SentinelIQ Conformal Prediction vs Baseline")
    parser.add_argument(
        "--dsn",
        default=os.getenv("DATABASE_URL", "postgresql://sentineliq:sentineliq_dev@localhost:5432/sentineliq"),
        help="PostgreSQL connection string",
    )
    parser.add_argument("--alpha", type=float, default=0.10, help="Miscoverage rate (default 0.10 for 90% coverage)")
    parser.add_argument("--output", default="results.json", help="Output file for evaluation results")
    args = parser.parse_args()

    print(f"Connecting to DB: {args.dsn.split('@')[-1] if '@' in args.dsn else args.dsn}...")
    try:
        df = load_incident_dataset(args.dsn)
    except Exception as e:
        print(f"Error loading incidents from PostgreSQL: {e}", file=sys.stderr)
        sys.exit(1)

    print(f"Loaded {len(df)} incidents from database.")
    print("Class distribution:")
    print(df["true_label"].value_counts().to_string())

    if len(df) < 4:
        print("Not enough incidents to evaluate conformal prediction (need at least 4).", file=sys.stderr)
        sys.exit(1)

    loo_results = evaluate_conformal_loo(df, alpha=args.alpha)
    repeated_results = evaluate_repeated_splits(df, n_splits=10, alpha=args.alpha)
    temporal_results = evaluate_temporal_split(df, alpha=args.alpha)

    full_results = {
        "evaluated_at": datetime.utcnow().isoformat() + "Z",
        "dataset_summary": {
            "total_incidents": len(df),
            "class_distribution": df["true_label"].value_counts().to_dict(),
            "features_used": CLASSIFICATION_FEATURES,
        },
        "leave_one_out_evaluation": loo_results,
        "repeated_random_splits": repeated_results,
        "temporal_split_evaluation": temporal_results,
    }

    with open(args.output, "w") as f:
        json.dump(full_results, f, indent=2)

    print("\n================ EVALUATION SUMMARY ================")
    print(f"Target Coverage:        {loo_results['target_coverage'] * 100:.1f}%")
    print(f"Conformal Coverage:     {loo_results['conformal']['coverage'] * 100:.1f}%")
    print(f"Conformal Abstention:   {loo_results['conformal']['abstention_rate'] * 100:.1f}%")
    print(f"Conformal Non-Abst Acc: {loo_results['conformal']['accuracy_non_abstained'] * 100:.1f}%")
    print(f"Mean Prediction Set:    {loo_results['conformal']['mean_set_size']:.2f} classes")
    print("----------------------------------------------------")
    print(f"Baseline Abstention:    {loo_results['baseline']['abstention_rate'] * 100:.1f}% (Matched)")
    print(f"Baseline Non-Abst Acc:  {loo_results['baseline']['accuracy_non_abstained'] * 100:.1f}%")
    print(f"Baseline Overall Acc:   {loo_results['baseline']['overall_accuracy'] * 100:.1f}%")
    print("====================================================")
    print(f"Wrote full results to {args.output}")


if __name__ == "__main__":
    main()
