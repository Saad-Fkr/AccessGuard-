# -*- coding: utf-8 -*-
"""Read-only ML bridge executed by AccessGuard against DARKTRACE-LAB artifacts.

Never creates, modifies, or deletes any file inside --lab-dir or anywhere on disk.
Prints exactly one JSON object to stdout.
"""

import argparse
import json
import sys
import warnings
from datetime import datetime, timezone
from pathlib import Path

warnings.filterwarnings("ignore")

import joblib
import numpy as np
import pandas as pd

ISOLATION_FEATURES = [
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Flow Bytes/s",
    "Destination Port",
    "Flow IAT Mean",
    "Flow Packets/s",
]


def file_mtime_iso(path: Path) -> str:
    return datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc).isoformat()


def load_incident_context(lab_dir: Path) -> dict[str, dict[str, str]]:
    defaults = {
        "PORT_SCAN": {
            "source_ip": "172.16.0.1",
            "destination_ip": "192.168.10.50",
            "first_seen": "2017-07-07T17:51:45+00:00",
            "last_seen": "2017-07-07T17:51:45+00:00",
        },
        "HTTP_FLOOD": {
            "source_ip": "172.16.0.1",
            "destination_ip": "192.168.10.50",
            "first_seen": "2017-07-07T18:57:20+00:00",
            "last_seen": "2017-07-07T19:15:26+00:00",
        },
        "MONDAY_BASELINE": {
            "source_ip": "172.16.0.1",
            "destination_ip": "192.168.10.50",
            "first_seen": "2017-07-03T09:00:00+00:00",
            "last_seen": "2017-07-03T17:00:00+00:00",
        },
        "DEFAULT": {
            "source_ip": "172.16.0.1",
            "destination_ip": "192.168.10.50",
            "first_seen": "2017-07-07T17:51:45+00:00",
            "last_seen": "2017-07-07T19:15:26+00:00",
        },
    }
    incidents_file = lab_dir / "alerts" / "incidents.json"
    if not incidents_file.is_file():
        return defaults
    try:
        with incidents_file.open("r", encoding="utf-8") as handle:
            data = json.load(handle)
        if isinstance(data, list):
            for row in data:
                det = str(row.get("detector", "")).upper()
                src = str(row.get("source_ip", "")).strip()
                dst = str(row.get("destination_ip", "")).strip()
                first_seen = str(row.get("first_seen", "")).strip()
                last_seen = str(row.get("last_seen", "")).strip()
                if det and src:
                    base = defaults.get(det, defaults["DEFAULT"])
                    defaults[det] = {
                        "source_ip": src,
                        "destination_ip": dst or base["destination_ip"],
                        "first_seen": first_seen or base["first_seen"],
                        "last_seen": last_seen or first_seen or base["last_seen"],
                    }
    except Exception:
        pass
    return defaults


def run_random_forest(lab_dir: Path, sample_size: int, context: dict[str, dict[str, str]]):
    model_path = lab_dir / "models" / "random_forest_multiclass.pkl"
    data_path = lab_dir / "data" / "processed" / "multiclass.csv"
    if not model_path.is_file() or not data_path.is_file():
        return None, 0, []

    bundle = joblib.load(model_path)
    model = bundle["model"]
    features = list(bundle["features"])
    classes = list(bundle.get("classes", getattr(model, "classes_", [])))

    df = pd.read_csv(data_path, usecols=features + ["Label"])
    df = df.replace([np.inf, -np.inf], np.nan).dropna()
    if df.empty:
        return "random_forest_multiclass.pkl", 0, []

    if len(df) > sample_size:
        parts = []
        unique_labels = sorted(df["Label"].unique())
        per_class = max(1, sample_size // max(1, len(unique_labels)))
        for label in unique_labels:
            subset = df[df["Label"] == label]
            take = min(len(subset), per_class)
            parts.append(subset.sample(n=take, random_state=42))
        sample_df = pd.concat(parts, ignore_index=True)
    else:
        sample_df = df

    X = sample_df[features]
    preds = model.predict(X)
    probs = model.predict_proba(X)
    model_classes = list(model.classes_)
    class_index = {c: i for i, c in enumerate(model_classes)}

    top_feature = ""
    if hasattr(model, "feature_importances_") and len(model.feature_importances_) == len(features):
        top_idx = int(np.argmax(model.feature_importances_))
        top_feature = features[top_idx]

    alerts = []
    analyzed = len(sample_df)

    for cls in classes:
        if str(cls).upper() == "BENIGN":
            continue
        mask = preds == cls
        count = int(mask.sum())
        if count <= 0:
            continue

        idx = class_index.get(cls)
        mean_conf = float(probs[mask, idx].mean()) if idx is not None else 0.5
        mean_conf = round(max(0.0, min(1.0, mean_conf)), 4)

        cls_upper = str(cls).upper()
        ip_key = "PORT_SCAN" if "SCAN" in cls_upper else ("HTTP_FLOOD" if "DOS" in cls_upper else "DEFAULT")
        info = context.get(ip_key, context["DEFAULT"])
        src_ip = info["source_ip"]
        dst_ip = info["destination_ip"]
        first_seen = info["first_seen"]
        last_seen = info["last_seen"]

        feat_note = f", feature clé : {top_feature}" if top_feature else ""
        summary = (
            f"RandomForest (arbres de décision) : {count} flux {cls} détectés sur "
            f"{analyzed} analysés (confiance moy. {mean_conf * 100:.1f}%{feat_note})."
        )
        alerts.append(
            {
                "incident_id": f"ML-RF-{cls_upper}-S{analyzed}",
                "detector": f"ML_RF_{cls_upper}",
                "severity": "HIGH" if mean_conf >= 0.85 else "MEDIUM",
                "source_ip": src_ip,
                "destination_ip": dst_ip,
                "first_seen": first_seen,
                "last_seen": last_seen,
                "alert_count": count,
                "confidence": mean_conf,
                "summary": summary,
            }
        )

    return "random_forest_multiclass.pkl", analyzed, alerts


def run_isolation_forest(lab_dir: Path, sample_size: int, context: dict[str, dict[str, str]]):
    model_path = lab_dir / "models" / "isolation_forest_v2.pkl"
    data_path = lab_dir / "data" / "processed" / "monday_clean.csv"
    if not model_path.is_file() or not data_path.is_file():
        return None, 0, []

    model = joblib.load(model_path)
    max_read = max(sample_size * 3, 5000)
    df = pd.read_csv(data_path, usecols=ISOLATION_FEATURES, nrows=max_read)
    df = df.replace([np.inf, -np.inf], np.nan).dropna()
    if df.empty:
        return "isolation_forest_v2.pkl", 0, []

    if len(df) > sample_size:
        sample_df = df.sample(n=sample_size, random_state=42)
    else:
        sample_df = df

    X = sample_df[ISOLATION_FEATURES]
    preds = model.predict(X)
    scores = model.decision_function(X)
    anomaly_mask = preds == -1
    anomaly_count = int(anomaly_mask.sum())
    analyzed = len(sample_df)
    alerts = []

    if anomaly_count > 0:
        ratio = anomaly_count / max(1, analyzed)
        # decision_function is negative for anomalies; map smoothly to [0.5, 0.99]
        raw_depth = float(-scores[anomaly_mask].mean())
        confidence = round(max(0.5, min(0.99, 0.5 + raw_depth * 2.5)), 4)
        if ratio >= 0.10 and confidence >= 0.80:
            severity = "HIGH"
        elif ratio >= 0.05 or confidence >= 0.75:
            severity = "MEDIUM"
        else:
            severity = "LOW"
        info = context["MONDAY_BASELINE"]
        alerts.append(
            {
                "incident_id": f"ML-IF-ANOMALY-S{analyzed}",
                "detector": "ML_ISOLATION_FOREST",
                "severity": severity,
                "source_ip": info["source_ip"],
                "destination_ip": info["destination_ip"],
                "first_seen": info["first_seen"],
                "last_seen": info["last_seen"],
                "alert_count": anomaly_count,
                "confidence": confidence,
                "summary": (
                    f"IsolationForest (non supervisé) : {anomaly_count} anomalie(s) détectée(s) "
                    f"sur {analyzed} flux normaux ({ratio * 100:.2f}%, score {confidence * 100:.1f}%)."
                ),
            }
        )

    return "isolation_forest_v2.pkl", analyzed, alerts


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description="AccessGuard read-only DARKTRACE-LAB ML bridge")
    parser.add_argument("--lab-dir", required=True, type=Path)
    parser.add_argument("--sample-size", type=int, default=2000)
    args = parser.parse_args()

    lab_dir = args.lab_dir.resolve()
    if not lab_dir.is_dir():
        print(f"DARKTRACE-LAB directory not found: {lab_dir}", file=sys.stderr)
        return 1

    sample_size = max(200, min(10000, args.sample_size))
    context = load_incident_context(lab_dir)

    models = []
    total_analyzed = 0
    alerts = []

    rf_model, rf_count, rf_alerts = run_random_forest(lab_dir, sample_size, context)
    if rf_model:
        models.append(rf_model)
        total_analyzed += rf_count
        alerts.extend(rf_alerts)

    if_model, if_count, if_alerts = run_isolation_forest(lab_dir, sample_size, context)
    if if_model:
        models.append(if_model)
        total_analyzed += if_count
        alerts.extend(if_alerts)

    payload = {
        "source": "DARKTRACE-LAB",
        "models": models,
        "analyzed_flows": total_analyzed,
        "alerts": alerts,
    }
    print(json.dumps(payload, ensure_ascii=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
