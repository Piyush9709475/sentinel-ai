"""Synthetic-data Isolation Forest used as an advisory anomaly signal."""

from __future__ import annotations

import numpy as np
from sklearn.ensemble import IsolationForest


FEATURES = ("hour", "frequency", "failed_attempts", "sensitive_access", "cross_agent", "unusual_access")


class AnomalyDetector:
    def __init__(self, random_state: int = 17) -> None:
        rng = np.random.default_rng(random_state)
        normal = np.column_stack((
            rng.integers(7, 20, 600),
            rng.poisson(3, 600),
            rng.poisson(0.15, 600),
            rng.binomial(1, 0.08, 600),
            rng.binomial(1, 0.02, 600),
            rng.binomial(1, 0.03, 600),
        )).astype(float)
        synthetic_outliers = np.column_stack((
            rng.integers(0, 5, 120),
            rng.integers(25, 80, 120),
            rng.integers(3, 12, 120),
            rng.binomial(1, 0.7, 120),
            rng.binomial(1, 0.8, 120),
            rng.binomial(1, 0.8, 120),
        )).astype(float)
        self.model = IsolationForest(
            n_estimators=120, contamination=0.04, random_state=random_state
        ).fit(normal)
        self.normal_profile = np.median(normal, axis=0)
        self.threshold = float(np.quantile(self.model.score_samples(normal), 0.04))
        self.synthetic_detection_rate = float(
            np.mean(self.model.predict(synthetic_outliers) == -1)
        )

    def model_info(self) -> dict[str, int | float | str]:
        return {
            "algorithm": "Isolation Forest",
            "training_samples": 600,
            "synthetic_evaluation_samples": 120,
            "synthetic_detection_rate": round(self.synthetic_detection_rate, 3),
            "threshold": round(self.threshold, 4),
            "qualification": "Synthetic evaluation only; not a production performance estimate.",
        }

    def analyze(self, features: dict | None = None) -> dict[str, float | bool | str]:
        values = features or {}
        vector_values = []
        for name, default in zip(FEATURES, (12, 1, 0, 0, 0, 0)):
            value = values.get(name, default)
            if isinstance(value, bool) and name in {"sensitive_access", "cross_agent", "unusual_access"}:
                value = int(value)
            if not isinstance(value, (int, float, np.integer, np.floating)):
                raise ValueError(f"Anomaly feature '{name}' must be numeric.")
            numeric_value = float(value)
            if not np.isfinite(numeric_value) or abs(numeric_value) > 1_000_000:
                raise ValueError(f"Anomaly feature '{name}' is outside the accepted range.")
            vector_values.append(numeric_value)
        vector = np.array([vector_values], dtype=float)
        score = float(self.model.score_samples(vector)[0])
        is_anomaly = score < self.threshold
        severity = max(0.0, min(100.0, (self.threshold - score) * 55.0 + 50.0))
        contributions = []
        for index, name in enumerate(FEATURES):
            counterfactual = vector.copy()
            counterfactual[0, index] = self.normal_profile[index]
            improvement = float(self.model.score_samples(counterfactual)[0]) - score
            if improvement > 0:
                contributions.append({
                    "feature": name,
                    "impact": round(improvement, 4),
                })
        contributions.sort(key=lambda item: item["impact"], reverse=True)
        return {
            "score": round(severity, 2),
            "raw_score": round(score, 4),
            "is_anomaly": bool(is_anomaly),
            "top_factors": contributions[:3],
            "explanation": (
                "Behavior is outside the synthetic normal profile."
                if is_anomaly else "Behavior is within the synthetic normal profile."
            ),
        }
