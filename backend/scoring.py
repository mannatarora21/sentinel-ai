"""Local baseline fitted from reproducible synthetic observations plus reviewed events."""

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from xgboost import XGBClassifier

columns = ["priority", "attempts", "outbound_kb", "new_device"]


class Baseline:
    def __init__(self, feedback):
        rng = np.random.default_rng(217)
        base = pd.DataFrame(
            dict(
                priority=rng.integers(1, 6, 900),
                attempts=rng.poisson(4, 900),
                outbound_kb=rng.lognormal(5, 2, 900),
                new_device=rng.integers(0, 2, 900),
            )
        )
        base["label"] = (
            (
                base.priority * 12
                + base.attempts * 3
                + base.new_device * 13
                + 18 * (base.outbound_kb > 2000)
                + rng.normal(0, 9, 900)
            )
            > 71
        ).astype(int)
        rows = (
            pd.concat([base, pd.DataFrame(feedback)], ignore_index=True)
            if feedback
            else base
        )
        x = rows[columns].to_numpy(dtype=float)
        self.detector = IsolationForest(
            n_estimators=64, random_state=30, contamination=0.06
        ).fit(x)
        self.classifier = XGBClassifier(
            n_estimators=45, max_depth=3, n_jobs=1, random_state=11
        ).fit(x, rows.label, sample_weight=np.where(rows.index >= len(base), 8.0, 1.0))
        self.reviewed = len(feedback)

    def score(self, event):
        x = np.array([[event[k] for k in columns]], dtype=float)
        unusual = bool(self.detector.predict(x)[0] < 0)
        likelihood = float(self.classifier.predict_proba(x)[0, 1])
        return round(85 * likelihood + 15 * unusual), unusual
