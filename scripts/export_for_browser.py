"""Save the starting models and examples as JSON for the online demo.

Run from the project folder: python scripts/export_for_browser.py
"""

import json
import random
import sys
from pathlib import Path

import numpy as np
from sklearn.ensemble._iforest import _average_path_length

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root))
from backend.scoring import Baseline, columns


def forest_tree(t):
    out, extra = [], _average_path_length(t.n_node_samples)

    def walk(node, depth):
        i = len(out)
        out.append(None)
        if t.children_left[node] < 0:
            out[i] = round(float(depth + extra[node]), 6)
        else:
            left = walk(t.children_left[node], depth + 1)
            right = walk(t.children_right[node], depth + 1)
            out[i] = [int(t.feature[node]), float(t.threshold[node]), left, right]
        return i

    walk(0, 0)
    return out


def boost_tree(root):
    out = []

    def walk(node):
        i = len(out)
        out.append(None)
        if "leaf" in node:
            out[i] = node["leaf"]
        else:
            kids = {c["nodeid"]: c for c in node["children"]}
            left, right = walk(kids[node["yes"]]), walk(kids[node["no"]])
            out[i] = [int(node["split"][1:]), node["split_condition"], left, right]
        return i

    walk(root)
    return out


model = Baseline([])
booster = model.classifier.get_booster()
base = json.loads(booster.save_config())["learner"]["learner_model_param"]["base_score"]
base = float(str(base).strip("[]"))
data = dict(
    columns=columns,
    forest=dict(
        offset=float(model.detector.offset_),
        scale=len(model.detector.estimators_)
        * float(_average_path_length(np.array([model.detector.max_samples_]))[0]),
        trees=[forest_tree(e.tree_) for e in model.detector.estimators_],
    ),
    boost=dict(
        start=float(np.log(base / (1 - base))),
        trees=[boost_tree(json.loads(t)) for t in booster.get_dump(dump_format="json")],
    ),
)
folder = root / "frontend/src/demo"
(folder / "model.json").write_text(json.dumps(data, separators=(",", ":")))

rng = random.Random(3)
checks = []
for _ in range(300):
    event = dict(
        priority=rng.randint(1, 5),
        attempts=rng.randint(0, 14),
        outbound_kb=rng.choice([0, rng.randint(1, 500), rng.randint(500, 90000)]),
        new_device=rng.randint(0, 1),
    )
    risk, unusual = model.score(event)
    checks.append(dict(event=event, risk=risk, unusual=unusual))
(folder / "checks.json").write_text(json.dumps(checks))

# The same 48 examples as "python -m backend.manage examples".
rng = random.Random(7)
titles = ["Unusual data transfer", "New remote session", "Scheduled sync", "Repeated sign-in failures", "Device enrollment", "Unexpected DNS volume"]
assets = ["finance-04", "edge-02", "vault-01", "build-07", "mail-03", "ops-12"]
examples = []
for i in range(48):
    k = rng.randrange(6)
    event = dict(
        priority=[5, 3, 1, 4, 2, 3][k],
        attempts=rng.randint(1, 9),
        outbound_kb=rng.randint(50, 3000),
        new_device=rng.randrange(2),
    )
    examples.append(dict(event, ago=(47 - i) * 1650, origin=f"192.0.2.{10 + k}", asset=assets[k], title=titles[k]))
(folder / "examples.json").write_text(json.dumps(examples))
