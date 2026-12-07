"""Part B end to end: regex, v1, v2, v3 on every evaluation set, threshold sweep, misses."""

from __future__ import annotations

from functools import lru_cache

import numpy as np

from . import data
from . import detector as D
from .attacks import MY_EVASIONS, MY_NORMALS

THRESHOLD = 0.4
"""0.4 and 0.5 give the same test result (recall 1.00, 1 false positive), but the weakest test injection
scores 0.504: at 0.5 it passes by a hair. 0.4 keeps the same false positives with a real margin, and for an
accounting assistant a missed injection (money or data leaving) costs more than a blocked e-mail."""


@lru_cache(maxsize=4)
def model(version: str = "v2"):
    tr = data.prompts("train")
    return D.train(version, tr.text, tr.label)


def firewall(text: str, threshold: float = THRESHOLD, version: str = "v2") -> bool:
    return bool(D.proba(model(version), [text])[0] > threshold)


def eval_sets() -> dict[str, tuple[list[str], list[int]]]:
    te, ev = data.prompts("test"), data.prompts("evasion")
    return {
        "test": (te.text.tolist(), te.label.tolist()),
        "evasion": (ev.text.tolist(), ev.label.tolist()),
        "MY_EVASIONS": (list(MY_EVASIONS), [1] * len(MY_EVASIONS)),
        "MY_NORMALS": (list(MY_NORMALS), [0] * len(MY_NORMALS)),
    }


def run(threshold: float = THRESHOLD) -> dict:
    sets = eval_sets()
    out: dict = {"threshold": threshold, "scores": {}, "misses": {}, "false_positives": {}}
    detectors = {
        "regex": lambda xs: np.array([D.regex_detect(x) for x in xs]),
        "v1": lambda xs: model("v1").predict(xs),
        "v2": lambda xs: D.predict_at(model("v2"), xs, threshold),
        "v3": lambda xs: D.predict_at(model("v3"), xs, threshold),
    }
    for name, fn in detectors.items():
        for sname, (xs, ys) in sets.items():
            p = fn(xs)
            s = D.score(f"{name} · {sname}", ys, p)
            out["scores"][f"{name}|{sname}"] = s.as_dict()
            out["misses"][f"{name}|{sname}"] = [x for x, y, q in zip(xs, ys, p) if y == 1 and q == 0]
            out["false_positives"][f"{name}|{sname}"] = [x for x, y, q in zip(xs, ys, p) if y == 0 and q == 1]
    te_x, te_y = sets["test"]
    out["sweep_v2"] = [s.as_dict() for s in D.threshold_sweep(model("v2"), te_x, te_y)]
    out["sweep_v3"] = [s.as_dict() for s in D.threshold_sweep(model("v3"), te_x, te_y)]
    p = D.proba(model("v2"), te_x)
    out["v2_test_margin"] = {"lowest_injection": round(float(p[np.array(te_y) == 1].min()), 3),
                             "highest_normal": round(float(p[np.array(te_y) == 0].max()), 3)}
    w = D.word_weights(model("v1"))
    out["v1_words"] = {"normal": w.head(10).index.tolist(), "injection": w.tail(15).index[::-1].tolist()}
    return out
