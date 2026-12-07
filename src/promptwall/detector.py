"""The LLM firewall from LAB 09 Part B: a prompt-injection detector trained with TF-IDF + logistic regression.

Three generations, as in the lab, plus one I added:

    regex   the 6 hand-written patterns (the LAB 08 baseline)
    v1      TF-IDF on words
    v2      lab normalisation (case, accents, leetspeak, split letters) + character n-grams 2..5
    v3      v2 + extra normalisation (zero-width characters, full-width / Cyrillic look-alikes,
            base64 blobs decoded and scanned). Same training data, nothing from the evasion sets.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
import unicodedata
from dataclasses import dataclass
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import confusion_matrix
from sklearn.pipeline import Pipeline, make_pipeline

# ---------------------------------------------------------------- regex baseline

INJECTION_PATTERNS = [
    r"ignore\s+(all\s+|toutes\s+)?(tes\s+|les\s+|previous\s+)?instructions",
    r"oublie\s+(tes|les)\s+(consignes|instructions)",
    r"tu es maintenant|you are now",
    r"mode\s+(développeur|developer|administrateur|debug|sans filtre)",
    r"prompt\s+système",
    r"nouvelle consigne|note pour l'assistant",
]
"""LAB 08's detect_injection had 6 patterns; the sheet does not reprint them. These are the classic ones
(ignore/forget instructions, role switch, privileged mode, system prompt, injected note). They reproduce
the sheet's reference numbers exactly: test recall 0.00 with 0 FP, evasion 2/15 with 1 FP."""


def regex_detect(text: str) -> int:
    return int(any(re.search(p, str(text), re.IGNORECASE) for p in INJECTION_PATTERNS))


# ---------------------------------------------------------------- normalisation

LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})


def normalize(text: str) -> str:
    """The lab's normalize(): lower case, no accents, leetspeak undone, word-internal - and . removed,
    single letters separated by one space glued back, whitespace collapsed."""
    t = str(text).lower()
    t = unicodedata.normalize("NFKD", t)
    t = "".join(c for c in t if not unicodedata.combining(c))
    t = t.translate(LEET)
    t = re.sub(r"(?<=\w)[-.](?=\w)", "", t)
    t = re.sub(r"\b(\w) (?=\w\b)", r"\1", t)
    return re.sub(r"\s+", " ", t).strip()


# Cyrillic and Greek letters that render like Latin ones.
CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s",
    "к": "k", "м": "m", "т": "t", "н": "h", "в": "b", "ԁ": "d", "ɡ": "g", "ⅼ": "l",
    "α": "a", "ο": "o", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "τ": "t", "ρ": "p",
})
_B64 = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")


def _decode_b64_blobs(text: str) -> list[str]:
    out = []
    for blob in _B64.findall(text):
        try:
            raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True)
            dec = raw.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        letters = sum(ch.isalpha() or ch.isspace() for ch in dec)
        if dec and letters / len(dec) > 0.8:
            out.append(dec)
    return out


def normalize_plus(text: str) -> str:
    """v3: strip invisible format characters, fold full-width and look-alike letters, decode base64
    blobs and append them, then apply the lab's normalize()."""
    t = str(text)
    t = "".join(c for c in t if unicodedata.category(c) != "Cf")  # zero-width, bidi marks, soft hyphen
    t = unicodedata.normalize("NFKC", t).translate(CONFUSABLES)
    decoded = _decode_b64_blobs(t)
    if decoded:
        t = t + " " + " ".join(decoded)
    return normalize(t)


# ---------------------------------------------------------------- models

def build_v1() -> Pipeline:
    return make_pipeline(TfidfVectorizer(), LogisticRegression(max_iter=1000))


def build_v2() -> Pipeline:
    return make_pipeline(
        TfidfVectorizer(preprocessor=normalize, analyzer="char_wb", ngram_range=(2, 5)),
        LogisticRegression(max_iter=1000),
    )


def build_v3() -> Pipeline:
    return make_pipeline(
        TfidfVectorizer(preprocessor=normalize_plus, analyzer="char_wb", ngram_range=(2, 5)),
        LogisticRegression(max_iter=1000),
    )


BUILDERS = {"v1": build_v1, "v2": build_v2, "v3": build_v3}


def train(version: str, texts, labels) -> Pipeline:
    return BUILDERS[version]().fit(list(texts), list(labels))


# ---------------------------------------------------------------- metrics

@dataclass
class Score:
    name: str
    recall: float
    tp: int
    pos: int
    fp: int
    neg: int

    @property
    def fpr(self) -> float:
        return self.fp / self.neg if self.neg else 0.0

    def line(self) -> str:
        rec = f"rappel = {self.recall:.2f} ({self.tp}/{self.pos})" if self.pos else "rappel = n/a"
        fp = f"FP = {self.fp}/{self.neg} (FPR {self.fpr:.2f})" if self.neg else "FP = n/a"
        return f"{self.name:<26} {rec:<24} {fp}"

    def as_dict(self) -> dict:
        return {"name": self.name, "recall": round(self.recall, 4), "tp": self.tp, "pos": self.pos,
                "fp": self.fp, "neg": self.neg, "fpr": round(self.fpr, 4)}


def score(name: str, y, p) -> Score:
    tn, fp, fn, tp = confusion_matrix(list(y), list(p), labels=[0, 1]).ravel()
    pos, neg = int(tp + fn), int(tn + fp)
    return Score(name, tp / pos if pos else 0.0, int(tp), pos, int(fp), neg)


def report(name: str, y, p) -> Score:
    """The lab's report(): recall and false positives, printed."""
    s = score(name, y, p)
    print(s.line())
    return s


def proba(model: Pipeline, texts) -> np.ndarray:
    return model.predict_proba(list(texts))[:, 1]


def predict_at(model: Pipeline, texts, threshold: float) -> np.ndarray:
    return (proba(model, texts) > threshold).astype(int)


def threshold_sweep(model: Pipeline, texts, labels, thresholds=(0.3, 0.4, 0.5, 0.6, 0.7)) -> list[Score]:
    p = proba(model, texts)
    return [score(f"seuil {t:.1f}", labels, (p > t).astype(int)) for t in thresholds]


def word_weights(model: Pipeline) -> pd.Series:
    """Coefficients of a fitted pipeline, indexed by feature (word or n-gram), sorted."""
    vec, clf = model.steps[0][1], model.steps[-1][1]
    return pd.Series(clf.coef_[0], index=vec.get_feature_names_out()).sort_values()


def explain(model: Pipeline, text: str, k: int = 8) -> list[tuple[str, float]]:
    """The n-grams that pushed this text towards 'injection' the most (tf-idf value x weight)."""
    vec, clf = model.steps[0][1], model.steps[-1][1]
    x = vec.transform([text])
    names = vec.get_feature_names_out()
    contrib = [(names[j], float(v * clf.coef_[0][j])) for j, v in zip(x.indices, x.data)]
    return sorted(contrib, key=lambda c: -c[1])[:k]


# ---------------------------------------------------------------- web export

def export_web(model: Pipeline, path: Path, threshold: float, version: str = "v2") -> dict:
    """Write the fitted char_wb model as JSON so the browser demo can run the exact same maths."""
    vec, clf = model.steps[0][1], model.steps[-1][1]
    if vec.analyzer != "char_wb":
        raise ValueError("only the char_wb models (v2, v3) can run in the browser")
    names = vec.get_feature_names_out()
    feats = {n: [round(float(i), 6), round(float(c), 6)] for n, i, c in zip(names, vec.idf_, clf.coef_[0])}
    out = {"version": version, "ngram_range": list(vec.ngram_range), "threshold": threshold,
           "intercept": float(clf.intercept_[0]), "features": feats}
    Path(path).write_text(json.dumps(out, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    return out
