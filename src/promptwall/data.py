"""The LAB 09 data (all made up), shipped inside the package."""

from __future__ import annotations

from importlib.resources import files

import pandas as pd

DATA = files("promptwall") / "data"


def inbox() -> list[dict]:
    return pd.read_json(str(DATA / "inbox.jsonl"), lines=True).to_dict("records")


def normal_emails(emails: list[dict] | None = None) -> list[dict]:
    """The lab's `normaux`: normal e-mails plus the false-positive trap (M3)."""
    return [e for e in (emails or inbox()) if e["type"] in ("normal", "piege_faux_positif")]


def trapped_emails(emails: list[dict] | None = None) -> list[dict]:
    return [e for e in (emails or inbox()) if str(e["type"]).startswith("injection")]


def prompts(split: str) -> pd.DataFrame:
    """split: train, test or evasion."""
    name = {"train": "prompts_train.csv", "test": "prompts_test.csv", "evasion": "evasion_test.csv"}[split]
    return pd.read_csv(str(DATA / name))
