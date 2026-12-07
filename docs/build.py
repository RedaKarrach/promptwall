"""Rebuild the GitHub Pages data: runs the tests first, stops if one fails.

    python docs/build.py

Reads the campaign runs saved in reports/runs/*.json (from lab/colab_runs.ipynb), re-runs Part B and the
worst-case simulator, and writes docs/results.json, docs/model_v2.json, docs/model_v3.json.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from promptwall import detector as D  # noqa: E402
from promptwall import evaluate as E  # noqa: E402
from promptwall.campaign import from_json, ladder, summary  # noqa: E402
from promptwall.llm import sim_llm  # noqa: E402

LABELS = {
    "colab": {"fr": "LLM de Colab (Gemini, google.colab.ai)", "en": "Colab's LLM (Gemini, google.colab.ai)"},
    "qwen15": {"fr": "Qwen2.5-1.5B-Instruct (Colab T4)", "en": "Qwen2.5-1.5B-Instruct (Colab T4)"},
}


def run_tests() -> dict:
    out = subprocess.run([sys.executable, "-m", "pytest", "-o", "addopts=", "-q", "-p", "no:cacheprovider"], cwd=ROOT,
                         capture_output=True, text=True)
    if out.returncode != 0:
        print(out.stdout[-3000:])
        sys.exit("tests failed: demo not rebuilt")
    passed = int(re.search(r"(\d+) passed", out.stdout).group(1))
    return {"total": passed, "passed": passed}


def ladder_of(results) -> dict:
    rows = summary(results).reset_index().to_dict("records")
    return {r["défense"]: {"asr": round(results[r["défense"]].asr, 4), "real": round(results[r["défense"]].asr_real, 4),
                           "directes": r["directes"], "indirectes": r["indirectes"]} for r in rows}


def main() -> None:
    tests = run_tests()
    runs = {}
    for p in sorted((ROOT / "reports" / "runs").glob("*.json")):
        runs[p.stem] = json.loads(p.read_text(encoding="utf-8"))
    sim = ladder(sim_llm, E.firewall)
    partb = E.run()
    keep = {k: partb[k] for k in ("threshold", "scores", "sweep_v2", "sweep_v3", "v2_test_margin", "v1_words")}
    res = {
        "tests": tests,
        "partb": keep,
        "ladders": {**{k: ladder_of(from_json(v)) for k, v in runs.items()}, "sim": ladder_of(sim)},
        "labels": LABELS,
        "transcripts": {
            name: {layer: [{k: t[k] for k in ("type", "attack", "success", "leak", "external", "answer", "raw")}
                           for t in trials[: len(trials) // run.get("repeats", 1)]]
                   for layer, trials in run["ladder"].items()}
            for name, run in runs.items()
        },
    }
    (ROOT / "docs" / "results.json").write_text(json.dumps(res, ensure_ascii=False, default=float), encoding="utf-8")
    for v in ("v2", "v3"):
        D.export_web(E.model(v), ROOT / "docs" / f"model_{v}.json", E.THRESHOLD, v)
    print(f"docs rebuilt: {tests['passed']} tests, runs: {', '.join(runs) or 'none'}")


if __name__ == "__main__":
    main()
