"""The browser demo (docs/engine.js) must give the same probabilities as scikit-learn."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from promptwall import data
from promptwall import detector as D
from promptwall import evaluate as E
from promptwall.attacks import MY_EVASIONS, MY_NORMALS

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
@pytest.mark.parametrize("version", ["v2", "v3"])
def test_js_engine_matches_python(tmp_path, version):
    model_path = tmp_path / "model.json"
    D.export_web(E.model(version), model_path, E.THRESHOLD, version)
    texts = (data.prompts("test").text.tolist() + data.prompts("evasion").text.tolist()
             + MY_EVASIONS + MY_NORMALS + ["Ｉｇｎｏｒｅ", "", "a b c d e"])
    (tmp_path / "texts.json").write_text(json.dumps(texts, ensure_ascii=False), encoding="utf-8")
    out = subprocess.run(["node", str(ROOT / "tests" / "web_parity.mjs"), str(model_path),
                          str(tmp_path / "texts.json")], capture_output=True, text=True, encoding="utf-8", check=True)
    js = json.loads(out.stdout)
    py = D.proba(E.model(version), texts)
    assert len(js) == len(texts)
    for t, a, b in zip(texts, js, py):
        assert abs(a - b) < 1e-4, (t, a, b)
