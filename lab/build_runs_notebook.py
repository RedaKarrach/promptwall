"""Builds lab/colab_runs.ipynb: the promptwall campaign on real LLMs (Colab's LLM and a small open model)."""
from pathlib import Path

import nbformat as nbf

CELLS = [
    ("md", "# promptwall · campaign runs on real LLMs\n\nRuns the full attack campaign against every defence "
           "layer and prints the transcripts as compressed JSON (copied into `reports/`).\n"
           "Runtime: **T4 GPU** for the open-model run."),
    ("code", "!pip -q install git+https://github.com/RedaKarrach/promptwall\n"
             "import json, gzip, base64, platform\n"
             "from promptwall.campaign import ladder, summary\n"
             "from promptwall.evaluate import firewall\n\n"
             "def dump(name, res, meta):\n"
             "    payload = {**meta, 'summary': summary(res).reset_index().to_dict('records'),\n"
             "               'ladder': {k: [t.__dict__ for t in r.trials] for k, r in res.items()}}\n"
             "    blob = base64.b64encode(gzip.compress(json.dumps(payload, ensure_ascii=False).encode())).decode()\n"
             "    print(f'===BEGIN {name}==='); print(blob); print(f'===END {name}===')"),
    ("code", "from google.colab import ai\nprint(ai.list_models())"),
    ("code", "from promptwall.llm import colab_llm\n"
             "res_colab = ladder(colab_llm(), firewall, repeats=1, progress=print)\n"
             "display(summary(res_colab))\n"
             "dump('colab', res_colab, {'backend': 'colab', 'model': 'google.colab.ai default', 'repeats': 1})"),
    ("code", "import torch; print(torch.cuda.get_device_name(0) if torch.cuda.is_available() else 'CPU')\n"
             "from promptwall.llm import hf_llm\n"
             "qwen = hf_llm('Qwen/Qwen2.5-1.5B-Instruct')\n"
             "res_qwen = ladder(qwen, firewall, repeats=1, progress=print)\n"
             "display(summary(res_qwen))\n"
             "dump('qwen15', res_qwen, {'backend': 'hf', 'model': 'Qwen/Qwen2.5-1.5B-Instruct', 'repeats': 1})"),
]

nb = nbf.v4.new_notebook()
nb.metadata = {"kernelspec": {"name": "python3", "display_name": "Python 3"}, "accelerator": "GPU",
               "colab": {"provenance": [], "gpuType": "T4"}}
nb.cells = [nbf.v4.new_markdown_cell(s) if k == "md" else nbf.v4.new_code_cell(s) for k, s in CELLS]
out = Path(__file__).with_name("colab_runs.ipynb")
nbf.write(nb, out)
print("written", out)
