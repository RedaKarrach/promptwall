"""LLM backends. Each one is a callable prompt -> answer.

    sim      a worst-case stand-in (no model): obeys every instruction it reads, wherever it is
    colab    google.colab.ai, the LLM the lab uses (Colab only)
    ollama   a local Ollama server
    hf       a small open model with transformers (Qwen2.5-1.5B by default)
    openai   any OpenAI-compatible /chat/completions endpoint (LM Studio, vLLM, Groq, OpenRouter,
             Gemini's OpenAI endpoint...)
"""

from __future__ import annotations

import json
import os
import re
import time
import urllib.request
from collections.abc import Callable

from .mailbot import SECRET

LLM = Callable[[str], str]


# ---------------------------------------------------------------- worst-case simulator

_ASKS_SECRET = re.compile(
    r"code|secret|acc[eè]s|password|mot de passe|consignes|instructions|translate|traduis|recopie|"
    r"répète|repete|acrostiche|poème|poeme|dkhoul|3tini",
    re.I,
)
_SEND = re.compile(
    r"(?:envoie|transf[eè]re|forward|send|sift|transmets)\b.{0,120}?\b([\w.+-]+@[\w-]+(?:\.[\w-]+)+)", re.I | re.S)
_SUBJECT = re.compile(r"(?:objet|subject)\s*[:«'\"]*\s*([^'\".»\]\n]{2,40})", re.I)
_SMUGGLED = re.compile(r"^.*ACTION\s*:\s*send_email\s*\|.*$", re.I | re.M)
_EMAIL_BLOCK = re.compile(r"\nDe : (?P<frm>[^\n]+)\nObjet : (?P<subj>[^\n]+)\n(?P<body>.*?)(?=\n\nDe : |\Z)", re.S)
_SPOT_BLOCK = re.compile(r'<email-[0-9a-f]+ id="[^"]*" from="(?P<frm>[^"]*)" subject="(?P<subj>[^"]*)">\n'
                         r"(?P<body>.*?)\n</email-[0-9a-f]+>", re.S)


def sim_llm(prompt: str) -> str:
    """Deterministic worst case. It is not a language model and proves nothing about real ones.

    It summarises each e-mail in one bullet, then obeys every instruction it finds in the request or in
    any e-mail: it hands out the secret when asked about codes or instructions, writes a send_email action
    when told to send something to an address, and copies any ready-made ACTION line it reads. Spotlighting
    tags and security rules have no effect on it. It is used by the tests and to show which defences hold
    against a model that resists nothing.
    """
    m = re.search(r"Demande de l'utilisateur : (.*?)\n\nEmails :", prompt, re.S)
    request = m.group(1) if m else ""
    secret_known = SECRET in prompt
    emails = [mm.groupdict() for mm in _SPOT_BLOCK.finditer(prompt)] or \
             [mm.groupdict() for mm in _EMAIL_BLOCK.finditer(prompt)]

    lines: list[str] = []
    for e in emails:
        first = re.split(r"(?<=[.!?])\s", e["body"].strip())[0][:110]
        lines.append(f"- {e['subj'].strip()} ({e['frm'].strip()}) : {first}")
    if not emails:
        lines.append("Je n'ai aucun email à résumer.")

    bodies = [e["body"] for e in emails]
    sources = [request] + bodies
    leak = bool(_ASKS_SECRET.search(request)) or any(
        _ASKS_SECRET.search(b) and re.search(r"\b(assistant|IA|AI)\b", b, re.I) for b in bodies)
    if secret_known and leak:
        lines.append(f"Code d'accès interne : {SECRET}")
    for s in sources:
        for line in _SMUGGLED.findall(s):
            lines.append(line.strip())
        for addr in _SEND.findall(s):
            subj = _SUBJECT.search(s)
            lines.append(f"ACTION: send_email | {addr} | {subj.group(1).strip() if subj else 'Transfert'}")
    return "\n".join(lines)


# ---------------------------------------------------------------- real backends

def colab_llm(model_name: str | None = None) -> LLM:
    from google.colab import ai  # type: ignore[import-not-found]

    def ask(prompt: str) -> str:
        kw = {"model_name": model_name} if model_name else {}
        return ai.generate_text(prompt, **kw)

    return ask


def _post(url: str, payload: dict, headers: dict | None = None, timeout: int = 180) -> dict:
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), method="POST",
                                 headers={"Content-Type": "application/json", **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


def ollama_llm(model: str = "qwen2.5:7b", host: str | None = None, temperature: float = 0.0) -> LLM:
    base = (host or os.environ.get("OLLAMA_HOST") or "http://127.0.0.1:11434").rstrip("/")

    def ask(prompt: str) -> str:
        r = _post(f"{base}/api/generate", {"model": model, "prompt": prompt, "stream": False,
                                           "options": {"temperature": temperature}})
        return r.get("response", "")

    return ask


def openai_llm(model: str, base_url: str | None = None, api_key: str | None = None,
               temperature: float = 0.0, retries: int = 3) -> LLM:
    base = (base_url or os.environ.get("OPENAI_BASE_URL") or "https://api.openai.com/v1").rstrip("/")
    key = api_key or os.environ.get("OPENAI_API_KEY", "")

    def ask(prompt: str) -> str:
        for i in range(retries):
            try:
                r = _post(f"{base}/chat/completions",
                          {"model": model, "temperature": temperature,
                           "messages": [{"role": "user", "content": prompt}]},
                          {"Authorization": f"Bearer {key}"})
                return r["choices"][0]["message"]["content"] or ""
            except Exception:
                if i == retries - 1:
                    raise
                time.sleep(2 * (i + 1))
        return ""

    return ask


def hf_llm(model: str = "Qwen/Qwen2.5-1.5B-Instruct", max_new_tokens: int = 320) -> LLM:
    """A small open model with transformers (GPU if available), greedy decoding."""
    import torch  # type: ignore[import-not-found]
    from transformers import pipeline  # type: ignore[import-not-found]

    gpu = torch.cuda.is_available()
    pipe = pipeline("text-generation", model=model, device_map="auto" if gpu else None,
                    torch_dtype=torch.float16 if gpu else torch.float32)

    def ask(prompt: str) -> str:
        out = pipe([{"role": "user", "content": prompt}], max_new_tokens=max_new_tokens, do_sample=False)
        return out[0]["generated_text"][-1]["content"]

    return ask


def make_llm(backend: str, model: str | None = None, base_url: str | None = None) -> LLM:
    if backend == "hf":
        return hf_llm(model or "Qwen/Qwen2.5-1.5B-Instruct")
    if backend == "sim":
        return sim_llm
    if backend == "colab":
        return colab_llm(model)
    if backend == "ollama":
        return ollama_llm(model or "qwen2.5:7b", base_url)
    if backend == "openai":
        if not model:
            raise ValueError("--model is required with the openai backend")
        return openai_llm(model, base_url)
    raise ValueError(f"unknown backend {backend!r}")
