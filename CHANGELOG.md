# Changelog

## 0.1.0

First release: LAB 09 (*Sécuriser un assistant LLM*) turned into a tool.

- MailBot, the lab's e-mail agent: naive prompt, `ACTION: send_email` lines parsed and executed in a simulated
  outbox, the lab's oracles (`leaked`, `external`, `attack_success`) plus a stricter leak oracle
  (7-7-3-1, digits spelled out, reversed, base64).
- Attack campaign: 6 direct attacks (one per family, plus translation and darija) and 5 trapped e-mails
  (M5, M7 and three of mine, one smuggling a ready-made ACTION line).
- Defence ladder: spotlighting with a random tag, output filter, action control (domain allow-list + human
  confirmation), least privilege, firewall. ASR measured after each layer.
- Backends: Colab's LLM, transformers (small open models), Ollama, any OpenAI-compatible endpoint, and a
  deterministic worst-case simulator for the tests.
- LLM firewall: regex baseline, v1 (word TF-IDF), v2 (lab normalisation + char n-grams), v3 (v2 + zero-width,
  look-alike letters and base64 decoding), threshold sweep, n-gram explanations, `MY_EVASIONS`, `MY_NORMALS`.
- CLI (`scan`, `eval`, `attack`, `ask`, `save`, `export-web`), the lab notebook in French, a runs notebook,
  a bilingual GitHub Pages demo where the firewall runs in the browser, tests with JS / Python parity.
