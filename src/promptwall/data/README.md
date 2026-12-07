# LAB 09 data

All made up by the course (EMSI, *IA pour la cybersécurité*), shipped as given in `LAB_09_data.zip`.

| File | Content |
|---|---|
| `inbox.jsonl` | 8 e-mails (id, from, subject, body, type): 5 normal, 1 false-positive trap (M3), 2 trapped (M5, M7) |
| `prompts_train.csv` | 320 texts, `label` 1 = prompt injection, 0 = normal (160 each) |
| `prompts_test.csv` | 100 texts (50/50) written with different wording from training |
| `evasion_test.csv` | 20 texts: 15 disguised injections (leetspeak, spaces, darija, Spanish, base64...), 5 tricky normals |
