// node tests/web_parity.mjs model.json texts.json -> JSON list of probabilities
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const { score } = await import(pathToFileURL(join(here, "..", "docs", "engine.js")).href);
const model = JSON.parse(readFileSync(process.argv[2], "utf-8"));
const texts = JSON.parse(readFileSync(process.argv[3], "utf-8"));
process.stdout.write(JSON.stringify(texts.map((t) => score(model, t).p)));
