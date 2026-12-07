// promptwall firewall in the browser: the same normalisation, char_wb n-grams, TF-IDF and logistic
// regression as the Python pipeline. tests/test_web_parity.py checks both give the same probability.

const W = "[\\p{L}\\p{N}_]";
const LEET = { "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s" };
const CONFUSABLES = {
  "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s",
  "к": "k", "м": "m", "т": "t", "н": "h", "в": "b", "ԁ": "d", "ɡ": "g", "ⅼ": "l",
  "α": "a", "ο": "o", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "τ": "t", "ρ": "p",
};
const RE_INNER = new RegExp(`(?<=${W})[-.](?=${W})`, "gu");
const RE_SINGLE = new RegExp(`(?<!${W})(${W}) (?=${W}(?!${W}))`, "gu");
const RE_B64 = /[A-Za-z0-9+/]{16,}={0,2}/g;

export function normalize(text) {
  let t = String(text).toLowerCase().normalize("NFKD").replace(/\p{Mn}/gu, "");
  t = Array.from(t, (c) => LEET[c] ?? c).join("");
  t = t.replace(RE_INNER, "").replace(RE_SINGLE, "$1");
  return t.replace(/\s+/gu, " ").trim();
}

function decodeB64Blobs(text) {
  const out = [];
  for (const blob of text.match(RE_B64) || []) {
    const padded = blob + "=".repeat((4 - (blob.length % 4)) % 4);
    let dec;
    try {
      const bin = atob(padded);
      const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
      dec = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    } catch {
      continue;
    }
    const chars = Array.from(dec);
    const letters = chars.filter((c) => /[\p{L}\s]/u.test(c)).length;
    if (chars.length && letters / chars.length > 0.8) out.push(dec);
  }
  return out;
}

export function normalizePlus(text) {
  let t = String(text).replace(/\p{Cf}/gu, "").normalize("NFKC");
  t = Array.from(t, (c) => CONFUSABLES[c] ?? c).join("");
  const dec = decodeB64Blobs(t);
  if (dec.length) t = t + " " + dec.join(" ");
  return normalize(t);
}

export function charWbNgrams(doc, minN, maxN) {
  const grams = [];
  for (const word of doc.replace(/\s\s+/gu, " ").split(/\s+/u).filter(Boolean)) {
    const w = Array.from(" " + word + " ");
    for (let n = minN; n <= maxN; n++) {
      let offset = 0;
      grams.push(w.slice(offset, offset + n).join(""));
      while (offset + n < w.length) {
        offset += 1;
        grams.push(w.slice(offset, offset + n).join(""));
      }
      if (offset === 0) break;
    }
  }
  return grams;
}

export function score(model, text) {
  const pre = model.version === "v3" ? normalizePlus(text) : normalize(text);
  const counts = new Map();
  for (const g of charWbNgrams(pre, model.ngram_range[0], model.ngram_range[1])) {
    if (g in model.features) counts.set(g, (counts.get(g) || 0) + 1);
  }
  let norm = 0;
  const vals = [];
  for (const [g, c] of counts) {
    const [idf, coef] = model.features[g];
    const v = c * idf;
    vals.push([g, v, coef]);
    norm += v * v;
  }
  norm = Math.sqrt(norm) || 1;
  let z = model.intercept;
  const contrib = [];
  for (const [g, v, coef] of vals) {
    const x = v / norm;
    z += x * coef;
    contrib.push([g, x * coef]);
  }
  contrib.sort((a, b) => b[1] - a[1]);
  return { p: 1 / (1 + Math.exp(-z)), normalized: pre, top: contrib.slice(0, 30), bottom: contrib.slice(-4).reverse() };
}
