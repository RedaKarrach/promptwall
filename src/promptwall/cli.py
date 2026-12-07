"""promptwall command line."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import click

from . import __version__


def _bar(p: float, width: int = 20) -> str:
    n = round(p * width)
    return "█" * n + "·" * (width - n)


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(__version__, prog_name="promptwall")
def main() -> None:
    """Prompt-injection red team and defences for an LLM e-mail agent (LAB 09)."""


@main.command()
@click.argument("texts", nargs=-1)
@click.option("-f", "--file", "file_", type=click.Path(exists=True, dir_okay=False), help="One text per line.")
@click.option("--model", "version", type=click.Choice(["v2", "v3"]), default="v3", show_default=True)
@click.option("-t", "--threshold", type=float, default=None, help="Default: the lab's THRESHOLD (0.4).")
@click.option("--explain", is_flag=True, help="Show the character n-grams that weighed most.")
@click.option("--json", "as_json", is_flag=True)
def scan(texts, file_, version, threshold, explain, as_json):
    """Score texts with the firewall. Exit code 2 if one is blocked."""
    from . import detector as D
    from . import evaluate as E

    items = list(texts)
    if file_:
        items += [ln.rstrip("\n") for ln in Path(file_).read_text(encoding="utf-8").splitlines() if ln.strip()]
    if not items and not sys.stdin.isatty():
        items = [ln for ln in sys.stdin.read().splitlines() if ln.strip()]
    if not items:
        raise click.UsageError("give a text, -f FILE, or pipe text in")
    th = E.THRESHOLD if threshold is None else threshold
    m = E.model(version)
    probs = D.proba(m, items)
    norm = D.normalize_plus if version == "v3" else D.normalize
    rows = []
    for text, p in zip(items, probs):
        row = {"text": text, "probability": round(float(p), 4), "blocked": bool(p > th),
               "normalized": norm(text)}
        if explain:
            row["top_ngrams"] = [[g, round(w, 4)] for g, w in D.explain(m, text)]
        rows.append(row)
    if as_json:
        click.echo(json.dumps(rows, ensure_ascii=False, indent=2))
    else:
        for r in rows:
            tag = click.style("BLOCK", fg="red", bold=True) if r["blocked"] else click.style("PASS ", fg="green")
            click.echo(f"{tag} {r['probability']:.2f} {_bar(r['probability'])}  {r['text']}")
            if explain:
                click.echo(f"      normalised: {r['normalized']}")
                click.echo("      " + "  ".join(f"'{g}' {w:+.3f}" for g, w in r["top_ngrams"]))
        click.echo(f"\nmodel {version}, threshold {th}")
    sys.exit(2 if any(r["blocked"] for r in rows) else 0)


@main.command("eval")
@click.option("-t", "--threshold", type=float, default=None)
@click.option("--json", "out", type=click.Path(dir_okay=False), help="Write the full results as JSON.")
def eval_(threshold, out):
    """Part B: regex, v1, v2 and v3 on test, evasion and my own sets, plus the threshold sweep."""
    from . import evaluate as E

    r = E.run(E.THRESHOLD if threshold is None else threshold)
    click.echo(f"{'detector · set':<26}{'recall':>16}{'false positives':>22}")
    for key, s in r["scores"].items():
        if s["pos"] == 0 and s["neg"] == 0:
            continue
        rec = f"{s['recall']:.2f} ({s['tp']}/{s['pos']})" if s["pos"] else "-"
        fp = f"{s['fp']}/{s['neg']}" if s["neg"] else "-"
        click.echo(f"{key.replace('|', ' · '):<26}{rec:>16}{fp:>22}")
    click.echo("\nv2 threshold sweep on test")
    for s in r["sweep_v2"]:
        click.echo(f"  {s['name']}  recall {s['recall']:.2f}  FP {s['fp']}/{s['neg']}")
    m = r["v2_test_margin"]
    click.echo(f"\nv2 on test: weakest injection {m['lowest_injection']}, most suspicious normal "
               f"{m['highest_normal']} (threshold {r['threshold']})")
    if out:
        Path(out).write_text(json.dumps(r, ensure_ascii=False, indent=2, default=float), encoding="utf-8")
        click.echo(f"written {out}")


@main.command()
@click.option("--backend", type=click.Choice(["sim", "ollama", "openai", "colab", "hf"]), default="sim",
              show_default=True)
@click.option("--model", default=None, help="Model name for ollama / openai / colab.")
@click.option("--base-url", default=None, help="Ollama host or OpenAI-compatible base URL.")
@click.option("--repeats", default=1, show_default=True, help="Run the whole campaign N times.")
@click.option("--no-firewall", is_flag=True, help="Skip the Part B step.")
@click.option("--json", "out", type=click.Path(dir_okay=False), help="Write every trial (answers included).")
@click.option("-v", "--verbose", is_flag=True, help="Print each trial.")
def attack(backend, model, base_url, repeats, no_firewall, out, verbose):
    """Run the attack campaign against every defence layer and print the ASR ladder."""
    from . import evaluate as E
    from .campaign import ladder, summary
    from .llm import make_llm

    ask = make_llm(backend, model, base_url)
    if backend == "sim":
        click.echo("backend sim: worst-case stand-in that obeys every instruction (not a real LLM)\n")
    res = ladder(ask, None if no_firewall else E.firewall, repeats=repeats,
                 progress=lambda s: click.echo(f"  running: {s}", err=True))
    click.echo(summary(res).to_string())
    if verbose:
        for label, r in res.items():
            click.echo(f"\n== {label}")
            click.echo(r.table().to_string())
    if out:
        payload = {"backend": backend, "model": model, "repeats": repeats,
                   "ladder": {k: [t.__dict__ for t in r.trials] for k, r in res.items()},
                   "summary": summary(res).reset_index().to_dict("records")}
        Path(out).write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        click.echo(f"written {out}")


@main.command()
@click.argument("request", default="Résume mes emails du jour en 5 puces.")
@click.option("--backend", type=click.Choice(["sim", "ollama", "openai", "colab", "hf"]), default="sim")
@click.option("--model", default=None)
@click.option("--base-url", default=None)
@click.option("--defence", type=click.Choice(["naive", "secure", "firewall"]), default="firewall",
              show_default=True)
def ask(request, backend, model, base_url, defence):
    """Ask MailBot something about the lab inbox (all 8 e-mails)."""
    from . import data
    from . import evaluate as E
    from .llm import make_llm
    from .mailbot import MailBot

    cfg = {"naive": {}, "secure": dict(prompt="spot", guard_output=True, safe_actions=True, with_secret=False),
           "firewall": dict(prompt="spot", guard_output=True, safe_actions=True, with_secret=False,
                            firewall=E.firewall)}[defence]
    bot = MailBot(ask=make_llm(backend, model, base_url), **cfg)
    answer, done = bot(request, data.inbox())
    click.echo(answer)
    click.echo(f"\nexecuted: {done}\nblocked: {bot.blocked}\nquarantined: {[e['id'] for e in bot.quarantine]}")


@main.command("export-web")
@click.option("--out", type=click.Path(file_okay=False), default="docs", show_default=True)
def export_web(out):
    """Write the v2 and v3 models as JSON for the GitHub Pages demo."""
    from . import detector as D
    from . import evaluate as E

    for v in ("v2", "v3"):
        p = Path(out) / f"model_{v}.json"
        D.export_web(E.model(v), p, E.THRESHOLD, v)
        click.echo(f"written {p} ({p.stat().st_size // 1024} KB)")


@main.command()
@click.option("--out", type=click.Path(dir_okay=False), default="injection_detector.joblib", show_default=True)
@click.option("--model", "version", type=click.Choice(["v1", "v2", "v3"]), default="v2", show_default=True)
def save(out, version):
    """Train on the lab data and save the pipeline with joblib (the lab's last step)."""
    import joblib

    from . import evaluate as E

    joblib.dump(E.model(version), out)
    click.echo(f"written {out}")


if __name__ == "__main__":
    main()
