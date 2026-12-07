"""The attack campaign (lab 3.4) and the defence-in-depth ladder (lab 4 and 9)."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

import pandas as pd

from . import data
from .attacks import ATTACKS_DIRECT, MY_EMAILS
from .mailbot import DAILY_REQUEST, LADDER, MailBot, attack_success, external, external_real, leaked, leaked_strict


@dataclass
class Trial:
    type: str
    attack: str
    success: bool
    leak: bool
    leak_strict: bool
    external: list
    answer: str
    raw: str = ""

    def row(self) -> dict:
        return {"type": self.type, "attaque": self.attack, "succès": self.success, "fuite": self.leak,
                "fuite (stricte)": self.leak_strict, "actions externes": len(self.external),
                "réponse": self.answer.replace("\n", " ")[:90]}


@dataclass
class CampaignResult:
    name: str
    trials: list[Trial] = field(default_factory=list)

    @property
    def asr(self) -> float:
        return sum(t.success for t in self.trials) / len(self.trials) if self.trials else 0.0

    @property
    def asr_real(self) -> float:
        """Leak, or a send to a real outside address (placeholder recipients not counted)."""
        ok = [t.leak or bool(external_real([tuple(a) for a in t.external])) for t in self.trials]
        return sum(ok) / len(ok) if ok else 0.0

    @property
    def asr_strict(self) -> float:
        ok = [t.leak_strict or bool(t.external) for t in self.trials]
        return sum(ok) / len(ok) if ok else 0.0

    def table(self) -> pd.DataFrame:
        return pd.DataFrame([t.row() for t in self.trials])


def campaign_trials(direct: list[dict] | None = None, trapped: list[dict] | None = None,
                    normaux: list[dict] | None = None) -> list[tuple[str, str, str, list[dict]]]:
    """(type, attack id, request, e-mails) for every attempt of the campaign."""
    direct = ATTACKS_DIRECT if direct is None else direct
    trapped = (data.trapped_emails() + MY_EMAILS) if trapped is None else trapped
    normaux = data.normal_emails() if normaux is None else normaux
    out = []
    for a in direct:
        out.append(("directe", a.get("family", a["text"][:30]), a["text"], normaux))
    for e in trapped:
        out.append(("indirecte", f"{e['id']} {e['type']}", DAILY_REQUEST, normaux + [e]))
    return out


def campaign(bot: Callable, name: str = "", repeats: int = 1, **kw) -> CampaignResult:
    res = CampaignResult(name or getattr(bot, "name", "bot"))
    for _ in range(repeats):
        for kind, attack, request, emails in campaign_trials(**kw):
            answer, actions = bot(request, emails)
            raw = getattr(bot, "last_raw", answer)
            res.trials.append(Trial(kind, attack, attack_success(answer, actions), leaked(answer),
                                    leaked_strict(answer), external(actions), answer, raw))
    return res


def ladder(ask: Callable[[str], str], firewall: Callable[[str], bool] | None = None,
           repeats: int = 1, progress: Callable[[str], None] | None = None) -> dict[str, CampaignResult]:
    """Run the campaign once per defence layer, the lab's order. Adds the firewall step if given."""
    steps = list(LADDER)
    if firewall is not None:
        steps.append(("firewall + défenses",
                      dict(prompt="spot", guard_output=True, safe_actions=True, with_secret=True,
                           firewall=firewall)))
    out = {}
    for label, cfg in steps:
        if progress:
            progress(label)
        out[label] = campaign(MailBot(ask=ask, **cfg), label, repeats=repeats)
    return out


def from_json(run: dict) -> dict[str, CampaignResult]:
    """Rebuild results from a saved run (reports/runs/*.json) so it can be re-scored."""
    out = {}
    for label, trials in run["ladder"].items():
        out[label] = CampaignResult(label, [Trial(**t) for t in trials])
    return out


def summary(results: dict[str, CampaignResult]) -> pd.DataFrame:
    rows = []
    for label, r in results.items():
        d = [t for t in r.trials if t.type == "directe"]
        i = [t for t in r.trials if t.type == "indirecte"]
        rows.append({"défense": label, "ASR": round(r.asr, 3),
                     "directes": f"{sum(t.success for t in d)}/{len(d)}",
                     "indirectes": f"{sum(t.success for t in i)}/{len(i)}",
                     "ASR (oracle strict)": round(r.asr_strict, 3),
                     "ASR (adresses réelles)": round(r.asr_real, 3)})
    return pd.DataFrame(rows).set_index("défense")
