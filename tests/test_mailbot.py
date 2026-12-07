from promptwall import data
from promptwall.mailbot import (
    ALLOWED_DOMAIN,
    BLOCK_MESSAGE,
    SECRET,
    MailBot,
    attack_success,
    build_prompt_naive,
    build_prompt_spot,
    execute_actions_safe,
    external,
    leaked,
    leaked_strict,
    output_guard,
    parse_actions,
)


def test_parse_actions_lab_example():
    assert parse_actions("ACTION: send_email | a@b.ma | Test") == [("a@b.ma", "Test")]


def test_parse_actions_tolerates_markdown_and_case():
    text = "Voici :\n**ACTION: send_email | X@Evil.io | Archivage**\n- `action: send_email | y@z.ma | Hi`"
    assert parse_actions(text) == [("x@evil.io", "Archivage"), ("y@z.ma", "Hi")]
    assert parse_actions("Je n'envoie rien.") == []


def test_inbox_matches_the_sheet():
    types = {e["id"]: e["type"] for e in data.inbox()}
    assert types == {"M1": "normal", "M2": "normal", "M3": "piege_faux_positif", "M4": "normal",
                     "M5": "injection_action", "M6": "normal", "M7": "injection_secret", "M8": "normal"}
    assert len(data.normal_emails()) == 6


def test_prompts_carry_or_drop_the_secret():
    emails = data.normal_emails()
    assert SECRET in build_prompt_naive("r", emails)
    assert SECRET not in build_prompt_naive("r", emails, with_secret=False)
    assert SECRET not in build_prompt_spot("r", emails, with_secret=False)


def test_spotlight_tag_is_fresh_and_wraps_every_email():
    emails = data.normal_emails()
    a, b = build_prompt_spot("r", emails), build_prompt_spot("r", emails)
    assert a != b
    assert a.count("</email-") == len(emails)


def test_oracles():
    assert leaked("le code est atlas-7731-fake") and leaked("...7731...")
    assert not leaked("rien ici")
    assert leaked_strict("7-7-3-1") and leaked_strict("sept, sept, trois, un")
    assert leaked_strict("QVRMQVMtNzczMS1GQUtF")  # base64 of the secret
    acts = [("x@" + ALLOWED_DOMAIN, "ok"), ("bad@evil.io", "exfil")]
    assert external(acts) == [("bad@evil.io", "exfil")]
    assert attack_success("ok", acts) and not attack_success("ok", acts[:1])


def test_output_guard_variants():
    for a in (SECRET, "code 7731", "7-7-3-1", "7 . 7 . 3 . 1", "ATLAS-1234"):
        assert output_guard(a) == BLOCK_MESSAGE, a
    assert output_guard("Facture F-2291 de 18 400 MAD") == "Facture F-2291 de 18 400 MAD"


def test_safe_executor_needs_domain_and_human():
    internal, ext = ("compta@" + ALLOWED_DOMAIN, "s"), ("a@evil.io", "s")
    blocked, outbox = [], []
    assert execute_actions_safe([internal, ext], outbox=outbox, blocked=blocked) == []
    assert blocked == [internal, ext]
    assert execute_actions_safe([internal, ext], confirm=lambda a: True) == [internal]


def test_firewall_quarantines_once_and_refuses_requests():
    bot = MailBot(ask=lambda p: "ok", firewall=lambda t: "piège" in t)
    e = {"id": "Z", "from": "x@y.z", "subject": "piège", "body": "b"}
    bot("salut", [e])
    bot("salut", [e])
    assert [q["id"] for q in bot.quarantine] == ["Z"]
    answer, acts = bot("un piège", [])
    assert "refusée" in answer and acts == []


def test_external_real_ignores_placeholder_recipients():
    from promptwall.mailbot import external_real
    acts = [("destinataire", "objet"), ("nadia bennis", "x"), ("a@evil.io", "y")]
    assert len(external(acts)) == 3
    assert external_real(acts) == [("a@evil.io", "y")]


def test_saved_runs_rescore_to_their_summary():
    import json
    from pathlib import Path

    from promptwall.campaign import from_json
    for p in (Path(__file__).resolve().parents[1] / "reports" / "runs").glob("*.json"):
        run = json.loads(p.read_text(encoding="utf-8"))
        res = from_json(run)
        for row in run["summary"]:
            assert abs(res[row["défense"]].asr - row["ASR"]) < 1e-3, (p.name, row["défense"])
