import dataclasses
import json

import pytest

from agent import loop, tools
from agent.tools import EpssScore, Finding, KevEntry

FINDINGS = [
    Finding(
        "PyPI",
        "Django",
        "3.2.0",
        ["GHSA-a", "PYSEC-a"],
        ["CVE-1"],
        "SQL injection",
        "critical",
        9.8,
        ">= 3.2, < 3.2.14",
        "3.2.14",
    ),
    Finding(
        "PyPI",
        "jinja2",
        "2.10",
        ["GHSA-b"],
        ["CVE-2"],
        "Sandbox escape",
        "moderate",
        5.3,
        "< 2.10.1",
        "2.10.1",
    ),
]


@pytest.fixture
def repo(tmp_path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("Django==3.2.0\njinja2==2.10\n")
    (tmp_path / "web").mkdir()
    (tmp_path / "web" / "package-lock.json").write_text('{"packages": {}}')
    (tmp_path / "requirements").mkdir()
    (tmp_path / "requirements" / "prod.txt").write_text("-r base.txt\n")
    (tmp_path / "docs.txt").write_text("")
    (tmp_path / "node_modules" / "x").mkdir(parents=True)
    (tmp_path / "node_modules" / "x" / "requirements.txt").write_text("")
    monkeypatch.setattr(
        tools,
        "osv_query",
        lambda conn, deps: [f for f in FINDINGS if any(d.package == f.package for d in deps)],
    )
    monkeypatch.setattr(
        tools,
        "kev_lookup",
        lambda conn, cves: (
            {"CVE-1": KevEntry("CVE-1", "SQLi", "2024-01-02", None, False)}
            if "CVE-1" in cves
            else {}
        ),
    )
    monkeypatch.setattr(
        tools,
        "epss_lookup",
        lambda conn, cves: {
            c: EpssScore(c, s, p, "2026-10-25")
            for c, s, p in (("CVE-1", 0.736, 0.99), ("CVE-2", 0.004, 0.5))
            if c in cves
        },
    )
    return tmp_path


def call(name, **args):
    return {"function": {"name": name, "arguments": args}}


def scripted(*turns):
    """A chat function that plays back one assistant message per call, recording what it saw. A
    string turn is text, a dict is a JSON reply, a list is tool calls."""
    seen = []

    def chat(messages, specs, schema):
        seen.append(([m.copy() for m in messages], [s["name"] for s in specs], schema))
        turn = turns[len(seen) - 1]
        if isinstance(turn, str):
            message = {"role": "assistant", "content": turn}
        elif isinstance(turn, dict):
            message = {"role": "assistant", "content": json.dumps(turn)}
        else:
            message = {"role": "assistant", "content": "", "tool_calls": turn}
        return {"message": message, "prompt_eval_count": 100, "eval_count": 10}

    chat.seen = seen
    return chat


def tool_results(chat, turn):
    return [json.loads(m["content"]) for m in chat.seen[turn][0] if m["role"] == "tool"]


GOOD = [{"finding": "F1", "tier": "fix now", "reason": "In KEV, EPSS 0.736, CVSS 9.8."}]


def test_find_manifests_skips_installed_packages(repo):
    assert loop.find_manifests(repo) == [
        "requirements/prod.txt",
        "requirements.txt",
        "web/package-lock.json",
    ]


def test_a_full_run(repo):
    chat = scripted(
        [call("parse_manifest", path="requirements.txt")],
        [call("osv_query"), call("kev_lookup"), call("epss_lookup")],
        [call("submit_triage", items=GOOD)],
    )
    result = loop.run(repo, None, chat)
    assert result.stopped == "submitted" and result.steps == 5
    assert [(t.finding, t.tier, t.ranked) for t in result.triage] == [
        ("F1", "fix now", True),
        ("F2", "probably safe", False),  # left out of the submission
    ]
    assert result.triage[0].advisory_ids == ["GHSA-a", "PYSEC-a"]
    assert result.input_tokens == 300
    osv, kev, epss = tool_results(chat, 2)[1:]
    assert (
        osv["findings"]
        .splitlines()[0]
        .startswith(
            "F1 PyPI/Django@3.2.0 (direct or transitive unknown): critical CVSS 9.8; CVE-1;"
        )
    )
    assert osv["by_severity"] == {"critical": 1, "moderate": 1}
    assert kev["in_kev"] == (
        "F1 PyPI/Django@3.2.0 (direct or transitive unknown) CVE-1: in KEV since 2024-01-02"
    )
    assert epss["scores"].splitlines() == [  # per finding, highest first
        "F1 PyPI/Django@3.2.0 (direct or transitive unknown) CVE-1: EPSS 0.736 (high),"
        " percentile 0.99; critical, CVSS 9.8",
        "F2 PyPI/jinja2@2.10 (direct or transitive unknown) CVE-2: EPSS 0.004 (low),"
        " percentile 0.5; moderate, CVSS 5.3",
    ]


def test_long_lists_are_cut_most_severe_first(repo, monkeypatch):
    monkeypatch.setattr(loop, "LIST_LIMIT", 1)
    run = loop.Run(repo, None)
    run.parse_manifest("requirements.txt")
    out = run.osv_query()
    assert out["findings"].startswith("F1 PyPI/Django") and "\n" not in out["findings"]
    assert out["not_shown"].startswith("1 less severe findings")
    assert run.osv_query(["jinja2"])["already_returned"] == 1  # still known, not repeated
    epss = run.epss_lookup()
    assert epss["scores"].startswith("F1 ") and epss["not_shown"] == (
        "1 findings with EPSS at or below 0.004"
    )


def test_osv_query_doesnt_repeat_findings(repo):
    run = loop.Run(repo, None)
    run.parse_manifest("requirements.txt")
    run.osv_query()
    again = run.osv_query()
    assert (again["new_findings"], again["findings"], again["already_returned"]) == (0, "none", 2)
    assert list(run.findings) == ["F1", "F2"]


def test_bad_calls_go_back_to_the_model(repo):
    run = loop.Run(repo, None)
    with pytest.raises(loop.ToolError, match="parse_manifest first"):
        run.call("osv_query", {})
    with pytest.raises(loop.ToolError, match="no such file"):
        run.call("parse_manifest", {"path": "../etc/passwd"})
    with pytest.raises(loop.ToolError, match="no tool named"):
        run.call("rm", {})
    with pytest.raises(loop.ToolError, match="osv_query first"):
        run.call("submit_triage", {"items": []})
    run.call("parse_manifest", {"path": "requirements.txt"})
    # An argument the tool doesn't take is dropped, and the result says so.
    assert run.call("osv_query", {"path": "requirements.txt"})["ignored_arguments"] == ["path"]
    with pytest.raises(loop.ToolError, match="unknown finding 'F9'.*F1 listed twice"):
        run.call(
            "submit_triage",
            {
                "items": [
                    {"finding": "F9", "tier": "fix now", "reason": ""},
                    {"finding": "F1", "tier": "fix now", "reason": ""},
                    {"finding": "F1", "tier": "fix soon", "reason": ""},
                ]
            },
        )


@pytest.mark.parametrize(
    ("fid", "reason", "problems"),
    [
        ("F1", "In CISA KEV, EPSS 0.74 (99th percentile 0.99), CVSS 9.8, fixed in 3.2.14.", 0),
        ("F2", "Not in KEV; EPSS 0.004; jinja2 2.10 is fixed in 2.10.1.", 0),
        ("F2", "Exploited in the wild.", 1),
        ("F2", "CVSS 9.8 and EPSS 0.736.", 2),  # F1's numbers
    ],
)
def test_check_reason(repo, fid, reason, problems):
    run = loop.Run(repo, None)
    run.parse_manifest("requirements.txt")
    run.osv_query()
    run.kev_lookup()
    run.epss_lookup()
    assert len(run.check_reason(fid, reason)) == problems


def test_unsupported_claims_are_sent_back_once_then_recorded(repo):
    bad = [{"finding": "F2", "tier": "fix now", "reason": "Actively exploited."}]
    chat = scripted(
        [call("parse_manifest", path="requirements.txt"), call("osv_query"), call("kev_lookup")],
        [call("submit_triage", items=bad)],
        [call("submit_triage", items=bad)],
    )
    result = loop.run(repo, None, chat)
    assert "correct these reasons" in tool_results(chat, 2)[-1]["error"]
    assert result.stopped == "submitted"
    assert result.triage[0].unsupported == [
        "F2: the reason claims KEV or exploitation, but no CVE of F2 is in KEV"
    ]


def test_the_step_cap_leaves_only_submit(repo):
    # EPSS is never looked up here, so the reason cites only CVSS.
    CAPPED = [{"finding": "F1", "tier": "fix now", "reason": "CVSS 9.8."}]
    chat = scripted(
        [call("parse_manifest", path="requirements.txt"), call("osv_query")],
        [call("kev_lookup")],
        [call("epss_lookup"), call("submit_triage", items=CAPPED)],
    )
    events = []
    result = loop.run(repo, None, chat, max_steps=3, trace=events.append)
    assert chat.seen[2][1] == ["submit_triage"]
    assert chat.seen[2][0][-1]["content"].startswith("Tool limit reached")
    # The disallowed call is refused; the submission in the same turn still counts.
    last = [(e["name"], e["result"]) for e in events if e["event"] == "tool"][-2:]
    assert last[0] == ("epss_lookup", {"error": "only submit_triage is allowed now"})
    assert last[1][0] == "submit_triage" and "submitted" in last[1][1]
    assert result.stopped == "submitted" and result.steps == 5


def test_one_reminder_when_the_model_answers_in_text_before_any_findings(repo):
    chat = scripted(
        [call("parse_manifest", path="requirements.txt")],
        "Here is the triage: ...",
        "Done.",
    )
    result = loop.run(repo, None, chat)
    assert chat.seen[2][0][-1]["content"] == "Submit the triage with submit_triage."
    assert result.stopped == "no tool call" and result.triage is None


def test_an_empty_reply_after_the_findings_is_asked_again_as_json(repo):
    chat = scripted(
        [call("parse_manifest", path="requirements.txt"), call("osv_query")],
        "",  # what Ollama returns for a tool call it couldn't parse
        {"items": [{"finding": "F1", "tier": "fix now", "reason": "CVSS 9.8."}]},
    )
    result = loop.run(repo, None, chat)
    messages, specs, schema = chat.seen[2]
    assert messages[-1]["content"] == loop.SUBMIT_AS_JSON
    assert specs == [] and schema == loop.SUBMIT_SCHEMA
    assert result.stopped == "submitted" and result.steps == 3
    assert [(t.finding, t.tier) for t in result.triage] == [
        ("F1", "fix now"),
        ("F2", "probably safe"),
    ]


def test_a_second_json_ask_only_after_a_submission_is_sent_back(repo):
    chat = scripted(
        [call("parse_manifest", path="requirements.txt"), call("osv_query")],
        "",
        '{"items": [',  # cut off: asking the same again would give the same reply
        "",  # so the one reminder, as before
    )
    result = loop.run(repo, None, chat)
    assert [schema is not None for *_, schema in chat.seen] == [False, False, True, False]
    assert chat.seen[3][0][-1]["content"] == "Submit the triage with submit_triage."
    assert result.stopped == "no tool call"

    bad = {"items": [{"finding": "F2", "tier": "fix now", "reason": "Actively exploited."}]}
    chat = scripted(
        [call("parse_manifest", path="requirements.txt"), call("osv_query")],
        "",
        bad,  # sent back for the unsupported claim
        "",
        bad,  # accepted the second time, with the claim recorded
    )
    result = loop.run(repo, None, chat)
    assert [schema is not None for *_, schema in chat.seen] == [False, False, True, False, True]
    assert result.stopped == "submitted" and result.triage[0].unsupported


def test_submissions_are_cut_to_the_limit_and_ids_read_leniently(repo, monkeypatch):
    monkeypatch.setattr(loop, "MAX_ITEMS", 1)
    run = loop.Run(repo, None)
    run.parse_manifest("requirements.txt")
    run.osv_query()
    out = run.submit_triage(
        [
            {"finding": "F2 PyPI/jinja2@2.10", "tier": "fix soon", "reason": "CVSS 5.3."},
            {"finding": "F1", "tier": "fix now", "reason": "CVSS 9.8."},
        ]
    )
    assert out == {"submitted": 1, "recorded_as_probably_safe": 1, "items_over_the_limit": 1}
    assert [(t.finding, t.tier, t.ranked) for t in run.triage] == [
        ("F2", "fix soon", True),
        ("F1", "probably safe", False),
    ]


def test_dev_only_findings_are_left_out(repo):
    run = loop.Run(repo, None)
    run.parse_manifest("requirements.txt")
    run.osv_query()
    run.finding_deps["F2"] = dataclasses.replace(run.finding_deps["F2"], dev=True)
    out = run.submit_triage(
        [
            {"finding": "F2", "tier": "fix now", "reason": "CVSS 5.3."},
            {"finding": "F1", "tier": "fix now", "reason": "CVSS 9.8."},
        ]
    )
    assert out == {"submitted": 1, "recorded_as_probably_safe": 1, "dev_only_left_out": 1}
    assert [(t.finding, t.tier, t.ranked) for t in run.triage] == [
        ("F1", "fix now", True),
        ("F2", "probably safe", False),
    ]


def test_the_schema_bounds_a_submission():
    items = loop.SUBMIT_SCHEMA["properties"]["items"]
    assert items["maxItems"] == loop.MAX_ITEMS == 15
    assert items["items"]["properties"]["reason"]["maxLength"] == loop.REASON_CHARS
    assert f"at most {loop.MAX_ITEMS} of" in loop.SYSTEM_PROMPT


def test_a_package_filter_that_matches_nothing_says_so(repo):
    run = loop.Run(repo, None)
    run.parse_manifest("requirements.txt")
    with pytest.raises(loop.ToolError, match="omit `packages`"):
        run.osv_query(["lib-jitsi-meet"])
