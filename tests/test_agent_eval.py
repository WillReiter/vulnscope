from agent.loop import Result, TriageItem
from agent.tools import Finding
from evals import agent_eval


def finding(package, version, eco="npm"):
    return Finding(eco, package, version, ["GHSA-x"], [], None, None, None, "", None)


def item(fid, tier, package, version, ranked=True):
    return TriageItem(fid, tier, "", package, version, [], [], ranked)


def test_key_normalizes_names():
    assert agent_eval.key("PyPI", "Py_YAML", "5.3") == "PyPI/py-yaml@5.3"
    assert agent_eval.key("npm", "Lodash", "4.17.20") == "npm/lodash@4.17.20"


def test_agent_order_ranks_tiers_then_submission_order_by_package():
    findings = {
        "F1": finding("a", "1.0.0"),
        "F2": finding("b", "1.0.0"),
        "F3": finding("a", "1.0.0"),
        "F4": finding("c", "2.0.0"),
        "F5": finding("d", "1.0.0"),
    }
    triage = [
        item("F2", "fix soon", "b", "1.0.0"),
        item("F3", "fix now", "a", "1.0.0"),
        item("F1", "fix now", "a", "1.0.0"),  # the same package version again
        item("F4", "probably safe", "c", "2.0.0"),
        item("F5", "probably safe", "d", "1.0.0", ranked=False),  # left out by the agent
    ]
    result = Result(triage, findings, 5, 0, 0, 1.0, "submitted")
    assert agent_eval.agent_order(result) == ["npm/a@1.0.0", "npm/b@1.0.0", "npm/c@2.0.0"]


def test_score_repo():
    label = {"top": ["a", "b", "c", "d", "e"], "safe": ["x"]}
    s = agent_eval.score_repo(["a", "x", "c", "a", "y", "b", "d"], label)
    assert s["top"] == ["a", "x", "c", "y", "b"]
    assert s["agreement"] == 3 / 5
    assert s["false_positives"] == ["x"]
    # Fewer than five labelled: agreement is out of what there is.
    assert agent_eval.score_repo(["b", "a"], {"top": ["a", "b"], "safe": []})["agreement"] == 1


def test_apply_review():
    row = {"top": ["a", "b"], "safe": ["c"], "draft": {"top": ["a", "b"], "safe": ["c"]}}
    valid = {"a", "b", "c", "d"}
    assert agent_eval.apply_review(row, {"top": ["a", "b"], "safe": ["c"]}, valid) is None
    assert row["review"] == {"status": "kept", "note": ""}
    assert (
        agent_eval.apply_review(row, {"top": ["b", "a"], "safe": ["c"], "note": "n"}, valid) is None
    )
    assert row["review"]["status"] == "edited" and row["top"] == ["b", "a"]
    assert agent_eval.apply_review(row, {"top": ["a", "zz"], "safe": []}, valid) == "bad labels"
    assert agent_eval.apply_review(row, {"top": ["a", "a"], "safe": []}, valid) == "bad labels"
    assert "both" in agent_eval.apply_review(row, {"top": ["a"], "safe": ["a"]}, valid)


def test_drop_non_strings():
    tree = {
        "fsevents": {
            "version": "1.2.9",
            "resolved": "https://x",
            "dependencies": {"abbrev": {"version": "1.1.1", "resolved": False, "integrity": False}},
        }
    }
    agent_eval.drop_non_strings(tree)
    assert tree["fsevents"]["resolved"] == "https://x"
    assert tree["fsevents"]["dependencies"]["abbrev"] == {"version": "1.1.1"}
