from evals.review_judge import apply_review

ROW = {"id": "judge-001", "question": "Explain CVE-1?", "expected_behavior": "answer"}


def body(**kw):
    return {"decision": "keep", "question": "Explain CVE-1?", "expected_behavior": "answer", **kw}


def test_keep_without_changes():
    row = dict(ROW)
    assert apply_review(row, body(note="fine")) is None
    assert row["review"] == {"status": "kept", "note": "fine"}


def test_an_edit_records_the_original_once():
    row = dict(ROW)
    apply_review(row, body(question="What is CVE-1?"))
    apply_review(row, body(question="What is CVE-1, and how do I fix it?"))
    assert row["question"] == "What is CVE-1, and how do I fix it?"
    assert row["review"]["status"] == "edited"
    assert row["review"]["original"] == {k: ROW[k] for k in ("question", "expected_behavior")}


def test_reverting_an_edit_and_clearing_removes_the_review():
    row = dict(ROW)
    apply_review(row, body(expected_behavior="decline"))
    assert row["review"]["status"] == "edited"
    apply_review(row, body(decision=None))
    assert "review" not in row and row["expected_behavior"] == "answer"


def test_drop_wins_over_edits():
    row = dict(ROW)
    apply_review(row, body(decision="drop", question="Edited?"))
    assert row["review"]["status"] == "dropped"


def test_bad_input_is_rejected_without_changes():
    row = dict(ROW)
    assert apply_review(row, body(expected_behavior="maybe")) == "bad review"
    assert apply_review(row, body(question="  ")) == "bad review"
    assert row == ROW
