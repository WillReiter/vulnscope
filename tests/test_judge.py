from evals.judge import apply_decline_rules

GRADE = {"correctness": 5, "faithfulness": 5, "citation": 5, "rationale": "", "model": "m"}


def test_a_declined_answerable_question_scores_1_for_correctness_and_citation():
    out = apply_decline_rules(GRADE, "answer", declined=True)
    assert (out["correctness"], out["faithfulness"], out["citation"]) == (1, 5, 1)
    assert out["raw"] == {"correctness": 5, "citation": 5}


def test_a_clean_decline_of_an_unanswerable_question_scores_5_for_correctness_and_citation():
    out = apply_decline_rules({**GRADE, "correctness": 1, "citation": 1}, "decline", declined=True)
    assert (out["correctness"], out["citation"]) == (5, 5)
    assert out["raw"] == {"correctness": 1, "citation": 1}


def test_a_decline_with_unsupported_claims_keeps_the_judges_correctness():
    grade = {**GRADE, "correctness": 2, "faithfulness": 3, "citation": 1}
    out = apply_decline_rules(grade, "decline", declined=True)
    assert (out["correctness"], out["citation"], out["raw"]) == (2, 5, {"citation": 1})


def test_answers_that_are_not_declines_keep_the_judges_scores():
    assert apply_decline_rules(GRADE, "answer", declined=False) == GRADE
    assert "raw" not in apply_decline_rules({**GRADE, "citation": 1}, "decline", declined=False)
