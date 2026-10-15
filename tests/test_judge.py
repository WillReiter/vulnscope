from evals.judge import apply_decline_rules

GRADE = {"correctness": 5, "faithfulness": 5, "citation": 5, "rationale": "", "model": "m"}


def test_a_declined_answerable_question_scores_1_for_correctness_and_citation():
    out = apply_decline_rules(GRADE, "answer", declined=True)
    assert (out["correctness"], out["faithfulness"], out["citation"]) == (1, 5, 1)
    assert out["raw"] == {"correctness": 5, "citation": 5}


def test_a_declined_unanswerable_question_scores_citation_5():
    out = apply_decline_rules({**GRADE, "correctness": 4, "citation": 1}, "decline", declined=True)
    assert (out["correctness"], out["citation"], out["raw"]) == (4, 5, {"citation": 1})


def test_answers_that_are_not_declines_keep_the_judges_scores():
    assert apply_decline_rules(GRADE, "answer", declined=False) == GRADE
    assert "raw" not in apply_decline_rules({**GRADE, "citation": 1}, "decline", declined=False)
