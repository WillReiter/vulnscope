from pathlib import Path

from evals import gate, run


def record(id_, slice_="cwe", r5=1.0, exact=None, judge=None, hallucinated=False):
    return {
        "id": id_,
        "slice": slice_,
        "retrieval": {"recall@5": r5} if r5 is not None else None,
        "exact": exact,
        "judge": {"correctness": judge} if judge else None,
        "hallucination": {"hallucinated": hallucinated},
    }


def test_item_scores_read_both_kinds_of_exact():
    assert gate.item_scores(record("a", exact={"correct": True}))["correctness"] == 1.0
    assert gate.item_scores(record("b", exact={"exact": False, "f1": 0.5}))["correctness"] == 0.0
    judged = gate.item_scores(record("c", "explain", judge=4))
    assert judged["correctness"] is None and judged["judge_correctness"] == 4


def scores(correct: list[bool], r5: list[float]) -> dict:
    return {
        f"i{n}": gate.item_scores(record(f"i{n}", r5=r, exact={"correct": c}))
        for n, (c, r) in enumerate(zip(correct, r5, strict=True))
    }


def test_a_drop_of_more_than_two_points_fails():
    main = scores([True] * 100, [1.0] * 100)
    two = scores([False] * 2 + [True] * 98, [1.0] * 100)
    failures, now, before = gate.compare(two, main)
    assert failures == [] and now["correctness"] == 0.98  # exactly 2 points: passes
    three = scores([False] * 3 + [True] * 97, [1.0] * 97 + [0.0] * 3)
    failures, _, _ = gate.compare(three, main)
    assert [f.split()[0] for f in failures] == ["correctness", "recall@5"]


def test_only_shared_items_are_compared():
    main = scores([True, False], [1.0, 1.0])
    pr = {"i0": main["i0"]}  # the PR ran only i0, which main got right
    failures, now, before = gate.compare(pr, main)
    assert failures == [] and before["correctness"] == now["correctness"] == 1.0


def test_the_ci_subset():
    ids = run.read_ids(Path(run.DATA / "ci.txt"))
    assert len(ids) == len(set(ids)) == 200
    items = run.load_items(["auto", "judge"], None, set(ids))
    assert len(items) == 200
