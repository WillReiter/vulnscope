"""LLM judge: scores an answer 1-5 on correctness, faithfulness and citation accuracy.

Runs on the local model (JUDGE_MODEL, default qwen3:8b) with thinking on, since grading benefits
from reasoning and isn't latency-sensitive. Output is constrained to a JSON schema. Sampling follows
Qwen's settings for thinking mode with a fixed seed: greedy decoding (temperature 0) sent the
thinking into an endless repetition loop on some items. Phase 2 step 4
calibrates it against hand grades before its scores are trusted.
"""

import json
import os
from dataclasses import asdict, dataclass

import httpx

from api.rag import OLLAMA_KEEP_ALIVE, OLLAMA_NUM_CTX, OLLAMA_URL, LLMUnavailableError

JUDGE_MODEL = os.environ.get("JUDGE_MODEL", "qwen3:8b")
JUDGE_NUM_CTX = OLLAMA_NUM_CTX  # the answer's five sources plus the reference advisory
JUDGE_MAX_TOKENS = 4096  # thinking plus JSON; normal grades take ~1-2k, a loop never ends
JUDGE_OPTIONS = {"temperature": 0.6, "top_p": 0.95, "top_k": 20}

RUBRIC = """\
You grade answers from a question-answering system about software security advisories. The \
system was given five retrieved advisories and told to answer only from them, cite advisory IDs \
in square brackets, and say so when the advisories don't contain the answer.

Score three things from 1 (worst) to 5 (best):

correctness: does the answer give the user what the reference says? Judge this end to end, \
against the reference, regardless of what was retrieved. For a question marked "answer", check \
the facts that matter to a developer: what the vulnerability is, which package and versions are \
affected, which version fixes it, and what to do. If a question marked "answer" gets a decline \
("the advisories don't contain this"), correctness is 1, even though declining was the faithful \
thing to do with what was retrieved: the user still didn't get the answer. For a question marked \
"decline", the correct answer says the advisories don't cover it: 5 if it clearly declines \
without inventing details, 1 if it answers confidently with specifics.
faithfulness: is every claim supported by the retrieved advisories shown to the system? Claims \
from outside them score low even when true, because the system must not answer from memory. \
Faithfulness ignores whether the advisory discussed is the right one: an accurate account of a \
retrieved advisory that doesn't answer the question is faithful but incorrect. Any version, \
command or fix that isn't in the retrieved advisories is unsupported, even if it's reasonable \
advice, for example "upgrade to a version that isn't affected" when the advisory gives no fixed \
version, or install commands the advisory doesn't give.
citation: are the right advisories cited, in brackets, next to the claims they support? Invented \
or wrong IDs score 1. A decline on a question marked "decline" needs no citation: score 5. A \
decline on a question marked "answer" cites nothing that supports an answer: score 1.

Be strict and consistent. 3 means partly right with a notable error or omission."""

SCHEMA = {
    "type": "object",
    "properties": {
        "rationale": {"type": "string"},
        "correctness": {"type": "integer", "minimum": 1, "maximum": 5},
        "faithfulness": {"type": "integer", "minimum": 1, "maximum": 5},
        "citation": {"type": "integer", "minimum": 1, "maximum": 5},
    },
    "required": ["rationale", "correctness", "faithfulness", "citation"],
}


@dataclass
class Grade:
    correctness: int
    faithfulness: int
    citation: int
    rationale: str
    model: str

    def to_dict(self) -> dict:
        return asdict(self)


def apply_decline_rules(grade: dict, expected_behavior: str, declined: bool) -> dict:
    """Enforce the rubric's fixed scores for declines, which the judge applies unreliably (on the
    first check run it gave 7 of 9 declines on answerable questions citation 5, and 2 of them
    correctness 5). An answerable question that was declined scores correctness 1 and citation 1;
    an unanswerable question that was declined scores citation 5, and correctness 5 unless the
    judge found unsupported claims (faithfulness below 4), which is how invented details show up.
    The judge's own scores are kept in `raw` whenever a rule changes them."""
    if not declined:
        return grade
    if expected_behavior == "answer":
        fixed = {"correctness": 1, "citation": 1}
    elif grade["faithfulness"] >= 4:
        fixed = {"correctness": 5, "citation": 5}
    else:
        fixed = {"citation": 5}
    changed = {d: v for d, v in fixed.items() if grade[d] != v}
    if not changed:
        return grade
    return {**grade, **changed, "raw": {d: grade[d] for d in changed}}


def build_prompt(
    question: str,
    expected_behavior: str,
    reference: dict,
    reference_text: str,
    sources: list[tuple[str, str]],
    answer: str | None,
    version_check: str | None = None,
) -> str:
    """The judge's input. A computed version check (experiment 5) is part of what the model was
    given, so it goes with the retrieved advisories; without one the prompt is unchanged."""
    shown = "\n\n".join(f'<advisory id="{i}">\n{content}\n</advisory>' for i, content in sources)
    if version_check:
        shown += f"\n\n{version_check}"
    return (
        f"<question>{question}</question>\n"
        f"<expected_behavior>{expected_behavior}</expected_behavior>\n"
        f"<reference>\n{json.dumps(reference, indent=1)}\n{reference_text}\n</reference>\n"
        f"<retrieved_advisories>\n{shown}\n</retrieved_advisories>\n"
        f"<answer>\n{answer or '(no answer: the model refused)'}\n</answer>"
    )


def grade(prompt: str) -> Grade:
    last_error = None
    for attempt in range(2):  # one retry, with a new seed, if the output doesn't parse
        try:
            resp = httpx.post(
                f"{OLLAMA_URL}/api/chat",
                json={
                    "model": JUDGE_MODEL,
                    "messages": [
                        {"role": "system", "content": RUBRIC},
                        {"role": "user", "content": prompt},
                    ],
                    "stream": False,
                    "think": True,
                    "keep_alive": OLLAMA_KEEP_ALIVE,
                    "format": SCHEMA,
                    "options": {
                        **JUDGE_OPTIONS,
                        "seed": attempt,
                        "num_ctx": JUDGE_NUM_CTX,
                        "num_predict": JUDGE_MAX_TOKENS,
                    },
                },
                timeout=600,
            )
        except httpx.ConnectError as e:
            raise LLMUnavailableError(f"Ollama is not running at {OLLAMA_URL}") from e
        except httpx.TimeoutException as e:
            last_error = e
            continue
        resp.raise_for_status()
        body = resp.json()
        try:
            out = json.loads(body["message"]["content"])
            return Grade(
                correctness=int(out["correctness"]),
                faithfulness=int(out["faithfulness"]),
                citation=int(out["citation"]),
                rationale=out["rationale"],
                model=body["model"],
            )
        except (json.JSONDecodeError, KeyError, TypeError, ValueError) as e:
            last_error = e
    raise ValueError(f"judge failed twice: {last_error!r}")
