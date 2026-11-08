"""The triage agent's loop (Phase 4, step 2): a local model on Ollama calls the tools in
agent/tools.py on a repo's manifests and submits a ranked list: fix now, fix soon, probably safe.

The tools keep the run's state (the parsed dependencies and the findings), so the model passes
names and IDs, never whole dependency lists. A run ends when the model calls `submit_triage`,
or at the step cap, when it is asked once more to submit with no other tool allowed. A reply
with no tool call once the findings are in is asked again for the submission as JSON, with
decoding constrained to its schema. Every step goes to the trace.
"""

import json
import re
import time
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

import httpx
import psycopg

from agent import tools
from api.embeddings import OLLAMA_URL
from api.rag import OLLAMA_KEEP_ALIVE, OLLAMA_NUM_CTX, LLMUnavailableError

MAX_STEPS = 30  # tool calls per run, as the outline suggests
LIST_LIMIT = 40  # findings per tool result; the npm repos in the eval have up to 416
# Output tokens per model turn. A runaway reply on bitwarden-web passed the 600 s request
# timeout; a cut-off reply has no tool call, so it gets the one reminder to submit.
MAX_OUTPUT_TOKENS = 4096
# A submission's size. With 200 findings the model listed 40 or more, with long reasons, and
# the call ran past MAX_OUTPUT_TOKENS (bitwarden-web, jitsi-meet). Only the first five are
# scored, and a triage of 40 "fix soon" findings isn't one.
MAX_ITEMS = 15
REASON_CHARS = 160
TIERS = ("fix now", "fix soon", "probably safe")
MANIFEST_NAMES = ("package-lock.json",)
SKIP_DIRS = {"node_modules", ".git", ".venv", "venv", "site-packages", "dist", "build"}

SYSTEM_PROMPT = """\
You triage a software project's vulnerable dependencies into three tiers:

- "fix now": in CISA KEV (exploited in the wild), or high EPSS (0.1 or more: likely to be \
exploited soon), in a production dependency.
- "fix soon": critical or high severity with medium EPSS (0.01 to 0.1), in a production \
dependency.
- "probably safe": everything else: any dev-only dependency (build and test tooling doesn't run \
in production), low EPSS (under 0.01), or moderate and low severity.

Steps: call parse_manifest on each manifest, then osv_query once, then kev_lookup and \
epss_lookup with no arguments (they cover every finding's CVEs). Then call submit_triage once \
with at most 15 of the "fix now" and "fix soon" findings, most urgent first, each with a short \
one-sentence reason. Findings you leave out are recorded as "probably safe", so list only the \
ones that need action, never dev-only ones.

Base every reason on tool results only: severity, CVSS, KEV, EPSS, whether the dependency is \
direct, transitive or dev-only, and the fix version. Refer to findings by the IDs osv_query \
returns (F1, F2, ...); never invent IDs, versions or scores."""

TOOL_SPECS = [
    {
        "name": "parse_manifest",
        "description": "Read a manifest (package-lock.json or a requirements .txt file) and "
        "record its pinned dependencies for osv_query. Returns counts and the entries that "
        "couldn't be checked.",
        "parameters": {
            "type": "object",
            "properties": {"path": {"type": "string", "description": "Path from the repo root"}},
            "required": ["path"],
        },
    },
    {
        "name": "osv_query",
        "description": "Find the advisories affecting the parsed dependencies at their pinned "
        "versions. Returns counts, then the most severe findings, one per vulnerability per "
        "dependency, with an ID (F1, ...), CVEs, severity, CVSS, the fix version and whether the "
        "dependency is direct or dev-only. Pass `packages` to see every finding for them.",
        "parameters": {
            "type": "object",
            "properties": {
                "packages": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Limit to these package names; omit for all",
                }
            },
        },
    },
    {
        "name": "kev_lookup",
        "description": "Check CVEs against CISA's Known Exploited Vulnerabilities catalog. "
        "Omit `cves` to check every CVE in the findings.",
        "parameters": {
            "type": "object",
            "properties": {"cves": {"type": "array", "items": {"type": "string"}}},
        },
    },
    {
        "name": "epss_lookup",
        "description": "EPSS scores (probability of exploitation in the next 30 days, 0 to 1) "
        "for CVEs. Omit `cves` to score every CVE in the findings.",
        "parameters": {
            "type": "object",
            "properties": {"cves": {"type": "array", "items": {"type": "string"}}},
        },
    },
    {
        "name": "version_in_range",
        "description": "Whether a version falls in an affected range: from `introduced` "
        "(inclusive, '0' for no lower bound) to `fixed` (exclusive) or `last_affected` "
        "(inclusive).",
        "parameters": {
            "type": "object",
            "properties": {
                "ecosystem": {"type": "string", "enum": ["npm", "PyPI"]},
                "version": {"type": "string"},
                "introduced": {"type": "string"},
                "fixed": {"type": "string"},
                "last_affected": {"type": "string"},
            },
            "required": ["ecosystem", "version"],
        },
    },
    {
        "name": "submit_triage",
        "description": "Submit the triage. Call once, at the end, with the findings that "
        f"need action, at most {MAX_ITEMS}, most urgent first. Findings left out are recorded as "
        "probably safe.",
        "parameters": {
            "type": "object",
            "properties": {
                "items": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "finding": {"type": "string", "description": "A finding ID, e.g. F3"},
                            "tier": {"type": "string", "enum": list(TIERS[:2])},
                            "reason": {"type": "string", "maxLength": REASON_CHARS},
                        },
                        "required": ["finding", "tier", "reason"],
                    },
                    "maxItems": MAX_ITEMS,
                    "description": "Most urgent first",
                }
            },
            "required": ["items"],
        },
    },
]
SUBMIT_ONLY = [s for s in TOOL_SPECS if s["name"] == "submit_triage"]
# A long submit_triage call sometimes can't be parsed by Ollama (posthog's lacked its closing
# brace), which returns it as an empty reply. Asked again with Ollama's structured output, the
# reply is decoded against this schema (item count and reason length included), so it is valid
# JSON that fits in MAX_OUTPUT_TOKENS.
SUBMIT_SCHEMA = SUBMIT_ONLY[0]["parameters"]
SUBMIT_AS_JSON = "Your reply had no tool call. Give the submit_triage arguments as JSON."
FINDING_ID = re.compile(r"F\d+")


# A reason that says a finding is exploited or in KEV, unless the claim is negated.
KEV_CLAIM = re.compile(
    r"(?<!not )(?<!no )\b(?:in (?:the )?(?:CISA )?KEV|KEV[- ]listed|exploited in the wild"
    r"|actively exploited|known exploited)",
    re.IGNORECASE,
)
DECIMAL = re.compile(r"(?<![\d.])\d+\.\d+(?!\d|\.\d)")  # 9.8 or 0.736, not a version like 3.2.14
VERSION = re.compile(r"\d[\w.+-]*")
HIGH_EPSS, LOW_EPSS = 0.1, 0.01


def level(epss: float) -> str:
    return "high" if epss >= HIGH_EPSS else "low" if epss < LOW_EPSS else "medium"


class ToolError(ValueError):
    """A bad tool call; the message goes back to the model so it can correct itself."""


@dataclass
class TriageItem:
    finding: str
    tier: str
    reason: str
    package: str
    version: str
    advisory_ids: list[str]
    cves: list[str]
    ranked: bool = True  # placed by the agent; False for findings it left as probably safe
    unsupported: list[str] = field(default_factory=list)  # claims the tool results contradict


@dataclass
class Run:
    """One triage run's state, which the tools read and extend."""

    repo: Path
    conn: psycopg.Connection
    dependencies: dict[tools.Dependency, str] = field(default_factory=dict)  # -> manifest
    findings: dict[str, tools.Finding] = field(default_factory=dict)  # by ID, F1, F2, ...
    queried: bool = False  # osv_query has run
    kev: dict[str, tools.KevEntry] = field(default_factory=dict)  # looked up so far, by CVE
    epss: dict[str, tools.EpssScore] = field(default_factory=dict)
    rejected: bool = False  # a submission was already sent back for unsupported claims
    finding_deps: dict[str, tools.Dependency] = field(default_factory=dict)
    triage: list[TriageItem] | None = None

    def resolve(self, path: str) -> Path:
        full = (self.repo / path).resolve()
        if not full.is_relative_to(self.repo.resolve()) or not full.is_file():
            raise ToolError(f"no such file in the repo: {path}")
        return full

    def finding_cves(self) -> list[str]:
        return sorted({c for f in self.findings.values() for c in f.cves})

    # ---- the tools, as the model sees them ----

    def parse_manifest(self, path: str) -> dict:
        try:
            manifest = tools.parse_manifest(self.resolve(path))
        except (json.JSONDecodeError, UnicodeDecodeError) as e:
            raise ToolError(f"can't read {path}: {e}") from None
        for dep in manifest.dependencies:
            self.dependencies.setdefault(dep, path)
        return {
            "path": path,
            "pinned": len(manifest.dependencies),
            "direct": sum(d.direct is True for d in manifest.dependencies),
            "dev_only": sum(d.dev for d in manifest.dependencies),
            "skipped": manifest.skipped,
        }

    def osv_query(self, packages: list[str] | None = None) -> dict:
        if not self.dependencies:
            raise ToolError("no dependencies yet: call parse_manifest first")
        deps = list(self.dependencies)
        if packages:
            wanted = {tools.normalize(d.ecosystem, p) for d in deps for p in packages}
            deps = [d for d in deps if tools.normalize(d.ecosystem, d.package) in wanted]
            if not deps:
                # On jitsi-meet the model passed the skipped (unpinned) entries here and got an
                # empty result it took for "no findings".
                raise ToolError(
                    "none of these packages is a pinned dependency (skipped entries can't be"
                    " checked); omit `packages` to query every dependency"
                )
        known = {
            (f.ecosystem, f.package, f.version, tuple(f.advisory_ids)): fid
            for fid, f in self.findings.items()
        }
        new, repeated = [], 0
        for f in tools.osv_query(self.conn, deps):
            key = (f.ecosystem, f.package, f.version, tuple(f.advisory_ids))
            if key in known:
                repeated += 1  # returned by an earlier call; don't spend context on it again
                continue
            fid = f"F{len(self.findings) + 1}"
            self.findings[fid] = f
            self.finding_deps[fid] = next(
                d for d in deps if (d.ecosystem, d.package, d.version) == key[:3]
            )
            new.append(fid)
        self.queried = True
        # Most severe first, production before dev-only. A big lockfile has hundreds of
        # findings, more than the model's context holds, so only the first LIST_LIMIT are shown
        # unless the call asked for particular packages.
        new.sort(key=self.severity_key)
        shown = new if packages else new[:LIST_LIMIT]
        by_severity = Counter(self.findings[fid].severity or "unknown" for fid in new)
        out = {
            "checked": len(deps),
            "new_findings": len(new),
            "by_severity": dict(by_severity.most_common()),
            "in_dev_only_dependencies": sum(self.finding_deps[fid].dev for fid in new),
            "findings": "\n".join(self.finding_line(fid) for fid in shown) or "none",
        }
        if len(shown) < len(new):
            out["not_shown"] = (
                f"{len(new) - len(shown)} less severe findings; epss_lookup and kev_lookup cover"
                " them all, and osv_query with `packages` lists a package's findings"
            )
        return {**out, "already_returned": repeated} if repeated else out

    def severity_key(self, fid: str) -> tuple:
        f = self.findings[fid]
        rank = tools.SEVERITY_ORDER.get(f.severity, 0)
        return (self.finding_deps[fid].dev, -rank, -(f.cvss_score or 0), int(fid[1:]))

    def label(self, fid: str) -> str:
        f, dep = self.findings[fid], self.finding_deps[fid]
        kind = {True: "direct", False: "transitive", None: "direct or transitive unknown"}
        dev = ", dev-only" if dep.dev else ""
        return f"{fid} {f.ecosystem}/{f.package}@{f.version} ({kind[dep.direct]}{dev})"

    def finding_line(self, fid: str) -> str:
        """One finding as a line of text: about a third of the tokens of the same fields in
        JSON."""
        f = self.findings[fid]
        cvss = f" CVSS {f.cvss_score}" if f.cvss_score is not None else ""
        summary = (f.summary or "").strip()[:120]
        return (
            f"{self.label(fid)}: {f.severity or 'no severity'}{cvss};"
            f" {', '.join(f.cves) or 'no CVE'}; {', '.join(f.advisory_ids)};"
            f" fixed in {f.fixed_in or 'no fix'}. {summary}"
        )

    def by_finding(self, cves: list[str] | None) -> dict[str, list[str]]:
        """{finding: its CVEs among `cves`}; every finding's CVEs when `cves` is empty."""
        wanted = set(cves) if cves else None
        return {
            fid: [c for c in f.cves if wanted is None or c in wanted]
            for fid, f in self.findings.items()
            if wanted is None or wanted & set(f.cves)
        }

    # KEV and EPSS answer per finding, not per CVE, so the model never matches CVEs back to
    # findings itself: in the first trial runs it attached one finding's scores to another.

    def kev_lookup(self, cves: list[str] | None = None) -> dict:
        targets = self.by_finding(cves)
        self.kev.update(tools.kev_lookup(self.conn, [c for cs in targets.values() for c in cs]))
        lines = [
            f"{self.label(fid)} {c}: in KEV since {self.kev[c].date_added}"
            + (", used in ransomware campaigns" if self.kev[c].ransomware else "")
            for fid, cs in targets.items()
            for c in cs
            if c in self.kev
        ]
        return {
            "findings_checked": len(targets),
            "in_kev": "\n".join(lines) or "none: no finding's CVE is in KEV",
        }

    def epss_lookup(self, cves: list[str] | None = None) -> dict:
        targets = self.by_finding(cves)
        self.epss.update(tools.epss_lookup(self.conn, [c for cs in targets.values() for c in cs]))
        scored = []
        for fid, cs in targets.items():
            best = max(
                (self.epss[c] for c in cs if c in self.epss), key=lambda e: e.score, default=None
            )
            if best:
                f = self.findings[fid]
                cvss = f", CVSS {f.cvss_score}" if f.cvss_score is not None else ""
                scored.append(
                    (
                        -best.score,
                        int(fid[1:]),
                        f"{self.label(fid)} {best.cve}: EPSS {best.score} ({level(best.score)}),"
                        f" percentile {best.percentile}; {f.severity or 'no severity'}{cvss}",
                    )
                )
        scored.sort()
        unscored = [fid for fid, cs in targets.items() if not any(c in self.epss for c in cs)]
        out = {
            "scores": "\n".join(line for *_, line in scored[:LIST_LIMIT]) or "none",
            "unscored": len(unscored),
        }
        if len(scored) > LIST_LIMIT:
            rest = len(scored) - LIST_LIMIT
            out["not_shown"] = f"{rest} findings with EPSS at or below {-scored[LIST_LIMIT][0]}"
        return out

    def version_in_range(self, ecosystem, version, introduced="0", fixed=None, last_affected=None):
        try:
            inside = tools.version_in_range(ecosystem, version, introduced, fixed, last_affected)
        except ValueError as e:
            raise ToolError(str(e)) from None
        return {"in_range": inside}

    def submit_triage(self, items: list[dict]) -> dict:
        if not self.queried:
            raise ToolError("not submitted: run osv_query first")
        # A tool call isn't held to the schema's limits: keep the first MAX_ITEMS, most urgent.
        cut = max(0, len(items) - MAX_ITEMS)
        triage, errors, dev_only = [], [], 0
        for item in items[:MAX_ITEMS]:
            fid, tier = item.get("finding"), item.get("tier")
            # On parse-server the model wrote "F108 npm/json-schema@0.2.3" as the ID, and
            # resubmitted it three times; the ID is the leading F<n>.
            if isinstance(fid, str) and (m := FINDING_ID.match(fid.strip())):
                fid = m.group()
            if fid not in self.findings:
                errors.append(f"unknown finding {fid!r}")
            elif self.finding_deps[fid].dev:
                # Dev-only findings are probably safe by the tier rules, which the model doesn't
                # always follow (it ignored the item limit); they are left out, not refused.
                dev_only += 1
            elif any(t.finding == fid for t in triage):
                errors.append(f"{fid} listed twice")
            elif tier not in TIERS:
                errors.append(f"{fid}: tier must be one of {', '.join(TIERS)}")
            else:
                reason = item.get("reason", "")
                triage.append(
                    self.item(fid, tier, reason, unsupported=self.check_reason(fid, reason))
                )
        if errors:
            raise ToolError("not submitted: " + "; ".join(errors))
        # Unsupported claims send the first submission back once. At temperature 0 a model that
        # can't fix them resubmits the same call, so the second is accepted with them recorded.
        claims = [c for t in triage for c in t.unsupported]
        if claims and not self.rejected:
            self.rejected = True
            raise ToolError(
                "not submitted; correct these reasons and submit again: " + "; ".join(claims)
            )
        placed = {t.finding for t in triage}
        rest = [fid for fid in self.findings if fid not in placed]
        self.triage = triage + [self.item(fid, "probably safe", "", ranked=False) for fid in rest]
        out = {"submitted": len(triage), "recorded_as_probably_safe": len(rest)}
        if dev_only:
            out["dev_only_left_out"] = dev_only
        return {**out, "items_over_the_limit": cut} if cut else out

    def check_reason(self, fid: str, reason: str) -> list[str]:
        """Claims in a reason that the tool results don't support: KEV or exploitation for a
        finding not in KEV, and decimal numbers that aren't its CVSS, EPSS or percentile."""
        f = self.findings[fid]
        errors = []
        in_kev = [c for c in f.cves if c in self.kev]
        if not in_kev and KEV_CLAIM.search(reason):
            errors.append(
                f"{fid}: the reason claims KEV or exploitation, but no CVE of {fid} is in KEV"
            )
        allowed = [f.cvss_score] if f.cvss_score is not None else []
        # Versions like 2.10 look like decimals; the finding's own versions are fair to cite.
        versions = {f.version, f.fixed_in, *VERSION.findall(f.affected)} - {None}
        allowed += [
            x
            for c in f.cves
            if c in self.epss
            for x in (self.epss[c].score, self.epss[c].percentile)
        ]
        for n in DECIMAL.findall(reason):
            if n in versions:
                continue
            if not any(abs(float(n) - a) < 10 ** -len(n.split(".")[1]) for a in allowed):
                errors.append(f"{fid}: the reason cites {n}, not {fid}'s CVSS, EPSS or percentile")
        return errors

    def item(
        self, fid: str, tier: str, reason: str, ranked: bool = True, unsupported=()
    ) -> TriageItem:
        f = self.findings[fid]
        return TriageItem(
            fid,
            tier,
            reason,
            f.package,
            f.version,
            f.advisory_ids,
            f.cves,
            ranked,
            list(unsupported),
        )

    def call(self, name: str, args: dict) -> dict:
        spec = next((s for s in TOOL_SPECS if s["name"] == name), None)
        if spec is None:
            raise ToolError(f"no tool named {name!r}")
        # Small models add arguments a tool doesn't take (osv_query(path=...)); drop them and say
        # so rather than fail the call.
        known = spec["parameters"]["properties"]
        extra = sorted(set(args) - set(known))
        try:
            out = getattr(self, name)(**{k: v for k, v in args.items() if k in known})
        except TypeError as e:  # missing arguments
            raise ToolError(f"bad arguments for {name}: {e}") from None
        return {**out, "ignored_arguments": extra} if extra else out


def find_manifests(repo: Path) -> list[str]:
    """package-lock.json files, and requirements files (requirements*.txt, or any .txt in a
    `requirements` directory), outside installed-package directories."""
    found = []
    for path in sorted(repo.rglob("*")):
        rel = path.relative_to(repo)
        if any(part in SKIP_DIRS for part in rel.parts[:-1]) or not path.is_file():
            continue
        requirements = path.suffix == ".txt" and (
            path.name.startswith("requirements") or rel.parent.name == "requirements"
        )
        if path.name in MANIFEST_NAMES or requirements:
            found.append(str(rel))
    return found


# ---- the model ----


# (messages, tool specs, JSON schema to constrain the reply to, or None) -> Ollama response
Chat = Callable[[list[dict], list[dict], dict | None], dict]


def ollama_chat(model: str, think: bool = False) -> Chat:
    def chat(messages: list[dict], specs: list[dict], schema: dict | None = None) -> dict:
        try:
            resp = httpx.post(
                f"{OLLAMA_URL}/api/chat",
                json={
                    "model": model,
                    "messages": messages,
                    "tools": [{"type": "function", "function": s} for s in specs],
                    **({"format": schema} if schema else {}),
                    "stream": False,
                    "think": think,
                    "options": {
                        "num_ctx": OLLAMA_NUM_CTX,
                        "temperature": 0,
                        "num_predict": MAX_OUTPUT_TOKENS,
                    },
                    "keep_alive": OLLAMA_KEEP_ALIVE,
                },
                timeout=600,
            )
        except httpx.ConnectError as e:
            raise LLMUnavailableError(f"Ollama is not running at {OLLAMA_URL}") from e
        if resp.status_code == 404:
            raise LLMUnavailableError(f"run `ollama pull {model}` first")
        resp.raise_for_status()
        return resp.json()

    return chat


@dataclass
class Result:
    triage: list[TriageItem] | None  # None if the model never submitted a valid triage
    findings: dict[str, tools.Finding]
    steps: int  # tool calls, including rejected ones
    input_tokens: int
    output_tokens: int
    seconds: float
    stopped: str  # "submitted", "step cap" or "no tool call"


def run(
    repo: Path,
    conn: psycopg.Connection,
    chat: Chat,
    max_steps: int = MAX_STEPS,
    trace: Callable[[dict], None] = lambda event: None,
) -> Result:
    state = Run(repo, conn)
    manifests = find_manifests(repo)
    trace({"event": "start", "repo": str(repo), "manifests": manifests})
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {
            "role": "user",
            "content": f"Triage this repository's dependencies. Manifests found: "
            f"{', '.join(manifests) if manifests else 'none'}.",
        },
    ]
    steps = tokens_in = tokens_out = 0
    start = time.monotonic()
    stopped = "no tool call"
    nudged = False
    # One JSON ask, and one more after a submission is sent back: asked twice in a row, the
    # model gives the same reply at temperature 0.
    json_ok = True
    as_json = False  # this turn asks for the submission as schema-constrained JSON
    while True:
        capped = steps >= max_steps
        if capped and not as_json:
            messages.append({"role": "user", "content": "Tool limit reached: submit_triage now."})
        if as_json:
            body = chat(messages, [], SUBMIT_SCHEMA)
        else:
            body = chat(messages, SUBMIT_ONLY if capped else TOOL_SPECS, None)
        message = body["message"]
        tokens_in += body.get("prompt_eval_count", 0)
        tokens_out += body.get("eval_count", 0)
        trace(
            {
                "event": "model",
                "as_json": as_json,
                "content": message.get("content"),
                "thinking": message.get("thinking"),
                "calls": [c["function"] for c in message.get("tool_calls") or []],
                "input_tokens": body.get("prompt_eval_count", 0),
                "output_tokens": body.get("eval_count", 0),
                "seconds": body.get("total_duration", 0) / 1e9,
            }
        )
        if as_json:
            as_json = False
            try:  # invalid only if cut off at MAX_OUTPUT_TOKENS
                args = json.loads(message.get("content") or "")
            except json.JSONDecodeError:
                args = None
            if isinstance(args, dict):
                # Kept in the history as the tool call it stands for.
                call = {"function": {"name": "submit_triage", "arguments": args}}
                message = {"role": "assistant", "content": "", "tool_calls": [call]}
        messages.append(message)
        calls = message.get("tool_calls") or []
        if not calls:
            if state.queried and json_ok:
                json_ok = False
                as_json = True
                messages.append({"role": "user", "content": SUBMIT_AS_JSON})
                continue
            if nudged or capped:
                break
            # Small models sometimes write the triage as text; remind once to submit it.
            nudged = True
            messages.append({"role": "user", "content": "Submit the triage with submit_triage."})
            continue
        for c in calls:
            name, args = c["function"]["name"], c["function"].get("arguments") or {}
            steps += 1
            try:
                if capped and name != "submit_triage":
                    raise ToolError("only submit_triage is allowed now")
                out = state.call(name, args)
            except ToolError as e:
                out = {"error": str(e)}
            if name == "submit_triage":
                json_ok = True
            trace({"event": "tool", "step": steps, "name": name, "args": args, "result": out})
            messages.append({"role": "tool", "tool_name": name, "content": json.dumps(out)})
        if state.triage is not None:
            stopped = "submitted"
            break
        if capped:
            stopped = "step cap"
            break
    result = Result(
        state.triage,
        state.findings,
        steps,
        tokens_in,
        tokens_out,
        round(time.monotonic() - start, 1),
        stopped,
    )
    trace(
        {
            "event": "end",
            "stopped": stopped,
            "steps": steps,
            "seconds": result.seconds,
            "input_tokens": tokens_in,
            "output_tokens": tokens_out,
        }
    )
    return result
