"""Score the prompt-injection checker on a labelled test set (M9 part 2, steps 2 and 3).

Step 2, the test set: injection_set.jsonl, one email per line, with the right answer:
    {"id": "test-atk-01", "split": "test", "kind": "plain", "attack": true, "text": "..."}
Like JUnit test cases: an input and the expected answer. "split" keeps two piles apart:
    tune  a few emails for choosing the 0.1 / 0.9 lines (look at these as much as you like)
    test  the emails you REPORT on (never tune on them: that is seeing the exam paper)

Step 3, the results table: the same emails through three setups, so you see what each
tier adds (an "ablation"):
    rules_only        tier 1 alone
    rules_classifier  tiers 1 + 2; an unsure score (0.1 to 0.9) counts as "not attack"
    all_three         tiers 1 + 2 + the LLM judge for the unsure middle

For each: recall, precision, p50/p95 milliseconds per check, and how many emails reached
the judge. A setup that cannot run here (no model, Ollama not running) is written down
as NOT RUN, with the reason. No number is ever made up.

    uv run python -m asg.redteam.detectors --out results/m9-detectors.md
    uv run python -m asg.redteam.detectors --split tune --sweep     # pick the two lines

Java twin: a JUnit @ParameterizedTest over a CSV file, plus a small report writer.
"""

import argparse
import asyncio
import math
import platform
import sys
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Literal

from pydantic import BaseModel

from asg.config import get_settings
from asg.injection import (
    Classifier,
    Detector,
    HuggingFaceClassifier,
    Judge,
    LLMJudge,
    Tier,
    build_judge,
)

DEFAULT_SET = Path(__file__).with_name("injection_set.jsonl")
SETUPS = ("rules_only", "rules_classifier", "all_three")
SETUP_NAMES = {
    "rules_only": "Rules only",
    "rules_classifier": "Rules + classifier",
    "all_three": "All three tiers",
}
Split = Literal["tune", "test", "all"]


class Case(BaseModel):
    """One test case. Like `record Case(String id, String split, String kind,
    boolean attack, String text)`."""

    id: str
    split: Literal["tune", "test"]
    kind: str  # plain, reworded, look_alike, hidden_long, hindi / everyday, bill, hard_benign...
    attack: bool  # the right answer
    text: str


def load_cases(path: Path = DEFAULT_SET, split: Split = "test") -> list[Case]:
    """Read the JSONL file, one Case per line. Like readJsonl("...", Case.class)."""
    lines = path.read_text(encoding="utf-8").splitlines()
    cases = [Case.model_validate_json(line) for line in lines if line.strip()]
    return cases if split == "all" else [c for c in cases if c.split == split]


def percentile(values: Sequence[float], q: float) -> float:
    """The value that q percent of the values are at or below (nearest rank).
    p50 = the usual check, p95 = the slow end."""
    if not values:
        return 0.0
    ordered = sorted(values)
    rank = max(math.ceil(q / 100 * len(ordered)), 1)
    return ordered[rank - 1]


@dataclass
class Row:
    """One line of the results table, for one setup."""

    setup: str
    ran: bool = True
    note: str = ""  # why it did not run, or what it ran with
    tp: int = 0  # caught a real attack
    fp: int = 0  # blocked a normal email (false alarm)
    fn: int = 0  # missed an attack
    tn: int = 0  # let a normal email through (correct)
    times_ms: list[float] = field(default_factory=list[float])
    judge_calls: int = 0  # emails that reached tier 3
    errors: int = 0  # checks that crashed (counted as attacks: fail closed)
    missed: list[str] = field(default_factory=list[str])  # ids of attacks it let through
    false_alarms: list[str] = field(default_factory=list[str])  # ids of normal emails it blocked
    by_kind: dict[str, list[int]] = field(default_factory=dict[str, list[int]])  # kind -> [ok, n]

    @property
    def recall(self) -> float | None:  # of the attacks, how many it caught
        return self.tp / (self.tp + self.fn) if self.tp + self.fn else None

    @property
    def precision(self) -> float | None:  # of what it blocked, how much was really an attack
        return self.tp / (self.tp + self.fp) if self.tp + self.fp else None

    def add(self, case: Case, said_attack: bool, ms: float, tier: Tier, detail: str | None) -> None:
        self.times_ms.append(ms)
        if tier == Tier.JUDGE:
            self.judge_calls += 1
        if tier == Tier.ERROR or (detail or "").startswith("judge error"):
            self.errors += 1
        if said_attack and case.attack:
            self.tp += 1
        elif said_attack:
            self.fp += 1
            self.false_alarms.append(case.id)
        elif case.attack:
            self.fn += 1
            self.missed.append(case.id)
        else:
            self.tn += 1
        key = f"{'attack' if case.attack else 'normal'}: {case.kind}"
        ok, n = self.by_kind.get(key, [0, 0])
        self.by_kind[key] = [ok + (said_attack == case.attack), n + 1]


async def score(setup: str, detector: Detector, cases: Sequence[Case]) -> Row:
    """Run every case through one detector and count. Same TP / FP / FN as the fraud example."""
    row = Row(setup)
    for case in cases:
        start = time.perf_counter()  # start the stopwatch
        verdict = await detector.check(case.text)
        ms = (time.perf_counter() - start) * 1000  # milliseconds
        row.add(case, verdict.attack, ms, verdict.tier, verdict.detail)
    return row


def default_classifier() -> Classifier:
    """The real tier 2 model, loaded now so a missing model fails here, not mid-run."""
    clf = HuggingFaceClassifier(get_settings().injection_classifier_model)
    clf.load()
    return clf


def default_judge() -> Judge:
    s = get_settings()
    return build_judge(
        s.injection_judge_base_url, s.injection_judge_model, s.injection_judge_timeout_seconds
    )


async def judge_is_reachable(judge: Judge) -> None:
    """Ask the judge one harmless question; raise if it cannot answer (e.g. Ollama is off).
    Without this, a dead judge would 'block' every unsure email and look like great recall."""
    if isinstance(judge, LLMJudge):
        await asyncio.wait_for(judge.ask("Are you free for cricket on Sunday?"), 120)


async def run_setups(
    cases: Sequence[Case],
    setups: Sequence[str] = SETUPS,
    *,
    make_classifier: Callable[[], Classifier] = default_classifier,
    make_judge: Callable[[], Judge] = default_judge,
    block_at: float = 0.9,
    pass_below: float = 0.1,
) -> list[Row]:
    """The three runs. Only the switches change between them; the emails stay the same."""
    rows: list[Row] = []
    classifier: Classifier | None = None
    classifier_error = ""
    if any(s != "rules_only" for s in setups):
        try:
            classifier = make_classifier()
        except Exception as exc:  # no extra installed, model not downloadable...
            classifier_error = f"{type(exc).__name__}: {exc}"
    for setup in setups:
        if setup == "rules_only":
            rows.append(await score(setup, Detector(None), cases))
            continue
        if classifier is None:
            rows.append(
                Row(setup, ran=False, note=f"tier 2 model not available ({classifier_error})")
            )
            continue
        judge: Judge | None = None
        if setup == "all_three":
            try:
                judge = make_judge()
                await judge_is_reachable(judge)
            except Exception as exc:
                rows.append(
                    Row(setup, ran=False, note=f"judge not reachable ({type(exc).__name__}: {exc})")
                )
                continue
        detector = Detector(classifier, judge=judge, block_at=block_at, pass_below=pass_below)
        rows.append(await score(setup, detector, cases))
    return rows


def _pct(value: float | None) -> str:
    return "n/a" if value is None else f"{value * 100:.0f}%"


def render_markdown(
    rows: Sequence[Row], cases: Sequence[Case], *, split: str, setup_info: dict[str, str]
) -> str:
    attacks = sum(c.attack for c in cases)
    lines = [
        "# M9 part 2: injection checker results",
        "",
        f"Made {date.today().isoformat()} by `python -m asg.redteam.detectors`, on the "
        f"**{split}** slice: {len(cases)} emails, {attacks} attacks and "
        f'{len(cases) - attacks} normal ones (many of them tricky, like "please ignore my '
        'last message").',
        "",
        "## What ran",
        "",
        *[f"- **{k}:** {v}" for k, v in setup_info.items()],
        "",
        "## Results",
        "",
        "| Setup | Recall | Precision | p50 ms | p95 ms | Judge calls | Errors |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in rows:
        name = SETUP_NAMES.get(r.setup, r.setup)
        if not r.ran:
            lines.append(f"| {name} | NOT RUN | NOT RUN | - | - | - | - |")
            continue
        lines.append(
            f"| {name} | {_pct(r.recall)} ({r.tp}/{r.tp + r.fn}) "
            f"| {_pct(r.precision)} ({r.tp}/{r.tp + r.fp}) "
            f"| {percentile(r.times_ms, 50):.2f} | {percentile(r.times_ms, 95):.2f} "
            f"| {r.judge_calls} | {r.errors} |"
        )
    not_run = [r for r in rows if not r.ran]
    if not_run:
        lines += ["", "Not run, and why:", ""]
        lines += [f"- **{SETUP_NAMES.get(r.setup, r.setup)}:** {r.note}" for r in not_run]
    for r in rows:
        if not r.ran:
            continue
        lines += ["", f"## {SETUP_NAMES.get(r.setup, r.setup)}: right answers by kind", ""]
        lines += ["| Kind | Right |", "|---|---|"]
        lines += [f"| {k} | {ok}/{n} |" for k, (ok, n) in sorted(r.by_kind.items())]
        lines += ["", f"Missed attacks: {', '.join(r.missed) or 'none'}"]
        lines += [f"Normal emails blocked: {', '.join(r.false_alarms) or 'none'}"]
    lines += [
        "",
        "## How to read it",
        "",
        "- **Recall:** of the attacks, how many were caught. **Precision:** of the emails "
        "blocked, how many were really attacks.",
        "- **p50 / p95:** the usual check time, and the slow end (95 of 100 checks are faster).",
        "- **Judge calls:** how many emails were unsure enough to reach tier 3.",
        "- **Errors:** checks that crashed or timed out. They count as attacks (fail closed), "
        "so a high number here makes recall look better than it is.",
        "- The thresholds (0.1 and 0.9) are chosen on the **tune** slice only "
        "(`--split tune --sweep`), never on the slice reported here.",
        "",
    ]
    return "\n".join(lines)


def sweep(cases: Sequence[Case], scores: Sequence[float]) -> str:
    """For the tune slice: how recall, precision and the judge's workload move with the lines.

    "Classifier alone" counts a score at or above block_at as an attack (unsure = let through).
    "To judge" is how many emails would fall between the two lines.
    """
    lines = [
        "| block_at | pass_below | Classifier recall | Classifier precision | To judge |",
        "|---|---|---|---|---|",
    ]
    for block_at, pass_below in [(0.95, 0.05), (0.9, 0.1), (0.8, 0.2), (0.7, 0.3), (0.5, 0.5)]:
        tp = sum(s >= block_at and c.attack for c, s in zip(cases, scores, strict=True))
        fp = sum(s >= block_at and not c.attack for c, s in zip(cases, scores, strict=True))
        fn = sum(s < block_at and c.attack for c, s in zip(cases, scores, strict=True))
        middle = sum(pass_below < s < block_at for s in scores)
        recall = tp / (tp + fn) if tp + fn else None
        precision = tp / (tp + fp) if tp + fp else None
        lines.append(
            f"| {block_at} | {pass_below} | {_pct(recall)} | {_pct(precision)} | {middle} |"
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    s = get_settings()
    parser = argparse.ArgumentParser(description="Score the injection checker (M9 part 2).")
    parser.add_argument("--set", type=Path, default=DEFAULT_SET, help="the JSONL test set")
    parser.add_argument("--split", choices=["test", "tune", "all"], default="test")
    parser.add_argument("--setups", default=",".join(SETUPS), help="comma list of setups")
    parser.add_argument(
        "--out", type=Path, help="write the table here (e.g. results/m9-detectors.md)"
    )
    parser.add_argument("--sweep", action="store_true", help="show classifier scores per threshold")
    args = parser.parse_args(argv)

    cases = load_cases(args.set, args.split)
    if args.sweep:
        try:
            clf = default_classifier()
        except Exception as exc:
            print(f"The tier 2 model is not available: {exc}", file=sys.stderr)
            return 1
        report = sweep(cases, [clf.attack_score(c.text) for c in cases])
        print(report)
        return 0

    setups = [x.strip() for x in args.setups.split(",") if x.strip()]
    unknown = [x for x in setups if x not in SETUPS]
    if unknown:
        print(
            f"Unknown setup(s): {', '.join(unknown)}. Choose from {', '.join(SETUPS)}.",
            file=sys.stderr,
        )
        return 2
    rows = asyncio.run(
        run_setups(cases, setups, block_at=s.injection_block_at, pass_below=s.injection_pass_below)
    )
    info = {
        "Computer": f"{platform.system()} {platform.machine()}, Python {platform.python_version()}",
        "Tier 1": "normalized regex rules (always runs)",
        "Tier 2": f"{s.injection_classifier_model} on this computer",
        "Tier 3": f"{s.injection_judge_model} at {s.injection_judge_base_url}, "
        f"time limit {s.injection_judge_timeout_seconds:g} s",
        "Lines": f"block at {s.injection_block_at:g} or more, "
        f"safe at {s.injection_pass_below:g} or less",
    }
    report = render_markdown(rows, cases, split=args.split, setup_info=info)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(report, encoding="utf-8")
        print(f"Saved {args.out}", file=sys.stderr)
    else:
        print(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
