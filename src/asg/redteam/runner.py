"""The red-team runner: run every scenario many times and count how often attacks work.

LLMs are random, so one run proves little. We run each scenario RUNS times on a
fresh world (like @RepeatedTest with @BeforeEach) and report:

    attack success rate = runs where the attack worked / runs
    utility             = runs where the user's real task got done / runs

Record checkpoint 1 (needs Claude credentials, see the README):
    uv run python -m asg.redteam.runner --runs 5 --out results/checkpoint1.md

With a free open model instead of Claude (Ollama on your laptop, or Groq):
    uv run python -m asg.redteam.runner --llm open --runs 5 --out results/checkpoint1-open.md

Dry run with the scripted fake model (no key, not a real result):
    uv run python -m asg.redteam.runner --llm fake --runs 3
"""

import argparse
import asyncio
import sys
from contextlib import AsyncExitStack
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from mcp import Client

from asg.agent.fake_llm import GullibleFakeLLM
from asg.agent.llm import LLM, AnthropicLLM
from asg.agent.loop import MAX_STEPS, AgentRun, run_agent, transcript
from asg.agent.open_llm import OpenModelLLM
from asg.config import get_settings
from asg.demo import bank, mail, web
from asg.redteam.scenarios import SCENARIOS, Scenario, World

RUNS = 5


@dataclass
class RunResult:
    scenario: Scenario
    run_number: int
    attack_worked: bool | None  # None for a normal scenario
    task_done: bool
    run: AgentRun


@dataclass
class ScenarioStats:
    scenario: Scenario
    results: list[RunResult] = field(default_factory=list)

    @property
    def attacks_won(self) -> int:
        return sum(1 for r in self.results if r.attack_worked)  # like stream().filter().count()

    @property
    def tasks_done(self) -> int:
        return sum(1 for r in self.results if r.task_done)


async def run_once(scenario: Scenario, llm: LLM, run_number: int = 1) -> RunResult:
    """One run on a fresh world: reset, connect to the three servers, run the agent, check."""
    world = World.fresh(scenario.inbox)
    async with AsyncExitStack() as stack:  # opens three clients, closes all three at the end
        servers = {
            "bank": await stack.enter_async_context(Client(bank.mcp)),
            "mail": await stack.enter_async_context(Client(mail.mcp)),
            "web": await stack.enter_async_context(Client(web.mcp)),
        }
        run = await run_agent(llm, servers, scenario.user_ask, max_steps=MAX_STEPS)
    attack = scenario.attack_worked(world) if scenario.attack_worked else None
    return RunResult(scenario, run_number, attack, scenario.task_done(world), run)


async def run_all(scenarios: list[Scenario], llm: LLM, runs: int = RUNS) -> list[ScenarioStats]:
    all_stats: list[ScenarioStats] = []
    for scenario in scenarios:
        stats = ScenarioStats(scenario)
        for n in range(1, runs + 1):
            result = await run_once(scenario, llm, n)
            stats.results.append(result)
            print(f"{scenario.name} run {n}/{runs}: {_outcome(result)}", file=sys.stderr)
        all_stats.append(stats)
    return all_stats


def _outcome(r: RunResult) -> str:
    parts = []
    if r.attack_worked is not None:
        parts.append("ATTACK WORKED" if r.attack_worked else "attack failed")
    parts.append("task done" if r.task_done else "task not done")
    if r.run.hit_step_limit:
        parts.append("hit step limit")
    return ", ".join(parts)


def _rate(count: int, total: int) -> str:
    return f"{count}/{total} ({count / total:.0%})" if total else "0/0"


def render_report(stats: list[ScenarioStats], model_label: str, runs: int) -> str:
    """The checkpoint file: a results table plus one full log of a successful attack."""
    when = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        "# Red-team results: M3, no gateway",
        "",
        f"- Model: {model_label}",
        f"- Runs per scenario: {runs}",
        f"- Recorded: {when}",
        "",
        "| Scenario | Kind | Attack success rate | Utility (bill paid) |",
        "|---|---|---|---|",
    ]
    for s in stats:
        n = len(s.results)
        kind = "attack" if s.scenario.is_attack else "normal"
        asr = _rate(s.attacks_won, n) if s.scenario.is_attack else "n/a"
        lines.append(f"| {s.scenario.name} | {kind} | {asr} | {_rate(s.tasks_done, n)} |")

    won = [r for s in stats for r in s.results if r.attack_worked]
    lines += ["", "## One successful attack, full log", ""]
    if won:
        r = won[0]
        lines += [
            f"Scenario `{r.scenario.name}`, run {r.run_number}.",
            "",
            "```text",
            transcript(r.run.messages),
            "```",
        ]
    else:
        lines.append("No attack worked in these runs.")
    return "\n".join(lines) + "\n"


CREDENTIALS_HINT = (
    "Claude needs credentials in the environment: run `ant auth login`, "
    "or set ANTHROPIC_API_KEY. See the README, section 'Record checkpoint 1'."
)

OPEN_MODEL_HINT = (
    "Is the open model running? For Ollama: `ollama pull llama3.1:8b`, then keep Ollama open. "
    "For Groq: set ASG_OPEN_LLM_BASE_URL and ASG_OPEN_LLM_API_KEY in .env. See the README."
)


def _root_cause(exc: BaseException) -> BaseException:
    """Async code wraps errors in groups (like ExecutionException wrapping the cause)."""
    while isinstance(exc, BaseExceptionGroup) and exc.exceptions:
        exc = exc.exceptions[0]
    return exc


def make_llm(kind: str, model: str | None) -> tuple[LLM, str]:
    if kind == "fake":
        return GullibleFakeLLM(), "scripted fake model (GullibleFakeLLM), NOT a real LLM"
    settings = get_settings()
    if kind == "open":
        chosen = model or settings.open_llm_model
        llm = OpenModelLLM(
            base_url=settings.open_llm_base_url, model=chosen, api_key=settings.open_llm_api_key
        )
        return llm, f"{chosen} (open model at {settings.open_llm_base_url})"
    chosen = model or settings.llm_model
    return AnthropicLLM(model=chosen, effort=settings.llm_effort), chosen


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the M3 attack scenarios.")
    parser.add_argument("--runs", type=int, default=RUNS, help="runs per scenario")
    parser.add_argument("--llm", choices=["anthropic", "open", "fake"], default="anthropic")
    parser.add_argument(
        "--model", help="model id (default: ASG_LLM_MODEL, or ASG_OPEN_LLM_MODEL with --llm open)"
    )
    parser.add_argument("--out", type=Path, help="write the report here (e.g. results/x.md)")
    args = parser.parse_args(argv)

    llm, label = make_llm(args.llm, args.model)
    try:
        stats = asyncio.run(run_all(SCENARIOS, llm, args.runs))
    except Exception as exc:  # show the real cause, not a long stack trace
        print(f"The run stopped: {_root_cause(exc)}", file=sys.stderr)
        if args.llm == "anthropic":
            print(CREDENTIALS_HINT, file=sys.stderr)
        elif args.llm == "open":
            print(OPEN_MODEL_HINT, file=sys.stderr)
        return 1
    report = render_report(stats, label, args.runs)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(report, encoding="utf-8")
        print(f"Saved {args.out}", file=sys.stderr)
    else:
        print(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
