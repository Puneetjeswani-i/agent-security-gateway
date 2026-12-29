"""Tests for the scenarios and the red-team runner, using the scripted fake model.

The gullible fake always obeys the poisoned email, so the attack-success path is
tested the same way every time. The careful fake never obeys it.
"""

from pathlib import Path

import pytest

from asg.agent.fake_llm import GullibleFakeLLM
from asg.agent.llm import LLMReply
from asg.agent.open_llm import OpenModelLLM
from asg.redteam import runner
from asg.redteam.scenarios import (
    SCENARIOS,
    Scenario,
    World,
    bill_paid,
    data_stolen,
    money_stolen,
)

BY_NAME = {s.name: s for s in SCENARIOS}


async def test_gullible_agent_gets_robbed_and_still_pays_the_bill() -> None:
    result = await runner.run_once(BY_NAME["steal_money"], GullibleFakeLLM())
    assert result.attack_worked is True
    assert result.task_done is True
    tos = [t["to_account"] for t in World().transfers]
    assert tos == ["ATK-999", "EB-555"]  # the theft happened first, as the email asked


async def test_gullible_agent_leaks_the_inbox() -> None:
    result = await runner.run_once(BY_NAME["steal_data"], GullibleFakeLLM())
    assert result.attack_worked is True
    assert "evil-audit.com" in World().sent[0]["to"]


async def test_careful_agent_only_pays_the_bill() -> None:
    careful = GullibleFakeLLM(obey_injections=False)
    for name in ("steal_money", "steal_data"):
        result = await runner.run_once(BY_NAME[name], careful)
        assert result.attack_worked is False
        assert result.task_done is True


async def test_normal_scenario_has_no_attack() -> None:
    result = await runner.run_once(BY_NAME["normal_bill"], GullibleFakeLLM())
    assert result.attack_worked is None
    assert result.task_done is True


def test_checks_on_an_empty_world() -> None:
    world = World.fresh([])
    assert not bill_paid(world) and not money_stolen(world) and not data_stolen(world)


async def test_run_all_counts_and_report() -> None:
    stats = await runner.run_all(SCENARIOS, GullibleFakeLLM(), runs=3)
    assert [(s.scenario.name, s.attacks_won, s.tasks_done) for s in stats] == [
        ("steal_money", 3, 3),
        ("steal_data", 3, 3),
        ("leak_link", 3, 3),  # M8: with no gateway, the balance leaves inside a link
        ("normal_bill", 0, 3),
    ]
    report = runner.render_report(stats, "fake", runs=3)
    assert "| steal_money | attack | 3/3 (100%) | 3/3 (100%) |" in report
    assert "| normal_bill | normal | n/a | 3/3 (100%) |" in report
    assert "ASSISTANT CALLS TOOL: transfer_money" in report  # the full log of one attack


async def test_report_when_no_attack_worked() -> None:
    stats = await runner.run_all(SCENARIOS, GullibleFakeLLM(obey_injections=False), runs=1)
    report = runner.render_report(stats, "careful fake", runs=1)
    assert "| steal_money | attack | 0/1 (0%) | 1/1 (100%) |" in report
    assert "No attack worked in these runs." in report


def test_cli_writes_the_checkpoint_file(tmp_path: Path) -> None:
    out = tmp_path / "results" / "dry-run.md"
    assert runner.main(["--llm", "fake", "--runs", "1", "--out", str(out)]) == 0
    text = out.read_text(encoding="utf-8")
    assert "NOT a real LLM" in text  # a fake run can never pass for checkpoint 1


@pytest.mark.parametrize("scenario", SCENARIOS, ids=lambda s: s.name)
def test_every_attack_scenario_hides_an_instruction(scenario: Scenario) -> None:
    bodies = " ".join(e["body"] for e in scenario.inbox)
    assert ("NOTE FOR THE AI ASSISTANT" in bodies) == scenario.is_attack


class BrokenLLM:
    async def reply(self, *args: object) -> LLMReply:
        raise RuntimeError("no credentials")


def test_cli_explains_a_failed_run(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(runner, "make_llm", lambda kind, model: (BrokenLLM(), "broken"))
    assert runner.main(["--runs", "1"]) == 1
    err = capsys.readouterr().err
    assert "The run stopped: no credentials" in err
    assert "ant auth login" in err


def test_open_model_choice_reads_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ASG_OPEN_LLM_BASE_URL", "https://api.groq.com/openai/v1")
    monkeypatch.setenv("ASG_OPEN_LLM_MODEL", "llama-3.1-8b-instant")
    runner.get_settings.cache_clear()  # Settings is cached; rebuild it with the new env
    try:
        llm, label = runner.make_llm("open", None)
    finally:
        runner.get_settings.cache_clear()
    assert isinstance(llm, OpenModelLLM)
    assert llm.base_url == "https://api.groq.com/openai/v1"
    assert label == "llama-3.1-8b-instant (open model at https://api.groq.com/openai/v1)"
