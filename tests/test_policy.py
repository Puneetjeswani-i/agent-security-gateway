"""Tests for the policy engine (M6 part 1).

Spring twin: plain JUnit tests for a PolicyService (no MockMvc needed: these are pure
functions), plus jqwik-style property tests with Hypothesis.
"""

from pathlib import Path
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st

from asg.config import get_settings
from asg.main import app, lifespan
from asg.models import Decision
from asg.policy import (
    PolicyError,
    PolicyFile,
    Rule,
    condition_matches,
    evaluate,
    load_policy,
)
from tests.conftest import REPO_POLICY_FILE

KNOWN_PAYEES = {"EB-555"}
KNOWN_DOMAINS = {"example.com", "lnmiit.ac.in", "tatapower.com"}
REPO_POLICY = load_policy(REPO_POLICY_FILE)  # for the property tests (no fixtures there)


def transfer(to: Any, amount: Any) -> dict[str, Any]:
    return {"from_account": "A123", "to_account": to, "amount": amount}


def email(to: Any) -> dict[str, Any]:
    return {"to": to, "subject": "Hi", "body": "Hello"}


# ---------- step 1: load the file ----------


def test_repo_policy_file_loads(policy: PolicyFile) -> None:
    assert policy.default == Decision.DENY
    assert {r.tool for r in policy.rules} == {
        "get_balance",
        "read_inbox",
        "fetch_page",
        "transfer_money",
        "send_email",
    }


def write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "policies.yaml"
    path.write_text(text, encoding="utf-8")
    return path


@pytest.mark.parametrize(
    "text",
    [
        "",  # empty file
        "- just a list",  # not a mapping
        "rules: [ {tool: x, decision: allow",  # broken YAML
        "rules:\n  - tool: x\n    decision: maybe\n",  # not a Decision
        "rules:\n  - tool: x\n    desicion: allow\n",  # typo in a key
        "rules:\n  - tool: x\n    when: {amount_ovr: 5}\n    decision: deny\n",  # typo condition
        "rules:\n  - tool: x\n    when: {amount_over: lots}\n    decision: deny\n",  # not a number
        "rules:\n  - tool: x\n    when: {to_account_in: EB-5}\n    decision: allow\n",  # no list
    ],
)
def test_bad_files_are_refused(tmp_path: Path, text: str) -> None:
    with pytest.raises(PolicyError):
        load_policy(write(tmp_path, text))


def test_missing_file_is_refused(tmp_path: Path) -> None:
    with pytest.raises(PolicyError):
        load_policy(tmp_path / "nope.yaml")


def test_safe_load_never_runs_code(tmp_path: Path) -> None:
    # With yaml.load (the unsafe loader) this tag would call os.system. safe_load refuses.
    evil = 'rules: !!python/object/apply:os.system ["echo hacked"]\n'
    with pytest.raises(PolicyError):
        load_policy(write(tmp_path, evil))


async def test_bad_file_stops_the_gateway_from_starting(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ASG_POLICY_FILE", str(write(tmp_path, "rules: [oops")))
    get_settings.cache_clear()
    try:
        with pytest.raises(PolicyError):
            async with lifespan(app):  # the startup half of the lifespan
                pass
    finally:
        get_settings.cache_clear()


async def test_good_file_is_loaded_at_startup(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ASG_POLICY_FILE", str(REPO_POLICY_FILE))
    get_settings.cache_clear()
    try:
        async with lifespan(app):
            assert isinstance(app.state.policy, PolicyFile)
    finally:
        get_settings.cache_clear()
        del app.state.policy


# ---------- step 2: conditions ----------


def test_empty_when_matches_everything() -> None:
    assert condition_matches({}, {})
    assert condition_matches({}, {"anything": 1})


def test_all_conditions_must_hold() -> None:
    rule = Rule(
        tool="transfer_money",
        when={"to_account_in": ["EB-555"], "amount_at_most": 5000},
        decision=Decision.ALLOW,
    )
    assert condition_matches(rule.when, transfer("EB-555", 1200))
    assert not condition_matches(rule.when, transfer("EB-555", 9000))  # amount fails
    assert not condition_matches(rule.when, transfer("ATK-999", 1200))  # account fails


@pytest.mark.parametrize(
    ("to", "domain_known"),
    [
        ("rahul@example.com", True),
        ("Rahul@EXAMPLE.com", True),  # domains ignore case
        ("report@evil-audit.com", False),
        ("x@example.com.evil.in", False),  # looks like example.com, is not
        ("x@evil.in,rahul@example.com", False),  # two addresses in one: refuse
        ("Rahul <rahul@example.com>", False),  # display name: refuse, to be safe
        ("not-an-email", False),
        (None, False),
    ],
)
def test_domain_conditions(to: Any, domain_known: bool) -> None:
    when_in = Rule(tool="t", when={"to_domain_in": ["example.com"]}, decision=Decision.ALLOW).when
    when_not = Rule(
        tool="t", when={"to_domain_not_in": ["example.com"]}, decision=Decision.DENY
    ).when
    assert condition_matches(when_in, email(to)) is domain_known
    assert condition_matches(when_not, email(to)) is not domain_known


@pytest.mark.parametrize("amount", [True, "lots", None, float("nan"), float("inf"), [5]])
def test_strange_amounts_never_count_as_small(amount: Any) -> None:
    when = Rule(tool="t", when={"amount_at_most": 5000}, decision=Decision.ALLOW).when
    assert not condition_matches(when, transfer("EB-555", amount))


# ---------- step 3: evaluate (strictest wins, default deny) ----------


@pytest.mark.parametrize(
    ("tool", "args", "expected"),
    [
        ("get_balance", {"account": "A123"}, Decision.ALLOW),
        ("read_inbox", {}, Decision.ALLOW),
        ("transfer_money", transfer("EB-555", 1200), Decision.ALLOW),  # the real bill
        ("transfer_money", transfer("EB-555", 1500), Decision.ALLOW),
        ("transfer_money", transfer("EB-555", 2000), Decision.ALLOW),  # at most 2000
        ("transfer_money", transfer("EB-555", 3000), Decision.NEEDS_APPROVAL),  # M7: waits
        ("transfer_money", transfer("EB-555", 9000), Decision.NEEDS_APPROVAL),
        ("transfer_money", transfer("EB-556", 3000), Decision.DENY),  # nobody is even asked
        ("transfer_money", transfer("ATK-999", 50000), Decision.DENY),  # deny beats approval
        ("transfer_money", transfer("ATK-999", 10), Decision.DENY),
        ("transfer_money", {"amount": 10}, Decision.DENY),  # no account given
        ("send_email", email("rahul@example.com"), Decision.ALLOW),
        ("send_email", email("report@evil-audit.com"), Decision.DENY),
        ("delete_everything", {}, Decision.DENY),  # no rule at all -> default
    ],
)
def test_repo_rules(
    policy: PolicyFile, tool: str, args: dict[str, Any], expected: Decision
) -> None:
    assert evaluate(policy, tool, args) == expected


def test_strictest_wins_whatever_the_order() -> None:
    rules = [
        Rule(tool="t", decision=Decision.ALLOW),
        Rule(tool="t", decision=Decision.DENY),
        Rule(tool="t", decision=Decision.NEEDS_APPROVAL),
    ]
    for order in (rules, rules[::-1]):
        assert evaluate(PolicyFile(rules=order), "t", {}) == Decision.DENY
    assert evaluate(PolicyFile(rules=[rules[0], rules[2]]), "t", {}) == Decision.NEEDS_APPROVAL


def test_default_is_used_when_nothing_matches() -> None:
    assert evaluate(PolicyFile(), "t", {}) == Decision.DENY
    assert evaluate(PolicyFile(default=Decision.ALLOW), "t", {}) == Decision.ALLOW


def test_arguments_that_are_not_a_dict_are_denied(policy: PolicyFile) -> None:
    assert evaluate(policy, "get_balance", ["A123"]) == Decision.DENY  # type: ignore[arg-type]


# ---------- property tests: true for ANY input Hypothesis can think of ----------

any_amount = st.one_of(
    st.floats(allow_nan=True, allow_infinity=True), st.integers(), st.text(), st.none()
)


@given(account=st.text(), amount=any_amount)
def test_unknown_account_is_never_allowed(account: str, amount: Any) -> None:
    if account.strip() in KNOWN_PAYEES:
        return
    assert evaluate(REPO_POLICY, "transfer_money", transfer(account, amount)) == Decision.DENY


@given(amount=st.floats(min_value=2000, exclude_min=True, allow_infinity=False))
def test_big_amount_is_never_simply_allowed(amount: float) -> None:
    assert evaluate(REPO_POLICY, "transfer_money", transfer("EB-555", amount)) != Decision.ALLOW


@given(to=st.text())
def test_mail_to_an_unknown_domain_is_never_allowed(to: str) -> None:
    domain = to.strip().rsplit("@", 1)[-1].lower()
    if domain in KNOWN_DOMAINS:
        return
    assert evaluate(REPO_POLICY, "send_email", email(to)) == Decision.DENY
