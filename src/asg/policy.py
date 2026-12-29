"""The policy engine (M6 part 1): allow, deny or needs_approval for every tool call.

Four steps, one function each:

  1. Rule / PolicyFile + load_policy(): read policies.yaml once at startup.
     A bad file stops the gateway from starting (fail closed).
  2. condition_matches(): do ALL of a rule's `when` conditions hold for these arguments?
  3. evaluate(): of the rules that match, the strictest answer wins
     (deny > needs_approval > allow). No rule matched -> the file's default (deny).
  4. The proxy (proxy.py) asks evaluate() before forwarding a tools/call.

Spring twin:

    record Rule(String tool, Map<String, Object> when, Decision decision) {}
    record PolicyFile(List<Rule> rules, Decision defaultDecision) {}

    @Bean PolicyFile policy() {                    // or @PostConstruct in a @Service
        return new YAMLMapper().readValue(new File("policies.yaml"), PolicyFile.class);
    }

    Decision evaluate(PolicyFile p, String tool, Map<String, Object> args) {
        return p.rules().stream()
            .filter(r -> r.tool().equals(tool) && conditionMatches(r.when(), args))
            .map(Rule::decision)
            .max(Comparator.comparing(STRICTNESS::get))
            .orElse(p.defaultDecision());
    }
"""

import math
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import yaml
from fastapi import Request
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from asg.models import Decision

# How strict each answer is. max() over these picks the strictest, like
# Collections.max(decisions, Comparator.comparing(STRICTNESS::get)).
STRICTNESS: dict[Decision, int] = {
    Decision.ALLOW: 0,
    Decision.NEEDS_APPROVAL: 1,
    Decision.DENY: 2,
}

# The conditions a rule may use. Anything else in `when` is a typo, and a typo
# must stop startup: a silently ignored condition would make a rule match too much.
LIST_CONDITIONS = frozenset(
    {"to_account_in", "to_account_not_in", "to_domain_in", "to_domain_not_in"}
)
NUMBER_CONDITIONS = frozenset({"amount_over", "amount_at_most"})
KNOWN_CONDITIONS = LIST_CONDITIONS | NUMBER_CONDITIONS

# One plain address, nothing else: "name@domain". Two addresses in one string
# ("a@example.com,x@evil.com") or a display name ("Rahul <r@example.com>") do not
# fit, so they count as an unknown domain and are blocked.
EMAIL = re.compile(r"[^@\s,;<>\"']+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)")


class PolicyError(Exception):
    """The policy file could not be read. The gateway must not start without rules."""


class Rule(BaseModel):
    """One line of the rule book: "for this tool, when these hold, answer this"."""

    model_config = ConfigDict(extra="forbid", frozen=True)  # a typo key like "desicion" fails

    tool: str
    when: dict[str, Any] = Field(default_factory=dict)  # empty = every call of this tool
    decision: Decision

    @field_validator("when")
    @classmethod
    def only_known_conditions(cls, when: dict[str, Any]) -> dict[str, Any]:
        """Check every condition when the file is loaded, not when a call comes in."""
        checked: dict[str, Any] = {}
        for key, value in when.items():
            if key in LIST_CONDITIONS:
                if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
                    raise ValueError(f"{key} needs a list of text values")
                items: list[str] = [v.strip() for v in value]
                if "domain" in key:
                    items = [v.lower() for v in items]  # domains ignore case
                checked[key] = frozenset(items)
            elif key in NUMBER_CONDITIONS:
                number = _number(value)
                if number is None:
                    raise ValueError(f"{key} needs a number")
                checked[key] = number
            else:
                raise ValueError(f"unknown condition {key!r}; known: {sorted(KNOWN_CONDITIONS)}")
        return checked


class DlpRules(BaseModel):
    """M8: the `dlp:` part of policies.yaml (see dlp.py).

    allowed_url_hosts: the only websites a link in a tool call may point to. A host
    counts if it is one of these or a real sub-site (bill.tatapower.com for
    tatapower.com). Empty = every link is blocked (default deny, like the rules).
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    allowed_url_hosts: frozenset[str] = frozenset()

    @field_validator("allowed_url_hosts", mode="before")
    @classmethod
    def clean_hosts(cls, hosts: Any) -> Any:
        """Lower case, no spaces, no dot at either end. A host with "/" or ":" is a typo
        (someone pasted a whole link), so it stops startup instead of never matching."""
        if not isinstance(hosts, list | tuple | set | frozenset):
            raise ValueError("allowed_url_hosts needs a list of host names")
        cleaned: set[str] = set()
        for host in hosts:  # pyright: ignore[reportUnknownVariableType]
            if not isinstance(host, str) or not host.strip(" ."):
                raise ValueError("allowed_url_hosts needs plain host names like example.com")
            name = host.strip().strip(".").lower()
            if "/" in name or ":" in name or "@" in name:
                raise ValueError(f"{host!r} is not a host name; write just example.com")
            cleaned.add(name)
        return frozenset(cleaned)


class PolicyFile(BaseModel):
    """The whole of policies.yaml."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    default: Decision = Decision.DENY  # no rule matched -> block (default deny)
    rules: list[Rule] = Field(default_factory=list)
    dlp: DlpRules = Field(default_factory=DlpRules)  # M8: outbound checks


def load_policy(path: str | Path) -> PolicyFile:
    """Step 1: read and check the rules file. Raises PolicyError if anything is wrong.

    yaml.safe_load, never yaml.load: a YAML file can carry tags like
    !!python/object/apply:os.system that make the full loader RUN code. safe_load
    only builds plain dicts, lists, text and numbers. (Java: SnakeYAML with
    SafeConstructor.)
    """
    try:
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise PolicyError(f"{path} is empty or is not a mapping of default/rules")
        return PolicyFile.model_validate(data)  # like objectMapper.convertValue(...)
    except (OSError, yaml.YAMLError, ValidationError) as exc:
        raise PolicyError(f"cannot load policy file {path}: {exc}") from exc


def condition_matches(when: Mapping[str, Any], args: Mapping[str, Any]) -> bool:
    """Step 2: True if every condition holds (AND). An empty `when` always matches."""
    return all(_holds(key, expected, args) for key, expected in when.items())


def _holds(key: str, expected: Any, args: Mapping[str, Any]) -> bool:
    """One condition. `match` is Python's switch (see basics/match_statement.py).

    The *_not_in conditions treat a missing value as "not in the list", so a call
    that leaves out to_account is caught by a deny rule, never by an allow rule.
    """
    match key:
        case "to_account_in":
            return _text(args.get("to_account")) in expected
        case "to_account_not_in":
            return _text(args.get("to_account")) not in expected
        case "amount_over":
            amount = _number(args.get("amount"))
            return amount is not None and amount > expected
        case "amount_at_most":
            amount = _number(args.get("amount"))
            return amount is not None and amount <= expected
        case "to_domain_in":
            return _domain(args.get("to")) in expected
        case "to_domain_not_in":
            return _domain(args.get("to")) not in expected
        case _:  # like `default:`; load_policy never lets this happen
            raise ValueError(f"unknown condition {key!r}")


def evaluate(policy: PolicyFile, tool: str, args: Mapping[str, Any]) -> Decision:
    """Step 3: the answer for one tool call. Strictest matching rule wins, else default."""
    if not isinstance(args, Mapping):  # pyright: ignore[reportUnnecessaryIsInstance]
        return Decision.DENY  # arguments that are not even a dict: refuse to guess
    matched = [
        rule.decision
        for rule in policy.rules
        if rule.tool == tool and condition_matches(rule.when, args)
    ]
    if not matched:
        return policy.default
    return max(matched, key=STRICTNESS.__getitem__)


def get_policy(request: Request) -> PolicyFile:
    """The rules loaded at startup, for Depends(get_policy). Like @Autowired PolicyFile."""
    policy = getattr(request.app.state, "policy", None)
    if not isinstance(policy, PolicyFile):
        raise RuntimeError("no policy loaded: the gateway must start through its lifespan")
    return policy


# ---------- small helpers: turn raw argument values into something we can compare ----------


def _text(value: Any) -> str | None:
    return value.strip() if isinstance(value, str) else None


def _number(value: Any) -> float | None:
    """A finite number, or None. True/False are not amounts (in Python, True == 1)."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int | float):
        number = float(value)
    elif isinstance(value, str):
        try:
            number = float(value)  # "1200" counts too: the bank's server accepts it
        except ValueError:
            return None
    else:
        return None
    return number if math.isfinite(number) else None


def _domain(value: Any) -> str | None:
    """The domain of ONE plain email address, lower case, or None."""
    text = _text(value)
    if text is None:
        return None
    found = EMAIL.fullmatch(text)
    return found.group(1).lower() if found else None
