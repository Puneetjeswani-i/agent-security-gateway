"""Settings for the gateway.

Spring twin: a @ConfigurationProperties(prefix = "asg") class plus a @Bean method
that builds it. get_settings() is the "bean". Endpoints ask for it with
Depends(get_settings), which is FastAPI's version of @Autowired.

M2: Settings now reads environment variables (and a .env file) that start with
ASG_, so ASG_DATABASE_URL=... overrides database_url. Same idea as Spring reading
asg.database-url from application.properties or the environment.

M4: the gateway learns where the three demo MCP servers live (upstream_servers),
and the runner learns where the gateway is (gateway_url, gateway_api_key).

M5: admin_key guards the "approve a quarantined tool" endpoint.

M6: policy_file is where the rules live (policies.yaml, read once at startup).

M6 part 2: redis_url is where the speed limits and daily money totals live, plus the
limits themselves (5 calls in a burst, then one every 2 s; Rs 10,000 a day per agent).

M7: how long a call that needs a person's approval waits (2 minutes), and how often
the live feed of waiting calls sends a "still here" line (every 15 s).

M9 part 1: the prompt-injection checks on tool results (see injection.py): on/off
switches for the scan and the tier 2 model, the model's name, the two score lines
(block at 0.9 or more, pass at 0.1 or less), and spotlighting.

M9 part 2: tier 3, the LLM judge for the unsure middle (a local Ollama model by default,
free, no key), its time limit, and whether a poisoned piece removes only itself (one
email) or the whole tool result.
"""

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="ASG_", env_file=".env", extra="ignore")

    env: str = "dev"
    # Like spring.datasource.url. "+asyncpg" picks the async Postgres driver.
    database_url: str = "postgresql+asyncpg://asg:asg@localhost:5432/asg"

    # M3: the model the victim agent uses (ASG_LLM_MODEL / ASG_LLM_EFFORT).
    # The Claude key itself is NOT a setting: the Anthropic SDK reads ANTHROPIC_API_KEY
    # (or an `ant auth login` profile) straight from the environment.
    llm_model: str = "claude-opus-5-5"
    llm_effort: str = "medium"  # low / medium / high: how hard the model thinks

    # M3: an open model for `--llm open` (Ollama on your laptop by default, or Groq).
    # ASG_OPEN_LLM_API_KEY is only needed for Groq; keep it in .env, which git ignores.
    open_llm_base_url: str = "http://localhost:11434/v1"
    open_llm_model: str = "llama3.1:8b"
    open_llm_api_key: str = ""

    # M4: the real MCP servers behind the gateway, by name. Like a map of
    # @Value("${asg.upstream.bank}") URLs. Override with JSON in ASG_UPSTREAM_SERVERS.
    upstream_servers: dict[str, str] = {
        "bank": "http://127.0.0.1:9001/mcp",
        "mail": "http://127.0.0.1:9002/mcp",
        "web": "http://127.0.0.1:9003/mcp",
    }

    # M4: where the red-team runner finds the gateway (`--via-gateway`), and the agent
    # key it sends there. Put ASG_GATEWAY_API_KEY in .env (git-ignored), never in code.
    gateway_url: str = "http://127.0.0.1:8000/mcp"
    gateway_api_key: str = ""

    # M5: the key a human admin sends as X-Admin-Key to approve a quarantined tool.
    # Empty (the default) means nobody can approve: set ASG_ADMIN_KEY in .env first.
    admin_key: str = ""

    # M6: the rules file, read once at startup (ASG_POLICY_FILE). A relative path is
    # from the folder you start the gateway in, like spring.config.location.
    policy_file: Path = Path("policies.yaml")

    # M6 part 2: limits (see limits.py). Like spring.data.redis.url plus three @Value fields.
    redis_url: str = "redis://localhost:6379/0"
    rate_limit_capacity: int = 5  # calls an agent may make to one tool in a burst
    rate_limit_refill_per_second: float = 0.5  # then one more call every 2 seconds
    daily_limit_paise: int = 10_000_00  # Rs 10,000 per agent per day (India time), in paise

    # M7: human approval (see approvals.py). Like two @Value fields with defaults.
    approval_timeout_seconds: float = 120.0  # nobody answers in 2 minutes -> denied
    approval_ping_seconds: float = 15.0  # ": ping" on the live feed, so proxies keep it open

    # M9 part 1: prompt-injection checks on every tool result (see injection.py).
    injection_scan: bool = True  # ASG_INJECTION_SCAN=false turns tiers 1 and 2 off
    # Tier 2, the local model. Needs `uv sync --extra classifier`. false = rules only.
    injection_classifier: bool = True
    injection_classifier_model: str = "protectai/deberta-v3-base-prompt-injection-v2"
    injection_block_at: float = 0.9  # attack score >= this: remove the result
    injection_pass_below: float = 0.1  # <= this: clearly safe; between the two goes to tier 3
    spotlight: bool = True  # wrap every tool result in random <<DATA_...>> markers
    spotlight_datamark: bool = True  # and join its words with ^ (ASG_SPOTLIGHT_DATAMARK)

    # M9 part 2: tier 3, the LLM judge (see LLMJudge in injection.py). It only runs when
    # tier 2 is on, and only for scores between pass_below and block_at. If Ollama is not
    # running, those unsure texts are removed (fail closed).
    injection_judge: bool = True
    injection_judge_base_url: str = "http://localhost:11434/v1"  # Ollama on this computer
    injection_judge_model: str = "qwen2.5:7b"
    injection_judge_timeout_seconds: float = 60.0  # no answer in time -> treated as an attack
    # "piece": a poisoned email removes only itself. "result": the whole tool result goes.
    injection_remove: Literal["piece", "result"] = "piece"

    # M8: outbound data-leak checks on tool-call arguments (see dlp.py). The link
    # allow-list lives in policies.yaml (dlp: allowed_url_hosts), next to the rules.
    dlp_scan: bool = True


@lru_cache  # build it once and reuse it, like a singleton @Bean
def get_settings() -> Settings:
    return Settings()
