# Agent Security Gateway

A FastAPI service that sits between AI agents and the MCP tools they call.
Every tool call goes through the gateway, which checks it against a policy
(allowlists, argument rules, rate limits), logs it for audit, and only then
forwards it to the real tool. Think of it as an API gateway plus a firewall,
built for agents.

## Status

**M1: FastAPI skeleton.** The gateway runs and answers `allow` to every tool
call. Real checks come in later milestones.

**M0: setup.** The project skeleton and checks are in place. `src/asg/basics/`
holds short Java-to-Python notes, each with a test in `tests/basics/`.

## Layout

```
src/asg/            the gateway package
src/asg/main.py     the FastAPI app and endpoints (like a @RestController)
src/asg/models.py   request and reply shapes (like DTOs with @Valid)
src/asg/config.py   Settings and get_settings() (like @ConfigurationProperties + @Bean)
src/asg/basics/     Java-to-Python learning notes (type hints, Pydantic, async, ...)
tests/              pytest tests, mirroring src/
```

## Run the gateway

```bash
uv sync
uv run fastapi dev src/asg/main.py   # like mvn spring-boot:run, reloads on save
```

Then open http://127.0.0.1:8000/docs for the Swagger page, or try:

```bash
curl http://127.0.0.1:8000/health
curl -X POST http://127.0.0.1:8000/v1/tool-calls \
  -H 'Content-Type: application/json' \
  -d '{"agent_id": "bank-bot", "tool": "transfer", "args": {}}'
```

| Endpoint | What it does |
|---|---|
| `GET /health` | returns `{"status": "ok"}` |
| `POST /v1/tool-calls` | returns `{"decision": "allow", "reason": "no rules yet"}`; a missing `agent_id` or `tool` gets 422 |

## Run the checks

Needs [uv](https://docs.astral.sh/uv/). It installs Python 3.12 for you if needed.

```bash
uv sync                 # create .venv and install everything
uv run pytest           # tests (like mvn test)
uv run ruff check .     # lint (like Checkstyle)
uv run ruff format .    # auto-format
uv run pyright          # static type check (the compile step Python lacks)
```

## Secrets

Copy `.env.example` to `.env` for local settings. `.env` and key files are
git-ignored and must never be committed.
