# Agent Security Gateway

A FastAPI service that sits between AI agents and the MCP tools they call.
Every tool call goes through the gateway, which checks it against a policy
(allowlists, argument rules, rate limits), logs it for audit, and only then
forwards it to the real tool. Think of it as an API gateway plus a firewall,
built for agents.

## Status

**M2: database and agent identity.** Agents are stored in a Postgres table.
Each agent has an API key; the gateway keeps only its SHA-256 hash.
`POST /v1/tool-calls` now needs a valid `X-API-Key` header (401 otherwise).
`/health` stays open.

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
src/asg/entities.py the agents table (like an @Entity class)
src/asg/db.py       engine and get_session() (like DataSource + @Transactional)
src/asg/keys.py     generate_key() and hash_key() (SecureRandom + SHA-256)
src/asg/auth.py     get_current_agent(): the X-API-Key check (like an ApiKeyFilter)
src/asg/register_agent.py  add an agent and print its key once
migrations/         Alembic migrations (like Flyway's db/migration folder)
src/asg/basics/     Java-to-Python learning notes (type hints, Pydantic, async, ...)
tests/              pytest tests, mirroring src/
```

## Run the gateway

It needs a Postgres database. One quick way, with Docker:

```bash
docker run -d --name asg-db -p 5432:5432 \
  -e POSTGRES_USER=asg -e POSTGRES_PASSWORD=asg -e POSTGRES_DB=asg postgres:16
```

Then:

```bash
uv sync
cp .env.example .env                        # sets ASG_DATABASE_URL
uv run alembic upgrade head                 # create the tables (like flyway migrate)
uv run python -m asg.register_agent bank-bot   # prints the agent's key ONCE; copy it
uv run fastapi dev src/asg/main.py          # like mvn spring-boot:run, reloads on save
```

Then open http://127.0.0.1:8000/docs for the Swagger page, or try:

```bash
curl http://127.0.0.1:8000/health
curl -X POST http://127.0.0.1:8000/v1/tool-calls \
  -H 'Content-Type: application/json' \
  -H 'X-API-Key: asg_...paste the key here...' \
  -d '{"agent_id": "bank-bot", "tool": "transfer", "args": {}}'
```

| Endpoint | What it does |
|---|---|
| `GET /health` | returns `{"status": "ok"}` |
| `POST /v1/tool-calls` | needs `X-API-Key`; returns `{"decision": "allow", "reason": "no rules yet"}`. No key: 401 `missing key`. Wrong key or blocked agent: 401 `invalid key`. Missing `agent_id` or `tool`: 422 |

## Run the checks

Needs [uv](https://docs.astral.sh/uv/). It installs Python 3.12 for you if needed.

```bash
uv sync                 # create .venv and install everything
uv run pytest           # tests (like mvn test); they use an in-memory SQLite DB, no Postgres needed
uv run ruff check .     # lint (like Checkstyle)
uv run ruff format .    # auto-format
uv run pyright          # static type check (the compile step Python lacks)
```

## Secrets

Copy `.env.example` to `.env` for local settings. `.env` and key files are
git-ignored and must never be committed.
