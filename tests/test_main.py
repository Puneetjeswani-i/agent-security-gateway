"""Tests for the M1 endpoints.

Spring twin: @WebMvcTest with MockMvc. TestClient is a pretend caller,
so no real server or network is needed. Run with: uv run pytest
"""

from fastapi.testclient import TestClient

from asg.config import Settings, get_settings
from asg.main import app

client = TestClient(app)  # like @Autowired MockMvc mvc


def test_health_is_ok() -> None:
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}


def test_allows_tool_call() -> None:
    r = client.post(
        "/v1/tool-calls",
        json={"agent_id": "bank-bot", "tool": "transfer", "args": {}},
    )
    assert r.status_code == 200  # like .andExpect(status().isOk())
    assert r.json()["decision"] == "allow"  # like jsonPath("$.decision").value("allow")
    assert r.json()["reason"] == "no rules yet"


def test_args_are_optional() -> None:
    r = client.post("/v1/tool-calls", json={"agent_id": "bank-bot", "tool": "transfer"})
    assert r.status_code == 200


def test_rejects_missing_tool() -> None:
    r = client.post("/v1/tool-calls", json={"agent_id": "bank-bot"})  # "tool" is missing
    assert r.status_code == 422  # Spring would say 400; FastAPI says 422


def test_settings_can_be_swapped_for_a_fake() -> None:
    # Like @MockBean / @TestConfiguration: give the endpoint a fake Settings.
    called: list[str] = []

    def fake_settings() -> Settings:
        called.append("fake")
        return Settings(env="test")

    app.dependency_overrides[get_settings] = fake_settings
    try:
        r = client.post("/v1/tool-calls", json={"agent_id": "bank-bot", "tool": "transfer"})
        assert r.status_code == 200
        assert called == ["fake"]  # the fake was used, not the real one
    finally:
        app.dependency_overrides.clear()  # put things back for other tests
