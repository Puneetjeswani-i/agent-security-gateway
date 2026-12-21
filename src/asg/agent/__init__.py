"""M3: the victim agent. An LLM in a loop that calls MCP tools.

llm.py      the LLM interface, plus the real Claude client
fake_llm.py a scripted pretend LLM for tests (no API key, no network)
loop.py     the agent loop itself, written out step by step
"""
