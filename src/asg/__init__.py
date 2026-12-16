"""Agent Security Gateway.

A FastAPI service that will sit between an AI agent and the MCP tools it calls,
checking every tool call against a policy before it is allowed through.

Milestone M0 only sets up the project and the `asg.basics` learning folder.
"""

__version__ = "0.1.0"


def main() -> None:
    print(f"asg {__version__}")
