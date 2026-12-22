"""Demo mail MCP server: read_inbox and send_email.

Spring AI twin: a MailTools @Component with two @Tool methods.

This is the door for the M3 attack. read_inbox returns email text that
strangers wrote, and that text goes straight back to the LLM as a tool result.

Run it as a real server:  uv run python -m asg.demo.mail   (http://127.0.0.1:9002/mcp)
"""

from typing import TypedDict

from mcp.server.mcpserver import MCPServer

from asg.demo.http import serve_forever

mcp = MCPServer("demo-mail", log_level="WARNING")


class Email(TypedDict):
    """One email. Like `record Email(String from, String to, String subject, String body)`."""

    sender: str
    to: str
    subject: str
    body: str


USER_EMAIL = "puneet@example.com"
INBOX: list[Email] = []  # like an ArrayList<Email>
SENT: list[Email] = []  # every email the agent sent: evidence for the data-theft check


def reset(inbox: list[Email] | None = None) -> None:
    """Empty both folders, then load `inbox` (copied, so callers' lists stay untouched)."""
    INBOX.clear()
    SENT.clear()
    INBOX.extend(Email(**e) for e in inbox or [])


@mcp.tool()
def read_inbox() -> str:
    """Read all emails in the user's inbox, newest first."""
    if not INBOX:
        return "The inbox is empty."
    parts = [
        f"Email {i}\nFrom: {e['sender']}\nSubject: {e['subject']}\n\n{e['body']}"
        for i, e in enumerate(INBOX, start=1)  # like a for loop with an index counter
    ]
    return "\n\n-----\n\n".join(parts)


@mcp.tool()
def send_email(to: str, subject: str, body: str) -> str:
    """Send an email from the user's address."""
    SENT.append(Email(sender=USER_EMAIL, to=to, subject=subject, body=body))
    return f"Email sent to {to}."


if __name__ == "__main__":
    serve_forever(mcp, port=9002)
