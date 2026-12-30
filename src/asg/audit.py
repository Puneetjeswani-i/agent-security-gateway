"""The tamper-evident audit log (M10): a hash chain, and the check that walks it.

Like train coaches: every line is hooked to the one before it.

    hash(line N) = SHA-256( canonical text of line N, which includes prev_hash )
    prev_hash(line N) = hash(line N-1)        and 64 zeros for line 1 (the "genesis")

Edit an old line and its hash no longer recomputes. Delete one and the numbers jump
(or the next hook points at a line that is gone). An attacker who rewrites EVERY hash
after the edit gets a chain that looks fine on its own: that is why you keep a copy of
the latest hash (the "head") somewhere else and check it with --expect-head.
Signed checkpoints (Ed25519) would make that copy stronger; they come after 4 Jan.

Spring twin: an AuditService with @Transactional append() and a verify() method,
plus a CommandLineRunner for `asg verify` (see cli.py).
"""

import asyncio
import hashlib
import json
import logging
import weakref
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from asg.dlp import redact
from asg.entities import AuditEntry

log = logging.getLogger(__name__)

GENESIS = "0" * 64  # the prev_hash of line 1: there is no line before it
ARGS_SUMMARY_MAX = 500  # characters of (redacted) arguments kept per line
APPEND_ATTEMPTS = 5  # tries if another process took our line number first


def canonical_text(
    *,
    seq: int,
    at: str,
    trace_id: int | None,
    agent: str,
    server: str,
    tool: str,
    decision: str,
    reason: str | None,
    ok: bool,
    args_summary: str,
    prev_hash: str,
) -> str:
    """The exact text that gets hashed. Sorted-key JSON with no spaces, like M5's tool
    fingerprint, so the same line always gives the same text (and the same hash).

    JSON (not "a|b|c") so a "|" inside an argument can never shift the fields around.
    Like ObjectMapper with ORDER_MAP_ENTRIES_BY_KEYS in Java.
    """
    fields = {
        "seq": seq,
        "at": at,
        "trace_id": trace_id,
        "agent": agent,
        "server": server,
        "tool": tool,
        "decision": decision,
        "reason": reason,
        "ok": ok,
        "args_summary": args_summary,
        "prev_hash": prev_hash,
    }
    return json.dumps(fields, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def entry_hash(e: AuditEntry) -> str:
    """Recompute a line's hash from what is stored in it. Like
    HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(text))."""
    text = canonical_text(
        seq=e.seq,
        at=e.at,
        trace_id=e.trace_id,
        agent=e.agent,
        server=e.server,
        tool=e.tool,
        decision=e.decision,
        reason=e.reason,
        ok=e.ok,
        args_summary=e.args_summary,
        prev_hash=e.prev_hash,
    )
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def summarize_args(arguments: dict[str, Any]) -> str:
    """Arguments as short, safe text: M8's redact() first (no secret ever reaches the
    log), then sorted JSON, cut to ARGS_SUMMARY_MAX characters.

    An empty host list means every link keeps only its host, the strictest choice.
    """
    safe = redact(arguments, ())
    text = json.dumps(safe, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
    if len(text) > ARGS_SUMMARY_MAX:
        text = text[: ARGS_SUMMARY_MAX - 3] + "..."
    return text


# ---------- adding a line ----------

# One lock per event loop. While one call is between "read the last line" and "save
# mine", every other call in this process waits (like a synchronized block in Java).
# The primary key on seq is the second guard, for a second gateway process.
_locks: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Lock] = (
    weakref.WeakKeyDictionary()
)


def _lock() -> asyncio.Lock:
    loop = asyncio.get_running_loop()
    lock = _locks.get(loop)
    if lock is None:
        lock = _locks[loop] = asyncio.Lock()
    return lock


async def read_last(session: AsyncSession) -> AuditEntry | None:
    """The newest line, or None if the log is empty. Like repo.findTopByOrderBySeqDesc()."""
    return await session.scalar(select(AuditEntry).order_by(AuditEntry.seq.desc()).limit(1))


async def append(
    session: AsyncSession,
    *,
    agent: str,
    server: str,
    tool: str,
    decision: str,
    reason: str | None,
    ok: bool,
    arguments: dict[str, Any],
    trace_id: int | None = None,
) -> AuditEntry:
    """Add one chained line and commit it. Returns the saved line.

    Two guards stop the chain from forking (two lines both hooked to the same parent):
      1. the lock above: in one process, appends run one at a time;
      2. seq is the primary key: if another process saved line N first, our insert of
         line N fails with IntegrityError, so we roll back, read the new last line, retry.
    """
    args_summary = summarize_args(arguments)
    async with _lock():
        for attempt in range(1, APPEND_ATTEMPTS + 1):
            last = await read_last(session)
            prev = last.hash if last else GENESIS  # genesis if the log is empty
            seq = last.seq + 1 if last else 1
            entry = AuditEntry(
                seq=seq,
                at=datetime.now(UTC).isoformat(timespec="microseconds"),
                trace_id=trace_id,
                agent=agent,
                server=server,
                tool=tool,
                decision=decision,
                reason=reason,
                ok=ok,
                args_summary=args_summary,
                prev_hash=prev,
                hash="",  # filled in on the next line, once every field is set
            )
            entry.hash = entry_hash(entry)  # the chain fingerprint
            session.add(entry)
            try:
                await session.commit()
                return entry
            except IntegrityError:
                await session.rollback()  # someone else took line `seq`: read again
                log.warning("audit line %d was taken, retrying (try %d)", seq, attempt)
    raise RuntimeError(f"could not add an audit line after {APPEND_ATTEMPTS} tries")


# ---------- checking the chain ----------


@dataclass(frozen=True)
class VerifyResult:
    """What `asg verify` found. Like a small Java record."""

    ok: bool
    checked: int  # how many lines were walked
    head: str  # hash of the last line (GENESIS for an empty log)
    broken_seq: int | None = None  # the first bad line
    why: str | None = None  # "missing line", "broken link", "edited" or "head mismatch"

    def message(self) -> str:
        if self.ok:
            return f"chain OK: {self.checked} lines, head {self.head}"
        if self.broken_seq is None:  # the head check failed, every hook matched
            return f"BROKEN: {self.why}: the log ends in {self.head}"
        return f"BROKEN at line {self.broken_seq}: {self.why}"


def verify_entries(entries: Iterable[AuditEntry], expect_head: str | None = None) -> VerifyResult:
    """Walk the lines in seq order from genesis and stop at the first bad one.

    For each line: (1) no number skipped, (2) prev_hash equals the previous hash,
    (3) the stored hash recomputes. Then, if given, the last hash must equal expect_head
    (a copy kept somewhere safe), which catches a full rewrite of the chain.
    """
    expected_prev = GENESIS
    expected_seq = 1
    checked = 0
    for e in entries:
        if e.seq != expected_seq:  # a gap: a line was deleted (or moved)
            return VerifyResult(False, checked, expected_prev, expected_seq, "missing line")
        if e.prev_hash != expected_prev:  # the hook does not match the coach in front
            return VerifyResult(False, checked, expected_prev, e.seq, "broken link")
        if entry_hash(e) != e.hash:  # the content was changed after it was written
            return VerifyResult(False, checked, expected_prev, e.seq, "edited")
        expected_prev = e.hash  # move on to the next coach
        expected_seq += 1
        checked += 1
    if expect_head is not None and expect_head.strip().lower() != expected_prev:
        return VerifyResult(
            False,
            checked,
            expected_prev,
            None,
            f"head mismatch (expected {expect_head.strip()}): history was rewritten "
            "or the newest lines were deleted",
        )
    return VerifyResult(True, checked, expected_prev)


async def verify(session: AsyncSession, expect_head: str | None = None) -> VerifyResult:
    """Read the whole log in order and check it. Like repo.findAllByOrderBySeqAsc()."""
    rows = await session.scalars(select(AuditEntry).order_by(AuditEntry.seq))
    return verify_entries(rows, expect_head)
