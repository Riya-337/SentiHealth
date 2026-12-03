"""Failed-login counts survive a restart (new store object on the same file)."""
import os
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(_ROOT, "security"))
from rate_limit_store import FailedAttemptStore  # noqa: E402


def test_counts_survive_a_restart_and_expire(tmp_path):
    db = str(tmp_path / "app.db")
    a = FailedAttemptStore(db)
    a.add(("alice", "203.0.113.5"), now=1000.0)
    a.add(("alice", "203.0.113.5"), now=1100.0)
    b = FailedAttemptStore(db)                                   # "restart": a fresh object, same file
    assert len(b.recent("alice", 900, now=1200.0)) == 2
    assert len(b.recent("203.0.113.5", 900, now=1200.0)) == 2
    assert b.recent("alice", 900, now=2500.0) == []              # outside the 15-minute window
    b.add(("alice", ""), now=3000.0)
    b.forget(("alice",))                                         # a successful login clears the count
    assert b.recent("alice", 900, now=3001.0) == []
