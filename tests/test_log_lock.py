"""Writers to one log, in separate processes (review of PR #67, follow-up).

The queue serves several reviewers, and a reviewer may run `decide` beside it. Each write checks the log,
chains the new line to the last one and re-pins the head. Two writers doing that at once chain to the same
last line, and the log is refused on every later read, stopping assess for everyone. One lock per
directory makes them take turns. These tests use real processes, as the attack did.
"""

import subprocess
import sys
import textwrap
import time

import pytest
from test_kb_reviewers import enrol as enrol_in_pack
from test_kb_reviewers import kb_pack  # noqa: F401 - a fixture
from test_reviewers import engagement, enrol, lines  # noqa: F401 - engagement is a fixture

from helpers import _lead_key
from qsentinel import reviewers
from qsentinel.decisions import DecisionStore
from qsentinel.intel import proposals

ADD = """
from qsentinel.decisions import DecisionStore
DecisionStore(out).add("area", f"area-{i}", True, "", "examined", signer=me)
"""
DECIDE = """
from qsentinel.intel import proposals
proposals.decide(out, proposal, False, "", "not verified", signer=me)
"""


def writer(out, reviewer_id, key, go, action, **values):
    """A process that loads its reviewer, waits until ``go`` exists, then runs ``action``."""
    script = textwrap.dedent(f"""
        import pathlib, sys, time
        from qsentinel import reviewers
        out = pathlib.Path(sys.argv[1])
        me = reviewers.signer(out, {reviewer_id!r}, pathlib.Path(sys.argv[2]))
        {"; ".join(f"{k} = {v!r}" for k, v in values.items())}
        while not pathlib.Path(sys.argv[3]).exists():
            time.sleep(0.001)
    """) + textwrap.dedent(action)
    return subprocess.Popen([sys.executable, "-c", script, str(out), str(key), str(go)],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def finish(procs):
    for p in procs:
        _, err = p.communicate(timeout=120)
        assert p.returncode == 0, err


def test_writers_started_together_all_land_in_one_valid_chain(engagement, tmp_path):  # noqa: F811
    out, _ = engagement
    enrol(out, tmp_path, "alice", ["review"])
    before = len(lines(out))
    go = tmp_path / "go"
    procs = [writer(out, "alice", tmp_path / "alice.key", go, ADD, i=i) for i in range(8)]
    time.sleep(1.5)  # every process loaded and waiting
    go.touch()
    finish(procs)
    assert len(lines(out)) == before + 8
    assert sorted(DecisionStore(out).latest("area")) == sorted(f"area-{i}" for i in range(8))  # the chain holds


ENROL = """
reviewers.enrol(out, "bob", "Bob", ["review"], public, signer=me)
"""
REVOKE = """
reviewers.revoke(out, "alice", signer=me)
"""


@pytest.mark.parametrize("action", [ADD, ENROL, REVOKE], ids=["decide", "enrol", "revoke"])
def test_a_writer_waits_while_another_holds_the_lock(engagement, tmp_path, action):  # noqa: F811
    out, _ = engagement
    enrol(out, tmp_path, "alice", ["review"])
    go = tmp_path / "go"
    go.touch()
    who = ("alice", tmp_path / "alice.key") if action is ADD else ("lead", _lead_key(out, tmp_path))
    public = reviewers.keygen(tmp_path / "bob.key")
    with reviewers.locked(out):
        before = lines(out)
        proc = writer(out, *who, go, action, i=0, public=public)
        time.sleep(2)
        assert proc.poll() is None and lines(out) == before  # waiting, nothing written
    finish([proc])
    assert len(lines(out)) == len(before) + 1


def test_pack_decisions_started_together_all_land_in_one_valid_chain(kb_pack, tmp_path):  # noqa: F811
    directory, ids = kb_pack
    enrol_in_pack(directory, tmp_path)
    go = tmp_path / "go"
    procs = [writer(directory, "arao", tmp_path / "arao.key", go, DECIDE, proposal=pid) for pid in ids.values()]
    time.sleep(1.5)
    go.touch()
    finish(procs)
    status = {p["id"]: p["status"] for p in proposals.load(directory)}  # the whole log checked
    assert len(ids) >= 3 and all(status[pid] == "rejected" for pid in ids.values())


def test_the_lock_is_reentrant_within_a_thread(engagement, tmp_path):  # noqa: F811
    """enrol and revoke hold the lock and call what may take it again; that must not wait on itself."""
    out, _ = engagement
    with reviewers.locked(out), reviewers.locked(out):
        me = enrol(out, tmp_path, "alice", ["review"])
        DecisionStore(out).add("area", "a", True, "", "examined", signer=me)



def test_a_pack_decision_waits_while_another_writer_holds_the_lock(kb_pack, tmp_path):  # noqa: F811
    directory, ids = kb_pack
    enrol_in_pack(directory, tmp_path)
    go = tmp_path / "go"
    go.touch()
    pid = next(iter(ids.values()))
    with reviewers.locked(directory):
        before = (directory / proposals.DECISIONS).read_text(encoding="utf-8")
        proc = writer(directory, "arao", tmp_path / "arao.key", go, DECIDE, proposal=pid)
        time.sleep(2)
        assert proc.poll() is None and (directory / proposals.DECISIONS).read_text(encoding="utf-8") == before
    finish([proc])
    assert {p["id"]: p["status"] for p in proposals.load(directory)}[pid] == "rejected"
