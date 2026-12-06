"""Readers do not take the write lock (third review of PR #67).

assess, the dashboard and the queue's page views read the log, its registry copy and its anchor without
locking. Those two files used to be removed or truncated and then written, so a read landing in between failed
on a missing or half-written file, as if the log had been tampered with. They are now replaced whole.
"""

import subprocess
import sys
import textwrap

import pytest
from test_reviewers import engagement  # noqa: F401 - a fixture

from helpers import enrol_reviewer, revoke_reviewer
from qsentinel import reviewers

READER = textwrap.dedent("""
    import pathlib, sys, time
    from qsentinel import reviewers
    out, stop = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
    reads = 0
    while not stop.exists():
        reviewers.load(out)  # raises on a missing or partial copy or anchor
        reads += 1
    print(reads)
""")


def test_an_unlocked_reader_never_sees_a_partly_written_registry_or_anchor(engagement, tmp_path):  # noqa: F811
    out, _ = engagement
    enrol_reviewer(out, tmp_path, "alice", ["review"])
    stop = tmp_path / "stop"
    readers = [subprocess.Popen([sys.executable, "-c", READER, str(out), str(stop)], stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True) for _ in range(3)]
    try:
        for i in range(40):  # each rewrites reviewers.yaml and reviewers_anchor.json
            enrol_reviewer(out, tmp_path, f"r{i}", ["review"])
            revoke_reviewer(out, tmp_path, f"r{i}")
    finally:
        stop.touch()
        results = [p.communicate(timeout=60) for p in readers]
    for p, (reads, err) in zip(readers, results, strict=True):
        assert p.returncode == 0, err
        assert int(reads) > 0
    assert not [p for p in out.iterdir() if p.name.endswith(".tmp")]  # nothing left behind
    assert reviewers.load(out).get("r39").revoked


def test_a_read_waits_out_a_writer_replacing_the_file(tmp_path, monkeypatch):
    """On Windows a reader opening reviewers.yaml or the anchor while a writer replaces it is refused for a moment;
    giving up at once fails assess, the dashboard or the queue whenever someone records a decision."""
    import pathlib

    real, refusals = pathlib.Path.read_text, []

    def replaced_twice(self, *args, **kwargs):
        if self.name == "reviewers_anchor.json" and len(refusals) < 2:
            refusals.append(self)
            raise PermissionError(13, "Permission denied")
        return real(self, *args, **kwargs)

    (tmp_path / "reviewers_anchor.json").write_text('{"log_lines": 1}', encoding="utf-8")
    monkeypatch.setattr(pathlib.Path, "read_text", replaced_twice)
    assert reviewers.read_anchor(tmp_path) == {"log_lines": 1}
    assert len(refusals) == 2


def test_a_read_still_fails_loud_if_the_file_stays_locked(tmp_path, monkeypatch):
    """The wait is bounded: a file locked for good must raise, not hang the command."""
    import pathlib

    def always_locked(self, *args, **kwargs):
        raise PermissionError(13, "Permission denied")

    waits = []

    def sleep(seconds):
        waits.append(seconds)
        assert len(waits) < 10_000, "the retry never gave up"

    clock = iter(range(0, 1000, 3))
    (tmp_path / "reviewers_anchor.json").write_text("{}", encoding="utf-8")
    monkeypatch.setattr(pathlib.Path, "read_text", always_locked)
    monkeypatch.setattr(reviewers.time, "monotonic", lambda: next(clock))
    monkeypatch.setattr(reviewers.time, "sleep", sleep)
    with pytest.raises(PermissionError):
        reviewers.read_anchor(tmp_path)
