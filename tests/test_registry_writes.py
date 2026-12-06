"""Readers do not take the write lock (third review of PR #67).

assess, the dashboard and the queue's page views read the log, its registry copy and its anchor without
locking. Those two files used to be removed or truncated and then written, so a read landing in between failed
on a missing or half-written file, as if the log had been tampered with. They are now replaced whole.
"""

import subprocess
import sys
import textwrap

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
