#!/usr/bin/env python3
"""Run M1 through M7 and rewrite every file in results/.

Offline, deterministic, no credentials, no network. This is the command that
produces every figure in README.md.

    PYTHONPATH=. python3 scripts/run_all.py            rewrite results/
    PYTHONPATH=. python3 scripts/run_all.py --check    rebuild and compare

THE --check mode is a gate and the plain mode is not. Rewriting results/ makes
whatever the code now computes the new truth, so a change to a constant that
moves every published figure leaves the run green and the README stale. The
deriver cannot see it either: it compares README.md against the results/ on
disk, which the rebuild has just agreed with. --check rebuilds into a scratch
directory instead, compares byte for byte with the shipped files, and exits
non-zero on any difference, so the question "do the shipped numbers still
follow from this code" has a command.
"""
import sys

from experiments import (m1_rollback, m2_monitoring, m3_lineage,
                         m4_reproducibility, m5_governance, m6_canary,
                         m7_regions)
from experiments import common
from experiments.common import write


def compute():
    """Every result, in the order they are published."""
    out = m1_rollback.full()
    why = m1_rollback.unmeasured(out)
    if why:
        # NOT "no alert fired". M1 has three ways to produce no reading, so
        # the message carries the reason `unmeasured` gives.
        sys.exit("M1 produced no reading: " + why)
    return [("m1_rollback.json", out),
            ("m2_monitoring.json", m2_monitoring.run()),
            ("m3_lineage.json", m3_lineage.run()),
            ("m4_reproducibility.json", m4_reproducibility.run()),
            ("m5_governance.json", m5_governance.run()),
            ("m6_canary.json", m6_canary.full()),
            ("m7_regions.json", m7_regions.full())]


def main():
    for name, payload in compute():
        write(name, payload)


#: Separates one rebuild from another. Two of these can run at once, and a
#: shared directory would be deleted by whichever finished first while the
#: other was still comparing against it. The counter separates two calls in
#: one process and an atomic `mkdir` separates two processes. Neither needs a
#: name `capability_scan.py` would refuse; `os.getpid()` and `tempfile` both
#: are, and the scan is right about both, because an allow-list that grows for
#: every convenience stops being one.
_REBUILD_SEQ = 0


def check():
    """Rebuild beside results/ and require every byte to match.

    The scratch directory is unique per run, and that is not tidiness. Two
    of these running at once must not share one: whichever finished first
    would delete it in its `finally` while the other compared against a
    scratch tree being emptied underneath it, and the gate would emit a
    definite "the shipped results do not follow from this code" verdict about
    a comparison it could not perform.
    """
    shipped = common.RESULTS
    shipped.parent.mkdir(parents=True, exist_ok=True)
    global _REBUILD_SEQ
    # `mkdir` WITHOUT exist_ok IS THE LOCK. Two processes cannot both create
    # the same directory, so the loser takes the next number; the counter
    # never resets, so two calls in ONE process differ too. No pid, no
    # tempfile, no random: every name here is one `capability_scan.py` can
    # read, which is the constraint that decided the shape.
    while True:
        _REBUILD_SEQ += 1
        scratch = shipped.parent / (".results_rebuild-%d" % _REBUILD_SEQ)
        try:
            scratch.mkdir(parents=True)
            break
        except FileExistsError:
            continue
    common.RESULTS = scratch
    # THE `try` OPENS HERE, one statement after the directory exists, so there
    # is no window in which a scratch tree is on disk and no `finally` is
    # armed to remove it. A process killed outright still runs no `finally`;
    # its tree stays on disk, and a later run takes the next number and never
    # reads it.
    try:
        for name, payload in compute():
            write(name, payload)
        drifted = []
        for path in sorted(scratch.glob("*.json")):
            was = shipped / path.name
            if not was.exists():
                drifted.append("%s is not in results/ at all" % path.name)
            elif was.read_bytes() != path.read_bytes():
                drifted.append("%s differs from the shipped file" % path.name)
        # Every entry results/ holds, not only its JSON files: a file or a
        # folder the rebuild does not write is not a result of this code.
        for path in sorted(shipped.glob("*")):
            if not (scratch / path.name).exists():
                drifted.append("%s is shipped and the rebuild does not "
                               "produce it" % path.name)
    finally:
        common.RESULTS = shipped
        if scratch.exists():
            for path in scratch.glob("*"):
                path.unlink()
            scratch.rmdir()
    if drifted:
        print("THE SHIPPED RESULTS DO NOT FOLLOW FROM THIS CODE:")
        for line in drifted:
            print("  " + line)
        print("Every figure in README.md is derived from results/, so a "
              "rebuild that differs means the published figures are stale.")
        sys.exit(1)
    print("results/ rebuilds byte-identically from this code")


def entry(args):
    """--check compares; no argument rewrites results/; anything else is refused."""
    if args == ["--check"]:
        check()
    elif not args:
        main()
    else:
        sys.exit("run_all.py takes no argument or --check, not %r" % " ".join(args))


if __name__ == "__main__":
    entry(sys.argv[1:])
