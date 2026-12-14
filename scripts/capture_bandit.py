#!/usr/bin/env python3
"""Reduce one `bandit -f json` run to the reading SECURITY.md publishes.

    docker run --rm -v "$PWD:/src:ro" <the digest in scripts/security_scan.sh> \
      -r /src -x /src/.venv,/src/.git -f json > /tmp/bandit.json
    python3 scripts/capture_bandit.py /tmp/bandit.json

Why this exists. SECURITY.md's bandit figures are re-derived from the tree by
`test_the_published_bandit_figures_are_the_shape_of_the_tree`, so they cannot
go stale. The sentence beside them could: the counter test pins the figure and
says nothing about where the figure came from, so a stated run date needs its
own anchor.

A date is only checkable against an artifact of the run, so this writes one.
`generated_at` is bandit's own timestamp, copied verbatim and never
constructed here; the tallies are counted from the tool's own `results` array;
and the image is read out of scripts/security_scan.sh rather than typed, so
the reading cannot claim a digest the scanner does not run.

`loc` is recorded for the same reason as the tallies, because the
lines-of-code figure SAMPLE_RUN.md publishes must be re-derivable. It is
bandit's own `metrics._totals.loc`, copied and not computed.

What the chain closes. One `assert` added anywhere moves the tree's count,
which turns the counter test red until SECURITY.md's figures move, which turns
`test_the_published_bandit_reading_is_a_run_of_the_pinned_image` red until
this capture moves. This tool writes a capture only from a bandit run's own
JSON, with bandit's own date; a hand edit of security/bandit_reading.json is
not something any test here can tell from a run.

NOT IN results/. `scripts/run_all.py --check` requires every file there to
rebuild byte-identically from the experiment code and reports anything else as
"is shipped and the rebuild does not produce it", which is a correct gate and
not one to work around.
"""
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
READING = ROOT / "security" / "bandit_reading.json"
SCAN = ROOT / "scripts" / "security_scan.sh"


def image_digest(scan_text):
    """The bandit image the scanner actually runs, from its own assignment.

    Read and not typed. A reading that names a digest by hand can claim a
    different image from the one `security_scan.sh` runs, which is the same
    class of untethered sentence this whole file exists to close.
    """
    m = re.search(r'^\s*BANDIT=["\']?([^"\'\s]+)', scan_text, re.M)
    if not m:
        return None
    ref = m.group(1)
    # A digest, not whatever is between the quotes. `BANDIT="bandit:latest"`
    # and `BANDIT="$SOME_TAG"` both parse, and publishing either as the
    # reading's `image` would let SECURITY.md call a MOVING TAG a pinned
    # digest while the equality check between the two files stayed green.
    if "@sha256:" not in ref:
        return None
    return ref


def reading_from(raw, image):
    """The published reading, counted from bandit's own output.

    `generated_at` is COPIED, not constructed: it is the tool's stamp for the
    run, and a date this file computed would be a date about this file.
    """
    results = raw.get("results") or []
    by_rule, by_severity = {}, {}
    for finding in results:
        rule = finding.get("test_id", "?")
        sev = finding.get("issue_severity", "?")
        by_rule[rule] = by_rule.get(rule, 0) + 1
        by_severity[sev] = by_severity.get(sev, 0) + 1
    return {
        "tool": "bandit",
        "image": image,
        "generated_at": raw.get("generated_at"),
        "total": len(results),
        "loc": (raw.get("metrics") or {}).get("_totals", {}).get("loc"),
        "by_rule": dict(sorted(by_rule.items())),
        "by_severity": dict(sorted(by_severity.items())),
    }


def main():
    if len(sys.argv) < 2:
        print(__doc__.strip().splitlines()[0])
        print("usage: python3 scripts/capture_bandit.py <bandit -f json output>")
        return 2
    # A failed capture produces a message and no traceback. The recipe in this
    # file's own docstring redirects docker's output to a file, so the two
    # most likely inputs here are a MISSING file and a TRUNCATED one, which is
    # what a failed `docker run` leaves behind, and neither surfaces as an
    # uncaught exception.
    source = pathlib.Path(sys.argv[1])
    try:
        raw = json.loads(source.read_text())
    except OSError as exc:
        print("cannot read %s (%s). If the docker run failed, its output file "
              "is missing or empty." % (source, exc))
        return 2
    except ValueError as exc:
        print("%s is not valid JSON (%s). A truncated file is what a docker "
              "run that died part-way leaves behind." % (source, exc))
        return 2
    if not isinstance(raw, dict):
        print("%s holds JSON of another shape (%s), so it is not the output "
              "of a bandit run." % (source, type(raw).__name__))
        return 2
    # A bandit JSON report always carries its `results` array, empty on a
    # clean tree; a document without one is not a report.
    if not isinstance(raw.get("results"), list):
        print("%s carries no `results` list, so it is not the JSON output of "
              "a bandit run." % source)
        return 2
    # A run that could not read its files is not a clean run.
    loc = ((raw.get("metrics") or {}).get("_totals") or {}).get("loc")
    if raw.get("errors") or not loc:
        print("%s reports errors or no lines scanned, so its findings are not "
              "a reading of the tree." % source)
        return 2
    image = image_digest(SCAN.read_text())
    if image is None:
        print("scripts/security_scan.sh does not assign BANDIT= an "
              "@sha256: digest, so the reading cannot name a pinned image")
        return 2
    reading = reading_from(raw, image)
    # No `generated_at` means this is not a bandit run, and is refused. Zero
    # findings is a valid reading of a clean tree, and is recorded.
    if not reading["generated_at"]:
        print("%s carries no `generated_at`, so it is not the JSON output of "
              "a bandit run." % source)
        return 2
    READING.parent.mkdir(parents=True, exist_ok=True)
    READING.write_text(json.dumps(reading, indent=2) + "\n")
    print("wrote %s" % READING.relative_to(ROOT))
    print("  stamped %s by bandit itself" % reading["generated_at"])
    print("  %d findings: %s" % (reading["total"], ", ".join(
        "%s %d" % (k, v) for k, v in reading["by_rule"].items())))
    return 0


if __name__ == "__main__":
    sys.exit(main())
