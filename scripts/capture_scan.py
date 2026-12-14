#!/usr/bin/env python3

r"""Reduce a `trivy config` or `gitleaks detect` run to the reading published here.

    TRIVY=$(grep -oP '^TRIVY="\K[^"]+' scripts/security_scan.sh)
    docker run --rm -v "$PWD:/src:ro" -v /tmp/out:/out "$TRIVY" \
      config /src -q --skip-check-update --format json --output /out/trivy.json
    python3 scripts/capture_scan.py trivy /tmp/out/trivy.json

    GITLEAKS=$(grep -oP '^GITLEAKS="\K[^"]+' scripts/security_scan.sh)
    docker run --rm -v "$PWD:/src:ro" -v /tmp/out:/out "$GITLEAKS" \
      detect --source=/src --no-banner --redact --ignore-gitleaks-allow \
      --report-format json --report-path /out/gitleaks_history.json
    MASKS=(); for d in .venv .git terraform/.terraform; do
      [ -d "$d" ] && MASKS+=(--tmpfs "/src/$d:ro"); done
    docker run --rm -v "$PWD:/src:ro" "${MASKS[@]}" -v /tmp/out:/out "$GITLEAKS" \
      detect --no-git --source=/src --no-banner --redact --ignore-gitleaks-allow \
      --report-format json --report-path /out/gitleaks_tree.json
    python3 scripts/capture_scan.py gitleaks /tmp/out/gitleaks_history.json \
      /tmp/out/gitleaks_tree.json

The gitleaks reading takes both reports, history first, because
security_scan.sh runs both passes and each reads what the other cannot.

Why this exists. `scripts/capture_bandit.py` anchors the bandit reading in
SECURITY.md to an artifact of a run; this does the same for trivy and
gitleaks, so their published readings are not unanchored prose.

Three properties it keeps:
  The image is read, not typed. It comes out of security_scan.sh, and
         only if that assignment is an `@sha256:` digest, because a reading
         that names a moving tag would let the prose call it pinned.
  A failed capture produces a message and no traceback. The recipes above
         redirect a docker run to a file, so the two likely inputs are a
         MISSING file and a TRUNCATED one, which is what a died-part-way run
         leaves behind. Both are reported and neither raises.
  The stamp is copied, never constructed. A date this file computed
         would be a date about this file.

The one place the two tools differ, which is not papered over. Trivy
stamps its report with `CreatedAt`, so a trivy reading can carry a date that
is checkable against the run. GITLEAKS STAMPS NOTHING: its JSON report is a
bare list of findings, and a clean tree makes it the empty list, which carries
no date, no version and no record that anything ran. So the gitleaks reading
publishes `generated_at: null` and this script refuses to invent one. A date
constructed here would be exactly the untethered sentence the whole chain
exists to prevent, and the difference between the two tools is stated in
SECURITY.md rather than smoothed away.

NOT IN results/. `scripts/run_all.py --check` requires every file there to
rebuild byte-identically from the experiment code, which these cannot.
"""
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCAN = ROOT / "scripts" / "security_scan.sh"
SECURITY = ROOT / "security"

# The assignment each tool's image is read out of, and whether the tool stamps
# its own report. `stamps` is a fact about the tool and is what decides whether
# a date may be published at all.
# `shapes` is what the tool's JSON report is at the top level: trivy writes an
# object, gitleaks a bare list of finding objects.
TOOLS = {
    "trivy": {"var": "TRIVY", "stamps": True, "shapes": (dict,), "reports": 1},
    "gitleaks": {"var": "GITLEAKS", "stamps": False, "shapes": (list,),
                 "reports": 2},
}


def image_digest(scan_text, var):
    """The image the scanner actually runs, from its own assignment.

    Read and not typed, and a DIGEST and not whatever is between the quotes:
    `TRIVY="aquasec/trivy:latest"` and `TRIVY="$SOME_TAG"` both parse, and
    publishing either as the reading's `image` would let SECURITY.md call a
    moving tag a pinned digest with the equality check between the two files
    still green.
    """
    m = re.search(r'^\s*%s=["\']?([^"\'\s]+)' % re.escape(var), scan_text, re.M)
    if not m:
        return None
    ref = m.group(1)
    if "@sha256:" not in ref:
        return None
    return ref


def trivy_reading(raw, image):
    """Counted from trivy's own Results, and only the FAILURES.

    `Status` matters: trivy reports PASS rows in the same array, and a reading
    that counted every row would publish a number that grows as the tree gets
    SAFER. Only FAIL is a finding.
    """
    by_severity, by_id, where = {}, {}, {}
    for result in raw.get("Results") or []:
        for mis in result.get("Misconfigurations") or []:
            if mis.get("Status") != "FAIL":
                continue
            sev, rule = mis.get("Severity", "?"), mis.get("ID", "?")
            by_severity[sev] = by_severity.get(sev, 0) + 1
            by_id[rule] = by_id.get(rule, 0) + 1
            where.setdefault(rule, result.get("Target"))
    return {
        "tool": "trivy",
        "image": image,
        "generated_at": raw.get("CreatedAt"),
        "total": sum(by_severity.values()),
        "by_severity": dict(sorted(by_severity.items())),
        "by_id": dict(sorted(by_id.items())),
        "targets": dict(sorted(where.items())),
    }


def gitleaks_reading(history, tree, image):
    """Counted from gitleaks' own two reports, each a bare list: the history
    pass and the working-tree pass, kept apart in `passes`.

    `generated_at` is None, for the reason below. Gitleaks writes no timestamp,
    no version and no run record into its report, a clean tree produces `[]`
    and nothing else, so there is no artifact of the run for a date to be
    checked against. Publishing one anyway would be a sentence about this
    script rather than about the scan.
    """
    by_rule = {}
    for f in history + tree:
        rule = f.get("RuleID") or f.get("Description") or "?"
        by_rule[rule] = by_rule.get(rule, 0) + 1
    return {
        "tool": "gitleaks",
        "image": image,
        "generated_at": None,
        "generated_at_absent_because":
            "gitleaks writes no timestamp into its report; a clean tree "
            "produces an empty list, so no date here would be checkable "
            "against the run that produced it",
        "passes": {"history": len(history), "working_tree": len(tree)},
        "total": len(history) + len(tree),
        "by_rule": dict(sorted(by_rule.items())),
    }


READERS = {"trivy": trivy_reading, "gitleaks": gitleaks_reading}


def main():
    if (len(sys.argv) < 2 or sys.argv[1] not in TOOLS
            or len(sys.argv) != 2 + TOOLS[sys.argv[1]]["reports"]):
        print(__doc__.strip().splitlines()[0])
        print("usage: python3 scripts/capture_scan.py trivy <report json>")
        print("       python3 scripts/capture_scan.py gitleaks <history report "
              "json> <working-tree report json>")
        return 2
    tool = sys.argv[1]
    raws = []
    for arg in sys.argv[2:]:
        raw = _read_report(tool, pathlib.Path(arg))
        if raw is None:
            return 2
        raws.append(raw)
    source = pathlib.Path(sys.argv[2])

    image = image_digest(SCAN.read_text(), TOOLS[tool]["var"])
    if image is None:
        print("scripts/security_scan.sh does not assign %s= an @sha256: "
              "digest, so the reading cannot name a pinned image"
              % TOOLS[tool]["var"])
        return 2

    reading = READERS[tool](*raws, image)
    return _publish(tool, source, reading)


def _read_report(tool, source):
    """The parsed report at `source`, or None after saying why it is not a
    report of a `tool` run."""
    try:
        raw = json.loads(source.read_text())
    except OSError as exc:
        print("cannot read %s (%s). If the docker run failed, its report file "
              "is missing or empty." % (source, exc))
        return None
    except ValueError as exc:
        print("%s is not valid JSON (%s). A truncated file is what a docker "
              "run that died part-way leaves behind." % (source, exc))
        return None
    if not isinstance(raw, TOOLS[tool]["shapes"]) or (
            isinstance(raw, list) and not all(isinstance(f, dict)
                                              and f.get("RuleID") for f in raw)):
        print("%s holds JSON of another shape (%s), so it is not the report "
              "of a %s run." % (source, type(raw).__name__, tool))
        return None
    # A run that examined nothing is not a clean run. Trivy lists every file it
    # read under Results, so a report with none read no file.
    if tool == "trivy" and not raw.get("Results"):
        print("%s lists no scanned file under Results, so the run examined "
              "nothing and its count of zero is not a reading." % source)
        return None
    # A config scan marks every result `Class: config`. A vulnerability or
    # secret scan of the same tree has Results too, and none of them counts
    # misconfigurations.
    if tool == "trivy" and not all(isinstance(r, dict)
                                   and r.get("Class") == "config"
                                   for r in raw["Results"]):
        print("%s holds Results that are not from a config scan, so it is "
              "not the report of `trivy config`." % source)
        return None

    return raw


def _publish(tool, source, reading):
    """Write `reading`, after the stamp guard; 0, or 2 with a message."""
    # A tool that stamps its report must have stamped this one. Without this,
    # a report from some other command, or a hand-written file, would be
    # recorded as a trivy run. Gitleaks is exempt by a fact about the tool and
    # not by an exception made here, so `stamps` is a table entry.
    if TOOLS[tool]["stamps"] and not reading["generated_at"]:
        print("%s carries no timestamp, so it is not the JSON report of a %s "
              "run." % (source, tool))
        return 2

    out = SECURITY / ("%s_reading.json" % tool)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(reading, indent=2) + "\n")
    print("wrote %s" % out.relative_to(ROOT))
    if reading["generated_at"]:
        print("  stamped %s by %s itself" % (reading["generated_at"], tool))
    else:
        print("  NO DATE PUBLISHED -- %s stamps nothing this could be "
              "checked against" % tool)
    print("  %d finding(s)" % reading["total"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
