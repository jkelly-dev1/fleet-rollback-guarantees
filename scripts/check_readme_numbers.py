#!/usr/bin/env python3
"""Re-derive README.md's figures from results/ and diff them.

It covers sentences, not only table rows. A percentage inside a paragraph does
not look like a figure to a reader or to whoever writes a deriver, so it is
the one most likely to drift.

Each figure is anchored to the sentence or table cell that carries it, and
must match there exactly once. A bare substring search does not work: "7"
occurs all over a document, so a check for it passes whatever the JSON says.
An anchor a reader could not point at is not an anchor, and a count of
figures checked measures nothing unless each one can fail.

It prints how many figures it checked, so a version that stopped
deriving half of them is visible instead of clean. `--emit` prints every
derived figure, one per line, so a README number on none of those lines can
be found.

It does not derive every number on the page. A number in a paragraph beside
an anchored one, a timing, a version pin or a constant quoted from the code
can change with this check still passing; `--emit` is the list of what it
does derive.
"""
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
README = ROOT / "README.md"
# The CLAIMS tables live in CLAIMS.md, NOT THE README. The deriver reads both
# documents and holds each figure to the one that publishes it (CLAIMS_FIGURES
# names the figures CLAIMS.md publishes).
CLAIMS = ROOT / "CLAIMS.md"


def published_text():
    """Every document a figure of ours may be stated in, as one blob."""
    parts = [README.read_text()]
    if CLAIMS.exists():
        parts.append(CLAIMS.read_text())
    return "\n".join(parts)


# Prose spells small numbers as words, and a check that skipped those would be
# a check that passed on any value.
WORDS = {0: "Zero", 1: "One", 2: "Two", 3: "Three", 4: "Four", 5: "Five",
         6: "Six", 7: "Seven", 8: "Eight", 9: "Nine", 10: "Ten",
         11: "Eleven", 12: "Twelve", 13: "Thirteen", 14: "Fourteen",
         15: "Fifteen", 16: "Sixteen", 17: "Seventeen", 18: "Eighteen",
         19: "Nineteen", 20: "Twenty"}


# The multiplier spellings, which are not the counting ones. Prose says "at
# TWICE that size", never "at two times that size", so a ratio anchored with
# WORDS cannot reach that sentence, and the sentence beside it, "three times
# that size", IS anchored, which is what made the gap visible.
MULTIPLIER_WORDS = {2: "twice", 3: "three times", 4: "four times",
                    5: "five times", 6: "six times", 7: "seven times",
                    8: "eight times", 9: "nine times", 10: "ten times"}


def multiplier(n):
    """The way the prose spells `n` times, or a legible refusal."""
    if n not in MULTIPLIER_WORDS:
        raise SystemExit(
            "check_readme_numbers.py has no multiplier word for %r." % (n,))
    return MULTIPLIER_WORDS[n]


def word(n):
    """The spelling the prose uses, or a legible refusal.

    A figure whose word is missing is reported as a message, not as a bare
    KeyError and traceback a reader has to decode.
    """
    if n not in WORDS:
        raise SystemExit(
            "check_readme_numbers.py has no word for %r. The prose spells "
            "small numbers, so add it to WORDS or anchor the digit." % (n,))
    return WORDS[n]


def yes(flag):
    return "yes" if flag else "no"


def cell(row):
    """A grid cell, with a third state for a run that never alerted.

    Reporting a non-alerting configuration as "no" would say reversion won a
    race that was never run.
    """
    # Three states, and `alerted` has a fourth that this cannot render.
    # m1 writes `alerted: None` for a cell nothing watched: the baseline
    # never formed, or an alert DID fire and the fleet never converged. A
    # falsy test would collapse that into "never alerted". There is no cell
    # for "not measured", so this refuses and does not print the wrong one.
    if row.get("alerted") is None:
        raise SystemExit(
            "check_readme_numbers.py: a grid cell reports alerted=None (%s), "
            "which means nothing watched it. The table has no cell for that; "
            "publish the reason or drop the row." % row.get("unmeasured"))
    if row["alerted"] is False:
        return "none"
    return yes(row["detect_dominates"])


FLEETS = (2, 4, 8, 16)
SWEEP_HEAD = (r"\| Robots \| Detect \| Converge \| Ratio \| Frames \|"
              r" \| --- \| --- \| --- \| --- \| --- \|")
POLL_HEAD = (r"\| Poll \| Detect \| Converge \| Frames \| Frames / \(N x poll\) \|"
             r" \| --- \| --- \| --- \| --- \| --- \|")
# The header avoids the literal 48. "False alarms in 48" is already an
# anchor for the null-trial count one table up, and a second occurrence
# makes that figure ambiguous, and the deriver reports such a figure as "2
# matches" instead of letting either stand. Both denominators are 48 and
# both are stated in the prose beside this table.
SENS_HEAD = (r"\| k \| Null deploys that alerted \| Light regressions caught \|"
             r" \| --- \| --- \| --- \|")
CANARY_HEAD = (r"\| Severity \| 1 robot \| 2 \| 4 \| 8 \|"
               r" \| --- \| --- \| --- \| --- \| --- \|")
CANARY_COST_HEAD = (r"\| Severity \| 1 robot \| 2 \| 4 \| 8 \|"
                    r" \| --- \| --- \| --- \| --- \| --- \|")
DRIFT_HEAD = (r"\| Person-rate drift \| Null deploys that alerted \|"
              r" \| --- \| --- \|")


def table(rows_of_cells):
    """A whole table as one figure, laid out the way markdown normalizes.

    Cells inside a row are separated by one pipe and rows by two, because a
    row ends with a pipe and the next one starts with one.
    """
    return " | | ".join(row(cells) for cells in rows_of_cells)


def sweep_table(rows):
    """A whole sweep as one figure, in the order the README prints it.

    Frames is the column that makes the sweep a line. detect and converge say
    how long the window was; frames say what it cost, which is the quantity
    the headline publishes. Both sweeps that use this shape gained it
    together, because a header anchor shared by two tables has to describe
    both.
    """
    return table([[r["n_robots"], r["detect"], r["converge"],
                   "%.2f" % r["ratio"], r["fleet_frames_on_bad_model"]]
                  for r in sorted(rows, key=lambda r: r["n_robots"])])


def poll_table(rows):
    """The poll-interval sweep as one figure."""
    return table([[r["poll_every"], r["detect"], r["converge"],
                   r["fleet_frames_on_bad_model"],
                   "%.3f" % r["frames_per_robot_interval"]]
                  for r in sorted(rows, key=lambda r: r["poll_every"])])


def canary_table(rows):
    """M6's grid as one figure: caught-of-trials per severity and size."""
    sizes = sorted({r["canary_size"] for r in rows})
    out = []
    for frac in sorted({r["corrupt_fraction"] for r in rows}):
        line = ["%.2f" % frac]
        for c in sizes:
            cell = next(r for r in rows if r["corrupt_fraction"] == frac
                        and r["canary_size"] == c)
            line.append("%d of %d" % (cell["caught_in_canary"],
                                      cell["measured"]))
        out.append(line)
    return table(out)


def canary_cost_table(rows):
    """What each cell cost the fleet: median frames on the bad model.

    The median and not the mean, because the three seeds in a cell are three
    draws and one of them landing on the search bound would carry a mean
    anywhere it liked.
    """
    sizes = sorted({r["canary_size"] for r in rows})
    out = []
    for frac in sorted({r["corrupt_fraction"] for r in rows}):
        line = ["%.2f" % frac]
        for c in sizes:
            cell = next(r for r in rows if r["corrupt_fraction"] == frac
                        and r["canary_size"] == c)
            line.append(str(_median_frames(cell)))
        out.append(line)
    return table(out)


def _median_frames(cell):
    """The median of a cell's frames, by the same rule m6_canary uses."""
    s = sorted(f for f in cell["frames_by_seed"] if f is not None)
    if not s:
        return None
    mid = len(s) // 2
    return s[mid] if len(s) % 2 else (s[mid - 1] + s[mid]) // 2


def drift_table(rows):
    """The non-stationary null column as one figure."""
    return table([[("%+.2f" % r["person_drift"]), r["null_alerts"]]
                  for r in sorted(rows, key=lambda r: r["person_drift"])])


def sensitivity_table(rows):
    """The monitor-sensitivity sweep as one figure."""
    return table([[("%.1f" % r["k_sigma"]), r["null_alerts"],
                   r["light_alerts"]]
                  for r in sorted(rows, key=lambda r: r["k_sigma"])])


def row(cells):
    """A whole table row as one figure.

    A row checked cell by cell needs one anchor per cell and each anchor is
    weaker than the row it came from. Checking the row as a unit means any
    cell that drifts takes the row with it.
    """
    return re.sub(r"\s+", " ", " | ".join(str(c) for c in cells)).strip()


def load(name):
    return json.loads((ROOT / "results" / name).read_text())


def claim_counts(text=None):
    """Rows in CLAIMS.md (or `text`): the total, then each of its three
    tables. Lines end at "\n" only, as Markdown ends them."""
    if text is None:
        text = CLAIMS.read_text() if CLAIMS.exists() else ""
    heads = ["## Claims backed by tests",
             "## Claims that needed a state where they had content",
             "## Claims the measurement layer makes about itself"]
    bounds = [text.find(h) for h in heads]
    if -1 in bounds:
        return ["missing"] * 4

    def rows(t):
        """Rows inside a table: after a separator line, up to a blank line."""
        n, in_table = 0, False
        for l in t.split("\n"):
            if l.startswith("| ---"):
                in_table = True
            elif not l.strip(" \t"):
                in_table = False
            elif in_table and l.startswith("|") and "test_" in l:
                n += 1
        return n
    spans = zip(bounds, bounds[1:] + [len(text)])
    return [rows(text)] + [rows(text[a:b]) for a, b in spans]


def sweep_entries():
    """How many edits scripts/mutation_suite.py defines."""
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "mutation_suite", ROOT / "scripts" / "mutation_suite.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return len(mod.MUTATIONS)


def abstain_entries():
    """How many edits scripts/mutation_suite.py proves with the abstain-path test."""
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "mutation_suite", ROOT / "scripts" / "mutation_suite.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return sum(m["test"].endswith(
        "::test_evaluate_aggregates_abstentions_and_never_scores_one_as_correct") for m in mod.MUTATIONS)


def figures():
    m1 = load("m1_rollback.json")
    m2 = load("m2_monitoring.json")
    m3 = load("m3_lineage.json")
    m4 = load("m4_reproducibility.json")
    m5 = load("m5_governance.json")
    m6 = load("m6_canary.json")
    m7 = load("m7_regions.json")
    w = m1["window_clock_frames"]
    by = {(r["corrupt_fraction"], r["n_robots"]): r for r in m2["rows"]}
    sweep = {r["n_robots"]: r for r in m1["fleet_size_sweep"]}
    null = [r for r in m2["rows"] if not r["is_real_regression"]]
    false_alerts = sum(r["alerts"] for r in null)
    false_trials = sum(r["trials"] for r in null)
    oracle_false_alerts = sum(r["alerts"] for r in m2["oracle_rows"]
                              if not r["is_real_regression"])
    manifest = [r["manifest_only"]["bit_identical"] for r in m4["rows"]]
    # Three reachable values, so the cell says which of the three holds
    # instead of collapsing a split result into one of its halves.
    manifest_cell = ("yes" if all(manifest) else
                     "only when the record omits nothing" if any(manifest)
                     else "no")
    reaching = [pa for pa in m5["paths"] if pa["reaches_fleet"]]
    grid = m1["severity_sweep"]
    g = {(r["corrupt_fraction"], r["n_robots"]): r for r in grid}
    # The blank-cell seeds. The README says the grid's two blank cells are a
    # property of the draw and names three seeds it was re-run at. That was
    # prose with no measurement under it until the block below shipped, and
    # the sentence could not go red however the fleet changed.
    across = m1["severity_blank_cells_across_seeds"]
    seeds = []
    for r in across:
        if r["fleet_seed"] not in seeds:
            seeds.append(r["fleet_seed"])
    seed_list = ", ".join(str(x) for x in seeds[:-1]) + " and " + str(seeds[-1])
    # `is False` AND `is True`, NOT TRUTHINESS. A cell that alerted and then
    # failed to converge carries `alerted: None`, and a falsy test counts it
    # as a seed that never alerted, which erases the distinction m1 records
    # at the one place these rows become README sentences.
    blank_seeds = [x for x in seeds
                   if all(r["alerted"] is False for r in across
                          if r["fleet_seed"] == x)]
    alert_seeds = [x for x in seeds
                   if all(r["alerted"] is True for r in across
                          if r["fleet_seed"] == x)]
    # A value that cannot match rather than one that happens to: if the run
    # stops having exactly one all-alerting seed, the sentence naming one
    # should go red, not anchor to whichever seed is first.
    alert_seed = str(alert_seeds[0]) if len(alert_seeds) == 1 else (
        "%d seeds alert, not one" % len(alert_seeds))
    # The interpretive sentences. A verdict, a scope and a "every time" are
    # claims about the data in the same way a percentage is, and they are the
    # ones a reader takes away. Each is computed from results/ here, so the
    # sentence goes red when the data stops supporting it.
    best_ratio = max(
        [m1["detect_over_converge_ratio"]]
        + [r["ratio"] for name in ("fleet_size_sweep",
                                   "fleet_size_sweep_second_seed",
                                   "severity_sweep",
                                   "poll_interval_sweep")
           for r in m1[name] if r.get("ratio") is not None])
    dominates = [r["n_robots"] for r in m1["fleet_size_sweep"]
                 if r["detect_dominates"]]
    yields = [r["n_robots"] for r in m1["fleet_size_sweep"]
              if not r["detect_dominates"]]
    second = {r["n_robots"]: r["detect_dominates"]
              for r in m1["fleet_size_sweep_second_seed"]}
    switched = [r["n_robots"] for r in m1["fleet_size_sweep"]
                if second[r["n_robots"]] != r["detect_dominates"]]
    detects = [r["detect"] for r in m1["fleet_size_sweep"]]
    flat = max(detects.count(d) for d in set(detects))
    light = {r["n_robots"]: r for r in m2["rows"]
             if r["corrupt_fraction"] == 0.10}
    smallest = min(light)
    twice = [r for r in m2["rows"] if r["corrupt_fraction"] == 0.20]
    blind = [r for r in m3["drift"]
             if r["link_checked"] == r["link_that_moved"]
             and r["undetectable_because_not_retained"]]
    out = [
        # label, value, and the pattern that must contain it exactly once.
        # {} is where the value goes; everything else is matched literally.
        ("M1 detect frames", str(w["detect"]), r"\| Detect \| {} \|"),
        ("M1 decide frames", str(w["decide"]), r"\| Decide \| {} \|"),
        ("M1 converge frames", str(w["converge"]), r"\| Converge \| {} \|"),
        ("M1 total frames", str(w["total"]), r"\| Total \| {} \|"),
        ("M1 fleet frames on bad model", str(m1["fleet_frames_on_bad_model"]),
         r"fleet processed {} frames on the bad model"),
        # The opening summary states the same window a second time, in prose.
        # Two statements of one measurement drift apart in one edit.
        ("M1 fleet frames, one-sentence result",
         str(m1["fleet_frames_on_bad_model"]),
         r"the fleet processed {} frames on a model"),
        ("M1 detect frames, one-sentence result", str(w["detect"]),
         r"The window that produced them was {} frames to detect"),
        ("M1 decide frames, one-sentence result", str(w["decide"]),
         r"frames to detect, {} to decide"),
        ("M1 converge frames, one-sentence result", str(w["converge"]),
         r"to decide and {} to converge\."),
        ("M1 detect over converge", "%.2f" % m1["detect_over_converge_ratio"],
         r"a ratio of {},"),
        ("M1 two-robot detect frames", str(sweep[2]["detect"]),
         r"two robots gives detect {} against converge"),
        ("M1 two-robot converge frames", str(sweep[2]["converge"]),
         r"against converge {} and the ratio inverts"),
        ("M1 two-robot ratio", "%.2f" % sweep[2]["ratio"],
         r"the ratio inverts to {}\."),
        # Whole tables, not rows. Two sweeps share three of their four rows,
        # so a row anchor matches both and a legitimate change to either
        # would be reported as a duplicate rather than as a drift.
        ("M1 fleet-size sweep", sweep_table(m1["fleet_size_sweep"]),
         SWEEP_HEAD + r" \| {} \|"),
        ("M1 poll-interval sweep", poll_table(m1["poll_interval_sweep"]),
         POLL_HEAD + r" \| {} \|"),
        ("M2 monitor-sensitivity sweep",
         sensitivity_table(m2["sensitivity"]), SENS_HEAD + r" \| {} \|"),
        ("M2 non-stationary null column",
         drift_table(m2["drift"]), DRIFT_HEAD + r" \| {} \|"),
        ("M6 canary grid", canary_table(m6["rows"]),
         CANARY_HEAD + r" \| {} \|"),
        ("M6 cost grid", canary_cost_table(m6["rows"]),
         CANARY_COST_HEAD + r" \| {} \|"),
        ("M6 catches summed down the canary-size columns",
         ", ".join(str(m6["summary"]["caught_by_canary_size"][str(c)]["caught"])
                   for c in (1, 2, 4)) + " and "
         + str(m6["summary"]["caught_by_canary_size"]["8"]["caught"]),
         r"the catches are {} of \d+"),
        ("M6 trials per canary size",
         str(m6["summary"]["caught_by_canary_size"]["1"]["trials"]),
         r"the catches are [0-9, and]+ of {}"),
        ("M6 trials caught in the canary phase",
         str(m6["summary"]["caught_in_canary"]),
         r"caught in the canary phase in {} of"),
        ("M6 trials measured", str(m6["summary"]["trials_measured"]),
         r"canary phase in \d+ of {} trials"),
        ("M6 median frames where the canary always caught it",
         str(m6["summary"]["median_frames_in_cells_always_caught"]),
         r"median of {} frames on the bad model"),
        ("M6 median frames where it ever escaped",
         str(m6["summary"]["median_frames_in_cells_that_ever_escaped"]),
         r"escaped at least once, the median is {} frames"),
        ("M1 severity grid", table(
            [[("%.2f" % f)] + [cell(g[(f, n)]) for n in FLEETS]
             for f in sorted({r["corrupt_fraction"] for r in grid})]),
         r"\| Severity \| 2 \| 4 \| 8 \| 16 \|"
         r" \| --- \| --- \| --- \| --- \| --- \| \| {} \|"),
        ("M1 first-sweep rows where reversion is larger",
         "%s rows of %s" % (word(len(yields)).lower(), word(len(m1["fleet_size_sweep"])).lower()),
         r"sweep it is larger in {}\. THE SECOND SWEEP"),
        ("M1 second-sweep rows where reversion is larger",
         "%s of %s" % (word(sum(1 for v in second.values() if not v)).lower(),
                       word(len(second)).lower()),
         r"SHIPS DISAGREES, larger in {}, and"),
        ("M1 cells where detection dominates",
         str(sum(1 for r in grid if r["detect_dominates"] is True)),
         r"Detection dominates in {} of the 12 cells"),
        ("M1 cells in the severity grid", str(len(grid)),
         r"dominates in \d+ of the {} cells"),
        ("M1 cells where reversion dominates",
         str(sum(1 for r in grid if r["detect_dominates"] is False)),
         r"reversion in {}, and in \d+ there was"),
        ("M1 cells with no alert at all",
         str(sum(1 for r in grid if r["alerted"] is False)),
         r"and in {} there was nothing to compare"),
        ("M1 alert search bound, the never-detected cells",
         str(m1["inputs"]["max_frames"]),
         r"to its {}-frame bound with nothing fired"),
        ("M1 alert search bound, the two cells with no ratio",
         str(m1["inputs"]["max_frames"]),
         r"did not detect it within the {}-frame bound"),
        ("M1 blank-cell seeds", seed_list,
         r"measured across fleet seeds {} at the lightest"),
        ("M1 seeds where the light cells stay blank",
         word(len(blank_seeds)).lower(),
         r"stay blank on the first {} seeds"),
        ("M1 seed where the light cells both alert", alert_seed,
         r"both alert on seed {},"),
        ("M1 fleet-size sweep, second seed",
         sweep_table(m1["fleet_size_sweep_second_seed"]),
         SWEEP_HEAD + r" \| {} \|"),
        ("M1 person recall drop",
         "%.1f" % (100 * m1["regression"]["person_recall_drop"]),
         r"dropped person recall by {} points"),
        ("M1 accuracy drop",
         "%.1f" % (100 * m1["regression"]["accuracy_drop"]),
         r"accuracy by {} points"),
        ("M2 false alarm rate",
         "%.1f" % (100 * m2["false_alarm_rate_overall"]),
         r"overall false alarm rate {} percent"),
        ("M2 catch rate", "%.1f" % (100 * m2["catch_rate_overall"]),
         r"Overall catch rate {} percent"),
        ("M2 trials per cell", word(m2["trials_per_cell"]).upper(),
         r"THESE ARE {} TRIALS PER CELL"),
        ("M2 false alarms, count",
         "%s %s" % (word(false_alerts).upper(),
                    "ALERT" if false_alerts == 1 else "ALERTS"),
         r"FALSE ALARM RATE IS {} IN"),
        ("M2 false alarm trials", str(false_trials),
         r"IN {} TRIALS, which is a count"),
        ("M2 oracle catch rate",
         "%.1f" % (100 * m2["oracle_catch_rate_overall"]),
         r"\| recall, from ground truth \| no \| {} \|"),
        ("M2 oracle false alarms", str(oracle_false_alerts),
         r"\| recall, from ground truth \| no \| [0-9.]+ \| {} \|"),
        ("M2 deployable row of the comparison",
         row(["%.1f" % (100 * m2["catch_rate_overall"]), false_alerts]),
         r"\| people reported per object \| yes \| {} \|"),
        ("M2 what the oracle buys",
         "%.1f" % (100 * (m2["oracle_catch_rate_overall"]
                          - m2["catch_rate_overall"])),
         r"The oracle catches {} points more"),
        # The second statement of the same measurement, anchored separately.
        # Anchoring each figure exactly once is not the same as anchoring
        # every statement of it, so each statement carries its own anchor.
        ("M2 what the oracle buys, restated",
         "%.1f" % (100 * (m2["oracle_catch_rate_overall"]
                          - m2["catch_rate_overall"])),
         r"Those {} points of catch rate are what the labels were worth"),
        ("M2 recall drop at twice the lightest fraction",
         "%.1f" % (100 * by[(0.20, 2)]["person_recall_drop"]),
         r"drop, to {} points"),
        ("M2 recall drop at three times the lightest fraction",
         "%.1f" % (100 * by[(0.30, 2)]["person_recall_drop"]),
         r"tripling the fraction costs {}\."),
        ("M2 light regression recall drop",
         "%.1f" % (100 * by[(0.10, 2)]["person_recall_drop"]),
         r"person recall down {} points"),
        ("M2 reseeds with no false alarm",
         m2["reseeds_with_no_false_alarm"],
         r"no alert at all on {} of them"),
        ("M2 reseeds where the climb is monotone",
         m2["reseeds_where_the_climb_is_monotone"],
         r"monotone on {} reseeds"),
        ("M2 reseed table", table(
            [[r["fleet_seed_base"]] + [r["light_alerts_by_fleet"][str(n)]
                                       for n in FLEETS]
             for r in m2["reseeds"]]),
         r"\| Fleet seed \| 2 \| 4 \| 8 \| 16 \|"
         r" \| --- \| --- \| --- \| --- \| --- \| \| {} \|"),
        ("M2 the range the smallest fleet spans across reseeds",
         "%d to %d" % (min(r["light_alerts_by_fleet"]["2"]
                           for r in m2["reseeds"]),
                       max(r["light_alerts_by_fleet"]["2"]
                           for r in m2["reseeds"])),
         r"Two robots reads {} depending on the seed, and the ordering"),
        ("M2 severity where every fleet size catches every trial",
         word(round(min(f for f in sorted({r["corrupt_fraction"]
                                           for r in m2["rows"]})
                        if f > 0 and all(r["alerts"] == r["trials"]
                                         for r in m2["rows"]
                                         if r["corrupt_fraction"] == f))
                    / 0.10)).lower(),
         r"a regression {} times that size every fleet size"),
        # The ratio M1's whole write-up rests on, which was a WORD and so had
        # nothing behind it: the deriver anchors digits, and the only test
        # that touches this ratio asserts `>= 4`, so "about eight times" would
        # have stood at anything from four to ten.
        ("M1 recall-to-accuracy ratio, as the prose spells it",
         multiplier(round(m1["regression"]["person_recall_drop"]
                          / m1["regression"]["accuracy_drop"])),
         r"recall moved about {}\s+further than accuracy"),
        ("M1 recall-to-accuracy ratio, restated in the claims table",
         multiplier(round(m1["regression"]["person_recall_drop"]
                          / m1["regression"]["accuracy_drop"])),
         r"moves recall about {} further than accuracy"),
        # The sentence the dead `twice` variable was meant for. Its
        # sibling, "three times that size", has been anchored all along; this
        # one was computed and never used.
        ("M2 severity of the doubled regression, as the prose spells it",
         multiplier(round(min(r["corrupt_fraction"] for r in twice) / 0.10)),
         r"At {} that size the two-robot fleet"),
        ("M2 light-regression table",
         table([[n, by[(0.10, n)]["alerts"]] for n in FLEETS]),
         r"\| Robots \| Alerts \| \| --- \| --- \| \| {} \|"),
        ("M3 tamper caught, careless attacker",
         m3["summary"]["tamper_caught_when_sha_not_recomputed"],
         r"\| careless \| leaves every hash alone \| {} \|"),
        ("M3 tamper caught, recomputing attacker",
         m3["summary"]["tamper_caught_when_sha_recomputed"],
         r"\| recomputes \| recomputes the record hash \| {} \|"),
        ("M3 tamper caught, thorough attacker",
         m3["summary"]["tamper_caught_when_every_hash_recomputed"],
         r"\| thorough \| recomputes every hash the record carries \| {} \|"),
        # The sentences that name a field or a direction. A wrong name reads
        # as fluently as a right one, so each is anchored rather than left
        # to prose. `COVERED` is `LINKS + (...)` by construction, so this
        # difference names fields the hash DOES cover, namely the ones the
        # GATE does not require. It is not a measure of hash coverage.
        ("M3 covered fields the gate does not require",
         word(len(m3["covered_by_the_hash"]) - len(m3["links"])).lower(),
         r"{} of them with nothing to disagree"),
        ("M3 edits the middle attacker is still caught on", " and ".join(
            "`%s`" % link for link in sorted(
                r["link"] for r in m3["tamper"]
                if r["attacker"] == "recompute" and r["detected_by_self_check"])),
         r"THE TWO EDITS THE MIDDLE ATTACKER IS STILL CAUGHT ON are {}\."),
        ("M3 the edit a thorough attacker cannot hide", "`%s`" % sorted(
            r["link"] for r in m3["tamper"]
            if r["attacker"] == "thorough" and r["detected_by_self_check"])[0],
         r"The only edit left standing is an edit to {}"),
        ("M3 the link that goes blind", sorted({
            r["link_that_moved"] for r in m3["drift"]
            if r["undetectable_because_not_retained"]
            and r["link_checked"] == r["link_that_moved"]})[0],
         r"The link that goes blind is the {}\."),
        ("M4 whether the mismatch is detected on every corrupted run",
         "is" if m4["summary"]["manifest_mismatch_always_detected"]
         else "is not",
         r"the manifest mismatch {} detected on the one corrupted run"),
        # The population that "every" IS TAKEN OVER. The flag above is an
        # `all` over the corrupted rows, and there is ONE of them, while a
        # reader of "every time" imagines a sweep. Anchoring the count means
        # the sentence cannot go plural without the number going with it.
        ("M4 corrupted runs the mismatch was detected on",
         str(m4["summary"]["manifest_mismatch_rows"]),
         r"and the population is {}\."),
        ("M1 which part of the window was longer",
         "convergence took longer than detection" if w["converge"] > w["detect"]
         else "detection took longer than convergence",
         r"a ratio of [0-9.]+, so {}\."),
        ("M1 the fleet size convergence starts growing from",
         word(sorted(sweep)[1]).lower(),
         r"it grows with the fleet from {} robots up"),
        ("M3 record-and-world attacker caught",
         m3["summary"]["record_and_world_attacker_caught"],
         r"is now there, is caught {} times"),
        ("M3 drift false alarms", m3["summary"]["drift_false_alarms"],
         r"are reported as drift {} times"),
        ("M3 drift with full retention",
         m3["summary"]["drift_caught_full_retention"],
         r"all retained, {} breaks are caught"),
        ("M3 drift without dataset retention",
         m3["summary"]["drift_caught_without_dataset_retention"],
         r"expensive thing to keep, {}\."),
        ("M4 rebuild, dataset retained",
         yes(m4["summary"]["bit_identical_with_dataset_retained"]),
         r"\| dataset retained alongside \| {} \|"),
        ("M4 rebuild, from a recipe",
         yes(m4["summary"]["bit_identical_from_recipe"]),
         r"\| a recipe, seeds and transformations \| {} \|"),
        ("M4 rebuild, from a manifest only", manifest_cell,
         r"\| a manifest hash only \| {} \|"),
        ("M4 manifest-only person recall delta",
         "%.3f" % max(r["manifest_only"]["person_recall_delta"]
                      for r in m4["rows"]),
         r"person recall was {} HIGHER"),
        ("M5 paths enumerated", word(m5["summary"]["paths_enumerated"]),
         r"{} implemented, \d+ reach the fleet"),
        ("M5 paths enumerated, headline",
         word(m5["summary"]["paths_enumerated"]).lower(),
         r"Of the {} paths this simulator implements"),
        ("M5 paths reaching fleet",
         str(m5["summary"]["paths_that_reach_the_fleet"]),
         r"Eight implemented, {} reach the fleet"),
        # The one-sentence result, which is the figure a reader takes away and
        # was the only unanchored half of its own sentence: the `4` beside it
        # was anchored and the `5` was not. M1 already carries duplicate
        # anchors labeled "one-sentence result" for exactly this reason; M5's
        # headline never got them.
        ("M5 paths reaching fleet, one-sentence result",
         str(m5["summary"]["paths_that_reach_the_fleet"]),
         r"paths this simulator implements, {} reach a robot"),
        ("M5 paths enumerated, restated",
         word(m5["summary"]["paths_enumerated"]).lower(),
         r"That {} is a floor and not a census"),
        ("M5 of those gated", str(m5["summary"]["of_those_gate_enforced"]),
         r"of those {} goes through the gate"),
        ("M5 paths bypassing the gate",
         str(m5["summary"]["paths_that_reach_the_fleet"]
             - m5["summary"]["of_those_gate_enforced"]),
         r"and {} of those bypass the approval gate"),
        # --- the sentences a reader takes away ---
        # Refuted unless SOME configuration exceeds tenfold, which is what
        # the prediction asks for. The headline ratio alone cannot decide it.
        ("P1 verdict", "REFUTED" if best_ratio <= 10 else "CONFIRMED",
         r"more than an order of magnitude \| {} \|"),
        ("P2 verdict",
         "Half right" if (blind and m4["summary"]
                          ["manifest_mismatch_always_detected"])
         else "CONFIRMED" if blind else "REFUTED",
         r"data layer and nothing notices \| {} \|"),
        # P3 has two halves and only one was measured. A verdict derived
        # from the bypass alone reads as though the whole prediction held.
        ("P3 verdict",
         "Half right" if m5["summary"]["unregistered_version_can_reach_fleet"]
         else "REFUTED",
         r"only IAM stops it \| {} \|"),
        ("P3 bypassing paths",
         word(m5["summary"]["paths_that_reach_the_fleet"]
              - m5["summary"]["of_those_gate_enforced"]).capitalize(),
         r"{} paths bypass the application gate"),
        ("P4 verdict",
         "REFUTED" if m4["summary"]["bit_identical_with_dataset_retained"]
         else "CONFIRMED",
         r"\| Bit-identical rebuild fails \| {} \|"),
        ("P6 verdict",
         "CONFIRMED" if p6_holds(light) else "REFUTED",
         r"Small fleets detect unreliably \| {} \|"),
        ("P1 paragraph, detect frames", str(w["detect"]),
         r"Detect was {} frames and converge"),
        ("P1 paragraph, converge frames", str(w["converge"]),
         r"and converge was {}, a ratio of"),
        # P1 names a THRESHOLD, "more than an order of magnitude", and the
        # figure that decides it is the largest ratio anywhere in the
        # evidence. Deriving this from `detect_dominates` was the misreading
        # that let the paragraph claim a confirmation for two days.
        ("P1 the largest ratio measured anywhere", "%.2f" % best_ratio,
         r"severity cells and the poll-interval sweep, is {}\."),
        ("P1 cells that produced a comparison at all",
         word(sum(1 for r in grid if r["alerted"])).lower(),
         r"about the {} cells that alerted"),
        ("M2 deployable false alarms across the reseeds",
         word(sum(r["null_alerts"] for r in m2["reseeds"])).lower(),
         r"the reseeds put {} on the deployable side too"),
        ("M1 sweep regression severity",
         "%.2f" % m1["inputs"]["corrupt_fraction"],
         r"Holding the regression at {} and moving"),
        ("M1 detect is flat across this many rows", word(flat).lower(),
         r"Detection is flat across {} of the four rows"),
        ("M1 the ratio crosses one between these sizes",
         "%s robots and %s" % (word(max(dominates)).lower(),
                               word(min(yields)).lower()),
         r"crosses one between {}, and which side"),
        ("M1 the fleet size that changes sides on a reseed",
         word(switched[0]) if len(switched) == 1 else "no fleet size",
         r"{} robots changes sides"),
        ("M2 false alarm reseed trials", str(false_trials),
         r"The same {} trials were re-run"),
        # The three remaining statements of the trial count. It is stated five
        # times; two were anchored. Each of these could be edited alone with
        # every gate green.
        ("M2 false alarm trials, table header", str(false_trials),
         r"\| False alarms in {} \|"),
        ("M2 false alarm trials, one event against zero", str(false_trials),
         r"one event against zero in {}"),
        ("M2 false alarm trials, what they can resolve", str(false_trials),
         r"nothing that {} trials can resolve"),
        ("M2 number of reseeds", word(len(m2["reseeds"])).lower(),
         r"re-run on {} other fleet seeds"),
        ("M2 trials behind the always-catches claim",
         str(m2["trials_per_cell"]),
         r"catches it in all {} trials"),
        ("M2 the two-robot count one step down",
         str(by[(0.20, 2)]["alerts"]),
         r"the two-robot fleet still only manages {}\."),
        ("M2 misses at the smallest fleet",
         str(m2["trials_per_cell"] - light[smallest]["alerts"]),
         r"missing a real one in {} of 12 trials"),
        ("M3 links the gate requires", word(len(m3["links"])),
         r"{} links are what the gate requires"),
        ("M3 content fields the record carries",
         word(len(m3["covered_by_the_hash"])),
         r"{} content fields are what the record carries"),
        ("M5 ungated paths carrying an unregistered version",
         word(m5["summary"]
              ["of_those_ungated_carrying_an_unregistered_version"]),
         r"{} of the four can put a model"),
        ("M5 rows where an interior deletion is not caught",
         word(len(m5["paths"]) - sum(1 for pa in m5["paths"]
                                     if pa["tamper_evident"])).lower(),
         r"has a successor and {} rows say no"),
        ("M5 interior deletions caught",
         m5["summary"]["interior_deletion_detected"],
         r"Interior deletions are caught {} times"),
        ("M5 truncations caught", m5["summary"]["tail_deletion_detected"],
         r"and truncations {}\."),
        ("M5 truncation table", table(
            [[r["entries"],
              "no successor exists" if r["interior_deletion_detected"] is None
              else "caught" if r["interior_deletion_detected"] else "not caught",
              "caught" if r["tail_deletion_detected"] else "not caught"]
             for r in m5["truncation"]]),
         r"\| Log entries \| Deleting an entry that has a successor \|"
         r" Deleting the newest \| \| --- \| --- \| --- \| \| {} \|"),
    ]
    # The M5 table is the measurement. Every cell of it is computed on that
    # path's own registry and log, so every cell can move, and a row checked
    # as a unit goes red on whichever one does.
    for pa in m5["paths"]:
        out.append(
            ("M5 row: " + pa["path"],
             row([yes(pa["reaches_fleet"]), yes(pa["gate_enforced"]),
                  yes(pa["audit_recorded"]), yes(pa["tamper_evident"]),
                  yes(pa["truncation_evident"]),
                  pa.get("audit_entries", "")]),
             r"\| " + re.escape(pa["path"]) + r" \| {} \|"))
    # M7. Every table is checked as a unit, and each prose figure is
    # computed from the rows it describes.
    for sweep in ("latency_sweep", "partition_sweep", "loss_sweep", "promote_delay_sweep"):
        for r in m7[sweep]:
            if r.get("unmeasured"):
                raise SystemExit(
                    "check_readme_numbers.py: an M7 %s row reports no figures (%s). "
                    "The tables have no cell for that; publish the reason or drop "
                    "the row." % (sweep, r["unmeasured"]))
    arrival = [r for r in m7["promote_delay_sweep"] if not r["ordered"]]
    ordered = [r for r in m7["promote_delay_sweep"] if r["ordered"]]
    heaviest = max(m7["loss_sweep"], key=lambda r: r["loss"])
    lighter = [r for r in m7["loss_sweep"] if r is not heaviest]
    shortest = min(r["latency"] for r in arrival)
    short_relapsed = [r for r in arrival
                      if r["latency"] == shortest and r["replica_relapses"]]
    out += [
        ("M7 resend interval", str(m7["inputs"]["retry_every"]),
         r"resends every {} frames to any region"),
        ("M7 reproduces M1 in one region",
         yes(m7["reproduces_m1"]["one_region"]),
         r"in one region: {}, and in three"),
        ("M7 reproduces M1 in three regions",
         yes(m7["reproduces_m1"]["three_regions"]),
         r"and in three regions: {}\."),
        ("M7 latency table", table(
            [[r["latency"], r["converge"], r["fleet_frames_on_bad_model"]]
             for r in m7["latency_sweep"]]),
         r"\| One-way latency \| Converge \| Frames \| \| --- \| --- \| --- \|"
         r" \| {} \|"),
        ("M7 partition sweep link latency", str(m7["inputs"]["sweep_latency"]),
         r"shown, with {}-frame links"),
        ("M7 partition table", table(
            [[r["partition"], r["converge"], r["fleet_frames_on_bad_model"]]
             for r in m7["partition_sweep"]]),
         r"\| Partition \| Converge \| Frames \| \| --- \| --- \| --- \|"
         r" \| {} \|"),
        ("M7 loss sweep link latency", str(m7["inputs"]["sweep_latency"]),
         r"on links of {} frames each way"),
        ("M7 loss table", table(
            [[r["loss"], r["detect"], r["converge"],
              r["robots_that_ran_bad_model"], r["fleet_frames_on_bad_model"]]
             for r in m7["loss_sweep"]]),
         r"\| Loss \| Detect \| Converge \| Robots that ran it \| Frames \|"
         r" \| --- \| --- \| --- \| --- \| --- \| \| {} \|"),
        ("M7 fewest robots that ran the bad model under loss",
         str(heaviest["robots_that_ran_bad_model"]),
         r"at that row only {} of the eight robots"),
        ("M7 ordered replica relapses",
         str(sum(r["replica_relapses"] for r in ordered)),
         r"The ordered replica relapsed in {} of the"),
        ("M7 robots", word(m7["inputs"]["n_robots"]).lower(),
         r"M1's scenario on that fleet: the {} robots split over"),
        ("M7 regions", word(m7["inputs"]["regions"]).lower(),
         r"robots split over {} regions, robot"),
        ("M7 ordered replica runs", str(len(ordered)),
         r"relapsed in \d+ of the {} runs it was given"),
        ("M7 arrival-order table", table(
            [[r["latency"], r["promote_delay"], r["replica_relapses"],
              r["replica_relapse_frames"], r["relapse_frames"],
              r["fleet_frames_on_bad_model"]] for r in arrival]),
         r"\| Link latency \| Promote delay \| Relapses \|"
         r" Frames the replica held it \| Robot frames after converging \|"
         r" Frames \| \| --- \| --- \| --- \| --- \| --- \| --- \| \| {} \|"),
        ("M7 short-link rows that relapsed",
         word(len(short_relapsed)).lower(),
         r"In the {} short-link rows that relapsed"),
        ("M7 robots that paid in those rows",
         "none" if not any(r["relapse_frames"] for r in short_relapsed)
         else "some",
         r"short-link rows that relapsed, {} did\."),
        ("M7 the largest relapse in robot frames",
         str(max(r["relapse_frames"] for r in arrival)),
         r"the fleet ran {} frames on the bad model after it had already"),
        ("M7 the rule placing a robot in a region",
         "i mod %d" % m7["inputs"]["regions"]
         if m7["inputs"]["region_of_robot"] == [i % m7["inputs"]["regions"]
                                                for i in range(m7["inputs"]["n_robots"])]
         else "no rule this sentence states",
         r"robot `i` in region `{}`, so the"),
        ("M7 robots in the last region",
         word(m7["inputs"]["robots_per_region"][-1]).lower(),
         r"so the last region holds {} of them"),
        ("M7 converge against the partition",
         "every" if all(r["converge"] >= r["partition"] for r in m7["partition_sweep"])
         else "not every",
         r"so {} converge figure is at least the partition's length"),
        ("M7 the heaviest loss against the lighter rows",
         "FEWER" if all(heaviest["fleet_frames_on_bad_model"] < r["fleet_frames_on_bad_model"]
                        for r in lighter) else "NOT FEWER",
         r"THE HEAVIEST LOSS RAN {} FRAMES ON THE BAD MODEL THAN THE LIGHTER ROWS"),
        ("M7 the heaviest loss's detection",
         "as late as" if heaviest["detect"] == max(r["detect"] for r in m7["loss_sweep"])
         else "earlier than",
         r"and detection came {} in any row\."),
        ("M7 the arrival-order table's links",
         "Every" if not any(r["messages_dropped"] for r in m7["promote_delay_sweep"])
         else "Not every",
         r"{} row of the table above runs on a lossless link"),
        ("M7 where the largest relapse is",
         "with the longest delay" if max(arrival, key=lambda r: r["relapse_frames"])
         == max(arrival, key=lambda r: (r["latency"], r["promote_delay"]))
         else "with another delay",
         r"On the long ones, {}, the fleet ran"),
        ("P6 the light catches by two robots across the reseeds", "%d to %d of %d" % (
            min(r["light_alerts_by_fleet"]["2"] for r in m2["reseeds"]),
            max(r["light_alerts_by_fleet"]["2"] for r in m2["reseeds"]), m2["trials_per_cell"]),
         r"two robots catch {} at the light regression on every seed"),
        ("P1 the severity cells behind the largest ratio", word(len(m1["severity_sweep"])).lower(),
         r"across the fleet-size sweeps, the {} severity cells and the poll-interval sweep"),
        ("M7 the robots in its limits", word(m7["inputs"]["n_robots"]),
         r"LIMITS OF THIS RESULT\. {} robots, \w+ regions"),
        ("M7 the regions in its limits", word(m7["inputs"]["regions"]).lower(),
         r"LIMITS OF THIS RESULT\. \w+ robots, {} regions"),
        ("the abstain path's mutation entries", word(abstain_entries()).lower(),
         r"drives it at three thresholds and {} mutation entries break it"),
        ("the results files carrying abstain_rate", word(sum(
            "abstain_rate" in (ROOT / "results" / n).read_text()
            for n in sorted(p.name for p in (ROOT / "results").glob("*.json")))).lower(),
         r"`abstain_rate` is 0\.0 in `m1_rollback\.json`, the {} results file that carries"),
        ("the low trivy findings accepted", word(json.loads(
            (ROOT / "security" / "trivy_reading.json").read_text())["by_severity"].get("LOW", 0)).lower(),
         r"the {} low findings accepted rather than fixed"),
        ("M7 the replica's relapse in link latencies",
         word(max(-(-r["replica_relapse_frames"] // r["latency"]) for r in arrival)).lower(),
         r"the relapse lasts at most about {} link latencies"),
    ]
    poll = {r["poll_every"]: r for r in m1["poll_interval_sweep"]}
    k = "%.1f" % m2["k_sigma"]
    dom = m2["thresholds_dominating_the_published_one"]
    # A value that cannot match when the run stops having exactly one
    # dominating threshold, so the sentences naming one go red.
    dom_k = ("%.1f" % dom[0]) if len(dom) == 1 else (
        "%d thresholds dominate, not one" % len(dom))
    at_dom = {r["person_drift"]: r for r in
              m2.get("drift_at_dominating_thresholds", {}).get(
                  str(dom[0]) if len(dom) == 1 else "", [])}
    at_k = {r["person_drift"]: r for r in m2["drift"]}

    def drift_alerts(rows, drift):
        return str(rows[drift]["null_alerts"]) if drift in rows else "missing"
    claims = claim_counts()
    # Every fleet size catching every trial at 0.30 is what "all twelve"
    # states; a value that cannot match when one fleet misses a trial.
    at_030 = [r for r in m2["rows"] if r["corrupt_fraction"] == 0.30]
    all_caught = (word(m2["trials_per_cell"]).lower()
                  if at_030 and all(r["alerts"] == r["trials"] for r in at_030)
                  else "not every fleet")
    sens = {r["k_sigma"]: r for r in m2["sensitivity"]}
    knob = (word(sens[float(dom[0])]["light_alerts"]
                 - sens[m2["k_sigma"]]["light_alerts"]).lower()
            if len(dom) == 1 else "missing")
    out += [
        ("M1 detect frames, the opening summary", str(w["detect"]),
         r"larger half \(detect {} frames, converge"),
        ("M1 converge frames, the opening summary", str(w["converge"]),
         r"frames, converge {}\), and in the first"),
        ("M1 detect frames, the larger reading", str(w["detect"]),
         r"promote, so {} is the larger of the available"),
        ("M1 detect from the first window that can carry a bad frame",
         str(w["detect"] - m1["inputs"]["window_frames"]),
         r"the tree permits gives {} against the published"),
        ("M1 detect frames, against that reading", str(w["detect"]),
         r"gives \d+ against the published {}, but"),
        ("M1 fleet frames, the step function", str(m1["fleet_frames_on_bad_model"]),
         r"{} IS A STEP FUNCTION"),
        ("M1 telemetry window", str(m1["inputs"]["window_frames"]),
         r"a telemetry window is {} frames,"),
        ("M1 decide sweep",
         " ".join("decide %d -> %s frames"
                  % (r["decide_frames"],
                     r.get("fleet_frames_on_bad_model") or r["unmeasured"])
                  for r in m1["decide_sweep"]),
         r"either way moves it -- {} -- so the step"),
        ("M1 detect over converge at the fastest poll",
         "%.2f" % poll[min(poll)]["ratio"],
         r"the ratio runs from {} at a \d+-frame poll"),
        ("M1 detect over converge at the slowest poll",
         "%.2f" % poll[max(poll)]["ratio"],
         r"-frame poll to {} at \d+\. The detect"),
        ("M1 cost against the model at the slowest poll",
         "%.3f" % poll[max(poll)]["frames_per_robot_interval"],
         r"At \d+ the cost is {} of the model"),
        ("M2 the threshold that dominates the published one", dom_k,
         r"Measured at a drifting one, {} is worse"),
        ("M2 dominating threshold, null alerts at -0.50 drift",
         drift_alerts(at_dom, -0.5),
         r"worse in both directions: {} of \d+ null"),
        ("M2 dominating threshold, null trials at -0.50 drift",
         str(at_dom[-0.5]["null_trials"]) if -0.5 in at_dom else "missing",
         r"worse in both directions: \d+ of {} null"),
        ("M2 published threshold, null alerts at -0.50 drift",
         drift_alerts(at_k, -0.5), r"-0\.50 drift against {} at k ="),
        ("M2 published threshold, the drifting comparison", k,
         r"drift against \d+ at k = {}, and"),
        ("M2 dominating threshold, null alerts at -0.25 drift",
         drift_alerts(at_dom, -0.25), r"and {} against \d+ at -0\.25"),
        ("M2 published threshold, null alerts at -0.25 drift",
         drift_alerts(at_k, -0.25), r"and \d+ against {} at -0\.25"),
        ("M2 published threshold, why it stays", k,
         r"THAT IS WHY {} IS STILL WHAT"),
        ("M2 threshold of the oracle column", k,
         r"The oracle column is measured at {} and"),
        ("M2 threshold of the deployable column", k,
         r"the deployable column is measured at {}, and"),
        ("M2 threshold at which every fleet catches the 0.30 regression", k,
         r"in all \w+ trials at {}, and no threshold"),
        ("M2 trials at 0.30, every fleet catching each one", all_caught,
         r"catches the regression in all {} trials at"),
        ("M2 trials at 0.30 that no threshold can improve on", all_caught,
         r"no threshold can improve on all {}\. The"),
        ("M2 what the knob buys at the light regression", knob,
         r"statistic is worth {} of \d+ at the light"),
        ("M2 light-regression trials the knob is counted against",
         str(m2["sensitivity"][0]["light_trials"]),
         r"is worth \w+ of {} at the light"),
        ("M2 what the knob buys on the hard cases", knob,
         r"easy cases and {} of \d+ on the hard"),
        ("M2 light-regression trials per threshold",
         str(m2["sensitivity"][0]["light_trials"]),
         r"\w+ of {} on the hard ones"),
        ("M2 null deploys behind the zero", str(false_trials),
         r"Zero alerts in {} null deploys is the figure"),
        ("M2 null alerts at a quarter drift", drift_alerts(at_k, -0.25),
         r"At a quarter it fires on {} of"),
        ("M2 null trials at a quarter drift",
         str(at_k[-0.25]["null_trials"]) if -0.25 in at_k else "missing",
         r"it fires on \d+ of {}\. The published zero"),
        ("the sweep's entry count", str(sweep_entries()),
         r"test to go red for each of {} edits"),
        ("claims in CLAIMS.md", str(claims[0]),
         r"carries {} claims, each naming the test"),
        ("claims backed by tests directly", str(claims[1]),
         r"holds it: {} backed by tests directly"),
        ("claims that needed a state with content", str(claims[2]),
         r"directly, {} that needed a state"),
        ("claims the measurement layer makes", str(claims[3]),
         r"had content, and {} the measurement layer"),
    ]
    # The count this script publishes about itself is derived like every other
    # figure, so it goes red when anchors are added: a number that only moved
    # when somebody remembered to move it would be checked by nothing.
    # The +3 is these three entries themselves. This figure is the size of
    # the list the reader is being told about, and these lines are part of
    # it, so the count has to include them or it understates by exactly
    # three. That is a fixpoint and a stable one: N entries means the README
    # says N.
    n = str(len(out) + 3)
    out += [("the deriver's own figure count", n,
             r"re-derives {} of the figures above"),
            ("the deriver's own figure count, its captured output", n,
             r"check_readme_numbers.py results/ agrees with its own rows "
             r"checked {} figures against README.md"),
            ("the deriver's own figure count, what a pass means", n,
             r"It means THE {} FIGURES THE DERIVER")]
    return out


def p6_holds(light):
    """P6, "small fleets detect unreliably": at the light regression the
    smallest fleet misses some trials AND catches fewer than the largest."""
    small, large = light[min(light)], light[max(light)]
    return small["rate"] < 1.0 and small["alerts"] < large["alerts"]


def detect_over_converge(window):
    """M1's headline ratio, in the one place it is computed.

    The test that pins the ratio calls this function instead of holding its
    own copy of the division, because a test holding its own copy of the
    thing under test cannot fail when that thing changes.
    """
    return round(window["detect"] / window["converge"], 3)


def frames_per_robot_interval(frames, n_robots, poll_every):
    """The sweep's last column, in the one place it is computed.

    Same shape as the ratio above: a column computed once and published
    is a second measurement of the same thing, and the two can drift, so
    the test that pins this column calls this function.
    """
    return round(frames / (n_robots * poll_every), 3)


def consistency_problems():
    """Recompute every published summary from the rows underneath it.

    Each `same(...)` below names one field and recomputes it from the rows
    of the same file; a field no check names is not recomputed here. Two
    published verdicts cannot be, because they follow from runs the file
    does not hold: M2's null_deploy_is_the_baseline_model compares against a
    baseline hash the file does not record, and M7's reproduces_m1 compares
    two runs the file does not record against M1. run_all.py --check
    rebuilds every file, those two verdicts included.

    The README is derived from the summary fields, so a per-row value can be
    wrong while the summary the reader sees stays right, and nothing compares
    the two. CI's rebuild diff catches an edited results file, and it says
    nothing about whether the summary in that file follows from its own rows.

    What it does not check is the `inputs` block of each result. Those are
    recorded provenance rather than derived quantities: nothing else in the
    file follows from the poll interval, so a wrong one is a wrong label on a
    right measurement and only re-running catches it.

    Returns a list of disagreements, each naming the field, what the rows say
    and what the file says.
    """
    m1 = load("m1_rollback.json")
    m2 = load("m2_monitoring.json")
    m3 = load("m3_lineage.json")
    m4 = load("m4_reproducibility.json")
    m5 = load("m5_governance.json")
    m6 = load("m6_canary.json")
    bad = []

    def same(field, from_rows, published):
        if from_rows != published:
            bad.append("%s: rows say %r, the file says %r"
                       % (field, from_rows, published))

    w = m1["window_clock_frames"]
    same("M1 window total", w["detect"] + w["decide"] + w["converge"],
         w["total"])
    same("M2 trials_per_cell is every row's trials",
         sorted({r["trials"] for r in m2["rows"]}), [m2["trials_per_cell"]])
    # The three parts against the clocks they are differences of.
    for part, (a, b) in (("detect", ("detected", "deployed")),
                         ("decide", ("rolled_back", "detected")),
                         ("converge", ("converged", "rolled_back")),
                         ("total", ("converged", "deployed"))):
        same("M1 %s from its clocks" % part, w[a] - w[b], w[part])
    same("M1 decide is the policy constant", m1["inputs"]["decide_frames"],
         w["decide"])
    same("M1 frames counted after the window closed",
         m1["fleet_frames_counted_to"] % m1["inputs"]["window_frames"], 0)
    same("M1 frames before the rollback are part of the total",
         m1["fleet_frames_on_bad_model_before_rollback"]
         < m1["fleet_frames_on_bad_model"], True)
    for side in ("person_recall", "accuracy"):
        same("M1 %s drop" % side,
             round(m1["model_metrics"]["v1"][side]
                   - m1["model_metrics"]["v2"][side], 6),
             m1["regression"][side + "_drop"])
    same("M1 detect over converge",
         detect_over_converge(w),
         m1["detect_over_converge_ratio"])
    headline = [r for r in m1["fleet_size_sweep"]
                if r["n_robots"] == m1["inputs"]["n_robots"]]
    if headline:
        same("M1 sweep row for the headline fleet",
             (w["detect"], w["converge"]),
             (headline[0]["detect"], headline[0]["converge"]))
        same("M1 sweep row for the headline fleet, frames",
             m1["fleet_frames_on_bad_model"],
             headline[0]["fleet_frames_on_bad_model"])
    # A2/A3: the cost column is derived, so it is re-derived here rather than
    # trusted. A column computed once and published is a second measurement of
    # the same thing, and the two can drift.
    for name in ("fleet_size_sweep", "fleet_size_sweep_second_seed"):
        for r in m1[name]:
            if r.get("unmeasured"):
                continue
            same("M1 %s frames per robot-interval at %d robots"
                 % (name, r["n_robots"]),
                 frames_per_robot_interval(
                     r["fleet_frames_on_bad_model"], r["n_robots"],
                     m1["inputs"]["poll_every"]),
                 r["frames_per_robot_interval"])
    for r in m1.get("poll_interval_sweep", []):
        if r.get("unmeasured"):
            continue
        same("M1 poll sweep frames per robot-interval at poll %d"
             % r["poll_every"],
             frames_per_robot_interval(
                 r["fleet_frames_on_bad_model"], m1["inputs"]["n_robots"],
                 r["poll_every"]),
             r["frames_per_robot_interval"])
    # A5: the provenance fields exist to be compared, and a field nobody
    # compares is a field that goes stale exactly as a literal does.
    light = [r["corrupt_fraction"] for r in m2["rows"]
             if r["is_real_regression"]]
    for r in m2.get("reseeds", []):
        same("M2 reseed watches a fraction the grid also measures",
             r["corrupt_fraction"] in light, True)
    deployable = {(r["corrupt_fraction"], r["n_robots"]): r
                  for r in m2["rows"]}
    for r in m2.get("oracle_rows", []):
        twin = deployable.get((r["corrupt_fraction"], r["n_robots"]))
        if twin is None or "candidate_sha" not in r:
            continue
        same("M2 oracle row at fraction %s, %d robots watches the same model"
             % (r["corrupt_fraction"], r["n_robots"]),
             r["candidate_sha"], twin["candidate_sha"])
    same("M6 cells is the number of rows", len(m6["rows"]),
         m6["summary"]["cells"])
    same("M6 trials caught follows from its rows",
         sum(r["caught_in_canary"] for r in m6["rows"]),
         m6["summary"]["caught_in_canary"])
    same("M6 trials measured follows from its rows",
         sum(r["measured"] for r in m6["rows"]),
         m6["summary"]["trials_measured"])
    same("M6 escapes are the trials that were not caught",
         m6["summary"]["trials_measured"] - m6["summary"]["caught_in_canary"],
         m6["summary"]["escaped_to_the_fleet"])
    for size, agg in m6["summary"]["caught_by_canary_size"].items():
        rows = [r for r in m6["rows"] if r["canary_size"] == int(size)]
        same("M6 per-size caught at canary size %s" % size,
             sum(r["caught_in_canary"] for r in rows), agg["caught"])
        same("M6 per-size trials at canary size %s" % size,
             sum(r["measured"] for r in rows), agg["trials"])
    caught, escaped, uncosted = [], [], 0
    for r in m6["rows"]:
        for f in r["frames_by_seed"]:
            if f is None:
                uncosted += 1
            elif r["caught_in_canary"] == r["measured"]:
                caught.append(f)
            else:
                escaped.append(f)
    for field, xs in (("median_frames_in_cells_always_caught", caught),
                      ("median_frames_in_cells_that_ever_escaped", escaped)):
        s = sorted(xs)
        mid = len(s) // 2
        same("M6 %s" % field,
             None if not s else s[mid] if len(s) % 2
             else (s[mid - 1] + s[mid]) // 2, m6["summary"][field])
    same("M6 trials_left_out_of_the_medians", uncosted,
         m6["summary"]["trials_left_out_of_the_medians"])
    sizes = sorted(m6["summary"]["caught_by_canary_size"], key=int)
    counts = [m6["summary"]["caught_by_canary_size"][s]["caught"] for s in sizes]
    same("M6 catch_rises_with_canary_size",
         all(a <= b for a, b in zip(counts, counts[1:])),
         m6["summary"]["catch_rises_with_canary_size"])
    for r in m2.get("drift", []):
        same("M2 drift false-alarm rate at %+.2f" % r["person_drift"],
             round(r["null_alerts"] / r["null_trials"], 4),
             r["false_alarm_rate"])
    for r in m2.get("sensitivity", []):
        same("M2 sensitivity catch rate at k=%s" % r["k_sigma"],
             round(r["light_alerts"] / r["light_trials"], 4), r["catch_rate"])
        same("M2 sensitivity false-alarm rate at k=%s" % r["k_sigma"],
             round(r["null_alerts"] / r["null_trials"], 4),
             r["false_alarm_rate"])
    for name in ("fleet_size_sweep", "fleet_size_sweep_second_seed",
                 "severity_sweep"):
        for r in m1[name]:
            if r.get("unmeasured") or r.get("alerted") is False:
                continue
            where = "%s at %d robots" % (name, r["n_robots"])
            same("M1 %s dominance" % where,
                 r["detect"] > r["converge"], r["detect_dominates"])
            same("M1 %s ratio" % where,
                 round(r["detect"] / r["converge"], 3), r["ratio"])
    same("M1 the severity grid holds the headline severity",
         sorted({r["corrupt_fraction"] for r in m1["severity_sweep"]})[-1],
         m1["inputs"]["corrupt_fraction"])

    def rate(rows):
        trials = sum(r["trials"] for r in rows)
        return round(sum(r["alerts"] for r in rows) / trials, 4) if trials else 0.0
    same("M2 catch rate",
         rate([r for r in m2["rows"] if r["is_real_regression"]]),
         m2["catch_rate_overall"])
    for r in m2["reseeds"]:
        same("M2 reseed %d monotone flag" % r["fleet_seed_base"],
             all(r["light_alerts_by_fleet"][str(a)]
                 <= r["light_alerts_by_fleet"][str(b)]
                 for a, b in zip((2, 4, 8, 16), (4, 8, 16))),
             r["light_climb_is_monotone"])
    same("M2 reseeds_with_no_false_alarm",
         "%d of %d" % (sum(1 for r in m2["reseeds"] if r["null_alerts"] == 0),
                       len(m2["reseeds"])),
         m2["reseeds_with_no_false_alarm"])
    same("M2 reseeds_where_the_climb_is_monotone",
         "%d of %d" % (sum(1 for r in m2["reseeds"]
                           if r["light_climb_is_monotone"]),
                       len(m2["reseeds"])),
         m2["reseeds_where_the_climb_is_monotone"])
    same("M2 false alarm rate",
         rate([r for r in m2["rows"] if not r["is_real_regression"]]),
         m2["false_alarm_rate_overall"])
    same("M2 oracle catch rate",
         rate([r for r in m2["oracle_rows"] if r["is_real_regression"]]),
         m2["oracle_catch_rate_overall"])
    same("M2 oracle false alarm rate",
         rate([r for r in m2["oracle_rows"] if not r["is_real_regression"]]),
         m2["oracle_false_alarm_rate_overall"])
    base = [r for r in m2["sensitivity"] if r["k_sigma"] == m2["k_sigma"]]
    same("M2 thresholds_dominating_the_published_one",
         [r["k_sigma"] for r in m2["sensitivity"]
          if base and r["k_sigma"] != m2["k_sigma"]
          and r["light_alerts"] > base[0]["light_alerts"]
          and r["null_alerts"] <= base[0]["null_alerts"]],
         m2["thresholds_dominating_the_published_one"])
    for r in m2["rows"]:
        same("M2 rate at fraction %.2f on %d robots"
             % (r["corrupt_fraction"], r["n_robots"]),
             round(r["alerts"] / r["trials"], 4), r["rate"])
        same("M2 regression flag at fraction %.2f" % r["corrupt_fraction"],
             r["corrupt_fraction"] > 0.0, r["is_real_regression"])

    same("M3 the attacker list matches the rows",
         sorted({r["attacker"] for r in m3["tamper"]}),
         sorted(m3["attackers"]))
    for r in m3["drift"]:
        same("M3 should_detect for %s under %s"
             % (r["link_checked"], "+".join(r["retained"])),
             r["link_checked"] == r["link_that_moved"]
             and r["link_checked"] in r["retained"], r["should_detect"])
        same("M3 retention flag for %s under %s"
             % (r["link_checked"], "+".join(r["retained"])),
             r["link_checked"] not in r["retained"],
             r["undetectable_because_not_retained"])
    n = len(m3["covered_by_the_hash"])
    for attacker, field in (("careless", "tamper_caught_when_sha_not_recomputed"),
                            ("recompute", "tamper_caught_when_sha_recomputed"),
                            ("thorough",
                             "tamper_caught_when_every_hash_recomputed")):
        rows = [r for r in m3["tamper"] if r["attacker"] == attacker]
        same("M3 %s" % field,
             "%d of %d" % (sum(1 for r in rows if r["detected_by_self_check"]),
                           n),
             m3["summary"][field])
    breaks = [r for r in m3["drift"]
              if r["link_checked"] == r["link_that_moved"]]
    quiet = [r for r in m3["drift"]
             if r["link_checked"] != r["link_that_moved"]]
    for size, field in ((3, "drift_caught_full_retention"),
                        (2, "drift_caught_without_dataset_retention")):
        rows = [r for r in breaks if len(r["retained"]) == size]
        same("M3 %s" % field,
             "%d of %d" % (sum(1 for r in rows if r["detected"]), len(rows)),
             m3["summary"][field])
    combined = m3["record_and_world"]
    same("M3 record_and_world_attacker_caught",
         "%d of %d" % (sum([combined["self_check_detected"]]
                           + list(combined["drift_detected_per_link"].values())),
                       1 + len(combined["drift_detected_per_link"])),
         m3["summary"]["record_and_world_attacker_caught"])
    same("M3 drift_false_alarms",
         "%d of %d" % (sum(1 for r in quiet if r["detected"]), len(quiet)),
         m3["summary"]["drift_false_alarms"])

    for field, outer, inner in (
            ("bit_identical_with_dataset_retained", "dataset_retained",
             "bit_identical"),
            ("bit_identical_from_recipe", "recipe_recorded", "bit_identical"),
            ("bit_identical_from_manifest_only", "manifest_only",
             "bit_identical")):
        same("M4 %s" % field, all(r[outer][inner] for r in m4["rows"]),
             m4["summary"][field])
    same("M4 manifest_mismatch_always_detected",
         all(r["manifest_only"]["manifest_mismatch_detected"]
             for r in m4["rows"] if r["corrupt_fraction"]),
         m4["summary"]["manifest_mismatch_always_detected"])
    same("M4 manifest_mismatch_rows counts the corrupted rows",
         sum(1 for r in m4["rows"] if r["corrupt_fraction"]),
         m4["summary"]["manifest_mismatch_rows"])
    for r in m4["rows"]:
        # bit_identical is a stored bool beside the two hashes it compares.
        for path in ("dataset_retained", "recipe_recorded", "manifest_only"):
            same("M4 %s bit_identical at fraction %.2f"
                 % (path, r["corrupt_fraction"]),
                 r[path]["artifact_sha"] == r["original_artifact_sha"],
                 r[path]["bit_identical"])
        same("M4 recall delta at fraction %.2f" % r["corrupt_fraction"],
             round(r["manifest_only"]["person_recall_of_rebuild"]
                   - r["manifest_only"]["person_recall_of_original"], 6),
             r["manifest_only"]["person_recall_delta"])

    reaching = [pa for pa in m5["paths"] if pa["reaches_fleet"]]
    same("M5 paths_enumerated", len(m5["paths"]),
         m5["summary"]["paths_enumerated"])
    same("M5 paths_that_reach_the_fleet", len(reaching),
         m5["summary"]["paths_that_reach_the_fleet"])
    for field, key in (("of_those_gate_enforced", "gate_enforced"),
                       ("of_those_audit_recorded", "audit_recorded"),
                       ("of_those_tamper_evident", "tamper_evident")):
        same("M5 %s" % field, sum(1 for pa in reaching if pa[key]),
             m5["summary"][field])
    same("M5 of_those_ungated_carrying_an_unregistered_version",
         sum(1 for pa in reaching
             if not pa["gate_enforced"] and not pa["registered"]),
         m5["summary"]["of_those_ungated_carrying_an_unregistered_version"])
    for pa in m5["paths"]:
        same("M5 registration flag for %s" % pa["path"],
             pa["version"] is not None
             and not pa["version"].startswith("v-unregistered"),
             pa["registered"])
    for pa in m5["paths"]:
        if "chain_break_at_seq" in pa:
            same("M5 chain break is reported where tampering was detected",
                 pa["tamper_evident"] and isinstance(pa["chain_break_at_seq"],
                                                     int),
                 pa["tamper_evident"])
    same("M5 of_those_truncation_evident",
         sum(1 for pa in reaching if pa["truncation_evident"]),
         m5["summary"]["of_those_truncation_evident"])
    same("M5 unregistered_version_can_reach_fleet",
         any(pa["reaches_fleet"] and not pa["registered"] for pa in m5["paths"]),
         m5["summary"]["unregistered_version_can_reach_fleet"])
    interior = [r for r in m5["truncation"]
                if r["interior_deletion_detected"] is not None]
    same("M5 interior_deletion_detected",
         "%d of %d" % (sum(1 for r in interior if r["interior_deletion_detected"]),
                       len(interior)),
         m5["summary"]["interior_deletion_detected"])
    same("M5 tail_deletion_detected",
         "%d of %d" % (sum(1 for r in m5["truncation"]
                           if r["tail_deletion_detected"]),
                       len(m5["truncation"])),
         m5["summary"]["tail_deletion_detected"])
    same("M5 truncation is uniform across the paths",
         [pa["truncation_evident"] for pa in m5["paths"]],
         [False] * len(m5["paths"]))
    same("M5 unregistered_version_can_reach_fleet",
         any(pa["reaches_fleet"] and "direct write" in pa["path"]
             for pa in m5["paths"]),
         m5["summary"]["unregistered_version_can_reach_fleet"])
    return bad


def wrong(value):
    """A value that is not this one, for the self-test.

    Digits move first, because the defect this file exists for was a substring
    search in which a wrong digit still matched something somewhere in the
    document. A figure whose anchor survives its digits changing is not
    anchored to that figure.
    """
    s = re.sub(r"\d", lambda m: str((int(m.group()) + 1) % 10), value)
    s = re.sub(r"\byes\b", "\x00", s)
    s = re.sub(r"\bno\b", "yes", s).replace("\x00", "no")
    for n, name in WORDS.items():
        nxt = WORDS[n % max(WORDS) + 1]
        forms = {name.upper(): nxt.upper(), name: nxt, name.lower(): nxt.lower()}
        hit = next((f for f in forms if f in s), None)
        if hit:
            # One substitution, then stop. Walking on would rewrite the word
            # just written, and the cascade around the whole dictionary lands
            # back on the value it started from.
            s = s.replace(hit, forms[hit], 1)
            break
    if s == value:
        s = re.sub(r"[A-Za-z]+", "zzz", value, count=1)
    return None if s == value else s


def matches(text, anchor, value):
    """How many times this figure is anchored in the text.

    The counting and the rule that reads it are separated so that both this
    file's self-test and tests/ can exercise the rule itself. Weakening
    `n != 1` to `n < 1` would leave the sentence "anchored exactly once"
    printing, unless something checks the rule and not only the anchors.
    """
    return len(re.findall(anchor.replace("{}", re.escape(str(value))), text))


def anchored_once(text, anchor, value):
    """The rule. One match, not zero and not two."""
    return matches(text, anchor, value) == 1


def rule_self_test():
    """The exactly-once rule must reject both failures it exists to catch.

    Checking that anchors work says nothing about the rule that reads them.
    This builds a text carrying one figure twice, and one carrying it never,
    and requires the rule to refuse both. A rule loosened to "at least once"
    fails the first of these.
    """
    label, value, anchor = next(iter(figures()))
    one = anchor.replace("{}", str(value)).replace("\\", "")
    broken = []
    if matches(one, anchor, value) != 1:
        # Without this the two checks below pass on zero matches and prove
        # nothing, which is the shape of defect this whole file is about.
        return ["%s: the synthetic one-match text does not match, so the "
                "rule cannot be tested here" % label]
    if anchored_once(one + " " + one, anchor, value):
        broken.append("%s: two occurrences accepted, the rule is not "
                      "exactly-once" % label)
    if anchored_once("nothing here", anchor, value):
        broken.append("%s: zero occurrences accepted" % label)
    return broken


def overlapping_anchors(text):
    """Two figures may not guard the same words.

    The exactly-once rule is per figure, so a figure repointed at a sentence
    another figure already anchors satisfies it twice over while the sentence
    it was anchored to is left checked by nothing and free to say anything.
    The anchor count stays right, the labels stay unique, and every anchor still matches
    exactly once, so none of those checks would notice it.
    """
    # Positions are taken from the span of the value, not of the whole match.
    # Two figures may sit in one sentence, and "Eight implemented, 5 reach the
    # fleet" carries two, and each anchor spells out the words around its own
    # number, so their matches overlap legitimately. What may not repeat is
    # the position of the number itself.
    claimed, problems = {}, []
    for label, value, anchor in figures():
        pattern = anchor.replace("{}", "(" + re.escape(str(value)) + ")")
        for m in re.finditer(pattern, text):
            span = m.span(1)
            if span in claimed and claimed[span] != label:
                problems.append("%s and %s both guard the same words, so one "
                                "README sentence is checked twice and another "
                                "by nothing" % (claimed[span], label))
            claimed[span] = label
    return problems


def self_test(text):
    """Every anchor must stop matching when its figure is wrong.

    A count of checks measures nothing unless each check can fail, and an
    anchor that matches whatever the JSON says is a check that cannot. This
    puts a wrong value through every anchor and requires zero matches. An
    anchor that matches that wrong value and not a second one is not weak:
    the README holds that wrong value, alone or beside the true sentence, and
    the figure check below reports it.
    """
    weak = []
    for label, value, anchor in figures():
        bad_value = wrong(str(value))
        if bad_value is None:
            weak.append((label, "no wrong value could be formed"))
            continue
        pattern = anchor.replace("{}", re.escape(bad_value))
        if re.findall(pattern, text):
            other = wrong(bad_value)
            if other is None or other == str(value) or matches(text, anchor, other):
                weak.append((label, "still matches on %r" % bad_value))
    return weak


def figure_problems(text):
    """Every figure that is not anchored exactly once, or that the README
    also carries as the self-test's wrong value.

    The second half is what lets self_test pass over an anchor that matches
    that wrong value and not a second one. A copy holding some other value
    is not seen: an anchor binds the text of one value, so it reads no other.
    """
    bad = []
    for label, value, anchor in figures():
        n = matches(text, anchor, value)
        bad_value = wrong(str(value))
        if bad_value is not None and matches(text, anchor, bad_value):
            bad.append((label, value, "holds %r" % bad_value))
        elif not anchored_once(text, anchor, value):
            bad.append((label, value, "%d matches" % n))
    return bad


#: The figures CLAIMS.md publishes; every other figure is README.md's.
CLAIMS_FIGURES = frozenset({"M1 recall-to-accuracy ratio, restated in the claims table"})


def home_problems(readme_text, claims_text):
    """Every figure not anchored exactly once in the document that publishes
    it: CLAIMS.md for CLAIMS_FIGURES, README.md for the rest. A README figure
    whose sentence holds another value, while its true sentence sits only in
    CLAIMS.md, is reported here."""
    bad = []
    for label, value, anchor in figures():
        own = claims_text if label in CLAIMS_FIGURES else readme_text
        if not anchored_once(own, anchor, value):
            bad.append((label, value, "not anchored once in %s"
                        % ("CLAIMS.md" if label in CLAIMS_FIGURES else "README.md")))
    return bad


def emit():
    """Print every derived figure, one per line, label then value.

    The list a coverage check reads: a README number that appears in none of
    these lines is a number this script does not derive.
    """
    for label, value, _ in figures():
        print("%s\t%s" % (label, value))


def main():
    if "--emit" in sys.argv[1:]:
        emit()
        return
    # The README is hard-wrapped, so a sentence anchor would break the first
    # time a line reflowed. Collapse whitespace once and write the anchors
    # above with single spaces.
    text = re.sub(r"\s+", " ", published_text())
    inconsistent = consistency_problems()
    if inconsistent:
        print("results/ DISAGREES WITH ITSELF, so the README is derived from "
              "a summary its own rows do not support:")
        for line in inconsistent:
            print("  " + line)
        sys.exit(1)
    unenforced = rule_self_test()
    if unenforced:
        print("THE EXACTLY-ONCE RULE DOES NOT ENFORCE ITSELF:")
        for line in unenforced:
            print("  " + line)
        sys.exit(1)
    doubled = overlapping_anchors(text)
    if doubled:
        print("TWO FIGURES GUARD THE SAME WORDS:")
        for line in doubled:
            print("  " + line)
        sys.exit(1)
    weak = self_test(text)
    if weak:
        print("ANCHORS THAT CANNOT FAIL, so the figures they name are "
              "unchecked:")
        for label, why in weak:
            print("  %-42s %s" % (label, why))
        sys.exit(1)
    checked = sum(1 for _ in figures())
    bad = figure_problems(text)
    if not bad:
        bad = home_problems(re.sub(r"\s+", " ", README.read_text()),
                            re.sub(r"\s+", " ", CLAIMS.read_text()) if CLAIMS.exists() else "")
    print("results/ agrees with its own rows")
    print("checked %d figures against README.md, each one first shown to fail "
          "on a wrong value" % checked)
    print("  (README.md and CLAIMS.md are both read; each figure is held to "
          "the one that publishes it)")
    if bad:
        print("NOT ANCHORED IN THE PROSE, anchored more than once, or "
              "beside a wrong copy:")
        for label, value, why in bad:
            print("  %-38s %-8s %s" % (label, value, why))
        sys.exit(1)
    print("every derived figure is anchored exactly once in the document that publishes it")


if __name__ == "__main__":
    main()
