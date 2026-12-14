"""M2. What the monitor catches, and what it costs to catch it.

Two columns, always adjacent. Catch rate is measured against a real regression.
False alarm rate is measured on a deploy that changes nothing: the same weights
re-registered under a new version, so any alert is definitionally spurious.

Reporting the first without the second produces a monitoring claim that hides
its own cost, which is the discipline vlm-extraction-integrity uses and the
reason that repository exists.
"""
import statistics

from experiments.common import (build, fit_on_full_windows, new_registry,
                                write)
from fleet.robot import Fleet
from monitor.detector import RateMonitor
from trainer.model import artifact_sha

BASELINE_WINDOWS = 12
WATCH_WINDOWS = 24
TRIALS = 12
FRACTIONS = (0.0, 0.05, 0.10, 0.20, 0.30, 0.40, 0.50)
# The cell the README's light-regression table and the reseed check BOTH mean.
LIGHT_FRACTION = FRACTIONS[2]
FLEETS = (2, 4, 8, 16)


# The seed the two sweeps share, in one place. M2 publishes "the oracle
# catches 2.1 points more", and the sentence under the table says both columns
# "come from the same trials at the same seeds, so the difference between them
# is the value of the labels and nothing else". That claim holds because the
# deployable column in `run` and the oracle column in `_sweep` take their
# fleet seeds from this one constant: a figure whose meaning depends on two
# literals agreeing needs them to be one literal.
SEED_BASE = 900
# The stride between one trial's fleet seed and the next, and it is a constant
# so that `reseed_check`, `_fleet_seed`, the test that guards the reseeds and
# `RESEEDS`'s own spacing arithmetic (`1000 * (TRIALS - 1)`) all read one
# number. A guard that compared the reseeds against its own copy of the
# stride would keep passing when the code's copy changed, and a reseed that
# landed on the headline's seeds would be a bit-identical re-run of trials the
# headline already counted.
SEED_STRIDE = 1000


def _fleet_seed(trial, base=SEED_BASE):
    """The fleet seed for trial `trial`, for EVERY sweep in this experiment.

    The reseeds pass their own base and share everything else, which is what
    makes them the same trials drawn elsewhere rather than a different
    experiment.
    """
    return base + SEED_STRIDE * trial


def _trial(good_w, cand_w, n_robots, fleet_seed, k_sigma, poll_every=120,
           field="person_rate", person_drift=0.0):
    """Returns frames-to-alert, or None if no alert inside the watch window.

    A fleet whose baseline never forms raises ValueError: it is not a trial,
    so it is not counted as one that stayed silent."""
    weights = {"v1": good_w, "v2": cand_w}
    reg, _ = new_registry()
    reg.models["v1"] = {"weights": good_w, "lineage": {}}
    reg.approvals["v1"] = "test"
    reg.desired = "v1"
    fleet = Fleet(n_robots, seed=fleet_seed, poll_every=poll_every,
                  person_drift=person_drift)
    mon = RateMonitor(k_sigma=k_sigma, field=field)
    load = lambda v: weights[v]
    if fit_on_full_windows(fleet, mon, n_robots, BASELINE_WINDOWS,
                           lambda: fleet.tick(reg, load)) is None:
        raise ValueError("the baseline never formed, so this is not a trial")
    reg.models["v2"] = {"weights": cand_w, "lineage": {}}
    reg.approvals["v2"] = "test"
    reg.desired = "v2"
    deploy = fleet.clock
    seen = len(fleet.telemetry)
    watch_until = len(fleet.telemetry) + WATCH_WINDOWS
    while len(fleet.telemetry) < watch_until:
        fleet.tick(reg, load)
        if len(fleet.telemetry) > seen:
            seen = len(fleet.telemetry)
            if mon.observe(fleet.telemetry[-1]):
                return fleet.clock - deploy
    return None


def _sweep(good_w, cache, k_sigma, field):
    """Every cell of the fractions-by-fleets grid, watching one statistic."""
    rows = []
    for frac in FRACTIONS:
        cand_w, _, cand_m, _ = cache[frac]
        for n in FLEETS:
            fired = sum(1 for t in range(TRIALS)
                        if _trial(good_w, cand_w, n, _fleet_seed(t), k_sigma,
                                  field=field) is not None)
            rows.append({"corrupt_fraction": frac,
                         "is_real_regression": frac > 0.0,
                         "n_robots": n, "trials": TRIALS, "alerts": fired,
                         # The model this row actually watched, and the
                         # threshold it watched at. Both the deployable and
                         # the ORACLE rows carry `candidate_sha`, so "both
                         # columns come from the same trials" can be checked
                         # against the file and not only against the source.
                         # `k_sigma` is here for the same reason: the
                         # comparison is only a comparison at one threshold.
                         "candidate_sha": artifact_sha(cand_w),
                         "k_sigma": k_sigma})
    return rows


def oracle_sweep(k_sigma=3.0):
    """The same grid, watching the statistic a real fleet cannot compute.

    The deployable statistic is people reported per object looked at. The
    oracle statistic is recall, which needs the true number of people in
    every production frame. Both come from the same trials at the same seeds,
    so the difference between them is the value of the labels and nothing
    else.

    Measuring this is the only way to know what the honest statistic costs.
    Publishing the oracle alone would be a monitoring result nobody could
    reproduce on a fleet.
    """
    good_w, _, good_m, _ = build()
    cache = {f: (build(f) if f else (good_w, None, good_m, None))
             for f in FRACTIONS}
    return _sweep(good_w, cache, k_sigma, "person_rate_oracle")


def _rate(rows):
    trials = sum(r["trials"] for r in rows)
    return round(sum(r["alerts"] for r in rows) / trials, 4) if trials else 0.0


def rates(rows):
    """The two headline rates, each taken over the subset it is a rate of.

    Catch rate belongs to the real regressions and the false alarm rate to the
    null deploys, and the two subsets are different sizes. A rate taken over
    all the rows, or over the other subset, is still a number between zero and
    one and still reads like an answer.
    """
    return {
        "catch_rate_overall":
            _rate([r for r in rows if r["is_real_regression"]]),
        "false_alarm_rate_overall":
            _rate([r for r in rows if not r["is_real_regression"]]),
    }


# Spaced wider than one reseed's own span, which is what makes them three
# independent draws rather than three overlapping ones. Each base walks
# base + SEED_STRIDE * trial for TRIALS trials, so a span is `SEED_STRIDE
# * (TRIALS - 1)` wide. The spacing has to exceed the span, or
# consecutive reseeds share fleet seeds and re-run trials rather than
# re-draw them.
RESEEDS = (50000, 62000, 74000)


def climbs_with_fleet(alerts_by_fleet):
    """Is the alert count non-decreasing from the smallest fleet to the largest.

    The ordering is what M2 publishes as the result, and the cells under it
    are point estimates from twelve trials. Written as a function so the flag
    beside each reseed is computed by something a test can hand a broken
    column to.
    """
    return all(alerts_by_fleet[str(a)] <= alerts_by_fleet[str(b)]
               for a, b in zip(FLEETS, FLEETS[1:]))


# The sensitivity knob, which belongs to the platform owner. Both published M2
# columns are measured at k=3.0 and nothing else, while README's "under this
# monitor" is doing a lot of work: a catch rate is a property of the threshold
# as much as of the statistic.
K_SIGMAS = (2.0, 2.5, 3.0, 4.0)


def sensitivity_sweep(ks=K_SIGMAS):
    """Both rates at each threshold, on the same trials as the headline.

    THE SHAPE IS reseed_check's, not run()'s: the null column and the light
    column at every fleet size, twelve trials each, per k. Four full grids
    would be 1344 trials for a question this answers in 384.

    What a reader gets that they cannot get from the two published columns:
    whether k=3.0 is on the frontier at all. A threshold that catches more at
    the same false-alarm count DOMINATES it, and if one exists then "the
    oracle catches 2.1 points more" is comparing two points that are not on
    the same frontier, and the sensitivity knob would be worth more than the
    labels. The false-alarm column is the one that constrains. Catch rate
    rises monotonically as k falls, so a catch rate alone would just
    recommend the loosest monitor; the null column is what makes the trade
    real.
    """
    good_w, _, _, _ = build()
    light_w, _, _, _ = build(LIGHT_FRACTION)
    rows = []
    for k in ks:
        null_alerts = sum(
            1 for n in FLEETS for i in range(TRIALS)
            if _trial(good_w, good_w, n, _fleet_seed(i), k) is not None)
        light = {}
        for n in FLEETS:
            light[n] = sum(
                1 for i in range(TRIALS)
                if _trial(good_w, light_w, n, _fleet_seed(i), k) is not None)
        trials = len(FLEETS) * TRIALS
        rows.append({
            "k_sigma": k,
            "corrupt_fraction": LIGHT_FRACTION,
            "null_alerts": null_alerts,
            "null_trials": trials,
            "light_alerts": sum(light.values()),
            "light_trials": trials,
            "light_alerts_by_fleet": {str(n): light[n] for n in FLEETS},
            "catch_rate": round(sum(light.values()) / trials, 4),
            "false_alarm_rate": round(null_alerts / trials, 4)})
    return rows


def dominating_thresholds(rows, published_k=3.0):
    """Which swept thresholds beat the published one on BOTH columns.

    "Beats" is strict on catches and no worse on false alarms, which is the
    only comparison that needs no judgment about how the two trade off. A
    non-empty answer is the finding; an empty one is the sentence "3.0 is on
    the frontier" earning itself.
    """
    here = [r for r in rows if r["k_sigma"] == published_k]
    if not here:
        return []
    base = here[0]
    return [r["k_sigma"] for r in rows
            if r["k_sigma"] != published_k
            and r["light_alerts"] > base["light_alerts"]
            and r["null_alerts"] <= base["null_alerts"]]


# How far the person rate moves across an episode, as a fraction of the
# static share. 0.0 is the fleet every other M2 figure is measured on.
# Both directions, and the negative ones are the point. `RateMonitor` alerts
# when the person rate falls BELOW mean minus k sigma, so a fleet whose person
# rate RISES drifts away from the alert condition and cannot false-alarm
# however far it moves. A warehouse quietens as well as fills, and that is
# the direction that costs.
DRIFTS = (-0.50, -0.25, 0.0, 0.25, 0.50)


def drift_check(k_sigma=3.0, drifts=DRIFTS):
    """The false-alarm column on a fleet that is not stationary.

    Every other M2 figure is measured on a fleet that replays a fixed episode
    from a fixed class mix. A monitor fitted on twelve windows of that sees
    the same distribution forever, so "zero false alarms in 48" is measured
    under the most favourable assumption the simulator can make. A real
    warehouse's person rate moves with the shift, the aisle and the hour, and
    a threshold of mean-minus-k-sigma is exactly what fires on that.

    The deploy is still null. The same weights are re-registered under a new
    version, so every alert here is still spurious by construction; the only
    thing that changed is that the world underneath moved. That is what makes
    this a false-alarm measurement and not a detection one.

    Negative result worth publishing either way: if the count stays at zero
    under drift the monitor was never fitted on, the baseline is steadier
    than a monitoring reader would expect, and the README should say so.
    """
    good_w, _, _, _ = build()
    rows = []
    for drift in drifts:
        alerts = sum(
            1 for n in FLEETS for i in range(TRIALS)
            if _trial(good_w, good_w, n, _fleet_seed(i), k_sigma,
                      person_drift=drift) is not None)
        trials = len(FLEETS) * TRIALS
        rows.append({"person_drift": drift,
                     "null_alerts": alerts,
                     "null_trials": trials,
                     "false_alarm_rate": round(alerts / trials, 4)})
    return rows


def reseed_check(k_sigma=3.0):
    """Both published claims about reseeding, re-run on other fleet seeds.

    The false alarm rate is zero alerts in 48 trials at the published seeds,
    and a rate that small is a count. Whether it belongs to the monitor or to the draw is a question
    one seed cannot answer. The same goes for the sentence that the climb
    with fleet size survives a reseed while the exact figures move: both are
    checked here against other seeds.
    """
    good_w, _, _, _ = build()
    # The same fraction the light table is drawn from, by reference. README
    # says the reseed rows are "at the same light regression" as that table,
    # so the fraction is one constant and not a second copy of one number.
    light_w, _, _, _ = build(LIGHT_FRACTION)
    rows = []
    for base in RESEEDS:
        null_alerts = sum(
            1 for n in FLEETS for i in range(TRIALS)
            if _trial(good_w, good_w, n, _fleet_seed(i, base), k_sigma)
            is not None)
        light = {}
        for n in FLEETS:
            light[n] = sum(
                1 for i in range(TRIALS)
                if _trial(good_w, light_w, n, _fleet_seed(i, base), k_sigma)
                is not None)
        rows.append({
            "fleet_seed_base": base,
            # Provenance, so the file can be held to the sentence. README says
            # the reseed rows are "at the same light regression" as the grid's
            # light table and that the bases are far enough apart to be
            # independent draws. The rows record the fraction they watched
            # and the stride they walked, so `consistency_problems()` can
            # compare them with the grid.
            "corrupt_fraction": LIGHT_FRACTION,
            "seed_stride": SEED_STRIDE,
            "null_alerts": null_alerts,
            "null_trials": len(FLEETS) * TRIALS,
            "light_alerts_by_fleet": {str(n): light[n] for n in FLEETS},
            "light_climb_is_monotone":
                climbs_with_fleet({str(n): light[n] for n in FLEETS}),
        })
    return rows


def run(k_sigma=3.0):
    good_w, _, good_m, _ = build()
    cache = {}
    rows = []
    for frac in FRACTIONS:
        if frac not in cache:
            cache[frac] = build(frac) if frac else (good_w, None, good_m, None)
        cand_w, _, cand_m, _ = cache[frac]
        for n in FLEETS:
            lats = []
            fired = 0
            for t in range(TRIALS):
                lat = _trial(good_w, cand_w, n, _fleet_seed(t), k_sigma)
                if lat is not None:
                    fired += 1
                    lats.append(lat)
            rows.append({
                "corrupt_fraction": frac,
                "is_real_regression": frac > 0.0,
                "person_recall": cand_m["person_recall"],
                "person_recall_drop": round(good_m["person_recall"]
                                            - cand_m["person_recall"], 6),
                "accuracy_drop": round(good_m["accuracy"]
                                       - cand_m["accuracy"], 6),
                "n_robots": n,
                "trials": TRIALS,
                # The model actually handed to the fleet, not the metrics
                # recorded beside it. The false alarm rate is only a false
                # alarm rate if the null deploy shipped the baseline weights,
                # and the recorded person_recall_drop cannot show that: it is
                # read from the metrics dict, which stays the baseline's even
                # when different weights are deployed.
                "candidate_sha": artifact_sha(cand_w),
                "alerts": fired,
                "rate": round(fired / TRIALS, 4),
                # Rounded down to a whole frame: with an even number of
                # trials the median falls between two alert frames.
                "median_frames_to_alert": (
                    int(statistics.median(lats)) if lats else None),
            })
    baseline_sha = artifact_sha(good_w)
    null_shas = {r["candidate_sha"] for r in rows
                 if not r["is_real_regression"]}
    two = rates(rows)
    oracle_rows = oracle_sweep(k_sigma)
    oracle = rates(oracle_rows)
    reseeds = reseed_check(k_sigma)
    sensitivity = sensitivity_sweep()
    drift = drift_check(k_sigma)
    dominating = dominating_thresholds(sensitivity, k_sigma)
    # The negative drifts only: a rising person rate cannot false-alarm.
    falling = tuple(d for d in DRIFTS if d < 0)
    return {
        "k_sigma": k_sigma, "trials_per_cell": TRIALS,
        "null_deploy_is_the_baseline_model": null_shas == {baseline_sha},
        "baseline_windows": BASELINE_WINDOWS, "watch_windows": WATCH_WINDOWS,
        "false_alarm_rate_overall": two["false_alarm_rate_overall"],
        "catch_rate_overall": two["catch_rate_overall"],
        "oracle_false_alarm_rate_overall": oracle["false_alarm_rate_overall"],
        "oracle_catch_rate_overall": oracle["catch_rate_overall"],
        "oracle_rows": oracle_rows,
        "reseeds": reseeds,
        "sensitivity": sensitivity,
        "drift": drift,
        "thresholds_dominating_the_published_one": dominating,
        "drift_at_dominating_thresholds": {
            str(k): drift_check(k, falling) for k in dominating},
        "reseeds_with_no_false_alarm":
            "%d of %d" % (sum(1 for r in reseeds if r["null_alerts"] == 0),
                          len(reseeds)),
        "reseeds_where_the_climb_is_monotone":
            "%d of %d" % (sum(1 for r in reseeds
                              if r["light_climb_is_monotone"]), len(reseeds)),
        "rows": rows,
    }


def report(out):
    """Print the block SAMPLE_RUN.md publishes for this experiment.

    Separated from `__main__` so a test can render it without re-running the
    experiment. `run()` draws TWO 336-trial grids, the deployable monitor and
    the oracle sweep, plus three reseeds, four sensitivity thresholds, five
    drift levels and two more at each dominating threshold, and is the
    slowest experiment by several times. Re-running it in the suite would
    multiply the suite's time, so its capture test renders THIS function
    from the published results file instead. What that leaves unproved, said
    here rather than left to be found: that `results/m2_monitoring.json` is
    what `run()` computes. CI holds that through the rewrite mode, not
    through `--check`: `.github/workflows/ci.yml` runs `scripts/run_all.py` in its
    REWRITE mode and then fails the job if `git status --porcelain` prints
    anything for `results/`. The string `--check` appears nowhere in that
    workflow. `run_all.py --check` is the same comparison run by hand, and it
    reports two shapes by name that the CI form can only report as a dirty
    path: a results file the rebuild starts producing, and one it has stopped
    producing.
    """
    print("false alarm rate %.3f   catch rate %.3f"
          % (out["false_alarm_rate_overall"], out["catch_rate_overall"]))
    print("%-6s %-7s %-8s %-7s %-7s %s"
          % ("frac", "d_recall", "robots", "rate", "median", "kind"))
    for r in out["rows"]:
        print("%-6.2f %-+7.3f %-8d %-7.2f %-7s %s"
              % (r["corrupt_fraction"], -r["person_recall_drop"], r["n_robots"],
                 r["rate"], r["median_frames_to_alert"],
                 "CATCH" if r["is_real_regression"] else "False alarm"))


if __name__ == "__main__":
    out = run()
    write("m2_monitoring.json", out)
    report(out)
