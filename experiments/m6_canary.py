"""M6. What a staged rollout buys, and what size of canary buys it.

M1 says the cost of a bad deploy is roughly fleet size times poll interval:
every robot runs the model for about one interval before the rollback reaches
it. The obvious way to pay less is to deploy to fewer robots first and watch
them.

P6 says small fleets detect unreliably: a monitor fitted on a handful of
robots has a wider baseline and a looser threshold, so it misses regressions
a big fleet catches.

Those two pull against each other and that tension is the experiment. The
canary small enough to be cheap is the fleet too small to see. This measures
where, for one workload, that trade lands.

What a row measures. A canary of `c` of 16 robots gets the candidate; the rest
stay on the incumbent. The monitor watches the canary ALONE, that is what
makes it a canary rather than a slower rollout, for a fixed soak. If it
alerts, the deploy is rolled back and the regression never reaches the other
robots. If the soak ends without an alert the candidate is promoted to the
whole fleet, and the full fleet runs it until the monitor that watches the
full fleet alerts, or until the search bound.

Every alert is followed by M1's DECIDE STEP, in both phases: the fleet runs
on for `m1_rollback.DECIDE_FRAMES` frames before the rollback is issued, so
a cost here and a no-canary cost from M1 are taken under the same protocol
and can be compared.

Frames are over the whole fleet in both cases. The cost of a bad model is what
the fleet ran, not what the watcher saw, and counting only the canary's frames
would make every canary look free.
"""
import sys

from experiments import m1_rollback
from experiments.m1_rollback import DECIDE_FRAMES
from experiments.common import build, fit_on_full_windows, new_registry, write
from fleet.robot import WINDOW, Fleet
from monitor.detector import RateMonitor

FLEET_SIZE = 16
CANARY_SIZES = (1, 2, 4, 8)
BASELINE_WINDOWS = 12
SOAK_WINDOWS = 12          # how long the canary is watched before promotion
WATCH_WINDOWS = 24         # how long the full fleet is watched after promotion
MAX_FRAMES = 20000
SEVERITIES = (0.10, 0.20, 0.40)

# Two baselines can fail and they are not the same fact. Both sites returned
# the canary string, so a full-fleet fit that never filled reported itself as
# a canary that never filled.
NO_BASELINE_FLEET = "the monitor's baseline never formed on the full fleet"
NO_BASELINE = "the monitor's baseline never formed on the canary"
# The bound named here is the one the search uses. `MAX_FRAMES` (20000) bounds
# the convergence loops, not the watch: the promoted candidate is watched for
# WATCH_WINDOWS windows and then given up on, which is 600 frames after a
# 300-frame soak. A reader who saw 20000 would read an alert-free cell as
# twenty thousand frames of patience.
NO_ALERT = ("no alert fired in the %d frames the full fleet is watched after "
            "the promotion" % (WATCH_WINDOWS * WINDOW))


def _canary_ids(c):
    """Which robots are the canary. The first `c`, and the choice is arbitrary
    but FIXED.

    `Robot` takes its phase from `(robot_id * 37) % poll_every` AND its
    episode from `seed + id`, so the first-c rule gives every canary size a
    different phase set and a different episode set. Fixing the subset does
    not make the sizes comparable; it only makes the grid reproducible.

    What that costs. Running the whole grid under three equally arbitrary
    fixed rules, first c, last c, every other, gives 22, 22 and 20 of 36
    caught, and `catch_rises_with_canary_size` comes out false, TRUE and TRUE.
    The published boolean is a property of which robots were chosen. The
    README's reading, that the size axis is inside the noise at this grid, is
    what survives all three, and is the only claim made from it.
    """
    return set(range(c))


def run(canary_size, corrupt_fraction=0.40, fleet_seed=900, k_sigma=3.0,
        poll_every=120):
    """One staged rollout at one canary size."""
    good_w, good_rec, _, _ = build()
    bad_w, bad_rec, _, _ = build(corrupt_fraction)
    weights = {"v1": good_w, "v2": bad_w}
    load = lambda v: weights[v]
    canary = _canary_ids(canary_size)

    reg, audit = new_registry()
    reg.register(0, "v1", good_w, good_rec)
    reg.approve(0, "v1")
    reg.promote(0, "v1")

    # The fleet is watched through the canary while the canary is the stage.
    fleet = Fleet(FLEET_SIZE, seed=fleet_seed, poll_every=poll_every)
    # Both monitors are fitted here, while the fleet is healthy, and the
    # full-fleet one before the fleet is narrowed to the canary. A baseline
    # means something only if the population it is taken over is not already
    # degraded, and once the candidate is on the canary it is degraded: by
    # the end of the soak those robots have run the bad model for a whole
    # soak's worth of windows. A monitor fitted after that point carries the
    # regression inside its own mean, so it reports "no alert fired" for a
    # reason that has nothing to do with canaries and the cell is lost.
    full_mon = RateMonitor(k_sigma=k_sigma)
    if fit_on_full_windows(fleet, full_mon, FLEET_SIZE, BASELINE_WINDOWS,
                           lambda: fleet.tick(reg, load)) is None:
        return {"unmeasured": NO_BASELINE_FLEET}
    fleet.watch_ids = canary
    mon = RateMonitor(k_sigma=k_sigma)
    if fit_on_full_windows(fleet, mon, canary_size, BASELINE_WINDOWS,
                           lambda: fleet.tick(reg, load)) is None:
        return {"unmeasured": NO_BASELINE}

    reg.register(fleet.clock, "v2", bad_w, bad_rec)
    reg.approve(fleet.clock, "v2")
    reg.promote(fleet.clock, "v2")
    promote_clock = fleet.clock
    frames_before = fleet.frames_on("v2")

    # Only the canary takes it. The registry has one pointer, so the caller
    # supplies what each robot should be running; M5 is the experiment that
    # measures how few pointers this registry has.
    staged = lambda robot, registry: ("v2" if robot.id in canary else "v1")

    seen = len(fleet.telemetry)
    soak_until = seen + SOAK_WINDOWS
    alert_clock = None
    while len(fleet.telemetry) < soak_until and alert_clock is None:
        fleet.tick(reg, load, target=staged)
        if len(fleet.telemetry) > seen:
            seen = len(fleet.telemetry)
            if mon.observe(fleet.telemetry[-1]):
                alert_clock = fleet.clock

    if alert_clock is not None:
        # Caught in the canary phase. Decide, roll back and stop; the rest of
        # the fleet never ran it.
        for _ in range(DECIDE_FRAMES):
            fleet.tick(reg, load, target=staged)
        reg.rollback(fleet.clock, "v1", "canary person rate below baseline")
        while not fleet.converged("v1") and fleet.clock - alert_clock < MAX_FRAMES:
            fleet.tick(reg, load)
        if not fleet.converged("v1"):
            return {"unmeasured": m1_rollback.NO_CONVERGE,
                    "caught_in_canary": True}
        while fleet.clock % WINDOW:
            fleet.tick(reg, load)
        ok, _ = audit.verify()
        return {
            "canary_size": canary_size, "corrupt_fraction": corrupt_fraction,
            "caught_in_canary": True,
            "detect_frames": alert_clock - promote_clock,
            "fleet_frames_on_bad_model": fleet.frames_on("v2") - frames_before,
            "reached_whole_fleet": False,
            "audit_chain_intact": ok, "unmeasured": None}

    # The soak ended without an alert, so the candidate is promoted to
    # everyone and the monitor goes back to watching the whole fleet, which is
    # the population it was fitted on in M1 and is NOT the one it was fitted
    # on here. The fleet monitor takes over, fitted at the top on the healthy
    # fleet.
    fleet.watch_ids = None
    seen = len(fleet.telemetry)
    watch_until = seen + WATCH_WINDOWS
    while len(fleet.telemetry) < watch_until and alert_clock is None:
        fleet.tick(reg, load)
        if len(fleet.telemetry) > seen:
            seen = len(fleet.telemetry)
            if full_mon.observe(fleet.telemetry[-1]):
                alert_clock = fleet.clock
    if alert_clock is None:
        # The bad model is still live on every robot, so the trial has no
        # complete cost; the summary counts it as left out of the medians.
        return {"unmeasured": NO_ALERT}
    for _ in range(DECIDE_FRAMES):
        fleet.tick(reg, load)
    reg.rollback(fleet.clock, "v1", "fleet person rate below baseline")
    while not fleet.converged("v1") and fleet.clock - alert_clock < MAX_FRAMES:
        fleet.tick(reg, load)
    if not fleet.converged("v1"):
        return {"unmeasured": m1_rollback.NO_CONVERGE,
                "caught_in_canary": False}
    while fleet.clock % WINDOW:
        fleet.tick(reg, load)
    ok, _ = audit.verify()
    return {
        "canary_size": canary_size, "corrupt_fraction": corrupt_fraction,
        "caught_in_canary": False,
        "detect_frames": alert_clock - promote_clock,
        "fleet_frames_on_bad_model": fleet.frames_on("v2") - frames_before,
        "reached_whole_fleet": True,
        "audit_chain_intact": ok, "unmeasured": None}


# The same three seeds M1's blank-cell sweep uses, so the two are comparable
# and no new magic numbers arrive with this experiment, and IMPORTED rather
# than retyped, because two literal tuples in two files could drift apart and
# make the README's sentence false, the two-copies shape M2's SEED_BASE
# closes.
CANARY_SEEDS = m1_rollback.BLANK_CELL_SEEDS


def grid(sizes=CANARY_SIZES, severities=SEVERITIES, seeds=CANARY_SEEDS):
    """Every canary size against every severity, at every seed.

    One run per cell is not enough, and the reason is what the grid is for.
    A single draw can put a canary of 8 on the wrong side of a regression a
    canary of 2 caught, and that reads as a finding about canary size when it
    is a finding about one seed. Three seeds do not make a cell a
    distribution either, but they make the difference between "caught" and
    "caught twice of three" visible, and the aggregate is what this
    experiment reports.
    """
    rows = []
    for f in severities:
        for c in sizes:
            at_seed = [run(c, corrupt_fraction=f, fleet_seed=s) for s in seeds]
            # A soak that ended without an alert is a trial the canary did not
            # catch, not a trial nobody could judge. Both reasons were
            # excluded from `measured`, and they are not the same fact:
            # NO_BASELINE means the monitor never formed and nothing was ever
            # watched, while NO_ALERT means the canary monitor watched the
            # whole soak without alerting, the candidate was promoted, and the
            # FULL-FLEET monitor then did not alert inside its window either.
            # Dropping the second from the denominator inflates the headline:
            # a grid with silent soaks would report every judged trial caught.
            # A rollback that never converged was judged too: the trial says
            # where it was caught, and only its cost is unknown.
            judged = [r for r in at_seed
                      if not r.get("unmeasured")
                      or r["unmeasured"] in (NO_ALERT,
                                             m1_rollback.NO_CONVERGE)]
            caught = [r for r in judged if r.get("caught_in_canary")]
            rows.append({
                "canary_size": c,
                "corrupt_fraction": f,
                "seeds": list(seeds),
                "trials": len(at_seed),
                "measured": len(judged),
                "caught_in_canary": len(caught),
                "frames_by_seed": [r.get("fleet_frames_on_bad_model")
                                   for r in at_seed],
                "unmeasured": [r["unmeasured"] for r in at_seed
                               if r.get("unmeasured")] or None})
    return rows


def summarize(rows):
    """What the grid says, computed from the rows."""
    trials = sum(r["measured"] for r in rows)
    caught = sum(r["caught_in_canary"] for r in rows)
    by_size = {}
    for r in rows:
        d = by_size.setdefault(str(r["canary_size"]),
                               {"trials": 0, "caught": 0})
        d["trials"] += r["measured"]
        d["caught"] += r["caught_in_canary"]
    frames_caught, frames_escaped = [], []
    uncosted = 0
    for r in rows:
        for f in r["frames_by_seed"]:
            if f is None:
                uncosted += 1
                continue
            (frames_caught if r["caught_in_canary"] == r["measured"]
             else frames_escaped).append(f)
    return {
        "cells": len(rows),
        "trials_measured": trials,
        "caught_in_canary": caught,
        "escaped_to_the_fleet": trials - caught,
        "caught_by_canary_size": by_size,
        # Whether a bigger canary catches more, which is the question the
        # experiment was built for, answered over the whole grid rather than
        # cell by cell.
        "catch_rises_with_canary_size": _non_decreasing(
            [by_size[str(c)]["caught"] for c in CANARY_SIZES
             if str(c) in by_size]),
        "median_frames_in_cells_always_caught": _median(frames_caught),
        "median_frames_in_cells_that_ever_escaped": _median(frames_escaped),
        # Trials with no frame count, which the two medians leave out: a
        # trial that never formed a baseline, one whose fleet monitor never
        # alerted and whose cost is therefore only a lower bound, or one whose
        # rollback never converged.
        "trials_left_out_of_the_medians": uncosted,
    }


def _non_decreasing(xs):
    return all(a <= b for a, b in zip(xs, xs[1:]))


def _median(xs):
    """The median, rounded down to a whole frame."""
    if not xs:
        return None
    s = sorted(xs)
    mid = len(s) // 2
    return s[mid] if len(s) % 2 else (s[mid - 1] + s[mid]) // 2


def full():
    rows = grid()
    return {"inputs": {"fleet_size": FLEET_SIZE, "canary_sizes": list(CANARY_SIZES),
                       "severities": list(SEVERITIES),
                       "soak_windows": SOAK_WINDOWS,
                       "watch_windows": WATCH_WINDOWS,
                       "baseline_windows": BASELINE_WINDOWS,
                       "decide_frames": DECIDE_FRAMES,
                       "window_frames": WINDOW, "max_frames": MAX_FRAMES},
            "rows": rows, "summary": summarize(rows)}


if __name__ == "__main__":
    out = full()
    write("m6_canary.json", out)
    s = out["summary"]
    print("%d of %d trials caught in the canary phase, over %d cells"
          % (s["caught_in_canary"], s["trials_measured"], s["cells"]))
    print("%-7s %-7s %-9s %s" % ("canary", "frac", "caught", "frames by seed"))
    for r in out["rows"]:
        print("%-7d %-7.2f %-9s %s"
              % (r["canary_size"], r["corrupt_fraction"],
                 "%d of %d" % (r["caught_in_canary"], r["measured"]),
                 r["frames_by_seed"]))
