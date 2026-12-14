"""M1. The rollback window, in three parts, measured in frames.

  DETECT   deploy of the bad model to the monitor's alert
  DECIDE   alert to the rollback command, a policy constant, not a measurement
  CONVERGE rollback command to the last robot running the previous version

The headline number is frames processed on the bad model across the fleet,
which is what the window costs rather than how long it lasted.
"""
import sys

from experiments.common import (build, fit_on_full_windows,
                                new_registry, write)
from fleet.robot import WINDOW, Fleet
from monitor.detector import RateMonitor

BASELINE_WINDOWS = 12
DECIDE_FRAMES = 50        # policy: a human takes this long to pull the trigger
MAX_FRAMES = 20000

# Why a cell could not be measured.
#
# run() has three ways to produce no reading. A cell whose monitor never got a
# baseline, a cell the monitor watched in silence, and a cell that alerted and
# then never converged are three different readings, and only the middle one
# is "no alert fired". A reader cannot tell an unmeasured cell from a measured
# silent one after the fact, so the reason travels with the row.
NO_BASELINE = "the monitor's baseline never formed"
NO_ALERT = "no alert fired within %d frames of the deploy" % MAX_FRAMES
NO_CONVERGE = "the fleet never returned to the previous version"


def unmeasured(result):
    """The reason this run produced no reading, or None if it produced one."""
    return result.get("unmeasured")


def run(corrupt_fraction=0.40, n_robots=8, poll_every=120, k_sigma=3.0,
        fleet_seed=900, decide_frames=DECIDE_FRAMES):
    good_w, good_rec, good_m, _ = build()
    bad_w, bad_rec, bad_m, _ = build(corrupt_fraction)
    weights = {"v1": good_w, "v2": bad_w}
    reg, audit = new_registry()
    reg.register(0, "v1", good_w, good_rec)
    reg.approve(0, "v1")
    reg.promote(0, "v1")

    fleet = Fleet(n_robots, seed=fleet_seed, poll_every=poll_every)
    mon = RateMonitor(k_sigma=k_sigma)
    load = lambda v: weights[v]

    if fit_on_full_windows(fleet, mon, n_robots, BASELINE_WINDOWS,
                           lambda: fleet.tick(reg, load)) is None:
        return {"unmeasured": NO_BASELINE}
    baseline_end = fleet.clock

    reg.register(fleet.clock, "v2", bad_w, bad_rec)
    reg.approve(fleet.clock, "v2")
    reg.promote(fleet.clock, "v2")
    deploy_clock = fleet.clock
    frames_before = fleet.frames_on("v2")

    seen = len(fleet.telemetry)
    alert_clock = None
    while alert_clock is None and fleet.clock - deploy_clock < MAX_FRAMES:
        fleet.tick(reg, load)
        if len(fleet.telemetry) > seen:
            seen = len(fleet.telemetry)
            if mon.observe(fleet.telemetry[-1]):
                alert_clock = fleet.clock
    if alert_clock is None:
        return {"unmeasured": NO_ALERT}

    for _ in range(decide_frames):
        fleet.tick(reg, load)
    rollback_clock = fleet.clock
    # Windows completed by now, so a lower bound on what the bad model had
    # already cost when the decision was taken. Published as evidence rather
    # than as a headline: the rest of the cost is incurred while the fleet
    # converges, and a count that stopped here would look like the whole one.
    frames_before_rollback = fleet.frames_on("v2") - frames_before
    reg.rollback(fleet.clock, "v1", "person detection rate below baseline")

    while not fleet.converged("v1") and fleet.clock - rollback_clock < MAX_FRAMES:
        fleet.tick(reg, load)
    # The same guard the alert loop above has, for the same reason. Both loops
    # end either on the thing they wait for or on MAX_FRAMES. A fleet that
    # never converges has no convergence time to report, so none is reported,
    # rather than MAX_FRAMES, the search bound itself, standing in for one.
    if not fleet.converged("v1"):
        return {"unmeasured": NO_CONVERGE}
    converged_clock = fleet.clock
    while fleet.clock % WINDOW:
        fleet.tick(reg, load)

    frames_bad = fleet.frames_on("v2") - frames_before
    # The clock the count was taken at. frames_on() sums completed telemetry
    # windows, so a count taken before the window closes silently drops the
    # frames of whichever robots were still on the bad model inside it.
    frames_counted_to = fleet.clock
    ok, bad_seq = audit.verify()
    return {
        "inputs": {"corrupt_fraction": corrupt_fraction, "n_robots": n_robots,
                   "poll_every": poll_every, "k_sigma": k_sigma,
                   "fleet_seed": fleet_seed,
                   "window_frames": WINDOW, "decide_frames": decide_frames,
                   # The bound the alert loop gives up at. A cell that never
                   # alerted is a cell that ran to THIS, and the prose that
                   # describes such a cell should be able to name it from the
                   # file rather than from the source.
                   "max_frames": MAX_FRAMES},
        "model_metrics": {"v1": good_m, "v2": bad_m},
        "regression": {
            "person_recall_drop": round(good_m["person_recall"]
                                        - bad_m["person_recall"], 6),
            "accuracy_drop": round(good_m["accuracy"] - bad_m["accuracy"], 6)},
        "window_clock_frames": {
            "baseline_ended": baseline_end,
            "deployed": deploy_clock,
            "detected": alert_clock,
            "rolled_back": rollback_clock,
            "converged": converged_clock,
            "detect": alert_clock - deploy_clock,
            "decide": rollback_clock - alert_clock,
            "converge": converged_clock - rollback_clock,
            "total": converged_clock - deploy_clock},
        "fleet_frames_on_bad_model": frames_bad,
        "fleet_frames_on_bad_model_before_rollback": frames_before_rollback,
        "fleet_frames_counted_to": frames_counted_to,
        "detect_over_converge_ratio": (
            round((alert_clock - deploy_clock)
                  / max(1, converged_clock - rollback_clock), 3)),
        "audit_chain_intact": ok,
        "audit_entries": len(audit.entries),
    }


def sweep_fleet_sizes(sizes=(2, 4, 8, 16), fleet_seed=900):
    """The same regression at the same severity, one knob moved.

    The ratio is reported as a single number in the headline, and a single
    number reads as a property of the system. It is a property of this fleet
    size, so the sweep ships beside it.

    full() runs the sweep twice, on two fleet seeds. Where the ratio crosses one is
    the sentence a reader takes away, and one seed cannot tell whether that
    crossing is a property of the fleet size or of the draw.
    """
    rows = []
    for n in sizes:
        r = run(n_robots=n, fleet_seed=fleet_seed)
        why = unmeasured(r)
        if why:
            # Dropping the row would report a cleaner sweep than this is,
            # which is the argument severity_sweep's docstring makes.
            rows.append({"n_robots": n, "detect": None, "converge": None,
                         "ratio": None, "detect_dominates": None,
                         "fleet_frames_on_bad_model": None,
                         "frames_per_robot_interval": None,
                         "unmeasured": why})
            continue
        w = r["window_clock_frames"]
        rows.append({"n_robots": n, "detect": w["detect"],
                     "converge": w["converge"],
                     "ratio": r["detect_over_converge_ratio"],
                     "detect_dominates": w["detect"] > w["converge"],
                     # What the row cost, not just how long it took: the
                     # frames the fleet spent on the bad model, which the
                     # README reads against fleet size times poll interval.
                     "fleet_frames_on_bad_model":
                         r["fleet_frames_on_bad_model"],
                     "frames_per_robot_interval": round(
                         r["fleet_frames_on_bad_model"]
                         / (n * r["inputs"]["poll_every"]), 3)})
    return rows


POLL_INTERVALS = (30, 60, 120, 240, 480)


def sweep_poll_intervals(polls=POLL_INTERVALS, n_robots=8, fleet_seed=900):
    """The knob the headline says sets its number outright, actually swept.

    The README's M1 says 960 is fleet size times poll interval at the
    headline configuration, and this sweep moves the poll interval to find
    out where that stops being true.

    The column that makes it a result is frames-on-the-bad-model divided by
    (fleet size x poll interval). A ratio of 1.0 is the step-function model
    holding exactly. Above 1.0 the fleet paid more than one interval per
    robot, because detect and decide together overran one. Below 1.0 is the
    interesting one: robots that had not polled since before the rollback
    never ran the bad model at all, so a slow poll is an accidental staged
    rollout, which is the same effect a canary buys deliberately.

    Held at one fleet size and one severity: this sweep is about the poll
    interval, and the fleet-size and severity sweeps ship beside it.
    """
    rows = []
    for poll in polls:
        r = run(n_robots=n_robots, poll_every=poll, fleet_seed=fleet_seed)
        why = unmeasured(r)
        if why:
            rows.append({"poll_every": poll, "detect": None, "converge": None,
                         "ratio": None, "fleet_frames_on_bad_model": None,
                         "frames_per_robot_interval": None,
                         "unmeasured": why})
            continue
        w = r["window_clock_frames"]
        frames = r["fleet_frames_on_bad_model"]
        rows.append({
            "poll_every": poll,
            "detect": w["detect"],
            "converge": w["converge"],
            "ratio": r["detect_over_converge_ratio"],
            "fleet_frames_on_bad_model": frames,
            "frames_per_robot_interval": round(
                frames / (n_robots * poll), 3),
            "unmeasured": None})
    return rows


SEVERITIES = (0.10, 0.20, 0.40)


BLANK_CELL_SEEDS = (900, 4321, 62000)


def blank_cells_across_seeds(seeds=BLANK_CELL_SEEDS, sizes=(2, 4),
                             frac=SEVERITIES[0]):
    """Are the severity grid's blank cells the draw, or the fleet size?

    The grid ships at ONE fleet seed and two of its cells never alerted. The
    sentence the README draws from that, "the blanks are the draw and not
    the size", is a claim about OTHER SEEDS, so the other seeds belong in
    the file, where a re-run checks the sentence.
    """
    rows = []
    for seed in seeds:
        for n in sizes:
            r = run(corrupt_fraction=frac, n_robots=n, fleet_seed=seed)
            why = unmeasured(r)
            rows.append({"fleet_seed": seed, "n_robots": n,
                         "corrupt_fraction": frac,
                         "alerted": (True if not why
                                     else (False if why == NO_ALERT else None)),
                         "detect": (None if why
                                    else r["window_clock_frames"]["detect"]),
                         "unmeasured": why})
    return rows


def severity_sweep(sizes=(2, 4, 8, 16), severities=SEVERITIES):
    """Both knobs at once, because the interesting claim spans both.

    The headline holds severity and fleet size fixed. The fleet-size sweep
    moves one of them. A sentence about what happens "at a lighter
    regression" is a claim about this grid, and the grid is cheap because
    the models are built once.

    A cell where no alert fired keeps its row and says so. A sweep that
    silently omits the configurations it could not measure reports a cleaner
    picture than it has.
    """
    rows = []
    for frac in severities:
        for n in sizes:
            r = run(corrupt_fraction=frac, n_robots=n)
            why = unmeasured(r)
            if why:
                rows.append({"corrupt_fraction": frac, "n_robots": n,
                             # `alerted: False` is a reading. It is only
                             # honest for the cell that WAS watched and never
                             # alerted; for the other two reasons nothing
                             # watched, and None says so.
                             "alerted": False if why == NO_ALERT else None,
                             "detect": None,
                             "converge": None, "ratio": None,
                             "detect_dominates": None,
                             "unmeasured": why})
                continue
            w = r["window_clock_frames"]
            rows.append({"corrupt_fraction": frac, "n_robots": n,
                         "alerted": True, "detect": w["detect"],
                         "converge": w["converge"],
                         "ratio": r["detect_over_converge_ratio"],
                         "detect_dominates": w["detect"] > w["converge"]})
    return rows


# The decide constant, twenty frames either side of the policy value.
DECIDE_SWEEP = (30, 50, 70)


def sweep_decide(decides=DECIDE_SWEEP):
    """Fleet frames on the bad model at each decide constant, headline
    configuration otherwise. A row that could not be measured carries its
    reason in place of figures."""
    rows = []
    for d in decides:
        r = run(decide_frames=d)
        if unmeasured(r):
            rows.append({"decide_frames": d, "unmeasured": r["unmeasured"]})
            continue
        rows.append({"decide_frames": d,
                     "fleet_frames_on_bad_model": r["fleet_frames_on_bad_model"],
                     "unmeasured": None})
    return rows


def full():
    """The complete M1 result. Every caller goes through here.

    The headline run and the sweep are assembled in one place because two
    callers building the result separately is how one of them ends up
    writing a file the other never checks.
    """
    out = run()
    if unmeasured(out):
        return out
    out["fleet_size_sweep"] = sweep_fleet_sizes()
    out["fleet_size_sweep_second_seed"] = sweep_fleet_sizes(fleet_seed=4321)
    out["severity_sweep"] = severity_sweep()
    out["severity_blank_cells_across_seeds"] = blank_cells_across_seeds()
    out["poll_interval_sweep"] = sweep_poll_intervals()
    out["decide_sweep"] = sweep_decide()
    return out


def report(out):
    """Print what one M1 run measured. A sweep row that could not be
    measured prints its reason in place of figures."""
    w = out["window_clock_frames"]
    print("detect %d, decide %d, converge %d frames (clock)"
          % (w["detect"], w["decide"], w["converge"]))
    print("fleet frames on the bad model: %d"
          % out["fleet_frames_on_bad_model"])
    print("detect / converge = %.2f" % out["detect_over_converge_ratio"])
    for row in out["fleet_size_sweep"]:
        if row.get("unmeasured"):
            print("  %2d robots  unmeasured: %s"
                  % (row["n_robots"], row["unmeasured"]))
            continue
        print("  %2d robots  detect %3d  converge %3d  ratio %.2f  "
              "frames %4d  %s"
              % (row["n_robots"], row["detect"], row["converge"], row["ratio"],
                 row["fleet_frames_on_bad_model"],
                 "detect dominates" if row["detect_dominates"] else ""))
    print("poll interval sweep, %d robots:" % out["inputs"]["n_robots"])
    for row in out["poll_interval_sweep"]:
        if row.get("unmeasured"):
            print("  poll %3d  unmeasured: %s"
                  % (row["poll_every"], row["unmeasured"]))
            continue
        print("  poll %3d  detect %3s  converge %3s  frames %4s  "
              "frames/(N x poll) %s"
              % (row["poll_every"], row["detect"], row["converge"],
                 row["fleet_frames_on_bad_model"],
                 row["frames_per_robot_interval"]))


if __name__ == "__main__":
    out = full()
    why = unmeasured(out)
    if why:
        sys.exit("M1 produced no reading: " + why)
    write("m1_rollback.json", out)
    report(out)
