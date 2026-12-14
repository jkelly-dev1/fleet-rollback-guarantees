"""M7. The rollback window when the fleet is in more than one place.

M1's scenario, with one change: the robots are spread across regions and
each polls its own region's replica of the registry's `desired` pointer,
which reaches it over a simulated network (fleet/network.py,
registry/replicated.py). The gate, the monitor and the decision are M1's.

Every row is one run on the frame clock. A partition and a delay are injected
at a named moment: a partition of the last region starts at the rollback, and a
delay on the last region applies to the promote message sent at the deploy.
Latency and loss are link properties that hold for the whole run.
The network is seeded, so each row replays exactly.

Two rows must reproduce M1's headline exactly, one region and three regions
with no latency and no faults, so the replicated fleet is shown to be M1's
fleet before any fault is added to it.

Simulated regions on one host: none of this is a measurement of a real
network.
"""
import sys

from experiments import m1_rollback
from experiments.common import build, fit_on_full_windows, new_registry, write
from experiments.m1_rollback import (BASELINE_WINDOWS, DECIDE_FRAMES,
                                     MAX_FRAMES, NO_ALERT, NO_BASELINE,
                                     NO_CONVERGE)
from fleet.network import Network
from fleet.robot import WINDOW, Fleet
from monitor.detector import RateMonitor
from registry.replicated import RETRY_EVERY, ReplicatedRegistry

HORIZON = 1000        # least frames watched after the fleet first converges;
                      # the watch runs on to the end of that window
NET_SEED = 7

LATENCIES = (0, 10, 40, 120, 240)
LOSSES = (0.1, 0.3, 0.5)
PARTITIONS = (0, 250, 500, 1000, 2000)
PROMOTE_DELAYS = (60, 120, 180, 360, 600)
PROMOTE_DELAY_LATENCIES = (10, 120)
SWEEP_LATENCY = 10    # one-way frames on every link in the loss and partition sweeps


def relapses(history, rollback_clock, end_clock, good, bad):
    """How often, and for how many frames, a replica held `bad` again after
    it had applied `good` at or after the rollback. Returns (count, frames).
    Two stale applications with no `good` between them are one relapse.
    """
    restored = False
    held = False
    count = 0
    frames = 0
    since = None
    for clock, _, desired in history:
        if clock < rollback_clock:
            continue
        if since is not None:
            frames += clock - since
            since = None
        if desired == good:
            restored = True
            held = False
        elif restored and desired == bad:
            if not held:
                count += 1
                held = True
            since = clock
    if since is not None:
        frames += end_clock - since
    return count, frames


def run(n_regions=3, latency=0, loss=0.0, partition=0, promote_delay=0,
        ordered=True, n_robots=8, poll_every=120, corrupt_fraction=0.40,
        k_sigma=3.0, fleet_seed=900, net_seed=NET_SEED,
        retry_every=RETRY_EVERY, horizon=HORIZON):
    good_w, good_rec, _, _ = build()
    bad_w, bad_rec, _, _ = build(corrupt_fraction)
    weights = {"v1": good_w, "v2": bad_w}
    reg, audit = new_registry()
    reg.register(0, "v1", good_w, good_rec)
    reg.approve(0, "v1")
    reg.promote(0, "v1")

    regions = ["r%d" % i for i in range(n_regions)]
    net = Network(net_seed, {r: latency for r in regions}, loss)
    rr = ReplicatedRegistry(reg, net, regions, retry_every, ordered)
    fleet = Fleet(n_robots, seed=fleet_seed, poll_every=poll_every)
    mon = RateMonitor(k_sigma=k_sigma)
    load = lambda v: weights[v]
    target = lambda robot, registry: rr.desired_for(robot)
    last = regions[-1]
    ran_bad = set()

    def tick():
        rr.step(fleet.clock)
        fleet.tick(reg, load, target=target)
        ran_bad.update(r.id for r in fleet.robots if r.version == "v2")

    if fit_on_full_windows(fleet, mon, n_robots, BASELINE_WINDOWS,
                           tick) is None:
        return {"unmeasured": NO_BASELINE}

    reg.register(fleet.clock, "v2", bad_w, bad_rec)
    reg.approve(fleet.clock, "v2")
    if promote_delay:
        net.delay(last, fleet.clock, fleet.clock + 1, promote_delay)
    rr.promote(fleet.clock, "v2")
    deploy_clock = fleet.clock
    frames_before = fleet.frames_on("v2")

    seen = len(fleet.telemetry)
    alert_clock = None
    while alert_clock is None and fleet.clock - deploy_clock < MAX_FRAMES:
        tick()
        if len(fleet.telemetry) > seen:
            seen = len(fleet.telemetry)
            if mon.observe(fleet.telemetry[-1]):
                alert_clock = fleet.clock
    if alert_clock is None:
        return {"unmeasured": NO_ALERT}

    for _ in range(DECIDE_FRAMES):
        tick()
    rollback_clock = fleet.clock
    if partition:
        net.partition(last, rollback_clock, rollback_clock + partition)
    rr.rollback(fleet.clock, "v1", "person detection rate below baseline")

    while not fleet.converged("v1") and \
            fleet.clock - rollback_clock < MAX_FRAMES:
        tick()
    if not fleet.converged("v1"):
        return {"unmeasured": NO_CONVERGE}
    converged_clock = fleet.clock

    # After the first convergence. A replica that takes the bad version
    # back puts robots on it again, and those frames are counted here.
    relapse_frames = 0
    for _ in range(horizon):
        tick()
        relapse_frames += sum(1 for r in fleet.robots if r.version == "v2")
    while fleet.clock % WINDOW:
        tick()
        relapse_frames += sum(1 for r in fleet.robots if r.version == "v2")

    applied = {}
    for r in regions:
        at = [c for c, _, d in rr.replicas[r].history
              if c >= rollback_clock and d == "v1"]
        applied[r] = at[0] - rollback_clock if at else None
    ok, _ = audit.verify()
    return {
        "inputs": {"n_regions": n_regions, "latency": latency, "loss": loss,
                   "partition": partition, "promote_delay": promote_delay,
                   "ordered": ordered, "n_robots": n_robots,
                   "poll_every": poll_every,
                   "corrupt_fraction": corrupt_fraction, "k_sigma": k_sigma,
                   "fleet_seed": fleet_seed, "net_seed": net_seed,
                   "retry_every": retry_every, "horizon": horizon,
                   "robots_per_region": [sum(1 for b in fleet.robots
                                             if rr.region_of(b) == r)
                                         for r in regions],
                   "region_of_robot": [regions.index(rr.region_of(b))
                                       for b in fleet.robots]},
        "window_clock_frames": {
            "deployed": deploy_clock,
            "detected": alert_clock,
            "rolled_back": rollback_clock,
            "converged": converged_clock,
            "detect": alert_clock - deploy_clock,
            "decide": rollback_clock - alert_clock,
            "converge": converged_clock - rollback_clock,
            "total": converged_clock - deploy_clock},
        "fleet_frames_on_bad_model": fleet.frames_on("v2") - frames_before,
        "relapse_frames": relapse_frames,
        "robots_that_ran_bad_model": len(ran_bad),
        "converged_at_end": fleet.converged("v1"),
        "rollback_applied_after": applied,
        "replica_relapses": {r: relapses(rr.replicas[r].history,
                                         rollback_clock, fleet.clock,
                                         "v1", "v2")[0]
                             for r in regions},
        "replica_relapse_frames": {r: relapses(rr.replicas[r].history,
                                               rollback_clock, fleet.clock,
                                               "v1", "v2")[1]
                                   for r in regions},
        "messages_sent": net.sent,
        "messages_dropped": net.dropped,
        "audit_chain_intact": ok,
    }


def row(r, **keys):
    """One sweep row: the knobs, then the figures, or the reason for none."""
    why = r.get("unmeasured")
    out = dict(keys)
    if why:
        out.update({"detect": None, "converge": None,
                    "fleet_frames_on_bad_model": None,
                    "relapse_frames": None, "replica_relapses": None,
                    "robots_that_ran_bad_model": None,
                    "replica_relapse_frames": None,
                    "unmeasured": why})
        return out
    w = r["window_clock_frames"]
    out.update({"detect": w["detect"], "converge": w["converge"],
                "fleet_frames_on_bad_model": r["fleet_frames_on_bad_model"],
                "relapse_frames": r["relapse_frames"],
                "robots_that_ran_bad_model": r["robots_that_ran_bad_model"],
                "replica_relapses": sum(r["replica_relapses"].values()),
                "replica_relapse_frames":
                    sum(r["replica_relapse_frames"].values()),
                "rollback_applied_after": r["rollback_applied_after"],
                "messages_dropped": r["messages_dropped"],
                "unmeasured": None})
    return out


def matches_m1(r, m1):
    """Whether a run reproduces M1's window and cost exactly."""
    if r.get("unmeasured") or m1.get("unmeasured"):
        return False
    keys = ("detect", "decide", "converge", "total")
    return (all(r["window_clock_frames"][k] == m1["window_clock_frames"][k]
                for k in keys)
            and r["fleet_frames_on_bad_model"]
            == m1["fleet_frames_on_bad_model"]
            and r["relapse_frames"] == 0)


def full():
    m1 = m1_rollback.run()
    one = run(n_regions=1)
    three = run(n_regions=3)
    return {
        "inputs": {"horizon": HORIZON, "retry_every": RETRY_EVERY,
                   "net_seed": NET_SEED, "sweep_latency": SWEEP_LATENCY,
                   "regions": three["inputs"]["n_regions"],
                   "n_robots": three["inputs"]["n_robots"],
                   "robots_per_region": three["inputs"]["robots_per_region"],
                   "region_of_robot": three["inputs"]["region_of_robot"]},
        "reproduces_m1": {"one_region": matches_m1(one, m1),
                          "three_regions": matches_m1(three, m1)},
        "latency_sweep": [row(run(latency=l), latency=l)
                          for l in LATENCIES],
        "loss_sweep": [row(run(latency=SWEEP_LATENCY, loss=p), loss=p)
                       for p in LOSSES],
        "partition_sweep": [row(run(latency=SWEEP_LATENCY, partition=p),
                                partition=p)
                            for p in PARTITIONS],
        "promote_delay_sweep": [
            row(run(latency=l, promote_delay=d, ordered=o),
                latency=l, promote_delay=d, ordered=o)
            for l in PROMOTE_DELAY_LATENCIES for d in PROMOTE_DELAYS
            for o in (True, False)],
    }


def report(out):
    print("reproduces M1: one region %s, three regions %s"
          % (out["reproduces_m1"]["one_region"],
             out["reproduces_m1"]["three_regions"]))
    for name, knob in (("latency_sweep", "latency"), ("loss_sweep", "loss"),
                       ("partition_sweep", "partition")):
        print(name + ":")
        for r in out[name]:
            if r["unmeasured"]:
                print("  %s %s  unmeasured: %s" % (knob, r[knob],
                                                   r["unmeasured"]))
                continue
            print("  %s %-5s converge %4d  frames %5d  relapse %d"
                  % (knob, r[knob], r["converge"],
                     r["fleet_frames_on_bad_model"], r["relapse_frames"]))
    print("promote_delay_sweep:")
    for r in out["promote_delay_sweep"]:
        if r["unmeasured"]:
            print("  latency %3d delay %3d ordered %-5s unmeasured: %s"
                  % (r["latency"], r["promote_delay"], r["ordered"],
                     r["unmeasured"]))
            continue
        print("  latency %3d delay %3d ordered %-5s frames %5d  "
              "relapse %4d  replica relapses %d for %d frames"
              % (r["latency"], r["promote_delay"], r["ordered"],
                 r["fleet_frames_on_bad_model"], r["relapse_frames"],
                 r["replica_relapses"], r["replica_relapse_frames"]))


if __name__ == "__main__":
    out = full()
    write("m7_regions.json", out)
    report(out)
