import pytest

from fleet.robot import WINDOW, Fleet
from monitor.detector import RateMonitor
from trainer.model import N_CLASSES, predict
from registry.audit import AuditLog
from registry.store import Registry

W = [[0.1, 0.2, 0.3, 0.4, 0.5], [0.2, 0.1, 0.0, 0.1, 0.2],
     [0.0, 0.1, 0.2, 0.3, 0.1]]


def _reg(version="v1"):
    reg = Registry(AuditLog())
    reg.models[version] = {"weights": W, "lineage": {}}
    reg.approvals[version] = "test"
    reg.desired = version
    return reg


def test_robots_do_not_poll_in_lockstep_so_convergence_is_a_distribution():
    f = Fleet(8, poll_every=120)
    assert len({r.phase for r in f.robots}) == len(f.robots)


def test_a_telemetry_window_is_emitted_every_window_frames_and_not_sooner():
    reg = _reg()
    f = Fleet(2)
    for _ in range(WINDOW - 1):
        f.tick(reg, lambda v: W)
    assert f.telemetry == []
    f.tick(reg, lambda v: W)
    assert len(f.telemetry) == 1


def test_frames_are_attributed_to_the_version_that_processed_them():
    reg = _reg()
    f = Fleet(3, poll_every=1)
    for _ in range(WINDOW * 2):
        f.tick(reg, lambda v: W)
    assert f.frames_on("v1") == sum(w["frames"] for w in f.telemetry)
    assert f.frames_on("v-never") == 0
    # The registry now points at v2 and no robot has polled since: the
    # frames are still v1's.
    reg.models["v2"] = {"weights": W, "lineage": {}}
    reg.desired = "v2"
    for r in f.robots:
        r.poll_every = 10 ** 9
    before = f.frames_on("v1")
    for _ in range(WINDOW):
        f.tick(reg, lambda v: W)
    assert f.frames_on("v2") == 0
    assert f.frames_on("v1") == before + 3 * WINDOW


def test_a_fleet_converges_only_when_every_robot_has_the_new_version():
    reg = _reg()
    f = Fleet(4, poll_every=10)
    for _ in range(50):
        f.tick(reg, lambda v: W)
    assert f.converged("v1")
    reg.desired = "v2"
    reg.models["v2"] = {"weights": W, "lineage": {}}
    f.tick(reg, lambda v: W)
    assert not f.converged("v2")
    # Every robot on v2 converges; one robot left on v1 does not.
    for r in f.robots:
        r.version = "v2"
    assert f.converged("v2")
    f.robots[0].version = "v1"
    assert not f.converged("v2")


def test_the_monitor_refuses_to_fit_on_too_few_baseline_windows():
    """Seven windows are refused at a minimum of eight; eight are fitted."""
    for short in (3, 7):
        m = RateMonitor(min_baseline=8)
        try:
            m.fit([{"person_rate": 0.9}] * short)
        except ValueError:
            continue
        raise AssertionError("expected a refusal of %d windows" % short)
    RateMonitor(min_baseline=8).fit([{"person_rate": 0.9}] * 8)
    # The minimum is the one configured.
    RateMonitor(min_baseline=4).fit([{"person_rate": 0.9}] * 4)
    with pytest.raises(ValueError):
        RateMonitor(min_baseline=12).fit([{"person_rate": 0.9}] * 11)


def test_the_monitor_fits_the_baseline_mean_and_its_sample_deviation():
    """Seven windows at 1 and one at 9: mean 2 (the median is 1), sample
    variance (7 x 1 + 49) / 7 = 8 (the population variance is 7)."""
    m = RateMonitor(k_sigma=3.0, min_baseline=8)
    mu, sd = m.fit([{"person_rate": r} for r in [1.0] * 7 + [9.0]])
    assert mu == 2.0
    assert abs(sd * sd - 8.0) < 1e-12
    assert abs(m.threshold() - (2.0 - 3.0 * sd)) < 1e-12
    # The fit reads every window it is given, not only the first
    # `min_baseline`, and reads the configured field.
    assert RateMonitor(min_baseline=4).fit(
        [{"person_rate": r} for r in [1.0] * 7 + [9.0]])[0] == 2.0
    assert RateMonitor(min_baseline=8, field="person_rate_oracle").fit(
        [{"person_rate": 0.0, "person_rate_oracle": r}
         for r in [1.0] * 7 + [9.0]])[0] == 2.0


def test_the_monitor_needs_consecutive_windows_so_one_dip_is_not_an_alert():
    m = RateMonitor(k_sigma=1.0, consecutive=2)
    m.fit([{"person_rate": 0.90 + 0.01 * (i % 3)} for i in range(10)])
    assert m.observe({"person_rate": 0.0}) is False
    assert m.observe({"person_rate": 0.0}) is True
    # The run still holds on the next window below, and ends on one above.
    assert m.observe({"person_rate": 0.0}) is True
    assert m.observe({"person_rate": 0.95}) is False


def test_a_recovering_window_resets_the_run_so_alerts_need_a_real_streak():
    m = RateMonitor(k_sigma=1.0, consecutive=2)
    m.fit([{"person_rate": 0.90 + 0.01 * (i % 3)} for i in range(10)])
    assert m.observe({"person_rate": 0.0}) is False
    assert m.observe({"person_rate": 0.95}) is False
    assert m.observe({"person_rate": 0.0}) is False


# --- the confidence row, which nothing published and nothing read -----------
#
# `mean_conf` belongs to the class of computed-but-unpublished values.
# Everything that reaches results/, the README, SECURITY.md or a test is
# defended; this row is computed every window by fleet/robot.py and read by
# nothing, so an edit to it would be silent. A row nothing reads is still a
# row a monitor could be built on, and the two tests below pin the two things
# about it that a plausible wrong version gets wrong: what it averages over, and whether an
# abstention is still an object that was looked at.
#
# The denominator is the whole risk, so the state is chosen to have four
# different candidates for it: objects, frames, robots and ticks are four
# distinct numbers here, and the test asserts that they differ. A run where
# two of them agreed could not tell the right divisor from the wrong one.


def _replayed_confidences(n_robots, ticks, weights, abstain_below=0.0):
    """Every per-object confidence a fleet of this shape would see.

    Independent of Fleet.tick and of Robot.step, and that independence
    matters: it goes to trainer.predict directly over the same episodes, so a
    test built on it fails when the accumulator is wrong instead of agreeing
    with it. A fresh Fleet is built for the episodes alone and is never
    ticked.
    """
    fresh = Fleet(n_robots, poll_every=1)
    return [predict(weights, feats, abstain_below)[1]
            for r in fresh.robots
            for frame in r.episode[:ticks]
            for feats, _label in frame]


def test_the_mean_confidence_row_averages_over_objects_and_not_over_frames():
    """mean_conf is per object looked at, not per frame and not per robot."""
    reg = _reg()
    f = Fleet(3, poll_every=1)
    for _ in range(WINDOW):
        f.tick(reg, lambda v: W)
    row = f.telemetry[0]

    # The state has four candidate denominators and they are all different.
    # Measured off the row rather than typed, so this keeps its meaning if
    # WINDOW or the scene size changes.
    assert len({row["objects"], row["frames"], len(f.robots), WINDOW}) == 4

    confs = _replayed_confidences(3, WINDOW, W)
    assert len(confs) == row["objects"]
    # APPROX, and the tolerance is the evidence rather than a concession. The
    # fleet sub-totals each frame inside Robot.step and adds that to the
    # window, and this replay adds 450 terms in one sequence; float addition
    # is not associative, so two correct routes to the same mean differ in the
    # last bits. Demanding equality would have forced this test to reproduce
    # the accumulator's grouping, which is the thing it is supposed to check
    # from the outside. Every denominator this test refuses is out by a factor
    # of six or more, so 1e-12 separates them all.
    assert row["mean_conf"] == pytest.approx(sum(confs) / len(confs), rel=1e-12)

    # Say what it refuses. Dividing the same sum by frames gives more than a
    # different number: it leaves the range a confidence can occupy at all:
    # predict() returns a max softmax over N_CLASSES, so a mean of them lies
    # in [1/N_CLASSES, 1] and this one does.
    assert 1.0 / N_CLASSES <= row["mean_conf"] <= 1.0
    assert row["conf_sum"] / row["frames"] > 1.0


def test_an_abstention_is_still_an_object_the_fleet_looked_at():
    """Abstaining does not remove a frame's objects from the denominator.

    The tempting wrong version divides by the objects that got a prediction,
    which reads as "mean confidence of the calls we made" and would make the
    row rise the moment the fleet grew cautious, which is backwards, since
    abstention is what a low confidence CAUSES. The state is one where the two
    denominators cannot agree: some objects abstain and not all of them do.
    """
    reg = _reg()
    f = Fleet(3, poll_every=1)
    for _ in range(WINDOW):
        f.tick(reg, lambda v: W, abstain_below=0.4)
    row = f.telemetry[0]
    assert 0 < row["abstained"] < row["objects"]

    confs = _replayed_confidences(3, WINDOW, W, abstain_below=0.4)
    assert row["mean_conf"] == pytest.approx(sum(confs) / len(confs), rel=1e-12)
    # The wrong denominator, named so it cannot be reintroduced unnoticed.
    # The tolerance is the same one, so this is not a near miss passing as a
    # difference: it is out by the abstention rate, which line 1 proved is
    # neither zero nor everything.
    assert row["mean_conf"] != pytest.approx(
        sum(confs) / (len(confs) - row["abstained"]), rel=1e-12)


def test_an_unfitted_monitor_says_it_must_be_fitted():
    """Observing before fitting is refused by name."""
    with pytest.raises(ValueError, match="fit the monitor"):
        RateMonitor().observe({"person_rate": 0.1})
