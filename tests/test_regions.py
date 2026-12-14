import inspect

import pytest

from experiments import m1_rollback as m1
from experiments import m7_regions as m7
from fleet.network import CONTROL, Network
from fleet.robot import Fleet
from registry import lineage
from registry.audit import AuditLog
from registry.replicated import Replica, ReplicatedRegistry
from registry.store import GateRefusal, Registry


def _reg(*versions):
    """A registry holding each version registered and approved, the first
    one promoted, so a promote here goes through the real gate."""
    reg = Registry(AuditLog())
    for i, v in enumerate(versions):
        rec = lineage.make(dataset_manifest="d" * 64, code_sha="c" * 64,
                           config={"v": v}, container_digest="x" * 64,
                           artifact_sha="%02d" % i * 32, metrics={})
        reg.register(0, v, [[float(i)]], rec)
        reg.approve(0, v)
    reg.promote(0, versions[0])
    return reg


# --- the network ------------------------------------------------------------

def test_a_zero_latency_link_delivers_in_the_frame_it_was_sent():
    net = Network(1)
    net.send(5, CONTROL, "r0", "m")
    assert net.deliver(5) == [("r0", CONTROL, "m")]


def test_a_message_arrives_after_its_link_latency_and_not_before():
    net = Network(1, {"r0": 40})
    net.send(10, CONTROL, "r0", "m")
    assert net.deliver(49) == []
    assert net.deliver(50) == [("r0", CONTROL, "m")]
    # The acknowledgement direction of the link takes the same latency.
    net.send(60, "r0", CONTROL, "ack")
    assert net.deliver(99) == []
    assert net.deliver(100) == [(CONTROL, "r0", "ack")]


def test_an_acknowledgement_sent_while_a_frame_is_delivered_arrives_the_next_frame():
    """On a zero-latency link the change arrives in the frame it is sent and
    its acknowledgement, sent during that delivery, at the start of the next."""
    rr = ReplicatedRegistry(_reg("v1", "v2"), Network(1), ["r0"])
    rr.promote(0, "v2")
    rr.step(0)
    assert rr.replicas["r0"].desired == "v2"
    assert rr.acked["r0"] == 0
    rr.step(1)
    assert rr.acked["r0"] == rr.seq == 1

def test_a_partition_drops_messages_sent_or_due_while_the_link_is_down():
    net = Network(1, {"r0": 10})
    net.send(0, CONTROL, "r0", "in flight")
    net.partition("r0", 5, 20)
    # Due at 25, after the link is back, so only the send-time check drops it.
    net.send(15, CONTROL, "r0", "sent while down")
    net.send(20, CONTROL, "r0", "after")
    assert net.deliver(100) == [("r0", CONTROL, "after")]
    assert net.dropped == 2
    # The same holds for acknowledgements, from the region to the control plane.
    back = Network(1, {"r0": 10})
    back.send(0, "r0", CONTROL, "ack in flight")
    back.partition("r0", 5, 20)
    back.send(15, "r0", CONTROL, "ack sent while down")
    back.send(20, "r0", CONTROL, "ack after")
    assert back.deliver(100) == [(CONTROL, "r0", "ack after")]
    assert back.dropped == 2


def test_a_partition_of_one_region_leaves_the_others_up():
    net = Network(1)
    net.partition("r1", 0, 100)
    net.send(0, CONTROL, "r0", "a")
    net.send(0, CONTROL, "r1", "b")
    net.send(0, "r1", CONTROL, "ack")
    assert net.deliver(0) == [("r0", CONTROL, "a")]


def test_a_delay_applies_only_to_messages_sent_during_it():
    net = Network(1)
    net.delay("r0", 0, 1, 300)
    net.send(0, CONTROL, "r0", "delayed")
    net.send(1, CONTROL, "r0", "not")
    net.send(0, CONTROL, "r1", "other region")
    assert net.deliver(299) == [("r1", CONTROL, "other region"), ("r0", CONTROL, "not")]
    assert net.deliver(300) == [("r0", CONTROL, "delayed")]


def test_the_same_seed_loses_the_same_messages_and_another_seed_does_not():
    def lost(seed):
        net = Network(seed, loss=0.5)
        return [net.send(i, CONTROL, "r0", i) for i in range(200)]
    assert lost(3) == lost(3)
    assert lost(3) != lost(4)
    assert 0 < lost(3).count(False) < 200


# --- the replicas -------------------------------------------------------------

def test_an_ordered_replica_ignores_a_message_older_than_the_one_it_holds():
    rep = Replica("r0", 3, "v1")
    assert rep.receive(10, 2, "v2") is False
    assert (rep.seq, rep.desired) == (3, "v1")
    assert rep.receive(11, 4, "v3") is True
    assert rep.desired == "v3"


def test_an_ordered_replica_does_not_reapply_a_resend_of_the_change_it_holds():
    """A resend of the same sequence number is the normal retry path."""
    rep = Replica("r0", 3, "v1")
    assert rep.receive(10, 3, "v1") is False
    assert rep.history == [(0, 3, "v1")]


def test_an_arrival_order_replica_applies_whatever_arrives_last():
    rep = Replica("r0", 3, "v1", ordered=False)
    rep.receive(10, 2, "v2")
    assert (rep.seq, rep.desired) == (2, "v2")
    rep.receive(11, 2, "v2b")
    assert (rep.seq, rep.desired) == (2, "v2b")
    rep.receive(12, 5, "v5")
    assert (rep.seq, rep.desired) == (5, "v5")


def test_robots_read_their_own_region_s_replica():
    rr = ReplicatedRegistry(_reg("v1", "v2"), Network(1), ["r0", "r1"])
    rr.replicas["r1"].desired = "v2"
    fleet = Fleet(4)
    seen = {r.id: rr.desired_for(r) for r in fleet.robots}
    assert seen == {0: "v1", 1: "v2", 2: "v1", 3: "v2"}


def test_a_change_reaches_every_region_after_its_latency():
    net = Network(1, {"r0": 0, "r1": 30})
    rr = ReplicatedRegistry(_reg("v1", "v2"), net, ["r0", "r1"])
    rr.promote(0, "v2")
    for clock in range(30):
        rr.step(clock)
    assert rr.replicas["r0"].desired == "v2"
    assert rr.replicas["r1"].desired == "v1"
    rr.step(30)
    assert rr.replicas["r1"].desired == "v2"


def test_a_lost_change_is_resent_until_the_region_acknowledges_it():
    net = Network(1)
    rr = ReplicatedRegistry(_reg("v1", "v2"), net, ["r0"], retry_every=30)
    net.partition("r0", 0, 1)
    rr.promote(0, "v2")
    rr.step(0)
    assert rr.replicas["r0"].desired == "v1"
    for clock in range(1, 30):
        rr.step(clock)
    assert rr.replicas["r0"].desired == "v1"
    for clock in range(30, 33):
        rr.step(clock)
    assert rr.replicas["r0"].desired == "v2"
    assert rr.acked["r0"] == rr.seq


def test_a_region_that_acknowledged_is_not_sent_the_change_again():
    net = Network(1)
    rr = ReplicatedRegistry(_reg("v1", "v2"), net, ["r0"], retry_every=30)
    rr.promote(0, "v2")
    for clock in range(200):
        rr.step(clock)
    assert net.sent == 2          # the change and its acknowledgement


def test_the_control_plane_stops_resending_once_it_holds_the_acknowledgement():
    """On a link whose round trip is longer than the resend interval the
    change goes out again while its acknowledgement is on the way, and never
    after the control plane holds it; a later acknowledgement of an older
    state starts the resend again."""
    net = Network(1, {"r0": 120})
    rr = ReplicatedRegistry(_reg("v1", "v2"), net, ["r0"], retry_every=30)
    sends, real = [], net.send

    def send(clock, src, dst, payload):
        if src == CONTROL:
            sends.append(clock)
        return real(clock, src, dst, payload)
    net.send = send
    rr.promote(0, "v2")
    held = None
    for clock in range(600):
        rr.step(clock)
        if held is None and rr.acked["r0"] == rr.seq:
            held = clock
    assert held == 240
    assert len(sends) > 1
    assert max(sends) < held
    # A later acknowledgement of an older state starts the resend again.
    before = len(sends)
    net.send(600, "r0", CONTROL, rr.seq - 1)
    for clock in range(600, 1000):
        rr.step(clock)
    assert len(sends) > before and min(sends[before:]) >= 600, sends[before:]


def test_the_control_plane_resends_to_each_region_on_its_own_acknowledgement():
    """Each region gets the change again every `retry_every` frames until the
    control plane holds that region's acknowledgement, and nothing after."""
    net = Network(1, {"r0": 120, "r1": 120, "r2": 10})
    net.partition("r1", 0, 400)
    rr = ReplicatedRegistry(_reg("v1", "v2"), net, ["r0", "r1", "r2"], retry_every=30)
    sends, real = {"r0": [], "r1": [], "r2": []}, net.send

    def send(clock, src, dst, payload):
        if src == CONTROL:
            sends[dst].append(clock)
        return real(clock, src, dst, payload)
    net.send = send
    rr.promote(0, "v2")
    held = {}
    for clock in range(1000):
        rr.step(clock)
        for r in rr.regions:
            if r not in held and rr.acked[r] == rr.seq:
                held[r] = clock
    # r1's first send after the partition ends is at 420, the first multiple
    # of 30 not before 400; its round trip is 240.
    assert held == {"r0": 240, "r1": 660, "r2": 20}, held
    for r in rr.regions:
        assert max(sends[r]) < held[r], (r, sends[r])
        assert all(b - a == 30 for a, b in zip(sends[r], sends[r][1:])), (r, sends[r])


def test_an_ordered_replica_acknowledges_the_sequence_it_holds():
    """A stale message is ignored and answered with the replica's own,
    higher sequence, not the message's."""
    net = Network(1)
    rr = ReplicatedRegistry(_reg("v1", "v2"), net, ["r0"], retry_every=30)
    rr.promote(0, "v2")
    rr.step(0)
    rr.step(1)
    assert rr.acked["r0"] == 1
    net.send(2, CONTROL, "r0", (0, "v1"))
    rr.step(2)
    rr.step(3)
    assert rr.replicas["r0"].desired == "v2"
    assert rr.acked["r0"] == 1


def test_a_replicated_rollback_goes_through_the_registry_and_its_audit_log():
    """The rollback is the registry's own: recorded as the incident
    responder's, outside the gate, on an intact chain."""
    reg = _reg("v1", "v2")
    rr = ReplicatedRegistry(reg, Network(1), ["r0"])
    rr.promote(0, "v2")
    rr.rollback(5, "v1", "drift")
    last = reg.audit.entries[-1]
    assert (last["clock"], last["actor"], last["action"]) == \
        (5, "incident-responder", "rollback")
    assert last["payload"]["version"] == "v1"
    assert last["payload"]["gate"] == "bypassed-by-design"
    assert reg.audit.verify()[0]
    assert reg.desired == "v1"


def test_the_loss_draw_on_one_link_does_not_depend_on_another_being_down():
    """The k-th message meets the same draw whether or not another region's
    link is partitioned, so the healthy link loses the same messages."""
    def healthy(partitioned):
        net = Network(7, loss=0.5)
        if partitioned:
            net.partition("r1", 0, 1000)
        got = []
        for clock in range(60):
            net.send(clock, CONTROL, "r0" if clock % 2 else "r1", clock)
            got += [p for dst, _, p in net.deliver(clock) if dst == "r0"]
        return got
    assert healthy(False) == healthy(True)
    assert 0 < len(healthy(True)) < 30


def test_a_run_that_ends_inside_a_relapse_is_not_reported_converged():
    """converged_at_end reads the fleet when the run stops: here the late
    stale promote has put robots back on the bad model and its repair is
    still on the way."""
    r = m7.run(latency=120, promote_delay=600, ordered=False, horizon=400)
    assert r["replica_relapse_frames"]["r2"] > 0
    assert not r["converged_at_end"]


def test_an_m7_run_with_no_alert_reports_why_and_no_figures(monkeypatch):
    monkeypatch.setattr(m7, "MAX_FRAMES", 300)
    r = m7.run(corrupt_fraction=0.0)
    assert r == {"unmeasured": m7.NO_ALERT}


def test_each_published_m1_verdict_comes_from_the_run_it_names(monkeypatch):
    """"one region" is the one-region run's verdict and "three regions" the
    three-region run's."""
    monkeypatch.setattr(m7, "run", lambda n_regions=3, **kw: {
        "n": n_regions, "inputs": {"n_regions": n_regions, "n_robots": 8,
                                   "robots_per_region": [3, 3, 2][:n_regions],
                                   "region_of_robot": [i % n_regions for i in range(8)]}})
    monkeypatch.setattr(m7.m1_rollback, "run", lambda: {})
    monkeypatch.setattr(m7, "matches_m1", lambda r, m1: r["n"])
    monkeypatch.setattr(m7, "row", lambda r, **keys: keys)
    assert m7.full()["reproduces_m1"] == {"one_region": 1, "three_regions": 3}


def test_a_replica_that_went_back_is_sent_the_current_state_again():
    """An acknowledgement carries the sequence the replica now holds, so a
    replica that applied a stale message reads as behind and is resent."""
    net = Network(1)
    rr = ReplicatedRegistry(_reg("v1", "v2"), net, ["r0"], retry_every=30,
                            ordered=False)
    rr.promote(0, "v2")
    rr.step(0)
    rr.rollback(1, "v1", "test")
    rr.step(1)
    net.send(2, CONTROL, "r0", (1, "v2"))
    rr.step(2)
    assert rr.replicas["r0"].desired == "v2"
    for clock in range(3, 40):
        rr.step(clock)
    assert rr.replicas["r0"].desired == "v1"


def test_a_partitioned_region_catches_up_when_the_link_returns():
    net = Network(1, {"r0": 10})
    rr = ReplicatedRegistry(_reg("v1", "v2"), net, ["r0"], retry_every=30)
    net.partition("r0", 0, 500)
    rr.promote(0, "v2")
    for clock in range(500):
        rr.step(clock)
    assert rr.replicas["r0"].desired == "v1"
    for clock in range(500, 560):
        rr.step(clock)
    assert rr.replicas["r0"].desired == "v2"


def test_a_replicated_promote_still_goes_through_the_gate():
    reg = Registry(AuditLog())
    reg.models["v1"] = {"weights": [], "lineage": {}}
    net = Network(1)
    rr = ReplicatedRegistry(reg, net, ["r0"])
    with pytest.raises(GateRefusal, match="lineage"):
        rr.promote(0, "v1")
    assert rr.seq == 0
    assert net.sent == 0


# --- what M7 counts ---------------------------------------------------------

def test_relapses_counts_the_frames_a_replica_held_the_bad_version_again():
    history = [(0, 0, "v1"), (100, 1, "v2"), (200, 2, "v1"),
               (250, 1, "v2"), (270, 3, "v1")]
    assert m7.relapses(history, 200, 1000, "v1", "v2") == (1, 20)
    assert m7.relapses(history[:4], 200, 1000, "v1", "v2") == (1, 750)
    assert m7.relapses(history, 100, 1000, "v1", "v2") == (1, 20)
    assert m7.relapses(history[:3], 200, 1000, "v1", "v2") == (0, 0)
    twice = history[:4] + [(260, 1, "v2"), (270, 3, "v1")]
    assert m7.relapses(twice, 200, 1000, "v1", "v2") == (1, 20)


@pytest.mark.parametrize("n_regions", [1, 3])
def test_m7_without_faults_reproduces_m1_exactly(n_regions):
    """The replicated fleet is M1's fleet before any fault is added."""
    base = m1.run()
    r = m7.run(n_regions=n_regions)
    for k in ("detect", "decide", "converge", "total"):
        assert r["window_clock_frames"][k] == base["window_clock_frames"][k]
    assert r["fleet_frames_on_bad_model"] == base["fleet_frames_on_bad_model"]
    assert r["relapse_frames"] == 0
    assert m7.matches_m1(r, base)


def test_matches_m1_refuses_a_run_that_differs_in_any_one_figure():
    base = m1.run()
    r = m7.run(n_regions=1)
    for k in ("detect", "decide", "converge", "total"):
        moved = dict(r, window_clock_frames=dict(r["window_clock_frames"]))
        moved["window_clock_frames"][k] += 1
        assert not m7.matches_m1(moved, base), k
    assert not m7.matches_m1(dict(r, fleet_frames_on_bad_model=0), base)
    assert not m7.matches_m1(dict(r, relapse_frames=1), base)
    assert not m7.matches_m1({"unmeasured": m7.NO_ALERT}, base)


def test_a_stale_promote_undoes_a_rollback_only_on_an_arrival_order_replica():
    ordered = m7.run(latency=120, promote_delay=600)
    arrival = m7.run(latency=120, promote_delay=600, ordered=False)
    assert sum(ordered["replica_relapses"].values()) == 0
    assert ordered["relapse_frames"] == 0
    assert sum(arrival["replica_relapses"].values()) == 1
    assert arrival["replica_relapse_frames"]["r2"] > 0
    # The acknowledgement still carries the stale state, so the resend
    # repairs it within about two link latencies.
    assert arrival["replica_relapse_frames"]["r2"] <= 2 * 120
    assert arrival["relapse_frames"] > 0
    assert arrival["fleet_frames_on_bad_model"] > \
        ordered["fleet_frames_on_bad_model"]
    assert arrival["converged_at_end"]


def test_an_arrival_order_relapse_lasts_up_to_two_latencies_plus_the_resend_interval():
    """On a short link the relapse outlasts two link latencies, because the
    control plane resends only once its resend interval has passed since its
    last send, and it is repaired within two latencies plus that interval."""
    from registry import replicated
    arrival = m7.run(latency=2, promote_delay=126, ordered=False)
    frames = arrival["replica_relapse_frames"]["r2"]
    assert 2 * 2 < frames <= 2 * 2 + replicated.RETRY_EVERY, frames
    assert arrival["converged_at_end"]


def test_on_a_lossy_link_an_arrival_order_relapse_can_last_to_the_end_of_the_run():
    """With messages lost, the stale promote's relapse on the arrival-order
    replica is never repaired: a run three thousand frames longer holds the
    region on the bad model for exactly three thousand frames more, in the
    same one relapse. The ordered replica on the same seed does not relapse."""
    knobs = dict(latency=120, promote_delay=600, loss=0.3, net_seed=4)
    short = m7.run(ordered=False, horizon=3000, **knobs)
    long = m7.run(ordered=False, horizon=6000, **knobs)
    ordered = m7.run(horizon=3000, **knobs)
    assert long["messages_dropped"] > 0
    assert short["replica_relapses"] == long["replica_relapses"] == {"r0": 0, "r1": 0, "r2": 1}
    assert short["replica_relapse_frames"]["r2"] > 2 * 120
    assert long["replica_relapse_frames"]["r2"] - short["replica_relapse_frames"]["r2"] == 3000
    assert not short["converged_at_end"] and not long["converged_at_end"]
    assert sum(ordered["replica_relapses"].values()) == 0 and ordered["converged_at_end"]


def test_a_partition_over_the_rollback_holds_its_region_until_it_ends():
    r = m7.run(latency=10, partition=500)
    clean = m7.run(latency=10)
    assert r["window_clock_frames"]["converge"] >= 500
    assert r["rollback_applied_after"]["r2"] >= 500
    assert r["rollback_applied_after"]["r2"] <= 500 + 10 + m7.RETRY_EVERY
    assert r["rollback_applied_after"]["r0"] < 500
    assert r["fleet_frames_on_bad_model"] > clean["fleet_frames_on_bad_model"]


def test_a_lost_rollback_is_repaired_by_the_resend():
    r = m7.run(latency=10, loss=0.5)
    assert r["messages_dropped"] > 0
    assert r["converged_at_end"]
    assert all(v is not None for v in r["rollback_applied_after"].values())


def test_a_promote_lost_to_a_whole_region_keeps_its_robots_off_the_bad_model():
    clean = m7.run(latency=10)
    lossy = m7.run(latency=10, loss=0.5)
    assert clean["robots_that_ran_bad_model"] == 8
    assert lossy["robots_that_ran_bad_model"] < 8
    assert lossy["fleet_frames_on_bad_model"] < \
        clean["fleet_frames_on_bad_model"]


def test_m7_replays_exactly_from_its_seed():
    """The other seed must change what happened, not only the recorded
    inputs, so the comparison leaves the inputs out."""
    def outcome(r):
        return {k: v for k, v in r.items() if k != "inputs"}
    assert m7.run(latency=10, loss=0.3) == m7.run(latency=10, loss=0.3)
    assert outcome(m7.run(latency=10, loss=0.3)) != \
        outcome(m7.run(latency=10, loss=0.3, net_seed=8))


def test_an_unconverged_m7_run_reports_why_and_no_figures(monkeypatch):
    monkeypatch.setattr(m7, "MAX_FRAMES", 300)
    r = m7.run(n_regions=3, partition=5000)
    assert r == {"unmeasured": m7.NO_CONVERGE}
    row = m7.row(r, partition=5000)
    assert row["unmeasured"] == m7.NO_CONVERGE
    for figure in ("detect", "converge", "fleet_frames_on_bad_model", "relapse_frames",
                   "replica_relapses", "replica_relapse_frames",
                   "robots_that_ran_bad_model"):
        assert row[figure] is None, figure


def test_the_relapse_count_is_every_frame_a_robot_ran_the_bad_model_after_converging():
    """At a horizon that ends part-way through a window, the relapse count
    is the arrival-order run's frames on the bad model less the ordered
    run's, which never relapses."""
    arrival = m7.run(latency=120, promote_delay=600, ordered=False, horizon=410)
    ordered = m7.run(latency=120, promote_delay=600, ordered=True, horizon=410)
    assert arrival["relapse_frames"] > 0
    assert arrival["relapse_frames"] == \
        arrival["fleet_frames_on_bad_model"] - ordered["fleet_frames_on_bad_model"]


def test_an_m7_run_with_no_baseline_reports_that_reason(monkeypatch):
    monkeypatch.setattr(m7, "fit_on_full_windows", lambda *a, **kw: None)
    assert m7.run() == {"unmeasured": m7.NO_BASELINE}


@pytest.mark.parametrize("sweep", ["latency_sweep", "partition_sweep", "loss_sweep", "promote_delay_sweep"])
def test_the_deriver_refuses_an_m7_row_with_no_figures(monkeypatch, sweep):
    """Each row of the sweep in turn, the first and the last included."""
    from scripts import check_readme_numbers as deriver
    real = deriver.load
    rows = len(real("m7_regions.json")[sweep])
    assert rows >= 2
    for index in range(rows):
        def load(name, index=index):
            data = real(name)
            if name == "m7_regions.json":
                data[sweep][index] = dict(data[sweep][index], unmeasured=m7.NO_CONVERGE)
            return data
        monkeypatch.setattr(deriver, "load", load)
        with pytest.raises(SystemExit, match="an M7 %s row reports no figures" % sweep):
            deriver.figures()


def test_run_all_refuses_an_argument_it_does_not_know(monkeypatch):
    from scripts import run_all
    calls = []
    monkeypatch.setattr(run_all, "main", lambda: calls.append("main"))
    monkeypatch.setattr(run_all, "check", lambda: calls.append("check"))
    for wrong in (["--chek"], ["check"], ["--check=1"], ["--check", "x"]):
        with pytest.raises(SystemExit, match="takes no argument or --check"):
            run_all.entry(wrong)
    assert calls == []
    run_all.entry(["--check"])
    run_all.entry([])
    assert calls == ["check", "main"]


def test_m7_is_one_of_the_files_run_all_writes(monkeypatch):
    from experiments import (m2_monitoring, m3_lineage, m4_reproducibility,
                             m5_governance, m6_canary)
    from scripts import run_all
    calls = []
    monkeypatch.setattr(m7, "full", lambda: calls.append("m7") or {})
    monkeypatch.setattr(m1, "full", lambda: {})
    monkeypatch.setattr(m1, "unmeasured", lambda out: None)
    for mod in (m2_monitoring, m3_lineage, m4_reproducibility,
                m5_governance):
        monkeypatch.setattr(mod, "run", lambda: {})
    monkeypatch.setattr(m6_canary, "full", lambda: {})
    assert "m7_regions.json" in [n for n, _ in run_all.compute()]
    assert calls == ["m7"]
    written = []
    monkeypatch.setattr(run_all, "write", lambda name, payload: written.append(name))
    run_all.main()
    assert written == ["m1_rollback.json", "m2_monitoring.json", "m3_lineage.json",
                       "m4_reproducibility.json", "m5_governance.json", "m6_canary.json",
                       "m7_regions.json"]


def test_a_row_reports_each_figure_of_the_run_it_was_given():
    r = m7.run(latency=120, promote_delay=600, ordered=False)
    w = r["window_clock_frames"]
    assert len({w["detect"], w["decide"], w["converge"], w["total"]}) == 4
    assert len({r["fleet_frames_on_bad_model"], r["relapse_frames"],
                r["robots_that_ran_bad_model"]}) == 3
    assert m7.row(r, latency=120, promote_delay=600, ordered=False) == {
        "latency": 120, "promote_delay": 600, "ordered": False,
        "detect": w["detect"], "converge": w["converge"],
        "fleet_frames_on_bad_model": r["fleet_frames_on_bad_model"],
        "relapse_frames": r["relapse_frames"],
        "robots_that_ran_bad_model": r["robots_that_ran_bad_model"],
        "replica_relapses": 1, "replica_relapse_frames": 240,
        "rollback_applied_after": r["rollback_applied_after"],
        "messages_dropped": r["messages_dropped"], "unmeasured": None}
    lossy = m7.run(latency=10, loss=0.5)
    assert lossy["messages_dropped"] > 0
    assert m7.row(lossy, latency=10, loss=0.5)["messages_dropped"] == lossy["messages_dropped"]


def test_a_row_adds_the_relapses_of_every_region():
    r = {"window_clock_frames": {"detect": 1, "converge": 2},
         "fleet_frames_on_bad_model": 3, "relapse_frames": 4,
         "robots_that_ran_bad_model": 5,
         "replica_relapses": {"r0": 1, "r1": 2},
         "replica_relapse_frames": {"r0": 10, "r1": 25},
         "rollback_applied_after": {}, "messages_dropped": 0}
    out = m7.row(r)
    assert (out["replica_relapses"], out["replica_relapse_frames"]) == (3, 35)


def test_each_sweep_runs_on_the_knobs_its_rows_and_inputs_name(monkeypatch):
    calls = []

    def run(**kw):
        calls.append(kw)
        return {"unmeasured": "x",
                "inputs": {"n_regions": kw.get("n_regions", 3), "n_robots": 8,
                           "robots_per_region": [3, 3, 2],
                           "region_of_robot": [i % 3 for i in range(8)]}}
    defaults = {n: p.default
                for n, p in inspect.signature(m7.run).parameters.items()}
    monkeypatch.setattr(m7, "run", run)
    monkeypatch.setattr(m7.m1_rollback, "run", lambda: {"unmeasured": "x"})
    out = m7.full()
    assert calls == (
        [{"n_regions": 1}, {"n_regions": 3}]
        + [{"latency": l} for l in (0, 10, 40, 120, 240)]
        + [{"latency": 10, "loss": p} for p in (0.1, 0.3, 0.5)]
        + [{"latency": 10, "partition": p} for p in (0, 250, 500, 1000, 2000)]
        + [{"latency": l, "promote_delay": d, "ordered": o}
           for l in (10, 120) for d in (60, 120, 180, 360, 600)
           for o in (True, False)])
    rows = (out["latency_sweep"] + out["loss_sweep"] + out["partition_sweep"]
            + out["promote_delay_sweep"])
    for made, call in zip(rows, calls[2:]):
        knobs = {k: v for k, v in made.items() if k in call}
        assert knobs == {k: v for k, v in call.items()
                         if k != "latency" or "latency" in made}, (made, call)
    # What the published inputs say every run used is what run() defaults to.
    assert out["inputs"]["sweep_latency"] == 10
    for name in ("retry_every", "net_seed", "horizon"):
        assert out["inputs"][name] == defaults[name], name
    assert (defaults["n_regions"], defaults["n_robots"]) == (3, 8)


def test_the_comparison_with_m1_is_no_when_m1_was_not_measured():
    r = m7.run(n_regions=1)
    # The same figures as the run, so only the unmeasured mark can make it no.
    m1 = {"unmeasured": m7.NO_ALERT, "window_clock_frames": r["window_clock_frames"],
          "fleet_frames_on_bad_model": r["fleet_frames_on_bad_model"]}
    assert r["relapse_frames"] == 0
    assert m7.matches_m1(r, m1) is False


def test_another_fleet_seed_changes_what_happened():
    def outcome(r):
        return {k: v for k, v in r.items() if k != "inputs"}
    assert outcome(m7.run(latency=10, loss=0.3)) != \
        outcome(m7.run(latency=10, loss=0.3, fleet_seed=901))


def test_a_message_from_a_region_meets_the_loss_draw_too():
    net = Network(3, loss=0.5)
    got = [net.send(i, "r0", CONTROL, i) for i in range(200)]
    assert 0 < got.count(False) < 200


def test_a_region_that_stays_behind_is_resent_to_once_an_interval():
    net = Network(1)
    net.partition("r0", 0, 1000)
    rr = ReplicatedRegistry(_reg("v1", "v2"), net, ["r0"], retry_every=30)
    sends, real = [], net.send

    def send(clock, src, dst, payload):
        sends.append(clock)
        return real(clock, src, dst, payload)
    net.send = send
    rr.promote(0, "v2")
    for clock in range(100):
        rr.step(clock)
    assert sends == [0, 30, 60, 90]


def test_messages_are_delivered_by_due_frame_and_in_send_order_within_one():
    net = Network(1, {"r0": 5, "r1": 0, "r2": 0})
    net.send(0, CONTROL, "r0", "due 5, sent first")
    net.send(3, CONTROL, "r1", "due 3")
    net.send(5, CONTROL, "r2", "due 5, sent second")
    assert [p for _, _, p in net.deliver(5)] == [
        "due 3", "due 5, sent first", "due 5, sent second"]
