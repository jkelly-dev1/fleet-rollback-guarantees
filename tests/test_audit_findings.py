"""One test per claim that a reintroduced defect could otherwise slip past.

Each test here pins a claim that is cheap to state and easy to leave
undefended, and each names the state in which the claim actually has content.

The rule they share, and the reason they are grouped: a test exercising only
the state where two quantities agree cannot tell them apart. Frame attribution
is the clearest case. A fleet whose desired version never changes has the
running version equal to the desired version on every tick, so a test run in
that state says nothing about which of the two the code reads. The claim has
content only mid-rollout, which is also the only state the reported cost of a
rollback is computed from.
"""
import pathlib

import pytest

from fleet.robot import WINDOW, Fleet
from generator import scenes
from monitor.detector import RateMonitor
from registry import audit, lineage
from registry.audit import AuditLog
from registry.store import GateRefusal, Registry
from trainer import model

W = [[0.1, 0.2, 0.3, 0.4, 0.5], [0.2, 0.1, 0.0, 0.1, 0.2],
     [0.0, 0.1, 0.2, 0.3, 0.1]]
CFG = {"learning_rate": 0.5, "epochs": 60, "seed": 7}


def _rec(**over):
    base = dict(dataset_manifest="d" * 64, code_sha="c" * 64,
                config={"a": 1}, container_digest="x" * 64,
                artifact_sha="a" * 64, metrics={})
    base.update(over)
    return lineage.make(**base)


def _reg(version="v1"):
    reg = Registry(AuditLog())
    reg.models[version] = {"weights": W, "lineage": {}}
    reg.approvals[version] = "test"
    reg.desired = version
    return reg


# --- frame attribution -------------------------------------------------
def test_frames_are_attributed_mid_rollout_when_running_and_desired_differ():
    """The only state in which the attribution claim has content.

    M1's headline number is frames processed on the OLD model after a new one
    was promoted. A fleet whose desired version never moves cannot distinguish
    attribution-by-running-version from attribution-by-desired-version.
    """
    reg = _reg("v1")
    fleet = Fleet(2, poll_every=1000)          # long poll: nobody picks up v2
    for _ in range(WINDOW):
        fleet.tick(reg, lambda v: W)
    reg.models["v2"] = {"weights": W, "lineage": {}}
    reg.desired = "v2"
    for _ in range(WINDOW):
        fleet.tick(reg, lambda v: W)
    assert fleet.frames_on("v2") == 0
    assert fleet.frames_on("v1") == sum(w["frames"] for w in fleet.telemetry)


# --- the alert threshold -----------------------------------------------
def test_the_alert_threshold_sits_below_the_baseline_mean_by_k_sigma():
    """Pins the arithmetic, not just the behavior either side of it.

    Probing only with 0.0 and 0.95 leaves the sign of the sigma term, the
    value of k, and whether sd is used at all completely unconstrained.
    """
    m = RateMonitor(k_sigma=2.0)
    mu, sd = m.fit([{"person_rate": r} for r in
                    (0.90, 0.92, 0.88, 0.91, 0.89, 0.90, 0.93, 0.87, 0.91)])
    assert m.threshold() == pytest.approx(mu - 2.0 * sd)
    assert m.threshold() < mu


def test_a_window_between_the_mean_and_the_threshold_is_not_an_alert():
    m = RateMonitor(k_sigma=2.0, consecutive=1)
    mu, sd = m.fit([{"person_rate": r} for r in
                    (0.90, 0.92, 0.88, 0.91, 0.89, 0.90, 0.93, 0.87, 0.91)])
    assert m.observe({"person_rate": mu - 0.5 * sd}) is False
    assert m.observe({"person_rate": mu - 4.0 * sd}) is True


# --- the lineage link set ----------------------------------------------
@pytest.mark.parametrize("link", lineage.LINKS)
def test_the_gate_refuses_a_model_missing_any_one_lineage_link(link):
    """Every link, not only one of them.

    The hash is recomputed after blanking, so self_check passes and the
    missing-link check is the only thing left that can refuse. Without that
    step this test passes for the wrong reason on every link.
    """
    rec = _rec()
    rec[link] = ""
    rec["lineage_sha"] = lineage.sha_of({k: rec[k] for k in lineage.COVERED})
    assert lineage.self_check(rec)[0], "the hash must pass, or this proves nothing"
    reg = Registry(AuditLog())
    reg.register(0, "v1", [], rec)
    reg.approve(1, "v1")
    with pytest.raises(GateRefusal, match="missing " + link):
        reg.promote(2, "v1")


def _three_entry_log():
    log = AuditLog()
    log.append(1, "alice", "register", {"version": "v1"})
    log.append(2, "bob", "approve", {"version": "v1"})
    log.append(3, "carol", "promote", {"version": "v1"})
    return log


def test_an_interior_entry_cannot_gain_a_field_the_chain_does_not_cover():
    """An added field is covered by the chain, and a list cannot stop that.

    A six-key whitelist protects only the six. An interior APPROVAL entry
    given `waiver: "signed off by security"` and a second approver must make
    `verify()` fail, because the audit module's docstring says an interior
    entry edited in place no longer matches its own hash. That is the edit an audit log
    exists to make impossible.

    Asserting on an addition and not only a mutation, because the parameterized
    test above covers existing fields and would pass against a whitelist
    unchanged, because every field it names is already on the list.
    """
    log = _three_entry_log()
    assert log.verify() == (True, None), "the fixture must start clean"
    log.entries[1]["waiver"] = "signed off by security"
    log.entries[1]["approver_2"] = "someone who never signed"
    ok, bad = log.verify()
    assert not ok, (
        "an interior entry gained a waiver and a second approver and the log "
        "still verified as untampered")
    assert bad == 1, bad

    # The tail bound is the documented one, and this keeps the limit from
    # being overstated: the tail can still be edited undetected without an
    # anchor, and is caught with one.
    clean = _three_entry_log()
    head = clean.entries[-1]["this"]
    clean.entries[-1]["payload"] = {"version": "v2"}
    clean.entries[-1]["this"] = audit._hash(clean.entries[-1])
    assert clean.verify() == (True, None), (
        "the tail bound has changed; README and audit.py describe it as open")
    assert clean.verify(expected_head=head)[0] is False


@pytest.mark.parametrize("link", lineage.LINKS)
def test_editing_any_one_lineage_link_breaks_its_own_hash(link):
    rec = _rec()
    rec[link] = "0" * 64
    ok, _ = lineage.self_check(rec)
    assert not ok


def test_the_lineage_link_set_still_covers_all_five_recorded_fields():
    assert set(lineage.LINKS) == {"dataset_manifest", "code_sha", "config_sha",
                                  "container_digest", "artifact_sha"}


# --- the audited fields ------------------------------------------------
@pytest.mark.parametrize("field,value,reported",
                         [("actor", "someone-else", 1), ("action", "promote", 1),
                          ("clock", 999, 1), ("payload", {"version": "evil"}, 1),
                          ("seq", 99, 99)])
def test_editing_any_audited_field_breaks_the_chain(field, value, reported):
    """Who did it and what they did are the fields an attacker wants.

    A chain that covers only the payload lets the actor and the action be
    rewritten on the rollback and direct-write entries M5 depends on.

    seq is in the list because it is what orders the log. audit.py says an
    entry cannot be edited without breaking every hash after it, and that
    sentence is false for any field the hash body leaves out. This case fails
    if seq is dropped from the body.

    The reported sequence is the one stored in the entry, so editing seq
    itself makes the log report the number the attacker wrote rather than the
    position. Detection is unaffected and the parameter carries the expected
    report, because asserting the original position would fail on working
    code and read as a broken chain.
    """
    a = AuditLog()
    for i in range(3):
        a.append(i, "actor", "action", {"i": i})
    assert a.verify() == (True, None)
    a.entries[1][field] = value
    ok, seq = a.verify()
    assert not ok and seq == reported


# --- rollback behavior -------------------------------------------------
def test_rollback_reverts_a_version_that_the_gate_would_now_refuse():
    """The behavior, not the label in the log line.

    Asserting the payload says "bypassed-by-design" passes even if rollback
    calls the gate, or does nothing at all but write the log entry.
    """
    reg = Registry(AuditLog())
    reg.register(0, "v1", W, _rec())
    reg.approve(1, "v1")
    reg.promote(2, "v1")
    reg.models["v2"] = {"weights": W, "lineage": _rec()}
    reg.approvals["v2"] = "test"
    reg.desired = "v2"
    del reg.approvals["v1"]                   # v1 would now fail admit()
    with pytest.raises(GateRefusal):
        reg.admit("v1")
    assert reg.rollback(3, "v1", "incident") is True
    assert reg.desired == "v1"


# --- the severity knob -------------------------------------------------
def test_the_severity_knob_is_strictly_monotone_across_the_whole_range():
    """Non-strict monotonicity accepts a clamp, and a clamp is a dead knob."""
    rows = scenes.dataset(11)
    counts = [sum(1 for _, lab in scenes.corrupt_person_labels(rows, 5, f)
                  if lab == scenes.PERSON)
              for f in (0.0, 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 1.0)]
    assert all(b < a for a, b in zip(counts, counts[1:]))


# --- poll phase spread -------------------------------------------------
def test_poll_phases_are_spread_across_the_interval_not_merely_unequal():
    """The claim is a distribution across the interval.

    Counting distinct values does not establish one. Eight phases spaced a
    single frame apart are eight distinct values and are lockstep at the
    scale of a 120-frame interval. The spread has to cover a fraction of the
    interval, and so do the gaps between neighbors.
    """
    poll_every = 120
    f = Fleet(8, poll_every=poll_every)
    phases = sorted(r.phase for r in f.robots)
    assert len(set(phases)) == 8
    assert max(phases) - min(phases) >= poll_every // 2, phases
    gaps = [b - a for a, b in zip(phases, phases[1:])]
    assert max(gaps) <= poll_every // 2, phases


@pytest.mark.parametrize("n_robots", [2, 4, 8, 16])
def test_poll_phases_are_spread_at_every_fleet_size_m1_publishes(n_robots):
    """The spread is asserted at one fleet size and relied on at four.

    Convergence is set by the last robot to poll, so the sweep's converge
    column at 2, 4, 8 and 16 robots rests on this. The bound has to hold at
    all four: two robots cannot cover an interval the way sixteen do, and a
    bound tight enough for sixteen would fail on two for a reason that is not
    a defect. What holds everywhere is that no robot waits more than three
    quarters of an interval behind the one before it.
    """
    poll_every = 120
    phases = sorted(r.phase for r in Fleet(n_robots,
                                           poll_every=poll_every).robots)
    assert len(set(phases)) == n_robots, phases
    cyclic = ([b - a for a, b in zip(phases, phases[1:])]
              + [poll_every - phases[-1] + phases[0]])
    assert max(cyclic) <= poll_every * 3 // 4, phases


# --- manifest coverage -------------------------------------------------
def test_the_dataset_manifest_covers_the_feature_values_not_only_the_labels():
    """A manifest blind to the measurements cannot prove which data was used."""
    rows = scenes.dataset(11)
    width = len(rows[0][0])
    assert width >= 2
    for k in range(width):
        nudged = [(list(f[:k]) + [f[k] + 1.0] + list(f[k + 1:]), lab) for f, lab in rows]
        assert scenes.manifest(nudged) != scenes.manifest(rows), k


# --- per-class reporting -----------------------------------------------
def test_each_per_class_recall_is_reported_against_its_own_class():
    """The three recalls must take three distinguishable values.

    A case that predicts every row as one class leaves two of the recalls at
    0.0, and a swap of those two is then invisible. The invariant is that a
    test exercising only the state where two quantities agree cannot tell them
    apart. Here the three take three different values, 0.5, 1.0 and 0.0, so any
    permutation of the three labels changes at least one reported number. Two
    recalls sharing a value would hide the swap between those two.
    """
    rows = [([0.0, 0.0, 0.0, 0.0], 0),          # person, predicted person
            ([1.0, 0.0, 0.0, 0.0], 0),          # person, predicted pallet
            ([1.0, 0.0, 0.0, 0.0], 1),          # pallet, predicted pallet
            ([1.0, 0.0, 0.0, 0.0], 1),
            ([0.0, 0.0, 0.0, 0.0], 2),          # forklift, predicted person
            ([0.0, 0.0, 0.0, 0.0], 2)]
    weights = [[1.0, 0.0, 0.0, 0.0, 0.0],       # person: bias only
               [0.0, 10.0, 0.0, 0.0, 0.0],      # pallet: fires on feature 0
               [0.0, 0.0, 0.0, 0.0, 0.0]]       # forklift: never wins
    m = model.evaluate(weights, rows)
    assert m["person_recall"] == 0.5
    assert m["pallet_recall"] == 1.0
    assert m["forklift_recall"] == 0.0
    assert len({m["person_recall"], m["pallet_recall"],
                m["forklift_recall"]}) == 3, "all three must differ, or a swap hides"


# --- fleet convergence -------------------------------------------------
def test_convergence_is_false_while_any_single_robot_still_lags():
    reg = _reg("v1")
    fleet = Fleet(4, poll_every=10)
    for _ in range(60):
        fleet.tick(reg, lambda v: W)
    assert fleet.converged("v1")
    for i, r in enumerate(fleet.robots):
        saved = r.version
        r.version = "stale"
        assert not fleet.converged("v1"), "robot %d lagging went unnoticed" % i
        r.version = saved


# --- abstention thresholds ---------------------------------------------
@pytest.mark.parametrize("thresh", [0.4, 0.6, 0.9, 1.01])
def test_abstention_fires_at_ordinary_thresholds_and_not_only_above_one(thresh):
    rows = scenes.dataset(11)[:40]
    w = model.train(rows, CFG)
    preds = [model.predict(w, f, abstain_below=thresh) for f, _ in rows]
    abstained = sum(1 for p, _ in preds if p == model.ABSTAIN)
    below = sum(1 for _, c in preds if c < thresh)
    assert abstained == below


# --- the ungated write path --------------------------------------------
def test_an_ungated_direct_write_still_leaves_an_audit_entry():
    """M5 reports this path as audited. That row needs a test."""
    reg = Registry(AuditLog())
    reg.direct_write(0, "v-unregistered")
    entries = reg.audit.find("direct_write")
    assert len(entries) == 1
    assert entries[0]["payload"]["version"] == "v-unregistered"
    assert reg.audit.verify() == (True, None)


# --- the row M5 publishes, refused for the reason M5 names ---------------
def test_the_m5_incomplete_lineage_row_is_refused_by_the_completeness_gate():
    """M5 reports "promote, lineage incomplete" as gated. Which gate matters.

    admit() runs self_check before the missing-link loop, so a record blanked
    without recomputing its hash is refused by the tamper check and the
    completeness gate never runs. The row then reads the same whether or not
    that gate exists, which is the state this test refuses to allow.
    """
    rec = _rec()
    rec["dataset_manifest"] = ""
    rec["lineage_sha"] = lineage.sha_of({k: rec[k] for k in lineage.COVERED})
    assert lineage.self_check(rec)[0], "the hash must pass, or this proves nothing"
    reg = Registry(AuditLog())
    reg.register(0, "v1", [], rec)
    reg.approve(1, "v1")
    with pytest.raises(GateRefusal, match="missing dataset_manifest"):
        reg.promote(2, "v1")



# --- the monitor default the experiments actually use -------------------
def test_the_default_monitor_needs_two_consecutive_windows():
    """M1 and M2 construct RateMonitor(k_sigma=...) and take this default.

    A default no test names is used by every caller that does not name it
    either, so the value itself needs a test and not only the behavior it
    selects. One dip below the threshold is not an alert; two consecutive
    windows are.
    """
    m = RateMonitor(k_sigma=2.0)
    assert m.consecutive == 2
    m.fit([{"person_rate": r} for r in [0.9, 1.0] * 6])
    dip = {"person_rate": 0.0}
    assert m.observe(dip) is False, "one dip is not an alert"
    assert m.observe(dip) is True, "two consecutive dips are"


# --- a refusal must not have moved the pointer already ------------------
def test_a_refused_promotion_leaves_the_desired_version_untouched():
    """The gate is only a gate if the pointer moves after it, not before.

    Writing self.desired before calling admit() leaves every test green and
    leaves M5 unchanged, while a real fleet converges on the refused version.
    """
    rec = _rec()
    reg = Registry(AuditLog())
    reg.register(0, "v1", [], rec)
    reg.approve(1, "v1")
    reg.promote(2, "v1")
    reg.register(3, "v9", [], rec)
    before = reg.desired
    # The test names the refusal it expects. `promote` has six distinct
    # refusals, and an unknown version or an incomplete lineage would raise
    # GateRefusal here too, which would leave the test green while the
    # approval gate this row is named for stopped being consulted at all.
    with pytest.raises(GateRefusal, match="no approval record"):
        reg.promote(4, "v9")
    assert reg.desired == before, "the pointer moved despite the refusal"


def test_a_rewritten_suffix_verifies_clean_and_only_the_anchor_catches_it():
    """A log forked at an interior entry and rebuilt to the end verifies
    clean, and only the published head catches it.

    The rebuild puts a different approver and a `direct_write` where a
    `promote` was, recomputing `prev` and `this` to the end. The anchor half
    carries its control: the honest log verifies WITH the same head, so a
    `verify` that rejected every anchored call would fail here. And the
    anchor is tip equality, so an honest append after publication is
    reported as well.
    """
    honest = AuditLog()
    honest.append(0, "release-manager", "register", {"version": "v1"})
    honest.append(1, "release-manager", "approve", {"version": "v1"})
    honest.append(2, "release-pipeline", "promote", {"version": "v1"})
    assert honest.verify() == (True, None)
    real_head = honest.entries[-1]["this"]

    # Fork at entry 1 and rebuild the rest, chaining honestly from there.
    forged = AuditLog()
    forged.entries = [dict(honest.entries[0])]
    forged.append(1, "someone-else", "approve", {"version": "v1"})
    forged.append(2, "unknown", "direct_write", {"version": "v1"})

    assert forged.verify() == (True, None), (
        "a rewritten suffix did NOT verify clean, so this test is pinning "
        "something other than the limitation it names")
    assert forged.entries[-1]["action"] == "direct_write"
    assert forged.entries[1]["actor"] == "someone-else"

    # The anchor catches it. Without this half the test would read as though
    # nothing can catch a rewritten suffix, which is the opposite of the point.
    assert honest.verify(expected_head=real_head) == (True, None), (
        "the honest log does not verify against its own head, so a refusal "
        "below would prove nothing about the forgery")
    ok, where = forged.verify(expected_head=real_head)
    assert ok is False, (
        "the published head did not catch a rewritten suffix, which would "
        "mean the anchor protects nothing")
    assert where == forged.entries[-1]["seq"]

    honest.append(3, "release-pipeline", "promote", {"version": "v2"})
    assert honest.verify(expected_head=real_head)[0] is False, (
        "an append after the head was published left the tip unchanged")


def test_a_writer_who_re_appends_defeats_the_chain_and_the_readme_says_so():
    """The chain is unkeyed, so a writer who rebuilds it leaves no break.

    The published rows measure a deletion by someone who does NOT re-append,
    and the README says that in place. This pins both halves: that the
    attack works, so the sentence cannot be restored to a stronger claim
    unnoticed, and that the sentence is present, so the attack cannot be
    left undescribed.

    The assertion is that verify() RETURNS CLEAN, which is the opposite of the
    usual shape here and is the point: a test that asserted the chain catches
    this would be asserting something false.
    """
    log = AuditLog()
    for clock, actor, action in [(0, "release", "register"),
                                 (1, "release", "approve"),
                                 (2, "release", "promote"),
                                 (3, "trainer", "direct_write"),
                                 (4, "release", "register")]:
        log.append(clock, actor, action, {"version": "v1"})
    assert log.verify() == (True, None), "the log did not start out intact"

    naive = AuditLog()
    naive.entries = [dict(e) for e in log.entries]
    del naive.entries[3]
    assert naive.verify()[0] is False, (
        "a raw interior deletion was NOT caught, so the published rows are "
        "measuring something other than what they say")

    rebuilt = AuditLog()
    for e in [e for i, e in enumerate(log.entries) if i != 3]:
        rebuilt.append(e["clock"], e["actor"], e["action"], e["payload"])
    assert rebuilt.verify() == (True, None), (
        "re-appending no longer produces a clean chain; if the chain has been "
        "given a key or an external anchor, the README paragraph about what "
        "it does not prove is now wrong and must be rewritten")
    assert [e["action"] for e in rebuilt.entries] == [
        "register", "approve", "promote", "register"], (
        "the rebuild did not drop the interior entry")
    assert [e["seq"] for e in rebuilt.entries] == [0, 1, 2, 3], (
        "the sequence numbers are not contiguous, so a reader checking for a "
        "gap would catch this after all")

    readme = pathlib.Path(__file__).resolve().parent.parent / "README.md"
    said = readme.read_text()
    assert "It does not prove they are the entries it was given" in said, (
        "README no longer says what the chain does not prove, while the "
        "attack above still works")
    assert "DELETES AND DOES NOT RE-APPEND" in said, (
        "README no longer names the attacker its deletion rows model")


def test_an_approval_does_not_survive_re_registration_of_the_version():
    """Approval is of an artifact, not of a version string.

    `register` rebinds models[version] under an unchanged name. An approval
    recorded against the name alone then admits weights no approver saw, which
    is the door README describes as modeled and closed.
    """
    log = AuditLog()
    reg = Registry(log)
    reg.register(0, "v1", [1.0, 1.0], _rec())
    reg.approve(1, "v1")
    assert reg.admit("v1") is True, "the freshly approved artifact was refused"

    reg.register(2, "v1", [9.0, 9.0], _rec(dataset_manifest="different"))
    with pytest.raises(GateRefusal, match="different artifact"):
        reg.admit("v1")
    assert reg.approvals["v1"], (
        "the approval record itself was removed; the point is that it is "
        "still there and no longer sufficient")

    readme = pathlib.Path(__file__).resolve().parent.parent / "README.md"
    assert "IS modeled" in readme.read_text(), (
        "README no longer says this door is modeled, while the gate above "
        "still refuses it")
