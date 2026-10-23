import pytest

from registry import lineage
from registry.audit import AuditLog
from registry.store import GateRefusal, Registry


def _rec(**over):
    base = dict(dataset_manifest="d" * 64, code_sha="c" * 64,
                config={"a": 1}, container_digest="x" * 64,
                artifact_sha="a" * 64, metrics={})
    base.update(over)
    return lineage.make(**base)


def _reg():
    a = AuditLog()
    return Registry(a), a


def test_the_gate_refuses_a_model_that_has_no_approval_record():
    reg, _ = _reg()
    reg.register(0, "v1", [], _rec())
    with pytest.raises(GateRefusal, match="approval"):
        reg.promote(1, "v1")


def test_the_gate_refuses_a_model_whose_lineage_is_missing_a_link():
    """EVERY link, not the one link somebody picked.

    The CLAIMS row this test is named by says "an incomplete lineage
    record", so every link is dropped in turn: a link removed from the gate's
    loop leaves the claim with nothing behind it.
    The links are read from `lineage.LINKS` rather than listed here, because
    a list here is a second copy that goes stale the day a link is added.
    """
    assert lineage.LINKS, (
        "lineage.LINKS is empty, so this test asserts nothing; an empty "
        "loop is a green line about a gate nobody checked")
    for link in lineage.LINKS:
        reg, _ = _reg()
        reg.register(0, "v1", [], _missing_one_link(link))
        reg.approve(1, "v1")
        with pytest.raises(GateRefusal, match="missing " + link):
            reg.promote(2, "v1")


def _missing_one_link(link):
    """A record that is INTERNALLY CONSISTENT and missing one link.

    Blanking a field of a finished record breaks its hash, and `admit` runs
    `self_check` BEFORE the missing-link loop, so a naively doctored record
    is refused for tampering and the loop this test is about never runs. The
    record is therefore re-sealed, through `lineage`'s own `sha_of` and
    `COVERED` rather than a second copy of them here.

    `config_sha` is why this exists rather than a blanked kwarg: it is DERIVED
    inside `make()` from `config`, so no argument can empty it. It can still
    be empty in a record that arrived from storage, which is what the gate's
    loop is for.
    """
    rec = _rec()
    rec[link] = ""
    rec["lineage_sha"] = lineage.sha_of({k: rec[k] for k in lineage.COVERED})
    return rec


def test_the_gate_refuses_a_version_that_was_never_registered():
    reg, _ = _reg()
    with pytest.raises(GateRefusal, match="unknown"):
        reg.promote(0, "nope")


def test_an_approved_and_complete_model_promotes_and_becomes_desired():
    reg, _ = _reg()
    reg.register(0, "v1", [], _rec())
    reg.approve(1, "v1")
    assert reg.promote(2, "v1") is True
    assert reg.desired == "v1"


def test_editing_a_stored_lineage_record_is_caught_by_its_own_hash():
    rec = _rec()
    rec["dataset_manifest"] = "0" * 64
    ok, why = lineage.self_check(rec)
    assert not ok and "mismatch" in why


def test_every_content_field_of_a_record_is_inside_its_hash():
    """README says the hash covers all EIGHT content fields, not the five the
    gate requires. The sentence beside it, "a hash scoped to the gate's list
    leaves three of them with nothing to disagree", is a conditional about a
    design the tree rejects: the hash covers all eight, and this test edits
    each one.

    The field set is asserted as well as swept, and the pairing matters: a loop
    over `lineage.COVERED` alone passes unchanged against a narrowed COVERED,
    because the loop would narrow with it. The explicit set is what makes a
    removal fail.
    """
    assert set(lineage.COVERED) == {
        "dataset_manifest", "code_sha", "config_sha", "container_digest",
        "artifact_sha", "config", "metrics", "parent"}, lineage.COVERED
    for field in lineage.COVERED:
        rec = _rec()
        rec[field] = {"tampered": True} if isinstance(rec[field], dict) \
            else "tampered"
        ok, why = lineage.self_check(rec)
        assert not ok and "mismatch" in why, (
            "editing %r without recomputing the hash was NOT caught" % field)


def test_but_recomputing_the_hash_after_editing_defeats_the_self_check():
    """M3's finding. A record can only detect an attacker who forgets a step."""
    rec = _rec()
    rec["dataset_manifest"] = "0" * 64
    rec["lineage_sha"] = lineage.sha_of({k: rec[k] for k in lineage.COVERED})
    ok, _ = lineage.self_check(rec)
    assert ok


def test_deleting_an_audit_entry_is_detected_at_the_entry_that_followed_it():
    """A deletion leaves no trace of itself, so the break surfaces one later.

    The reported sequence is the first entry that fails to chain, not the one
    that is gone. Anything reading this number as the index of the tampering
    is reading it wrong.
    """
    a = AuditLog()
    for i in range(4):
        a.append(i, "actor", "action", {"i": i})
    assert a.verify() == (True, None)
    del a.entries[1]
    ok, seq = a.verify()
    assert not ok
    assert seq == 2


def test_editing_an_audit_payload_breaks_the_chain_without_deleting_anything():
    a = AuditLog()
    for i in range(3):
        a.append(i, "actor", "action", {"i": i})
    a.entries[0]["payload"]["i"] = 99
    ok, seq = a.verify()
    assert not ok and seq == 0


def test_an_approval_that_cannot_be_bound_to_an_artifact_is_refused():
    """`approve` refuses a record it cannot bind, and writes nothing.

    `admit` treats a missing binding as "approved by a stub", so an approval
    of a record with no usable `lineage_sha` would skip the artifact check.
    The control comes first: the same rebind after approving a complete
    record is refused, which shows the binding works at all.
    """
    # A. The control: a complete record, rebound, must be refused BY admit.
    reg, _ = _reg()
    reg.register(0, "v1", ["ORIGINAL"], _rec())
    reg.approve(1, "v1")
    reg.register(2, "v1", ["SWAPPED"], _rec(code_sha="e" * 64))
    with pytest.raises(GateRefusal, match="different artifact"):
        reg.promote(3, "v1")

    # B. And a record with no hash is refused at the approval, which is the
    #    honest moment: what is wrong is granting an approval nobody can
    #    later check.
    for unbindable in ({}, {k: v for k, v in _rec().items()
                            if k != "lineage_sha"},
                       dict(_rec(), lineage_sha="")):
        reg, _ = _reg()
        reg.register(0, "v1", ["ORIGINAL"], unbindable)
        with pytest.raises(GateRefusal, match="no lineage_sha"):
            reg.approve(1, "v1")
        # Nothing was written. A refused approval that still recorded the
        # approver would leave `admit` seeing an approval on file.
        assert "v1" not in reg.approvals, (
            "a refused approval still recorded an approver")
        assert "v1" not in reg.approved_artifact, (
            "a refused approval still recorded an artifact binding")


def test_an_approval_does_not_admit_different_weights_under_the_approved_record():
    """The approval binds the stored weights as well as the lineage record.

    Re-registering a version with the SAME approved record and different
    weights, or editing the stored weights in place, leaves `lineage_sha`
    unchanged, so only a hash of the weights themselves can tell. The control
    is an unchanged version, which must still promote.
    """
    reg, _ = _reg()
    reg.register(0, "v1", [[1.0, 2.0]], _rec())
    reg.approve(1, "v1")
    assert reg.promote(2, "v1") is True

    reg, _ = _reg()
    rec = _rec()
    reg.register(0, "v1", [[1.0, 2.0]], rec)
    reg.approve(1, "v1")
    reg.register(2, "v1", [[9.0, 9.0]], rec)
    with pytest.raises(GateRefusal, match="different weights"):
        reg.promote(3, "v1")
    assert reg.desired is None

    reg, _ = _reg()
    weights = [[1.0, 2.0]]
    reg.register(0, "v1", weights, _rec())
    reg.approve(1, "v1")
    weights[0][0] = 9.0
    with pytest.raises(GateRefusal, match="different weights"):
        reg.promote(2, "v1")


def test_rollback_skips_the_gate_and_records_that_it_did():
    """Both halves of the row: the audit entry, and the skip itself.

    A rollback to a version that was approved and promoted would be admitted
    by the gate anyway, so it proves the audit entry and says nothing about
    SKIPPING. The rollback below goes to a version the gate is first watched
    to refuse, which is what makes the skip observable.
    """
    reg, audit = _reg()
    reg.register(0, "v1", [], _rec())
    reg.approve(1, "v1")
    reg.promote(2, "v1")

    # v2 is registered and NEVER approved, so the gate refuses it. Watched
    # and asserted: if the gate admitted it, the rollback below would prove
    # nothing.
    reg.register(3, "v2", [], _rec(code_sha="d" * 64))
    # Named, not any refusal. `admit` has five ways to refuse, and a test
    # satisfied by whichever one fires is pinning some other reason, the same
    # trap as a test satisfied by a different exit code. v2's lineage is
    # complete and its approval is what is missing, so that is what is
    # asserted.
    with pytest.raises(GateRefusal, match="no approval record"):
        reg.promote(4, "v2")

    assert reg.rollback(5, "v2", "incident") is True
    assert reg.desired == "v2", (
        "rollback did not reach a version the gate refuses, so it is not "
        "skipping the gate")
    entry = audit.find("rollback")[0]
    assert entry["payload"]["gate"] == "bypassed-by-design"
    assert entry["payload"]["reason"] == "incident"


@pytest.mark.parametrize("field", ["prev", "this", "seq"])
def test_verify_reports_an_entry_missing_a_chain_field(field):
    """Deleting a chain field is tampering, reported rather than raised."""
    a = AuditLog()
    for i in range(3):
        a.append(i, "trainer", "register", {"v": i})
    del a.entries[1][field]
    assert a.verify() == (False, 1)
