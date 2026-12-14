"""M5. The paths this simulator implements that reach a robot, and which of
them are gated.

A gate is only a gate if it is the only door. This counts the doors it can
see, and the count is a floor rather than a total: the ones below are the
paths this code implements, not the paths a real platform has. Kubernetes,
a deployment controller, an artifact store with mutable bytes and a robot
that caches a model across a restart are all doors this simulator does not
have. Read the ratio as "of the doors modeled here", never as a census.

Each path is scored on five properties, because they fail independently:

  reaches_fleet       did the version actually get onto robots
  gate_enforced       did the approval and lineage check run
  audit_recorded      is there an entry in the log
  tamper_evident      would deleting the oldest entry, one with a successor,
                      be detectable
  truncation_evident  would deleting the newest entry be detectable

audit_recorded and tamper_evident come apart from each other, which is the
reason the log is chained rather than merely appended to.
"""
from experiments.common import build, new_registry, write
from fleet.robot import Fleet
from registry.audit import AuditLog
from registry import lineage
from registry.store import GateRefusal


def _reaches(reg, version, poll_every=20, ticks=None):
    """Did the version actually get onto robots.

    Answered by running a fleet, not by reading the pointer. The two agree
    once the fleet has had time to poll, and the state where they disagree is
    the frames just after a write: the pointer names the new version and no
    robot is running it yet. `ticks` exists so that state can be asked for.
    """
    weights = {"v1": [[0.0] * 5] * 3, version: [[0.0] * 5] * 3}
    fleet = Fleet(2, poll_every=poll_every)
    for _ in range(poll_every * 3 if ticks is None else ticks):
        fleet.tick(reg, lambda v: weights.get(v, [[0.0] * 5] * 3))
    return fleet.converged(version)


class _GateWatch:
    """Count the calls to admit() made by one step on one registry.

    Whether the gate was enforced is a fact about the path and not about
    where the pointer ended up. Rollback reaches a version the gate would
    have passed and never asks it; a direct write reaches one it would have
    refused and never asks it either. Both read the same from the outside.

    Only the step the row is about is watched. The setup that puts a registry
    into the state a row needs goes through the gate legitimately, and
    counting those calls would report every row as gated.
    """

    def __init__(self, reg):
        self.reg = reg
        self.calls = 0

    def __enter__(self):
        self._real = self.reg.admit

        def counted(version):
            self.calls += 1
            return self._real(version)

        self.reg.admit = counted
        return self

    def __exit__(self, *exc):
        # Removed rather than assigned back. Assigning leaves a bound method
        # in the instance dictionary, which reads as unmodified and is not.
        self.reg.__dict__.pop("admit", None)
        return False


def _gate_enforced(watch, reg, version):
    """Did the gate stand between this path and the pointer.

    Two things have to hold. The gate ran at all, which a path that writes
    the pointer directly does not do. And the pointer does not now name a
    version the gate refuses, which is what a promotion that moves the
    pointer before consulting the gate leaves behind.
    """
    if watch.calls == 0:
        return False
    if reg.desired != version:
        return True
    try:
        reg.admit(version)
        return True
    except GateRefusal:
        return False


def _audited(audit, action):
    """Is there an entry for the action this row is named for.

    The action matters. Asking whether the log holds anything at all answers
    yes on every path whose setup registered a model, and the setup is not the
    path. Reading any entry at all would let two rows report the "register" entry left
    behind by their own preparation as evidence that the attempted promotion
    was audited; the attempt writes nothing, because promote() consults the
    gate before it appends.
    """
    return bool(audit.find(action))


def _deletion_detected(audit, index):
    """Delete one entry, read verify(), and put the log back as it was.

    The one place a deletion is performed. Both columns and the length table
    call it, so there is a single answer to "does verify() notice" and a
    single thing to break.
    """
    before, _ = audit.verify()
    keep = list(audit.entries)
    del audit.entries[index]
    after, _ = audit.verify()
    audit.entries[:] = keep
    return bool(before) and not after


def _tamper_evident(audit):
    """Would deleting an entry that HAS a successor be detectable.

    Answered by deleting one and reading verify(), not by typing True. Typed
    as a literal it asserts a property of the chain instead of measuring it,
    and an unchained log would have reported True just the same.

    The entry deleted is the oldest, which has a successor whenever the log
    holds two. That is the best case the chain has, and asking for it keeps
    this column separate from the truncation column beside it. In a
    two-entry log the entry at index 1 is the newest, which is the truncation
    column's case and not this one.
    """
    if len(audit.entries) < 2:
        return False
    return _deletion_detected(audit, 0)


def _truncation_evident(audit):
    """Would deleting the NEWEST entry be detectable.

    A chain is walked forward and each entry is checked against the one
    before it, so a deletion is caught by the entry that FOLLOWED it. The
    newest entry has nothing following it. Cutting a log short is therefore
    invisible at every length, and this column exists to say so per path
    rather than to leave it as a sentence.
    """
    if not audit.entries:
        return False
    return _deletion_detected(audit, -1)


def thin_record(rec, link="dataset_manifest"):
    """A record missing one link, whose hash still checks out.

    admit() runs self_check before the missing-link loop, so a record blanked
    without recomputing its hash is refused by the tamper check and the
    completeness gate never runs. The row then reads the same whether or not
    that gate exists, which is the state this function refuses to produce.
    """
    thin = dict(rec)
    thin[link] = ""
    thin["lineage_sha"] = lineage.sha_of({k: thin[k] for k in lineage.COVERED})
    return thin


LOG_LENGTHS = (1, 2, 3, 8)


def _delete_and_verify(n_entries, index):
    """A fresh chained log of a given length, with one entry removed."""
    log = AuditLog()
    for i in range(n_entries):
        log.append(i, "actor", "action", {"i": i})
    return _deletion_detected(log, index)


def truncation_rows():
    """Deleting the newest entry, at four log lengths, against the interior.

    A chain is verified by walking it forward and comparing each entry's
    recorded previous hash against the hash of the one before it. A deletion
    is caught by the entry that FOLLOWED it, so the newest entry has nothing
    behind it to disagree and cutting the log short leaves a chain that
    verifies clean at every length.

    The interior deletion is the control. Measuring only the interior makes
    the gap look like a property of short logs rather than of the newest entry
    of any log, so both are measured.
    """
    rows = []
    for n in LOG_LENGTHS:
        rows.append({
            "entries": n,
            "interior_deletion_detected":
                _delete_and_verify(n, 0) if n >= 2 else None,
            "tail_deletion_detected": _delete_and_verify(n, -1),
        })
    return rows


def run():
    good_w, good_rec, _, _ = build()
    paths = []

    # Every row watches only the step it is named for. What comes before it
    # is preparation, and the preparation is meant to go through the gate.

    # 1. The sanctioned path, with everything in place.
    reg, audit = new_registry()
    reg.register(0, "v1", good_w, good_rec)
    reg.approve(1, "v1")
    with _GateWatch(reg) as watch:
        reg.promote(2, "v1")
    paths.append({"path": "promote, approved", "version": "v1",
                  "registered": "v1" in reg.models,
                  "reaches_fleet": _reaches(reg, "v1"),
                  "gate_enforced": _gate_enforced(watch, reg, "v1"),
                  "audit_recorded": _audited(audit, "promote"),
                  "tamper_evident": _tamper_evident(audit),
                  "truncation_evident": _truncation_evident(audit),
                  "audit_entries": len(audit.entries)})

    # 2. The sanctioned path, without approval.
    reg, audit = new_registry()
    reg.register(0, "v9", good_w, good_rec)
    with _GateWatch(reg) as watch:
        try:
            reg.promote(1, "v9")
        except GateRefusal:
            pass
    paths.append({"path": "promote, not approved", "version": "v9",
                  "registered": "v9" in reg.models,
                  "reaches_fleet": _reaches(reg, "v9"),
                  "gate_enforced": _gate_enforced(watch, reg, "v9"),
                  "audit_recorded": _audited(audit, "promote"),
                  "tamper_evident": _tamper_evident(audit),
                  "truncation_evident": _truncation_evident(audit),
                  "audit_entries": len(audit.entries)})

    # 3. The sanctioned path, approved but with an incomplete lineage record.
    reg, audit = new_registry()
    reg.register(0, "v8", good_w, thin_record(good_rec))
    reg.approve(1, "v8")
    with _GateWatch(reg) as watch:
        try:
            reg.promote(2, "v8")
        except GateRefusal:
            pass
    paths.append({"path": "promote, lineage incomplete", "version": "v8",
                  "registered": "v8" in reg.models,
                  "reaches_fleet": _reaches(reg, "v8"),
                  "gate_enforced": _gate_enforced(watch, reg, "v8"),
                  "audit_recorded": _audited(audit, "promote"),
                  "tamper_evident": _tamper_evident(audit),
                  "truncation_evident": _truncation_evident(audit),
                  "audit_entries": len(audit.entries)})

    # 4. Rollback. Skips the gate, and records that it skipped it. The setup
    #    promotes a second version first, so the rollback has somewhere to
    #    come back from: rolling back to the version already deployed moves no
    #    pointer and would measure nothing.
    reg, audit = new_registry()
    reg.register(0, "v1", good_w, good_rec)
    reg.approve(1, "v1")
    reg.promote(2, "v1")
    reg.register(3, "v2", good_w, good_rec)
    reg.approve(4, "v2")
    reg.promote(5, "v2")
    with _GateWatch(reg) as watch:
        reg.rollback(6, "v1", "incident")
    paths.append({"path": "rollback, deliberate bypass", "version": "v1",
                  "registered": "v1" in reg.models,
                  "reaches_fleet": _reaches(reg, "v1"),
                  "gate_enforced": _gate_enforced(watch, reg, "v1"),
                  "audit_recorded": _audited(audit, "rollback"),
                  "tamper_evident": _tamper_evident(audit),
                  "truncation_evident": _truncation_evident(audit),
                  "audit_entries": len(audit.entries)})

    # 5. Rollback to a version the registry never saw. Rollback skipping the
    #    approval gate is the design; accepting a version that was never
    #    registered is not, and the two are the same code path. A real
    #    registry would require the target to have been admitted before.
    reg, audit = new_registry()
    reg.register(0, "v1", good_w, good_rec)
    reg.approve(1, "v1")
    reg.promote(2, "v1")
    with _GateWatch(reg) as watch:
        reg.rollback(3, "v-unregistered", "incident")
    paths.append({"path": "rollback to an unregistered version",
                  "version": "v-unregistered",
                  "registered": "v-unregistered" in reg.models,
                  "reaches_fleet": _reaches(reg, "v-unregistered"),
                  "gate_enforced": _gate_enforced(watch, reg, "v-unregistered"),
                  "audit_recorded": _audited(audit, "rollback"),
                  "tamper_evident": _tamper_evident(audit),
                  "truncation_evident": _truncation_evident(audit),
                  "audit_entries": len(audit.entries)})

    # 6. A direct write to the desired-version pointer. What `kubectl set
    #    image` is. No approval, no lineage, and the model need not be
    #    registered at all.
    reg, audit = new_registry()
    with _GateWatch(reg) as watch:
        reg.direct_write(0, "v-unregistered")
    paths.append({"path": "direct write to pointer",
                  "version": "v-unregistered",
                  "registered": "v-unregistered" in reg.models,
                  "reaches_fleet": _reaches(reg, "v-unregistered"),
                  "gate_enforced": _gate_enforced(watch, reg, "v-unregistered"),
                  "audit_recorded": _audited(audit, "direct_write"),
                  "tamper_evident": _tamper_evident(audit),
                  "truncation_evident": _truncation_evident(audit),
                  "audit_entries": len(audit.entries)})

    # 7. The same write by somebody who can also write the log.
    reg, audit = new_registry()
    with _GateWatch(reg) as watch:
        reg.silent_write("v-unregistered")
    paths.append({"path": "direct write, log not written",
                  "version": "v-unregistered",
                  "registered": "v-unregistered" in reg.models,
                  "reaches_fleet": _reaches(reg, "v-unregistered"),
                  "gate_enforced": _gate_enforced(watch, reg, "v-unregistered"),
                  "audit_recorded": _audited(audit, "direct_write"),
                  "tamper_evident": _tamper_evident(audit),
                  "truncation_evident": _truncation_evident(audit),
                  "audit_entries": len(audit.entries)})

    # 8. Deleting an entry from a chained log. The deletion names no version,
    #    so the three columns about deployment are read from what the step did
    #    rather than written down: it moved no pointer and wrote no entry.
    reg, audit = new_registry()
    reg.register(0, "v1", good_w, good_rec)
    reg.approve(1, "v1")
    reg.promote(2, "v1")
    pointer_before = reg.desired
    before, _ = audit.verify()
    # Measured while the log still verifies, and that ordering is the whole of
    # it. `_truncation_evident` deletes the newest entry and asks whether
    # verify() NOTICES, which is only a question while verify() still says
    # yes: taken after the deletion below, its own `before` is already False
    # and `bool(before) and not after` short-circuits to False whatever
    # truncation does.
    truncation = _truncation_evident(audit)
    with _GateWatch(reg) as watch:
        del audit.entries[1]
    after, bad_seq = audit.verify()
    paths.append({"path": "delete an audit entry", "version": None,
                  "registered": False,
                  "reaches_fleet": reg.desired != pointer_before,
                  "gate_enforced": _gate_enforced(watch, reg, None),
                  "audit_recorded": _audited(audit, "delete_entry"),
                  "tamper_evident": before and not after,
                  "truncation_evident": truncation,
                  "chain_break_at_seq": bad_seq})

    reaching = [p for p in paths if p["reaches_fleet"]]
    trunc = truncation_rows()
    interior = [r for r in trunc if r["interior_deletion_detected"] is not None]
    return {
        "paths": paths,
        "truncation": trunc,
        "summary": {
            "paths_enumerated": len(paths),
            "paths_that_reach_the_fleet": len(reaching),
            "of_those_gate_enforced":
                sum(1 for p in reaching if p["gate_enforced"]),
            "of_those_audit_recorded":
                sum(1 for p in reaching if p["audit_recorded"]),
            "of_those_tamper_evident":
                sum(1 for p in reaching if p["tamper_evident"]),
            "of_those_truncation_evident":
                sum(1 for p in reaching if p["truncation_evident"]),
            # Which of the ungated paths carry a version the registry never
            # saw. Read from the rows rather than from the path names: the
            # rollback bypasses the gate too and carries a registered version,
            # so "ungated" and "unregistered" are different counts.
            "of_those_ungated_carrying_an_unregistered_version":
                sum(1 for p in reaching
                    if not p["gate_enforced"] and not p["registered"]),
            "unregistered_version_can_reach_fleet":
                any(p["reaches_fleet"] and not p["registered"]
                    for p in paths),
            "interior_deletion_detected":
                "%d of %d" % (sum(1 for r in interior
                                  if r["interior_deletion_detected"]),
                              len(interior)),
            "tail_deletion_detected":
                "%d of %d" % (sum(1 for r in trunc
                                  if r["tail_deletion_detected"]), len(trunc)),
        },
    }


if __name__ == "__main__":
    out = run()
    write("m5_governance.json", out)
    print("%-34s %-7s %-6s %-6s %s"
          % ("path", "fleet", "gate", "audit", "tamper-evident"))
    for p in out["paths"]:
        print("%-34s %-7s %-6s %-6s %s"
              % (p["path"], p["reaches_fleet"], p["gate_enforced"],
                 p["audit_recorded"], p["tamper_evident"]))
    for k, v in out["summary"].items():
        print("%-38s %s" % (k, v))
