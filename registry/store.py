"""Model registry, approval gate, and the paths that reach the fleet.

The gate is application logic, which is the weakness M5 measures. M5
enumerates the ways a model version reaches a robot and counts how many of
them go through the gate, `admit()`, at all. A gate that everything routes around is a
comment.
"""
from registry import lineage

APPROVER = "release-manager"


class GateRefusal(Exception):
    pass


class Registry:
    def __init__(self, audit):
        self.models = {}          # version -> {"weights":..., "lineage":...}
        self.approvals = {}       # version -> approver
        # An approval is of an artifact and not of a name. register() can
        # rebind models[version] under an unchanged version string, so
        # approve() records what was on the shelf (the lineage record's hash
        # and a hash of the stored weights), and admit() refuses a version
        # where either has moved. Recorded only by approve(); a caller that
        # writes self.approvals directly stands in for an approval that
        # already happened and is not bound.
        self.approved_artifact = {}   # version -> lineage_sha
        self.approved_weights = {}    # version -> lineage.sha_of(weights)
        self.desired = None       # what robots poll for
        self.audit = audit

    # -- registration ----------------------------------------------------
    def register(self, clock, version, weights, lineage_rec):
        self.models[version] = {"weights": weights, "lineage": lineage_rec}
        self.audit.append(clock, "trainer", "register",
                          {"version": version,
                           "lineage_sha": lineage_rec.get("lineage_sha")})

    def approve(self, clock, version, approver=APPROVER):
        if version not in self.models:
            raise GateRefusal("approve: unknown version %s" % version)
        # An approval that cannot be bound is not recorded. admit() reads a
        # missing binding as "approved by a stub, not bound", so a record with
        # no lineage_sha would make a real approval indistinguishable from
        # that. The refusal comes before any state is written, so a refused
        # approval leaves nothing behind.
        sha = self.models[version]["lineage"].get("lineage_sha")
        if not sha:
            raise GateRefusal(
                "approve: %s carries no lineage_sha, so an approval of it "
                "could not be bound to the artifact it approves" % version)
        self.approvals[version] = approver
        self.approved_artifact[version] = sha
        self.approved_weights[version] = lineage.sha_of(
            self.models[version]["weights"])
        self.audit.append(clock, approver, "approve", {"version": version})

    # -- the gate --------------------------------------------------------
    def admit(self, version):
        """Every reason to refuse, checked in order. Raises or returns True."""
        m = self.models.get(version)
        if m is None:
            raise GateRefusal("unknown version")
        ok, why = lineage.self_check(m["lineage"])
        if not ok:
            raise GateRefusal("lineage: " + why)
        for link in lineage.LINKS:
            if not m["lineage"].get(link):
                raise GateRefusal("lineage: missing " + link)
        if version not in self.approvals:
            raise GateRefusal("no approval record")
        # The approval has to be of this artifact: the same lineage
        # record and the same stored weights approve() saw. The weights are
        # hashed here, at admission, so a rebind that reuses the approved
        # record and an in-place edit of the stored weights both differ.
        approved = self.approved_artifact.get(version)
        if approved is not None and approved != m["lineage"].get("lineage_sha"):
            raise GateRefusal(
                "approval is for a different artifact under this version")
        approved_weights = self.approved_weights.get(version)
        if approved_weights is not None and \
                approved_weights != lineage.sha_of(m["weights"]):
            raise GateRefusal(
                "approval is for different weights under this version")
        return True

    # -- the sanctioned path ---------------------------------------------
    def promote(self, clock, version):
        self.admit(version)
        prev = self.desired
        self.desired = version
        self.audit.append(clock, "release-pipeline", "promote",
                          {"version": version, "from": prev})
        return True

    def rollback(self, clock, version, reason):
        """Rollback deliberately skips the gate and says so in the log.

        Requiring approval to revert to a version that was already approved is
        how an outage gets extended by a meeting. The audit entry records that
        the gate was bypassed and why, which is the honest trade.
        """
        prev = self.desired
        self.desired = version
        self.audit.append(clock, "incident-responder", "rollback",
                          {"version": version, "from": prev,
                           "reason": reason, "gate": "bypassed-by-design"})
        return True

    # -- the unsanctioned paths, present so M5 can measure them -----------
    def direct_write(self, clock, version):
        """What `kubectl set image` does. No gate, no approval, no lineage."""
        self.desired = version
        self.audit.append(clock, "unknown", "direct_write",
                          {"version": version})
        return True

    def silent_write(self, version):
        """The same thing by someone who also has write on the audit table."""
        self.desired = version
        return True
