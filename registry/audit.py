"""A hash-chained append-only audit log.

Each entry carries its own hash and the hash of the one before it, so an
INTERIOR entry edited in place no longer matches its own hash, and one
rehashed no longer matches the `prev` of the entry after it; verify()
reports the first entry that disagrees. M5 uses this to ask whether the record of a
promotion survives someone who wants it not to.

What the chain cannot protect is any suffix the writer is willing to rewrite.
The sentence above holds against someone who edits an interior entry and
stops. A writer who forks at any entry and recomputes every `this` and `prev`
from there to the end produces a log that `verify()` returns (True, None) on;
rewriting the tail is the cheapest case of that. Once anyone appends honestly
after such a rewrite, `append` chains from the forged tip and the altered
entries are part of a chain that verifies clean.

Why no amount of hashing fixes this from in here. The chain proves entries are
consistent WITH EACH OTHER. Nothing inside a self-contained log can tell you
its own tip is the tip it had earlier; that has to come from somewhere the
writer cannot reach, which is what README.md means by putting "the chain's tip
somewhere the writer cannot reach". `verify` takes an `expected_head` for
that: the tip as last published. It is compared for equality, so it catches a
rewritten tail or suffix, both move the tip, and it equally reports an honest
append made since publication, because that moves the tip too. A deployment
that anchors this way republishes the head on every append.
"""
import hashlib
import json

GENESIS = "0" * 64


def _hash(entry):
    """Every field of the entry except its own digest.

    A complement rather than a list of keys, so a field added to an entry,
    by `append()` or by an edit, is inside the chain. `this` is excluded
    because it is the digest itself and cannot be an input to it.
    """
    body = {k: v for k, v in entry.items() if k != "this"}
    return hashlib.sha256(
        json.dumps(body, separators=(",", ":"), sort_keys=True).encode()
    ).hexdigest()


class AuditLog:
    def __init__(self):
        self.entries = []

    def append(self, clock, actor, action, payload):
        prev = self.entries[-1]["this"] if self.entries else GENESIS
        e = {"seq": len(self.entries), "clock": clock, "actor": actor,
             "action": action, "payload": payload, "prev": prev}
        e["this"] = _hash(e)
        self.entries.append(e)
        return e

    def verify(self, expected_head=None):
        """Returns (ok, first_bad_seq_or_None).

        A last entry edited in place fails its own hash; one resealed, with
        its hash recomputed, is caught only by `expected_head`. Pass the head
        as last published, somewhere the writer of this log cannot reach, and
        any change to the tip since is reported, whether a rewritten tail or
        suffix or an honest append. Pass nothing and neither is, because a
        self-contained chain cannot know its own tip moved. An empty log's
        head is GENESIS, so the anchor works from the start.
        """
        prev = GENESIS
        for i, e in enumerate(self.entries):
            # An entry missing a chain field, or one that is not a mapping, is
            # a tampered entry, reported by its position when its own sequence
            # number is gone.
            if not isinstance(e, dict):
                return False, i
            if e.get("prev") != prev or _hash(e) != e.get("this"):
                return False, e.get("seq", i)
            prev = e["this"]
        if expected_head is not None and prev != expected_head:
            # The chain is internally consistent and is NOT the chain that
            # produced `expected_head`. Reported against the last entry,
            # because that is the one whose content is unaccounted for.
            return False, (self.entries[-1].get("seq", len(self.entries) - 1)
                           if self.entries else 0)
        return True, None

    def find(self, action):
        return [e for e in self.entries if e["action"] == action]
