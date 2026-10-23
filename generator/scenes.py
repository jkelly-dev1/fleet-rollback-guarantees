"""Seeded synthetic warehouse scenes. No network and no corpus, so there
is no license problem and nothing to download.

A clone reproduces the same bytes, the same way iceberg-evolution-cost
generates its rows from a SQL sequence. The generator places the objects, so
the ground truth is known by construction rather than by annotation.

Four features and three classes, with the person and forklift distributions
overlapping on two of the four. A separable problem would make every model
perfect and every measurement in this repository trivial.
"""
import hashlib
import json
import random

PERSON, PALLET, FORKLIFT = 0, 1, 2
CLASS_NAMES = ("person", "pallet", "forklift")
N_FEATURES = 4

# (height, width, aspect, motion) as (mean, stdev) per class. Person and
# forklift overlap on motion and on width, and that overlap is what makes
# the task a real one.
PROFILES = {
    PERSON:   ((1.72, 0.30), (0.62, 0.20), (3.10, 1.05), (0.90, 0.50)),
    PALLET:   ((0.38, 0.16), (1.10, 0.22), (0.40, 0.22), (0.05, 0.06)),
    FORKLIFT: ((1.96, 0.36), (0.92, 0.26), (2.35, 1.00), (1.05, 0.55)),
}
# A frame is mostly pallets, which is what a warehouse floor looks like and
# which makes person recall the minority-class problem it is in reality.
CLASS_MIX = ((PERSON, 0.18), (PALLET, 0.62), (FORKLIFT, 0.20))


# The mix must sum to exactly 1.0, and that is what makes the loop below total:
# `random()` returns a float in [0.0, 1.0), so the last class always satisfies
# `r <= acc`. Asserted at import rather than guarded at call, because a
# fallback `return CLASS_MIX[-1][0]` after the loop is unreachable while this
# holds and silently absorbs a typo in the weights when it stops holding: a mix
# summing to 0.97 would send 3% of frames to the last class without saying the
# weights are wrong. It is not an `assert` statement, for a reason. SECURITY.md
# publishes bandit's B101 count as "the use of `assert` in the test suite", and
# a counter test requires every one of those statements to sit under tests/. An
# assert here would be true, useful, and would falsify a published sentence, so
# the check is a raise. It also survives `python -O`, which an assert does not.
if sum(w for _, w in CLASS_MIX) != 1.0:
    raise ValueError("CLASS_MIX must sum to exactly 1.0; it sums to %r"
                     % sum(w for _, w in CLASS_MIX))


# How far short of 1.0 a mix may sum and still be read as summing to 1.0: a
# draw past a total within this of 1.0 falls in the last class. A mix further
# short is an error.
MIX_ROUNDING = 1e-9


def _pick_class(rng, mix=CLASS_MIX):
    r = rng.random()
    acc = 0.0
    for cls, w in mix:
        acc += w
        if r <= acc:
            return cls
    if 1.0 - acc <= MIX_ROUNDING:
        return mix[-1][0]
    raise ValueError(
        "the class mix sums to %r, so %r fell past every class" % (acc, r))


def drifted_mix(person_drift, t):
    """CLASS_MIX with the person share moved by `person_drift` at position t.

    t runs 0.0 to 1.0 across an episode, so `person_drift` is the FRACTIONAL
    change in the person share by the end: 0.5 means the last frame draws
    people half again as often as the first. The other two classes are scaled
    by whatever is left, keeping their ratio to each other and the total at
    1.0 to within floating-point error, which is NOT the exactness the
    import-time check above enforces for the STATIC mix, and the difference is
    not academic. Measured over the four non-zero swept drifts at the episode
    length the fleet replays, 1582 of 4000 mixes sum to something other than
    exactly 1.0, the smallest being 0.99999999999999977796. That is below the
    largest value `random.random()` can return, so a draw can fall past every
    class, with probability about 2**-53 per draw; `_pick_class` gives such a
    draw to the last class, since the shortfall is rounding and not a mix that
    leaves a share out.

    Why a real fleet drifts and this one does not. `Robot.step` replays a
    fixed episode drawn from a fixed mix, so a monitor fitted on twelve
    windows sees the same distribution forever, and a threshold of
    mean-minus-k-sigma never false-alarms on a null deploy. A warehouse's
    person rate moves with the shift, the aisle and the hour. That is what a
    mean-minus-k-sigma monitor is most likely to fire on, and M2 says that
    column is what makes its catch rate mean anything.
    """
    base = dict(CLASS_MIX)
    person = base[PERSON] * (1.0 + person_drift * t)
    person = min(max(person, 0.0), 1.0)
    rest = 1.0 - person
    others = [(c, w) for c, w in CLASS_MIX if c != PERSON]
    total = sum(w for _, w in others)
    out = []
    for cls, w in CLASS_MIX:
        out.append((cls, person) if cls == PERSON
                   else (cls, rest * w / total))
    return tuple(out)


def observation(rng, cls):
    """One object's feature vector. Rounded so the bytes are stable."""
    return [round(rng.gauss(m, s), 6) for m, s in PROFILES[cls]]


def frame(rng, n_objects, mix=CLASS_MIX):
    """One camera frame: a list of (features, true_class)."""
    out = []
    for _ in range(n_objects):
        cls = _pick_class(rng, mix)
        out.append((observation(rng, cls), cls))
    return out


def episode(seed, n_frames=200, objects_per_frame=6, person_drift=0.0):
    """A deterministic replay episode. Same seed, same bytes, always.

    `person_drift` = 0.0 takes the original code path, not an equivalent one.
    "The same seed reproduces the same dataset bytes" is a published claim
    with a test and a sweep entry behind it, and a drift parameter that
    recomputed the mix on every frame, even to the same values, would put
    float arithmetic between the seed and the bytes. The branch below is what
    makes the default provably unchanged rather than probably unchanged.
    """
    rng = random.Random(seed)
    if not person_drift:
        return [frame(rng, objects_per_frame) for _ in range(n_frames)]
    span = max(1, n_frames - 1)
    return [frame(rng, objects_per_frame,
                  drifted_mix(person_drift, i / span))
            for i in range(n_frames)]


def dataset(seed, n_frames=400, objects_per_frame=6):
    """A flat training set: (features, label) pairs."""
    rows = []
    for f in episode(seed, n_frames, objects_per_frame):
        rows.extend(f)
    return rows


def corrupt_person_labels(rows, seed, fraction):
    """Plant a targeted regression the way one actually arrives: bad labels.

    A fraction of person rows are relabeled forklift, which is the confusable
    class. Training on this teaches the model to under-report people while
    overall accuracy barely moves, because people are the minority class on a
    warehouse floor. That asymmetry is the reason M2 monitors person detection
    rate instead of watching an accuracy number: the accuracy number is the one
    a platform usually alerts on, and it is close to blind here.

    `fraction` is a monotone severity knob, which M2 sweeps.
    """
    rng = random.Random(seed)
    out = []
    for feats, label in rows:
        if label == PERSON and rng.random() < fraction:
            out.append((list(feats), FORKLIFT))
        else:
            out.append((list(feats), label))
    return out


def manifest(rows):
    """A content hash over the dataset itself, not over its filename.

    M3 breaks this to find out whether anything notices.
    """
    h = hashlib.sha256()
    for feats, label in rows:
        h.update(json.dumps([feats, label], separators=(",", ":")).encode())
    return h.hexdigest()
