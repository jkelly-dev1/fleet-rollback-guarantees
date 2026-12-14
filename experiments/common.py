"""Shared rig. One place to build models so every experiment cites the same
provenance, and one place to write results so no figure is typed by hand.
"""
import hashlib
import json
import os
import pathlib

from generator import scenes
from registry import lineage
from registry.audit import AuditLog
from registry.store import Registry
from trainer import model

RESULTS = pathlib.Path(__file__).resolve().parent.parent / "results"
CONFIG = {"learning_rate": 0.5, "epochs": 400, "seed": 7}
TRAIN_SEED, TEST_SEED = 11, 12
CORRUPT_SEED = 5          # which person labels a corrupted dataset flips
CONTAINER = "sha256:" + "ab" * 32


# The files whose contents decide the weights. Named here rather than inline
# so a test can assert the set, because dropping one leaves every lineage
# record's code hash unchanged and nothing else in the repository notices.
CODE_FILES = ("trainer/model.py", "generator/scenes.py",
              "experiments/common.py")


def code_sha():
    """A real hash of the code that decides the weights.

    ALL THREE files are in it because all three decide them. This file is one
    of them: TRAIN_SEED and TEST_SEED choose which dataset the weights are
    fitted to and measured against, and the corruption seed above chooses
    which labels are wrong, so a change here moves every weight while leaving
    the trainer and the generator untouched. Covering only those two would
    leave the hash blind to the constants that pick the data.

    model.py is the trainer,
    and scenes.py holds the profiles, the class mix and the corruption step
    that produce the rows it trains on, so a change there moves the weights
    without touching the trainer at all.
    """
    h = hashlib.sha256()
    root = pathlib.Path(__file__).resolve().parent.parent
    for rel in CODE_FILES:
        h.update((root / rel).read_bytes())
    return h.hexdigest()


_BUILT = {}


def build(corrupt_fraction=0.0, config=None):
    """Train one model, memoized on its inputs.

    The same model is rebuilt many times across a sweep, and training it is
    what a sweep spends its time on. The cache is keyed on the two
    arguments; the training and corruption seeds are module constants, so
    with them fixed a hit is the same object the caller would have got. Nothing downstream writes to what it is handed: the fleet reads
    weights, the registry stores them, and the rebuilds in M4 train on the
    rows without modifying them.

    Returns (weights, lineage_record, metrics, rows). The rows are the OBJECT
    trained on, not a recipe for making it again. A caller that wants to model
    a retained dataset has to hold this, because regenerating from the seed is
    the recipe path wearing the retention path's name.
    """
    cfg = dict(config or CONFIG)
    key = (corrupt_fraction, tuple(sorted(cfg.items())))
    if key in _BUILT:
        return _BUILT[key]
    rows = scenes.dataset(TRAIN_SEED)
    if corrupt_fraction:
        rows = scenes.corrupt_person_labels(rows, CORRUPT_SEED,
                                            corrupt_fraction)
    weights = model.train(rows, cfg)
    metrics = model.evaluate(weights, scenes.dataset(TEST_SEED))
    rec = lineage.make(
        dataset_manifest=scenes.manifest(rows),
        code_sha=code_sha(),
        config=cfg,
        container_digest=CONTAINER,
        artifact_sha=model.artifact_sha(weights),
        metrics=metrics,
    )
    _BUILT[key] = (weights, rec, metrics, rows)
    return _BUILT[key]


def fit_on_full_windows(fleet, monitor, n_robots, want, tick):
    """Fit the monitor on windows the whole fleet contributed to.

    Robots pick the model up at their own poll phase, so the first windows
    after a rollout hold only some of the fleet. Those windows have a wider
    spread than the steady state, and fitting through them inflates the
    standard deviation and loosens the alert threshold. The baseline has to
    describe the fleet the monitor will actually watch.

    Returns the windows fitted on: `want` full windows in a row, a partial
    window starting the count again. Returns None if that run of `want` does
    not arrive within 100000 ticks.
    """
    from fleet.robot import WINDOW
    full = n_robots * WINDOW
    collected = []
    seen = len(fleet.telemetry)
    guard = 0
    while len(collected) < want and guard < 100000:
        tick()
        guard += 1
        if len(fleet.telemetry) > seen:
            seen = len(fleet.telemetry)
            w = fleet.telemetry[-1]
            if w["frames"] >= full:
                collected.append(w)
            else:
                collected.clear()
    if len(collected) < want:
        return None
    monitor.fit(collected)
    return collected


def new_registry():
    a = AuditLog()
    return Registry(a), a


def write(name, payload):
    RESULTS.mkdir(exist_ok=True)
    p = RESULTS / name
    p.write_text(json.dumps(payload, indent=2, sort_keys=False) + "\n")
    print("wrote", os.path.relpath(p, RESULTS.parent))
    return p
