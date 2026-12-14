"""A small multiclass logistic regression, in the standard library.

Why not a real detector. The platform is the subject of this repository. A
convolutional detector would add a dependency, a GPU, an hour per iteration and
a source of nondeterminism, and it would not move a single one of M1 through
M7. What is needed is a model with real weights, real training, real
seed-dependence and a real reproducibility question, and this is the smallest
thing that has all four.

Determinism is a design requirement here, not a nicety. M4 asks whether a model
can be rebuilt bit-identically from its lineage record, and that question is
only interesting if the trainer is capable of it in principle.
"""
import hashlib
import json
import math
import random

from generator.scenes import N_FEATURES

N_CLASSES = 3
ABSTAIN = -1


def _softmax(zs):
    m = max(zs)
    exps = [math.exp(z - m) for z in zs]
    total = sum(exps)
    return [e / total for e in exps]


def init_weights(seed):
    rng = random.Random(seed)
    return [[rng.uniform(-0.05, 0.05) for _ in range(N_FEATURES + 1)]
            for _ in range(N_CLASSES)]


def scores(weights, feats):
    return [w[0] + sum(wi * fi for wi, fi in zip(w[1:], feats)) for w in weights]


def predict(weights, feats, abstain_below=0.0):
    """Returns (class_or_ABSTAIN, confidence). Confidence is max softmax."""
    probs = _softmax(scores(weights, feats))
    best = max(range(N_CLASSES), key=lambda i: probs[i])
    conf = probs[best]
    if conf < abstain_below:
        return ABSTAIN, conf
    return best, conf


def train(rows, config):
    """Batch gradient descent. Fixed iteration order, seeded init, no threads.

    Returns the weights. The row order is fixed by the caller, so two runs
    of this function over the same rows and config produce identical floats
    on the same interpreter.
    """
    lr = config["learning_rate"]
    epochs = config["epochs"]
    l2 = config.get("l2", 0.0)
    weights = init_weights(config["seed"])
    n = len(rows)
    for _ in range(epochs):
        grads = [[0.0] * (N_FEATURES + 1) for _ in range(N_CLASSES)]
        for feats, label in rows:
            probs = _softmax(scores(weights, feats))
            for c in range(N_CLASSES):
                err = probs[c] - (1.0 if label == c else 0.0)
                grads[c][0] += err
                for j, fj in enumerate(feats):
                    grads[c][j + 1] += err * fj
        for c in range(N_CLASSES):
            for j in range(N_FEATURES + 1):
                g = grads[c][j] / n + (l2 * weights[c][j] if j else 0.0)
                weights[c][j] -= lr * g
    return weights


# How far "bit-identical" can see. Two models whose weights round to the same
# values at this many places hash equal and are published as identical, so the
# number is part of what M4's headline word MEANS. Rounding is not a
# tolerance: values much closer than this can straddle a rounding boundary and
# hash differently. It is named here, published in results/,
# stated in the README and pinned by a test, and is not a literal inside a
# comprehension.
SERIALIZE_PLACES = 12


def serialize(weights):
    """Canonical bytes for a model. M4 diffs these."""
    return json.dumps([[round(w, SERIALIZE_PLACES) for w in row]
                       for row in weights],
                      separators=(",", ":"), sort_keys=False)


def artifact_sha(weights):
    return hashlib.sha256(serialize(weights).encode()).hexdigest()


def evaluate(weights, rows, abstain_below=0.0):
    """Per-class recall plus overall accuracy.

    Both numbers are reported because the whole finding depends on them
    diverging: the planted regression moves person recall a long way and
    overall accuracy hardly at all.
    """
    if not rows:
        raise ValueError("evaluate needs at least one row")
    seen = [0] * N_CLASSES
    hit = [0] * N_CLASSES
    abstained = 0
    for feats, label in rows:
        pred, _ = predict(weights, feats, abstain_below)
        seen[label] += 1
        if pred == ABSTAIN:
            abstained += 1
        elif pred == label:
            hit[label] += 1
    recall = [(hit[c] / seen[c]) if seen[c] else 0.0 for c in range(N_CLASSES)]
    return {
        "accuracy": round(sum(hit) / len(rows), 6),
        "person_recall": round(recall[0], 6),
        "pallet_recall": round(recall[1], 6),
        "forklift_recall": round(recall[2], 6),
        "abstain_rate": round(abstained / len(rows), 6),
        "n": len(rows),
    }
