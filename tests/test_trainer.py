import math

import pytest

import json
import pathlib
import re

from generator import scenes
from trainer import model

CFG = {"learning_rate": 0.5, "epochs": 400, "seed": 7}


def test_predict_reports_the_max_softmax_and_not_some_other_number():
    """The docstring says the confidence IS the max softmax, and nothing read it.

    The value is only USED when abstain_below is above zero, and every
    measured run leaves it at the default zero, so a constant confidence
    abstains exactly as often as a real one: never. It reaches no result file
    either, so the rebuild is byte-identical, and the abstention test compares
    two quantities both computed from the same confidence, which stay equal
    whatever that confidence is. Hardwiring it to 0.0 would therefore leave
    every other gate green.

    The SOFTMAX is re-derived here and not imported. Calling the module's own
    _softmax would assert the code equals itself and pass on whatever it
    computes. This works the exponentials out separately and also pins the one
    property no implementation can escape: a maximum over three classes that
    sum to one cannot be below one third, which is what rules out a constant
    of zero.
    """
    rows = scenes.dataset(11)
    weights = model.train(rows, CFG)
    feats = rows[0][0]

    zs = model.scores(weights, feats)
    shifted = [z - max(zs) for z in zs]
    exps = [math.exp(z) for z in shifted]
    expected = max(e / sum(exps) for e in exps)

    _, conf = model.predict(weights, feats)
    assert conf == pytest.approx(expected), (
        "predict reported %r as its confidence and the max softmax of the "
        "scores it used is %r" % (conf, expected))
    assert 1.0 / model.N_CLASSES <= conf <= 1.0, (
        "a max over %d probabilities summing to one cannot be %r"
        % (model.N_CLASSES, conf))


def test_training_twice_on_the_same_rows_gives_bit_identical_weights():
    """Equal raw floats, and so an equal artifact hash."""
    rows = scenes.dataset(11)
    first, second = model.train(rows, CFG), model.train(rows, CFG)
    assert first == second
    assert model.artifact_sha(first) == model.artifact_sha(second)


def test_the_l2_term_moves_every_weight_but_the_bias():
    """One epoch from the same init: the bias column takes the same step with
    and without L2, and every other weight an extra step of learning rate
    times l2 times its starting value, toward zero."""
    rows = scenes.dataset(11)
    l2 = 0.5
    plain = model.train(rows, dict(CFG, epochs=1))
    shrunk = model.train(rows, dict(CFG, epochs=1, l2=l2))
    start = model.train(rows, dict(CFG, epochs=0))
    for c in range(model.N_CLASSES):
        assert plain[c][0] == shrunk[c][0], c
        assert all(p != s for p, s in zip(plain[c][1:], shrunk[c][1:])), c
        # The L2 step pulls each weight toward zero: against the sign it started with.
        assert all((s - p) * w < 0 for p, s, w in zip(plain[c][1:], shrunk[c][1:], start[c][1:])), c
        # Its size is learning rate * l2 * starting weight.
        for p, s, w in zip(plain[c][1:], shrunk[c][1:], start[c][1:]):
            assert math.isclose(s - p, -CFG["learning_rate"] * l2 * w, rel_tol=1e-9), (c, s - p, w)


def test_a_different_init_seed_gives_different_weights():
    rows = scenes.dataset(11)
    other = dict(CFG, seed=8)
    assert model.artifact_sha(model.train(rows, CFG)) != \
           model.artifact_sha(model.train(rows, other))
    # Each of four seeds gives its own weights, not a few seeds' worth.
    shas = {model.artifact_sha(model.train(rows, dict(CFG, seed=s)))
            for s in range(CFG["seed"], CFG["seed"] + 4)}
    assert len(shas) == 4


def test_the_task_is_hard_enough_that_a_perfect_score_is_not_available():
    """A separable problem would make every measurement in this repo trivial."""
    m = model.evaluate(model.train(scenes.dataset(11), CFG),
                       scenes.dataset(12))
    assert 0.6 < m["person_recall"] < 0.95


def test_label_corruption_costs_person_recall_far_more_than_accuracy():
    """The load-bearing asymmetry. An accuracy alert is close to blind here."""
    rows = scenes.dataset(11)
    good = model.evaluate(model.train(rows, CFG), scenes.dataset(12))
    bad = model.evaluate(
        model.train(scenes.corrupt_person_labels(rows, 5, 0.40), CFG),
        scenes.dataset(12))
    d_recall = good["person_recall"] - bad["person_recall"]
    d_acc = good["accuracy"] - bad["accuracy"]
    assert d_recall > 0.30
    assert d_acc < 0.10
    assert d_recall > 5 * d_acc


def test_a_light_corruption_moves_person_recall_while_accuracy_improves():
    """The case an accuracy monitor reports as a good deploy."""
    rows = scenes.dataset(11)
    good = model.evaluate(model.train(rows, CFG), scenes.dataset(12))
    bad = model.evaluate(
        model.train(scenes.corrupt_person_labels(rows, 5, 0.10), CFG),
        scenes.dataset(12))
    assert bad["person_recall"] < good["person_recall"]
    assert bad["accuracy"] > good["accuracy"]


def test_confidence_below_the_abstain_threshold_returns_abstain():
    rows = scenes.dataset(11)
    w = model.train(rows, CFG)
    preds = [model.predict(w, f, abstain_below=1.01)[0] for f, _ in rows[:20]]
    assert all(p == model.ABSTAIN for p in preds)
    for f, _ in rows[:20]:
        _, conf = model.predict(w, f)
        assert model.predict(w, f, abstain_below=conf)[0] != model.ABSTAIN


def test_evaluate_aggregates_abstentions_and_never_scores_one_as_correct():
    """The half of the abstain path that no published figure can show.

    `abstain_rate` IS 0.0 in every results file and always will be.
    `experiments/common.py` calls `model.evaluate(weights, rows)` with no
    threshold, so `abstain_below` defaults to 0.0, and a max-softmax over
    three classes cannot be below zero, so `conf < abstain_below` is false for
    every row that has ever been measured. The figure is zero BY CONSTRUCTION
    rather than by measurement, so a bug anywhere in this path cannot show in
    any published figure.

    `predict`'s branch is pinned by
    test_confidence_below_the_abstain_threshold_returns_abstain and by two
    mutation entries. THIS TEST PINS `evaluate`'s aggregation of it: the
    `abstained` counter, the `elif` that keeps an abstention out of `hit`,
    and the `abstain_rate` division, each executed with abstentions in play.

    Where the risk actually is is located by two mutations that BOTH
    SURVIVE. `elif pred == label:` -> `if pred == label:` does nothing,
    because ABSTAIN is -1 and no label is -1. `elif pred == label or pred ==
    ABSTAIN:` also does nothing, for a stronger reason: the `if pred ==
    ABSTAIN` branch above it takes every abstention first, so the `elif` is
    UNREACHABLE for an abstention and no edit to its condition can score one.
    Two plausible-looking defects are structurally impossible here, and a test
    claiming to catch them would be claiming coverage of nothing.

    The edits that do bite are therefore the sentinel, the arithmetic and the
    per-class tally: ABSTAIN = 0 turns every abstention into a confident
    "person", and person_recall is the headline figure of M1, the counter and
    the division decide whether the rate is a measurement at all, and moving
    the `seen[label] += 1` into the answered branch makes every per-class
    recall a fraction of the rows that were answered rather than of the rows
    that were there. Mutation entries name this test, one for each, and all
    fail it. With every published abstain_rate at zero, no results file could
    move to show any of them.
    """
    rows = scenes.dataset(11)
    w = model.train(rows, CFG)
    test_rows = scenes.dataset(12)
    n = len(test_rows)

    # The published setting, and the proof that its zero says nothing. The
    # default is what every experiment uses; asserting only this would pass
    # against an abstain path that had been deleted outright.
    published = model.evaluate(w, test_rows)
    assert published["abstain_rate"] == 0.0, (
        "the default threshold abstains on nothing, so every published "
        "abstain_rate is 0.0; this one is %r" % published["abstain_rate"])

    # Everything abstains. Above any possible max softmax, so the aggregation
    # is driven to the far end: nothing can be scored correct and the rate is
    # the whole set.
    allout = model.evaluate(w, test_rows, abstain_below=1.01)
    assert allout["abstain_rate"] == 1.0, (
        "every row should abstain above a confidence of one, and the rate is "
        "%r" % allout["abstain_rate"])
    assert allout["accuracy"] == 0.0, (
        "an abstention is not a correct answer, and accuracy is %r"
        % allout["accuracy"])
    for key in ("person_recall", "pallet_recall", "forklift_recall"):
        assert allout[key] == 0.0, (
            "%s counts abstentions as hits: %r" % (key, allout[key]))
    assert allout["n"] == n

    # A partial threshold, so the rate is a MEASUREMENT and not one of two
    # constants this code can reach. The threshold is derived from the model's
    # own confidences rather than hardwired, because a literal chosen today
    # becomes 0.0 or 1.0 the first time the seeds move.
    confs = sorted(model.predict(w, f)[1] for f, _ in test_rows)
    median = confs[len(confs) // 2]
    part = model.evaluate(w, test_rows, abstain_below=median)
    assert 0.0 < part["abstain_rate"] < 1.0, (
        "a threshold at the median confidence (%r) should abstain on some "
        "rows and not others, and the rate is %r" % (median, part["abstain_rate"]))

    # The counter is a count of rows, checked against the one arithmetic that
    # cannot be satisfied by a rate that merely looks plausible: abstaining on
    # a row must remove it from the hits, so accuracy can only fall.
    assert part["accuracy"] <= published["accuracy"], (
        "abstaining on %r of the rows did not reduce accuracy (%r -> %r), so "
        "abstentions are still being scored"
        % (part["abstain_rate"], published["accuracy"], part["accuracy"]))
    assert round(part["abstain_rate"] * n) == sum(
        1 for f, _ in test_rows
        if model.predict(w, f, abstain_below=median)[0] == model.ABSTAIN), (
        "abstain_rate is not the fraction of rows predict() abstains on")

    # Every per-class recall falls too, which is the assertion that makes
    # `seen` a count of ROWS rather than of ANSWERED rows. Moving `seen[label]
    # += 1` inside the non-abstain branch silently redefines recall as "recall
    # among rows the model answered", which INFLATES person_recall, M1's
    # headline figure, at any non-zero threshold. That edit survives accuracy
    # and abstain_rate alone: accuracy divides by len(rows) either way, and
    # the everything-abstains case leaves `seen` all zero so both spellings
    # fall through the `if seen[c] else 0.0` guard to the same 0.0. The
    # partial threshold is the only place the two differ.
    for key in ("person_recall", "pallet_recall", "forklift_recall"):
        assert part[key] <= published[key], (
            "abstaining on %.3f of the rows RAISED %s from %r to %r. "
            "Abstentions cannot improve a recall unless `seen` has stopped "
            "counting the rows that were abstained on."
            % (part["abstain_rate"], key, published[key], part[key]))


def test_predict_reports_the_real_confidence_even_when_it_abstains():
    """The abstain branch returns a confidence, the same one.

    `predict` documents itself as returning (class_or_ABSTAIN, confidence),
    and CLAIMS.md's row says the reported confidence is the max softmax
    "(mutation-checked: return a constant instead and the test fails)". This
    pins the abstaining branch as well as the answering one: replacing
    `return ABSTAIN, conf` with `return ABSTAIN, 0.0` fails it. The value is
    what a caller would threshold, log or rank on,
    so a constant there is a silent lie in the half of the path that exists
    precisely for low-confidence rows.
    """
    rows = scenes.dataset(11)
    w = model.train(rows, CFG)
    abstained = 0
    for feats, _ in rows[:60]:
        answered, conf_answered = model.predict(w, feats)
        verdict, conf_abstained = model.predict(w, feats, abstain_below=1.01)
        assert verdict == model.ABSTAIN, "1.01 is above any max softmax"
        abstained += 1
        # The same number, and not just a plausible one. Abstaining changes
        # the class that is returned and must not change the confidence,
        # because the confidence is what decided the abstention in the first
        # place.
        assert conf_abstained == conf_answered, (
            "abstaining changed the reported confidence from %r to %r"
            % (conf_answered, conf_abstained))
        assert conf_abstained > 1.0 / 3.0 - 1e-12, (
            "a max over three softmax outputs cannot be below one third, so "
            "%r is not a real confidence" % (conf_abstained,))
    assert abstained == 60, "the fixture abstained on nothing"


def test_serialize_distinguishes_weights_that_differ_below_the_rounding():
    """The instrument M4 uses to certify bit-identical must be able to see.

    `serialize` rounds so that a value which is the same number reached by a
    different arithmetic path is written the same way. Round too coarsely
    and two genuinely different models hash equal, at which point every "yes"
    in M4's rebuild table is the rounding agreeing with itself rather than
    the weights agreeing. Twelve places keeps a difference of 1e-9 visible;
    one place would hide a difference of 0.02 in every entry.
    """
    a = [[0.100000000, 0.2], [0.3, 0.4]]
    b = [[0.100000001, 0.2], [0.3, 0.4]]
    assert model.serialize(a) != model.serialize(b), (
        "serialize cannot see a difference of 1e-9, so bit-identical is "
        "a statement about the rounding and not about the weights")
    assert model.artifact_sha(a) != model.artifact_sha(b)

    coarse = [[0.10, 0.2], [0.3, 0.4]]
    coarser = [[0.12, 0.2], [0.3, 0.4]]
    assert model.serialize(coarse) != model.serialize(coarser)


def test_serialize_is_stable_for_a_value_reached_two_ways():
    """The reason rounding is there at all, kept alongside the reason it is
    bounded, so neither can be removed as unexplained."""
    assert model.serialize([[0.1 + 0.2]]) == model.serialize([[0.3]])


def test_bit_identical_is_measured_to_the_precision_the_readme_states():
    """"bit-identical" is the M4 section's headline word, and the check
    behind it rounds.

    `serialize` writes each weight rounded to 12 decimal places, so two models
    differing by less than that hash EQUAL and are published as bit-identical;
    a reordered batch sum (the same arithmetic, different last bits) is
    called identical. Nothing published rests on the rounding, and the README
    states what the instrument can see. This pins the precision, so it
    cannot be loosened to six places, or to two, without a red test and an argument.
    """
    # the number comes from the prose, not from the code under test.
    # Reading `model.SERIALIZE_PLACES` into `places` would make this test move
    # WITH the constant, because the bounds would be computed from it too. A
    # test whose expectation is derived from its subject cannot fail. The
    # README publishes the figure; this reads it there and requires the code
    # to agree.
    root = pathlib.Path(__file__).resolve().parent.parent
    said = re.sub(r"\s+", " ", (root / "README.md").read_text())
    stated = re.search(r"ROUNDED TO (\d+) DECIMAL PLACES", said.upper())
    assert stated, "the README no longer states the precision this test pins"
    places = int(stated.group(1))
    assert model.SERIALIZE_PLACES == places, (
        "the README says %d decimal places and the serializer rounds to %d"
        % (places, model.SERIALIZE_PLACES))

    rows = scenes.dataset(11)
    w = model.train(rows, CFG)

    # The two assertions are one decimal place apart, which is what pinning a
    # precision means. Bounds at places+3 and places-1 leave a WINDOW:
    # `round(w, 11)` and `round(w, 13)` would both keep such a test green
    # while its docstring says it pins 12. Adjacent bounds cannot leave a
    # window.
    #
    # A difference of 10**-(places+1) is BELOW the precision and invisible.
    tiny = [list(r) for r in w]
    tiny[0][0] += 10 ** -(places + 1)
    assert tiny != [list(r) for r in w], "the perturbation did not change a weight"
    assert model.artifact_sha(tiny) == model.artifact_sha(w), (
        "a difference one place below %d is visible, so the serializer keeps "
        "more precision than the README says it does" % places)

    # A difference of 10**-places is AT the precision and visible.
    big = [list(r) for r in w]
    big[0][0] += 10 ** -places
    assert model.artifact_sha(big) != model.artifact_sha(w), (
        "a difference at %d places is invisible, so the check is coarser "
        "than the README says it is" % places)

    # The figure is shipped in results/ TOO, so the deriver can hold the
    # sentence to it rather than the sentence being checked only here.
    published = json.loads(
        (root / "results" / "m4_reproducibility.json").read_text())
    assert published["serialize_places"] == places


def test_evaluate_refuses_an_empty_set_by_name():
    """An empty evaluation set has no accuracy; it is refused, not divided by."""
    with pytest.raises(ValueError, match="at least one row"):
        model.evaluate(model.init_weights(0), [])
