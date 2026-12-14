from generator import scenes


def test_the_same_seed_produces_the_same_bytes_so_a_clone_reproduces_them():
    assert scenes.manifest(scenes.dataset(11)) == \
           scenes.manifest(scenes.dataset(11))


def test_a_different_seed_produces_a_different_dataset():
    assert scenes.manifest(scenes.dataset(11)) != \
           scenes.manifest(scenes.dataset(12))


def test_people_are_the_minority_class_which_is_what_makes_the_asymmetry():
    rows = scenes.dataset(11)
    persons = sum(1 for _, lab in rows if lab == scenes.PERSON)
    assert persons / len(rows) < 0.25


def test_corrupting_labels_changes_the_manifest_so_lineage_can_see_it():
    rows = scenes.dataset(11)
    bad = scenes.corrupt_person_labels(rows, 5, 0.4)
    assert scenes.manifest(bad) != scenes.manifest(rows)


def test_corruption_relabels_only_people_and_never_invents_them():
    """A regression aimed at one class has to leave the others alone.

    Asserting only that the person count falls is not enough: corruption that
    relabeled every class would also pass that, and the monitor in M2 watches
    person rate specifically because the regression is targeted.
    """
    rows = scenes.dataset(11)
    bad = scenes.corrupt_person_labels(rows, 5, 0.4)
    before = sum(1 for _, lab in rows if lab == scenes.PERSON)
    after = sum(1 for _, lab in bad if lab == scenes.PERSON)
    assert after < before
    for (f1, l1), (f2, l2) in zip(rows, bad):
        assert f1 == f2
        if l1 != scenes.PERSON:
            assert l2 == l1
        else:
            assert l2 in (scenes.PERSON, scenes.FORKLIFT)


def test_corruption_fraction_is_monotone_so_it_works_as_a_severity_knob():
    """STRICTLY, because `sorted(reverse=True)` accepts a constant.

    A CLAIMS.md row names this test as what backs "The severity knob is
    monotone". With a non-strict comparison the knob could ignore its
    `fraction` argument entirely, `rng.random() < 0.5` for every call, and
    every count would be equal, which is sorted-descending and would pass. The
    strict comparison is what ties the row to its subject.
    """
    rows = scenes.dataset(11)
    fractions = (0.1, 0.3, 0.5, 0.7)
    counts = [sum(1 for _, lab in scenes.corrupt_person_labels(rows, 5, f)
                  if lab == scenes.PERSON) for f in fractions]
    assert counts == sorted(counts, reverse=True)
    # One stream of draws: each relabeled row stays relabeled at a higher
    # fraction.
    flipped = [{i for i, (_, lab) in enumerate(scenes.corrupt_person_labels(rows, 5, f))
                if lab != rows[i][1]} for f in fractions]
    assert all(a < b for a, b in zip(flipped, flipped[1:]))
    # Every step moves. That is the difference between "a knob" and "an
    # argument nothing reads".
    assert all(a > b for a, b in zip(counts, counts[1:])), (
        "the person count does not fall at every step of %r: %r -- the "
        "fraction is not being read as a severity knob" % (fractions, counts))
