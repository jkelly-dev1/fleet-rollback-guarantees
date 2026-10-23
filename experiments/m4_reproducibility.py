"""M4. Rebuild a model from its lineage record alone, and diff it.

The question is not whether the trainer is deterministic. It is whether the
record carries enough to run it again. Those come apart, and the gap between
them is the finding.

A record that stores a dataset MANIFEST stores a hash of the training data. A
record that stores a dataset RECIPE stores the seed and the transformations
that produced it. The first proves which data was used and cannot regenerate
it. The second can regenerate it and is the one almost nobody writes, because
the manifest looks like it is doing the same job.
"""
from experiments.common import (CORRUPT_SEED, TRAIN_SEED, TEST_SEED, build,
                                code_sha, write)
from generator import scenes
from registry import lineage
from trainer import model


def _recipe(corrupt_fraction):
    return {"generator": "scenes.dataset", "seed": TRAIN_SEED,
            "corrupt": "corrupt_person_labels", "corrupt_seed": CORRUPT_SEED,
            "corrupt_fraction": corrupt_fraction}


def _train_from(recipe, cfg):
    rows = scenes.dataset(recipe["seed"])
    if recipe.get("corrupt_fraction"):
        rows = scenes.corrupt_person_labels(
            rows, recipe["corrupt_seed"], recipe["corrupt_fraction"])
    return model.train(rows, cfg)


def measure(frac):
    """One fraction, three rebuild paths, compared against the original.

    The three are separate measurements and are easy to collapse into two.
    Retention holds the rows; a recipe holds the instructions for making them
    again; a manifest holds a hash of them and can do neither.
    """
    _, rec, _, rows_used = build(frac)
    original = rec["artifact_sha"]

    # 1. Dataset retained. Rebuild against the VERY ROWS that were used,
    #    handed back by build(). Regenerating them from the seed here
    #    would make this the recipe row under another name, and the two
    #    would agree for a reason that has nothing to do with retention.
    w_retained = model.train(rows_used, rec["config"])
    retained_sha = model.artifact_sha(w_retained)

    # 2. Dataset gone, record holds only the manifest. The only honest
    #    move is to regenerate from the base generator, because the record
    #    does not say a corruption step ever happened.
    #
    #    The generator and the seed come from this file and not from the
    #    record. TRAIN_SEED and scenes.dataset are module constants. A
    #    manifest is a hash and carries neither, so a platform holding only a
    #    manifest could not perform even this rebuild without knowing from
    #    somewhere else how the data was made. This row measures what a
    #    manifest proves once you already have the recipe, which is the most
    #    favourable reading available to it.
    w_manifest = model.train(scenes.dataset(TRAIN_SEED), rec["config"])
    manifest_sha = model.artifact_sha(w_manifest)
    manifest_of_rebuild = scenes.manifest(scenes.dataset(TRAIN_SEED))

    # 3. Dataset gone, record holds a recipe.
    w_recipe = _train_from(_recipe(frac), rec["config"])
    recipe_sha = model.artifact_sha(w_recipe)

    m_manifest = model.evaluate(w_manifest, scenes.dataset(TEST_SEED))
    return {
        "corrupt_fraction": frac,
        "original_artifact_sha": original,
        "dataset_retained": {
            "bit_identical": retained_sha == original,
            "artifact_sha": retained_sha},
        "manifest_only": {
            "bit_identical": manifest_sha == original,
            "artifact_sha": manifest_sha,
            "manifest_mismatch_detected":
                manifest_of_rebuild != rec["dataset_manifest"],
            "person_recall_of_rebuild": m_manifest["person_recall"],
            "person_recall_of_original": rec["metrics"]["person_recall"],
            "person_recall_delta": round(
                m_manifest["person_recall"]
                - rec["metrics"]["person_recall"], 6)},
        "recipe_recorded": {
            "bit_identical": recipe_sha == original,
            "artifact_sha": recipe_sha},
    }


def summarize(rows):
    """Every column is an `all`, and the difference from `any` is the claim.

    The manifest-only row is bit-identical on the clean model and not on the
    corrupted one. `any` over those two reads True and says a manifest is
    enough; `all` reads False and says it is enough only when the record left
    nothing out. Both are one word long.
    """
    return {
        "bit_identical_with_dataset_retained":
            all(r["dataset_retained"]["bit_identical"] for r in rows),
        "bit_identical_from_recipe":
            all(r["recipe_recorded"]["bit_identical"] for r in rows),
        "bit_identical_from_manifest_only":
            all(r["manifest_only"]["bit_identical"] for r in rows),
        # The population it is an `all` over is published beside it.
        # `all(... if r["corrupt_fraction"])` keeps only the corrupted rows,
        # and `run()` measures two fractions of which ONE is corrupted, so
        # this "always" is an `all` over a single row, and over an EMPTY one
        # it would read True having checked nothing. The count says which.
        "manifest_mismatch_always_detected":
            all(r["manifest_only"]["manifest_mismatch_detected"]
                for r in rows if r["corrupt_fraction"])
            if any(r["corrupt_fraction"] for r in rows) else None,
        "manifest_mismatch_rows":
            sum(1 for r in rows if r["corrupt_fraction"]),
    }


def run():
    results = [measure(frac) for frac in (0.0, 0.40)]
    # The precision the word "bit-identical" IS MEASURED TO, shipped beside
    # the verdicts it qualifies. A reader who takes the word literally is
    # entitled to the number, and a figure in results/ is a figure the
    # deriver can hold the README to.
    return {
        "serialize_places": model.SERIALIZE_PLACES,
        "note": ("Bit-identical means the serialized weights hash equal. The "
                 "trainer is pure standard library, single threaded and "
                 "seeded, so determinism is available and the question is "
                 "entirely about what the record carries."),
        "rows": results,
        "summary": summarize(results),
    }


if __name__ == "__main__":
    out = run()
    write("m4_reproducibility.json", out)
    for k, v in out["summary"].items():
        print("%-42s %s" % (k, v))
    for r in out["rows"]:
        print("frac %.2f  manifest-only rebuild person_recall %+.3f vs original"
              % (r["corrupt_fraction"], r["manifest_only"]["person_recall_delta"]))
