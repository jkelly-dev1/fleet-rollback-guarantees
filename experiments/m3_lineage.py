"""M3. Break one link at a time and count which breaks are noticed.

Two classes of break, and they are not the same question.

  Record tampering. Somebody edits the stored record. The chained hash
  inside the record catches this, unless the editor also recomputes it,
  which is the case to measure rather than to assume.

  World drift. The record is honest and the world it describes has moved: the
  dataset was regenerated, the code changed under a reused version string. No
  hash inside the record can see this. Only a comparison against the live
  artifacts can, and only for the artifacts still retained.

A platform that retains code and weights but not the dataset snapshot can
detect drift in two of three links and is blind to the third.
"""
from experiments.common import TRAIN_SEED, build, code_sha, write
from generator import scenes
from registry import lineage
from trainer import model

RETENTION = ("dataset", "code", "artifact")


# Three attackers, and the difference between them is the result. Each is a
# strictly stronger version of the one before, so the row where detection
# stops is the measurement.
#
#   careless   edits a field and leaves every hash alone
#   recompute  edits a field and recomputes the record hash over it
#   thorough   edits a field and recomputes EVERY hash the record carries
#
# The third is measured here and not assumed away. Both hashes are
# unkeyed sha256 over values the editor already holds, so recomputing the
# second one costs a line. An experiment that stops at the second attacker is
# stipulating the adversary it wanted, not reporting the one available.
ATTACKERS = ("careless", "recompute", "thorough")


def _tamper(rec, field, attacker):
    bad = dict(rec)
    # config and metrics are objects, so a hex string would be a type change
    # as well as a value change and could be caught for the wrong reason.
    bad[field] = {"tampered": True} if isinstance(rec.get(field), dict) \
        else "0" * 64
    if attacker == "thorough" and field != "config_sha":
        # The thorough attacker brings the redundant half of the pair back
        # into agreement with the config it just edited. Not when config_sha
        # is itself the field being edited: recomputing it there would undo
        # the edit, and an attack that undoes itself is not one to report.
        bad["config_sha"] = lineage.sha_of(bad.get("config"))
    if attacker in ("recompute", "thorough"):
        bad["lineage_sha"] = lineage.sha_of(
            {k: bad.get(k) for k in lineage.COVERED})
    return bad


def combined_attacker(rec, weights):
    """An attacker who rewrites the record AND the world it describes.

    The two halves of M3 are independent only against an adversary who holds
    one side. Somebody able to rewrite a stored record can usually also write
    the artifact store the record points at, and then the record agrees with
    a world they chose. Both checks pass, and neither is wrong: the record
    faithfully describes what is there, and what is there is a forgery.

    Reported because leaving it out is what makes drift look like a second
    line of defense rather than the same line seen from the other end.
    """
    forged = scenes.dataset(99)
    bad = _tamper(rec, "config", "thorough")
    bad["dataset_manifest"] = scenes.manifest(forged)
    bad["config_sha"] = lineage.sha_of(bad["config"])
    bad["lineage_sha"] = lineage.sha_of(
        {k: bad.get(k) for k in lineage.COVERED})
    ok, why = lineage.self_check(bad)
    drift = lineage.reconstruct_check(
        bad, scenes.manifest(forged), code_sha(),
        model.artifact_sha(weights))
    return {
        "note": ("The record is rewritten and the retained dataset is "
                 "replaced with the one the record now names."),
        "self_check_detected": not ok,
        "self_check_reason": why,
        "drift_detected_per_link": {r["link"]: not r["matches"] for r in drift},
        "config_edit_survived": bad["config"] != rec["config"],
        "dataset_replaced": bad["dataset_manifest"] != rec["dataset_manifest"],
    }


def run():
    weights, rec, _, _ = build()
    rows_live = scenes.dataset(TRAIN_SEED)
    live = {"dataset": scenes.manifest(rows_live),
            "code": code_sha(),
            "artifact": model.artifact_sha(weights)}

    tamper_rows = []
    for link in lineage.COVERED:
        for attacker in ATTACKERS:
            bad = _tamper(rec, link, attacker)
            ok, why = lineage.self_check(bad)
            tamper_rows.append({
                "link": link,
                "attacker": attacker,
                "detected_by_self_check": not ok,
                "reason": why,
            })

    # Every link is checked on every run, not only the one that moved. The
    # links that did not move are the negative control: without them
    # `detected` need never compare anything, because a check that answers
    # "this link was retained" produces exactly the same table as a check
    # that answers "this link was retained and disagrees".
    drift_rows = []
    for retained in (RETENTION, ("code", "artifact")):
        for moved in RETENTION:
            live2 = dict(live)
            live2[moved] = "f" * 64
            checked = lineage.reconstruct_check(
                rec,
                live2["dataset"] if "dataset" in retained else None,
                live2["code"] if "code" in retained else None,
                live2["artifact"] if "artifact" in retained else None)
            for link in RETENTION:
                row = next(r for r in checked
                           if r["link"].startswith(link.split("_")[0]))
                drift_rows.append({
                    "retained": list(retained),
                    "link_that_moved": moved,
                    "link_checked": link,
                    "should_detect": link == moved and link in retained,
                    "detected": ((not row["matches"])
                                 and row["actual"] is not None),
                    "undetectable_because_not_retained":
                        row["actual"] is None,
                })

    def caught(attacker):
        rows = [r for r in tamper_rows if r["attacker"] == attacker]
        return "%d of %d" % (sum(1 for r in rows if r["detected_by_self_check"]),
                             len(rows))

    # One break per moved link. The rows for the links that did not move are
    # the control and are counted separately, as false alarms.
    combined = combined_attacker(rec, weights)
    breaks = [r for r in drift_rows if r["link_checked"] == r["link_that_moved"]]
    quiet = [r for r in drift_rows if r["link_checked"] != r["link_that_moved"]]
    full = [r for r in breaks if len(r["retained"]) == 3]
    partial = [r for r in breaks if len(r["retained"]) == 2]
    return {
        "links": list(lineage.LINKS),
        "covered_by_the_hash": list(lineage.COVERED),
        "attackers": list(ATTACKERS),
        "tamper": tamper_rows,
        "drift": drift_rows,
        "record_and_world": combined,
        "summary": {
            "tamper_caught_when_sha_not_recomputed": caught("careless"),
            "tamper_caught_when_sha_recomputed": caught("recompute"),
            "tamper_caught_when_every_hash_recomputed": caught("thorough"),
            "drift_caught_full_retention":
                "%d of %d" % (sum(1 for r in full if r["detected"]), len(full)),
            "drift_caught_without_dataset_retention":
                "%d of %d" % (sum(1 for r in partial if r["detected"]),
                              len(partial)),
            "record_and_world_attacker_caught":
                "%d of %d" % (
                    sum([combined["self_check_detected"]]
                        + list(combined["drift_detected_per_link"].values())),
                    1 + len(combined["drift_detected_per_link"])),
            "drift_false_alarms":
                "%d of %d" % (sum(1 for r in quiet if r["detected"]),
                              len(quiet)),
        },
    }


if __name__ == "__main__":
    out = run()
    write("m3_lineage.json", out)
    for k, v in out["summary"].items():
        print("%-42s %s" % (k, v))
