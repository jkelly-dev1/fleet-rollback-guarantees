"""The lineage record, and the question of whether it can detect its own rot.

Five links. dataset manifest, code, config, container digest, artifact
hash. The fifth is a hash of the trained artifact; the seeds that pick the
data are not a link of their own and are covered by the code hash.
A record that stores all five and never rechecks them is decoration, which is
what M3 measures: break one field at a time and count which breaks are caught.

Links and covered are different sets, and the difference is the point. LINKS
is what the gate requires to be present. COVERED is what the hash protects,
and a field outside it can be edited with no hash to disagree. The record
carries eight content fields and the gate requires five of them, so a hash
scoped to the gate's list WOULD leave three unprotected. COVERED below is not
scoped that way, which is the whole reason it is a separate tuple. M4 reads two of those
three: it rebuilds from `config` and quotes `metrics`.
"""
import hashlib
import json

LINKS = ("dataset_manifest", "code_sha", "config_sha",
         "container_digest", "artifact_sha")

# Every content field of the record. The hash covers all of these; the gate
# requires only LINKS to be non-empty, because `parent` is legitimately None
# on a first model and `metrics` is a measurement rather than a link.
COVERED = LINKS + ("config", "metrics", "parent")


def sha_of(obj):
    return hashlib.sha256(
        json.dumps(obj, separators=(",", ":"), sort_keys=True).encode()
    ).hexdigest()


def make(dataset_manifest, code_sha, config, container_digest,
         artifact_sha, metrics, parent=None):
    rec = {
        "dataset_manifest": dataset_manifest,
        "code_sha": code_sha,
        "config_sha": sha_of(config),
        "config": config,
        "container_digest": container_digest,
        "artifact_sha": artifact_sha,
        "metrics": metrics,
        "parent": parent,
    }
    rec["lineage_sha"] = sha_of({k: rec[k] for k in COVERED})
    return rec


def self_check(rec):
    """Does the record hash to what it says it hashes to?

    This catches tampering with a stored record. It CANNOT catch a record that
    faithfully describes a world that has since changed, which is the failure
    P2 predicts, and the distinction is the finding M3 is after.
    """
    if "lineage_sha" not in rec:
        return False, "no lineage_sha"
    expect = sha_of({k: rec.get(k) for k in COVERED})
    if expect != rec["lineage_sha"]:
        return False, "lineage_sha mismatch"
    # config_sha is a link and config is the thing it summarizes. Hashing both
    # without comparing them lets an edited config travel under an untouched
    # config_sha, and the rebuild in M4 reads config.
    #
    # Only when config_sha is present. An absent value cannot mismatch, and a
    # blank link is a completeness failure that the gate reports by name;
    # answering it here would refuse the record for the wrong reason.
    if rec.get("config_sha") and sha_of(rec.get("config")) != rec["config_sha"]:
        return False, "config does not match config_sha"
    return True, "ok"


def reconstruct_check(rec, live_dataset_manifest, live_code_sha,
                      live_artifact_sha):
    """Compare the record against the world it claims to describe.

    Returns one row for each of the dataset manifest, the code hash and the
    artifact hash: whether the recorded value still matches what is actually
    there, or None when the live value is None (a value that was not
    retained). This is the check a platform has to run and usually does not,
    because running it means holding on to the dataset.
    """
    actual = {
        "dataset_manifest": live_dataset_manifest,
        "code_sha": live_code_sha,
        "artifact_sha": live_artifact_sha,
    }
    rows = []
    for link, got in actual.items():
        rows.append({"link": link, "recorded": rec.get(link),
                     "actual": got,
                     "matches": None if got is None else rec.get(link) == got})
    return rows
