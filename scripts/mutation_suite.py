#!/usr/bin/env python3
"""Break one thing at a time and prove a named test notices.

A test that has never failed is a guess. Each entry below patches a single
piece of real code, runs the one test that is supposed to catch it, and
requires that test to go red.

It refuses to start instead of warning, and it checks BOTH halves of every
entry before it patches anything. An entry stops testing anything in two
ways: its target text can leave the file, and its named test can stop
collecting. Either one turns a green sweep into a sweep that ran nothing, and
the two are indistinguishable in the summary line at the end.

  python3 scripts/mutation_suite.py
"""
import hashlib
import json
import pathlib
import re
import shutil
import signal
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent

MUTATIONS = [
    # --- Eight sole catches. Sole means no other test in the suite catches
    # the edit, so without these entries the named test is the only thing
    # standing there and nothing proves it is.
    {
        # A gate that requires all but one link refuses the same models for four of
    # the five, so only a per-link falsifier sees it.
        "name": 'the lineage gate stops requiring the last link',
        "file": 'registry/store.py',
        "find": '        for link in lineage.LINKS:',
        "replace": '        for link in lineage.LINKS[:-1]:',
        "test": 'tests/test_audit_findings.py::test_the_gate_refuses_a_model_missing_any_one_lineage_link',
    },
    {
        # The SAME-seed test passes with this in place: identical output is what a
    # frozen seed gives. Only the DIFFERENT-seed test sees it.
        "name": 'a scene episode ignores the seed it was handed',
        "file": 'generator/scenes.py',
        "find": '    rng = random.Random(seed)\n    if not person_drift:',
        "replace": '    rng = random.Random(0)\n    if not person_drift:',
        "test": 'tests/test_generator.py::test_a_different_seed_produces_a_different_dataset',
    },
    {
        # M3 rests on a corrupted dataset producing a different manifest. Drop the
    # label and it does not, and the feature-values test still passes.
        "name": 'the dataset manifest stops covering the labels',
        "file": 'generator/scenes.py',
        "find": 'h.update(json.dumps([feats, label], separators=(",", ":")).encode())',
        "replace": 'h.update(json.dumps([feats], separators=(",", ":")).encode())',
        "test": 'tests/test_generator.py::test_corrupting_labels_changes_the_manifest_so_lineage_can_see_it',
    },
    {
        # M2's oracle column is the whole of what the labels were worth. Reading the
    # deployable field makes the oracle a second copy of the monitor.
        "name": 'the oracle monitor reads the deployable field instead',
        "file": 'monitor/detector.py',
        "find": '        if window[self.field] < self.threshold():',
        "replace": '        if window["person_rate"] < self.threshold():',
        "test": 'tests/test_experiments.py::test_the_oracle_monitor_reads_the_oracle_field_when_asked',
    },
    {
        # `isinstance(True, int)` is True, so a bool sails through a guard that looks
    # identical. The find text carries the line above it because the same
    # comparison appears twice in this file.
        "name": 'the heredoc guard accepts a bool as an index again',
        "file": 'scripts/check_infra_claims.py',
        "find": '    end = _skip_heredoc(text, i)\n    if type(end) is int and end > i:',
        "replace": '    end = _skip_heredoc(text, i)\n    if isinstance(end, int) and end > i:',
        "test": 'tests/test_experiments.py::test_the_heredoc_guard_refuses_a_bool_at_the_start_of_the_text',
    },
    {
        # SECURITY.md calls the reading's image a pinned digest. `bandit:latest`
    # parses perfectly and is not one.
        "name": 'the bandit capture accepts a moving tag as a digest',
        "file": 'scripts/capture_bandit.py',
        "find": '    if "@sha256:" not in ref:\n        return None\n    return ref',
        "replace": '    return ref',
        "test": 'tests/test_experiments.py::test_the_bandit_capture_refuses_a_moving_tag_and_a_failed_run',
    },
    {
        # The exactly-once rule itself: the deriver must not keep printing
    # "anchored exactly once" while accepting two matches.
        "name": 'the exactly-once rule becomes at-least-once',
        "file": 'scripts/check_readme_numbers.py',
        "find": '    return matches(text, anchor, value) == 1',
        "replace": '    return matches(text, anchor, value) >= 1',
        "test": 'tests/test_experiments.py::test_the_deriver_requires_a_figure_exactly_once_and_not_at_least_once',
    },
    {
        # The word is M4's headline and the README publishes the number; the code
    # and the prose have to agree.
        "name": 'bit-identical stops meaning twelve decimal places',
        "file": 'trainer/model.py',
        "find": 'SERIALIZE_PLACES = 12',
        "replace": 'SERIALIZE_PLACES = 6',
        "test": 'tests/test_trainer.py::test_bit_identical_is_measured_to_the_precision_the_readme_states',
    },
    # --- Two deriver functions whose result no other test pins. Both are in
    # the deriver, and both decide whether a README claim is guarded at all.
    {
        "name": "the multiplier lookup returns None instead of refusing",
        "file": "scripts/check_readme_numbers.py",
        "find": "    if n not in MULTIPLIER_WORDS:\n"
                "        raise SystemExit(\n"
                '            "check_readme_numbers.py has no multiplier word '
                'for %r." % (n,))\n'
                "    return MULTIPLIER_WORDS[n]",
        "replace": "    return MULTIPLIER_WORDS.get(n)",
        "test": "tests/test_experiments.py::test_the_multiplier_word_refuses_a_number_it_has_no_spelling_for",
    },
    {
        "name": "two figures may guard the same words again",
        "file": "scripts/check_readme_numbers.py",
        "find": "    claimed, problems = {}, []",
        "replace": "    return []\n    claimed, problems = {}, []",
        "test": "tests/test_experiments.py::test_two_figures_may_not_guard_the_same_words",
    },
    # --- The determinism pair. The README's central promise is that a clone
    # reproduces the same bytes from a seed, and each of the two tests that pin
    # it needs an entry, or either could be decoration.
    {
        "name": "the weight init stops depending on the configured seed",
        "file": "trainer/model.py",
        "find": "def init_weights(seed):\n    rng = random.Random(seed)",
        "replace": "def init_weights(seed):\n    rng = random.Random(0)",
        "test": "tests/test_trainer.py::test_a_different_init_seed_gives_different_weights",
    },
    {
        "name": "training becomes irreproducible between two identical runs",
        "file": "trainer/model.py",
        "find": "    weights = init_weights(config[\"seed\"])\n    n = len(rows)",
        "replace": "    weights = init_weights(config[\"seed\"])\n"
                   "    weights[0][0] += random.Random().uniform(0, 1e-9)\n"
                   "    n = len(rows)",
        "test": "tests/test_trainer.py::test_training_twice_on_the_same_rows_gives_bit_identical_weights",
    },
    {
        "name": "a scene episode stops replaying from its seed",
        "file": "generator/scenes.py",
        "find": "    rng = random.Random(seed)\n"
                "    if not person_drift:",
        "replace": "    rng = random.Random()\n"
                   "    if not person_drift:",
        "test": "tests/test_generator.py::test_the_same_seed_produces_the_same_bytes_so_a_clone_reproduces_them",
    },
    {
        "name": "a cell nothing watched is published as `alerted: False`",
        "file": "experiments/m1_rollback.py",
        "find": '                             "alerted": False if why == NO_ALERT else None,',
        "replace": '                             "alerted": False,',
        "test": "tests/test_experiments.py::test_a_cell_that_could_not_be_measured_says_which_reason_it_was",
    },
    {
        "name": "the fleet-size sweep drops a configuration it could not measure",
        "file": "experiments/m1_rollback.py",
        "find": "            rows.append({\"n_robots\": n, \"detect\": None, "
                "\"converge\": None,\n"
                "                         \"ratio\": None, "
                "\"detect_dominates\": None,\n"
                "                         \"fleet_frames_on_bad_model\": None,\n"
                "                         \"frames_per_robot_interval\": None,\n"
                "                         \"unmeasured\": why})\n"
                "            continue",
        "replace": "            continue",
        "test": "tests/test_experiments.py::test_a_cell_that_could_not_be_measured_says_which_reason_it_was",
    },
    {
        "name": "the blank-cell seed block stops being measured at three seeds",
        "file": "experiments/m1_rollback.py",
        "find": "BLANK_CELL_SEEDS = (900, 4321, 62000)",
        "replace": "BLANK_CELL_SEEDS = (900, 4321)",
        "test": "tests/test_experiments.py::test_the_blank_cell_seeds_are_measured_and_not_asserted",
    },
    {
        # THE WHOLE try/except GOES, NOT THE `try:` LINE. Replacing only the
        # `try:` leaves the `except` clauses dangling and the mutant DOES NOT
        # PARSE: such an entry measures the parser rather than the behavior it
        # names, and whether it "kills" depends on WHERE the test imports the
        # file.
        "name": "a failed bandit run comes back as a traceback again",
        "file": "scripts/capture_bandit.py",
        "find": "    try:\n"
                "        raw = json.loads(source.read_text())\n"
                "    except OSError as exc:\n"
                '        print("cannot read %s (%s). If the docker run '
                'failed, its output file "\n'
                '              "is missing or empty." % (source, exc))\n'
                "        return 2\n"
                "    except ValueError as exc:\n"
                '        print("%s is not valid JSON (%s). A truncated file '
                'is what a docker "\n'
                '              "run that died part-way leaves behind." '
                "% (source, exc))\n"
                "        return 2\n",
        "replace": "    raw = json.loads(source.read_text())\n",
        "test": "tests/test_experiments.py::test_the_bandit_capture_refuses_a_missing_or_truncated_run",
    },
    {
        "name": "a shipped module reads a credential the scan cannot spell",
        "file": "experiments/common.py",
        "find": "def write(name, payload):\n    RESULTS.mkdir(exist_ok=True)",
        "replace": "def write(name, payload):\n"
                   "    from os import environ as _environ\n"
                   "    _leaked = _environ.get(\"AWS_SECRET_ACCESS_KEY\")\n"
                   "    RESULTS.mkdir(exist_ok=True)",
        "test": "tests/test_experiments.py::test_no_shipped_module_reads_an_environment_credential",
    },
    {
        "name": "the deriver's consistency pass stops cross-deriving",
        "file": "scripts/check_readme_numbers.py",
        "find": "    Returns a list of disagreements, each naming the field, "
                "what the rows say\n    and what the file says.\n    \"\"\"\n",
        "replace": "    Returns a list of disagreements, each naming the field, "
                   "what the rows say\n    and what the file says.\n    \"\"\"\n"
                   "    return []\n",
        "test": "tests/test_experiments.py::test_the_deriver_reports_a_summary_its_own_rows_do_not_support",
    },
    {
        "name": "the deriver stops exiting when results disagree with their rows",
        "file": "scripts/check_readme_numbers.py",
        "find": "        for line in inconsistent:\n"
                "            print(\"  \" + line)\n"
                "        sys.exit(1)\n",
        "replace": "        for line in inconsistent:\n"
                   "            print(\"  \" + line)\n",
        "test": "tests/test_experiments.py::test_the_deriver_exits_non_zero_when_results_disagree_with_their_rows",
    },
    {
        "name": "the deriver's wrong-value self-test stops testing anchors",
        "file": "scripts/check_readme_numbers.py",
        "find": "    puts a wrong value through every anchor and requires zero "
                "matches.\n    \"\"\"\n",
        "replace": "    puts a wrong value through every anchor and requires zero "
                   "matches.\n    \"\"\"\n    return []\n",
        "test": "tests/test_experiments.py::test_the_deriver_reports_an_anchor_that_cannot_fail",
    },
    {
        "name": "the deriver stops exiting on an anchor that cannot fail",
        "file": "scripts/check_readme_numbers.py",
        "find": "        for label, why in weak:\n"
                "            print(\"  %-42s %s\" % (label, why))\n"
                "        sys.exit(1)\n",
        "replace": "        for label, why in weak:\n"
                   "            print(\"  %-42s %s\" % (label, why))\n",
        "test": "tests/test_experiments.py::test_the_deriver_exits_non_zero_when_an_anchor_cannot_fail",
    },
    {
        "name": "a figure quietly leaves the deriver's enumeration",
        "file": "scripts/check_readme_numbers.py",
        "find": "        (\"M1 total frames\", str(w[\"total\"]), r\"\\| Total \\| {} \\|\"),\n",
        "replace": "",
        "test": "tests/test_experiments.py::test_the_deriver_checks_every_figure_the_readme_says_it_does",
    },
    {
        "name": "the GitHub description drifts from the M5 rows",
        "file": "GITHUB_DESCRIPTION.txt",
        "find": "five of eight paths reach a robot and four of those bypass",
        "replace": "four of seven paths reach a robot and three of those bypass",
        "test": "tests/test_experiments.py::test_the_github_description_agrees_with_results",
    },
    {
        "name": "the rebuild check calls identical files different",
        "file": "scripts/run_all.py",
        "find": "elif was.read_bytes() != path.read_bytes():",
        "replace": "elif was.read_bytes() == path.read_bytes():",
        "test": "tests/test_experiments.py::test_the_rebuild_check_passes_when_nothing_moved",
    },
    {
        "name": "the rebuild check leaves its scratch tree behind",
        "file": "scripts/run_all.py",
        "find": "            for path in scratch.glob(\"*\"):\n"
                "                path.unlink()\n"
                "            scratch.rmdir()",
        "replace": "            pass  # the scratch tree is left where it lies",
        "test": "tests/test_experiments.py::test_the_rebuild_check_leaves_no_scratch_tree_behind",
    },
    {
        "name": "a checker reads an AWS credential from the environment",
        "file": "scripts/check_readme_numbers.py",
        "find": "def load(name):",
        "replace": "def load(name):\n"
                   "    os.environ.get(\"AWS_SECRET_ACCESS_KEY\")",
        "test": "tests/test_experiments.py::test_nothing_in_the_repository_reads_the_environment",
    },
    {
        "name": "a shipped module uses a hash bandit calls weak",
        "file": "registry/audit.py",
        "find": "def _hash(",
        "replace": "def _short(entry):\n"
                   "    return hashlib.md5(entry).hexdigest()\n\n\n"
                   "def _hash(",
        "test": "tests/test_experiments.py::test_no_module_uses_a_hash_the_measurements_do_not",
    },
    {
        "name": "a run reads a file outside the repository",
        "file": "experiments/common.py",
        "find": "    RESULTS.mkdir(exist_ok=True)",
        "replace": "    _up = \".\" + \".\"\n"
                   "    _out = RESULTS.parent\n"
                   "    for _ in range(10):\n"
                   "        _out = _out / _up\n"
                   "    _out = _out / \"etc\" / \"hostname\"\n"
                   "    if _out.exists():\n"
                   "        _out.read_bytes()\n"
                   "    RESULTS.mkdir(exist_ok=True)",
        "test": "tests/test_experiments.py::test_no_file_outside_the_repository_is_read_during_a_run",
    },
    {
        "name": "the rebuild check compares a file with itself",
        "file": "scripts/run_all.py",
        "find": "was.read_bytes() != path.read_bytes()",
        "replace": "was.read_bytes() != was.read_bytes()",
        "test": "tests/test_experiments.py::test_the_rebuild_check_notices_a_result_that_moved",
    },
    {
        "name": "the reproduction command itself opens a socket",
        "file": "scripts/run_all.py",
        "find": "def main():\n    for name, payload in compute():",
        "replace": "import socket\n\n\ndef main():\n"
                   "    socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
                   "    for name, payload in compute():",
        "test": "tests/test_experiments.py::test_no_shipped_module_can_open_a_network_connection",
    },
    {
        "name": "a shipped module builds a socket out of a string",
        "file": "experiments/common.py",
        "find": "    p = RESULTS / name",
        "replace": "    _net = __import__(\"so\" \"cket\")\n"
                   "    p = RESULTS / name",
        "test": "tests/test_experiments.py::test_no_shipped_module_can_open_a_network_connection",
    },
    {
        "name": "a random call appears that the published B311 count does not know about",
        "file": "trainer/model.py",
        "find": "def init_weights(seed):\n    rng = random.Random(seed)",
        "replace": "def init_weights(seed):\n    random.random()\n"
                   "    rng = random.Random(seed)",
        "test": "tests/test_experiments.py::test_the_published_bandit_figures_are_the_shape_of_the_tree",
    },
    {
        "name": "an assert moves out of the test suite and into the trainer",
        "file": "trainer/model.py",
        "find": "N_CLASSES = 3\nABSTAIN = -1",
        "replace": "N_CLASSES = 3\nABSTAIN = -1\n"
                   "assert N_CLASSES > 0, \"a class is needed\"",
        "test": "tests/test_experiments.py::test_the_published_bandit_figures_are_the_shape_of_the_tree",
    },
    {
        "name": "the lineage code hash stops covering the generator",
        "file": "experiments/common.py",
        "find": "CODE_FILES = (\"trainer/model.py\", \"generator/scenes.py\",\n              \"experiments/common.py\")",
        "replace": "CODE_FILES = (\"trainer/model.py\",\n              \"experiments/common.py\")",
        "test": "tests/test_experiments.py::test_the_code_hash_covers_every_file_that_decides_the_weights",
    },
    {
        "name": "the inline-policy check stops requiring the names to agree",
        "file": "scripts/check_infra_claims.py",
        "find": "            if doc is None or doc.group(1) != name or label != name:\n                return False",
        "replace": "            if doc is None:\n                return False",
        "test": "tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail",
    },
    {
        "name": "the code hash stops covering the seeds that pick the data",
        "file": "experiments/common.py",
        "find": "CODE_FILES = (\"trainer/model.py\", \"generator/scenes.py\",\n              \"experiments/common.py\")",
        "replace": "CODE_FILES = (\"trainer/model.py\", \"generator/scenes.py\")",
        "test": "tests/test_experiments.py::test_the_code_hash_covers_every_file_that_decides_the_weights",
    },
    {
        "name": "predict reports a constant instead of its confidence",
        "file": "trainer/model.py",
        "find": "    conf = probs[best]",
        "replace": "    conf = 0.0",
        "test": "tests/test_trainer.py::test_predict_reports_the_max_softmax_and_not_some_other_number",
    },
    {
        # M2's command stops printing the block it publishes. Neither the
        # capture test nor `run_all.py --check` executes `__main__`, so this
        # edit leaves every capture gate green while the printed block no
        # longer matches what SAMPLE_RUN.md publishes.
        "name": "the m2 command stops calling report",
        "file": "experiments/m2_monitoring.py",
        "find": "    report(out)",
        "replace": "    pass",
        "test": "tests/test_experiments.py::test_the_m2_command_still_prints_the_block_it_publishes",
    },
    {
        # Approve goes back to recording an approval it cannot bind. `None`
        # then means both "no approval on file" and "the approved record had
        # no hash", and `admit`'s binding check, guarded by `is not None`, is
        # skipped.
        "name": "an approval that cannot be bound is recorded anyway",
        "file": "registry/store.py",
        "find": "        sha = self.models[version][\"lineage\"].get(\"lineage_sha\")\n        if not sha:",
        "replace": "        sha = self.models[version][\"lineage\"].get(\"lineage_sha\")\n        if False:",
        "test": "tests/test_registry.py::test_an_approval_that_cannot_be_bound_to_an_artifact_is_refused",
    },
    {
        # The anchor stops being consulted, which is the only thing standing
        # between a rewritten suffix and a clean verify().
        "name": "the published head stops being compared",
        "file": "registry/audit.py",
        "find": "        if expected_head is not None and prev != expected_head:",
        "replace": "        if False and prev != expected_head:",
        "test": "tests/test_audit_findings.py::test_a_rewritten_suffix_verifies_clean_and_only_the_anchor_catches_it",
    },
    {
        'name': 'the seccomp check reads presence instead of value',
        'file': 'scripts/check_infra_claims.py',
        'find': '        if not profiles or any(_at(p, "type") != "RuntimeDefault"\n                               for p in profiles):',
        'replace': '        if not profiles:',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },

    {
        "name": "the M3 combined-attacker row states its result",
        "file": "experiments/m3_lineage.py",
        "find": "        \"self_check_detected\": not ok,",
        "replace": "        \"self_check_detected\": False,",
        "test": "tests/test_experiments.py::test_m3_the_combined_attacker_row_reads_the_self_check",
    },
    {
        "name": "the M4 mismatch row reports the fraction, not the manifest",
        "file": "experiments/m4_reproducibility.py",
        "find": "            \"manifest_mismatch_detected\":\n"
                "                manifest_of_rebuild != rec[\"dataset_manifest\"],",
        "replace": "            \"manifest_mismatch_detected\": bool(frac),",
        "test": "tests/test_experiments.py::test_m4_the_mismatch_row_reads_the_manifest",
    },
    {
        "name": "the M5 direct-write row states that it was audited",
        "file": "experiments/m5_governance.py",
        "find": "    paths.append({\"path\": \"direct write to pointer\",\n"
                "                  \"version\": \"v-unregistered\",\n"
                "                  \"registered\": \"v-unregistered\" in reg.models,\n"
                "                  \"reaches_fleet\": _reaches(reg, \"v-unregistered\"),\n"
                "                  \"gate_enforced\": _gate_enforced(watch, reg, \"v-unregistered\"),\n"
                "                  \"audit_recorded\": _audited(audit, \"direct_write\"),",
        "replace": "    paths.append({\"path\": \"direct write to pointer\",\n"
                   "                  \"version\": \"v-unregistered\",\n"
                   "                  \"registered\": \"v-unregistered\" in reg.models,\n"
                   "                  \"reaches_fleet\": _reaches(reg, \"v-unregistered\"),\n"
                   "                  \"gate_enforced\": _gate_enforced(watch, reg, \"v-unregistered\"),\n"
                   "                  \"audit_recorded\": True,",
        "test": "tests/test_experiments.py::test_m5_the_direct_write_row_reads_the_audit_log",
    },
    {
        "name": "serialize rounds away a difference M4 must see",
        "file": "trainer/model.py",
        # The precision is a named constant, because it is part of what
        # "bit-identical" MEANS and does not belong buried in a comprehension.
        "find": "SERIALIZE_PLACES = 12\n",
        "replace": "SERIALIZE_PLACES = 1\n",
        "test": "tests/test_trainer.py::test_serialize_distinguishes_weights_that_differ_below_the_rounding",
    },
    {
        # Per-class recall collapses onto overall accuracy, which is exactly
        # the confusion the ratio sentence exists to warn against: if the two
        # figures move together there is no ratio and no reason to prefer the
        # recall instrument.
        "name": "person recall stops being a per-class rate",
        "file": "trainer/model.py",
        "find": '        "person_recall": round(recall[0], 6),',
        "replace": '        "person_recall": round(sum(hit) / len(rows), 6),',
        "test": "tests/test_experiments.py::test_the_recall_to_accuracy_ratio_holds_at_every_seed_it_is_tried_at",
    },
    {
        # The hash stops covering the three fields the gate does not require,
        # which is the scoping the README names as the mistake it avoids.
        "name": "the lineage hash is scoped to the gate's list after all",
        "file": "registry/lineage.py",
        "find": 'COVERED = LINKS + ("config", "metrics", "parent")',
        "replace": "COVERED = LINKS",
        "test": "tests/test_registry.py::test_every_content_field_of_a_record_is_inside_its_hash",
    },
    {
        # A published experiment block drifts from what its command prints.
        # SAMPLE_RUN.md's header calls every block that command's own output.
        "name": "the sample-run M1 block stops matching what m1 prints",
        "file": "SAMPLE_RUN.md",
        "find": "detect 75, decide 50, converge 106 frames (clock)",
        "replace": "detect 75, decide 50, converge 107 frames (clock)",
        # The bare node id, not the parametrized one. pytest accepts a function
        # id and runs every parameter under it, and the README row names the
        # function, so naming one parameter here makes the sweep refuse in both
        # directions: a row with no entry, and an entry with no row.
        "test": "tests/test_experiments.py::test_each_sample_run_experiment_block_is_that_command_s_own_output",
    },
    {
        # The convergence wait stops saying whether it timed out, so the
        # search bound is published as a measured convergence time.
        "name": "the convergence wait stops reporting a timeout as no result",
        "file": "experiments/m1_rollback.py",
        "find": '    if not fleet.converged("v1"):\n'
                '        return {"unmeasured": NO_CONVERGE}\n',
        "replace": "",
        "test": "tests/test_experiments.py::test_m1_reports_nothing_rather_than_a_window_when_the_fleet_never_converges",
    },
    {
        # The other half of the same rounding. The entry above bounds it from
        # the coarse side: round to 1 place and a real difference vanishes.
        # Nothing bound it from the other: drop the rounding entirely and two
        # weights that ARE equal serialize to different bytes, so M4 reports a
        # rebuild as divergent when it reproduced exactly.
        "name": "serialize stops rounding, so equal weights hash differently",
        "file": "trainer/model.py",
        "find": "[[round(w, SERIALIZE_PLACES) for w in row]\n"
                "                       for row in weights]",
        "replace": "[[w for w in row]\n"
                   "                       for row in weights]",
        "test": "tests/test_trainer.py::test_serialize_is_stable_for_a_value_reached_two_ways",
    },
    {
        "name": "the audit hash stops covering the sequence number",
        "file": "registry/audit.py",
        "find": '    body = {k: v for k, v in entry.items() if k != "this"}',
        "replace": '    body = {k: v for k, v in entry.items() if k not in ("this", "seq")}',
        "test": "tests/test_audit_findings.py::test_editing_any_audited_field_breaks_the_chain",
    },
    {
        "name": "M2 records the baseline model rather than the one deployed",
        "file": "experiments/m2_monitoring.py",
        "find": "\"candidate_sha\": artifact_sha(cand_w),\n"
                "                \"alerts\": fired,",
        "replace": "\"candidate_sha\": artifact_sha(good_w),\n"
                   "                \"alerts\": fired,",
        "test": "tests/test_experiments.py::test_m2_the_null_deploy_ships_the_baseline_weights_not_just_its_metrics",
    },
    {
        # A command block with a leading comment, naming a module that does not
        # exist. Kubernetes runs it; a block regex that requires `-`
        # immediately after `command:` lets a comment line hide the whole block
        # and its module reference from the checker and from the test's
        # independent count at once, so the two agree.
        "name": "a k8s command block with a leading comment hides a ghost module",
        "file": "k8s/fleet.yaml",
        "find": '          command: ["python3", "-m", "fleet.entrypoint"]',
        "replace": '          command:\\n            # start the robot loop\\n            - "python3"\\n            - "-m"\\n            - "fleet.ghost_entrypoint"',
        "test": "tests/test_experiments.py::test_the_manifests_name_only_modules_that_exist_or_are_declared",
    },

    {
        "name": "poll phases collapse to one frame apart",
        "file": "fleet/robot.py",
        "find": "self.phase = (robot_id * 37) % poll_every",
        "replace": "self.phase = robot_id",
        "test": "tests/test_audit_findings.py::test_poll_phases_are_spread_across_the_interval_not_merely_unequal",
    },
    {
        "name": "the monitor default drops to one window",
        "file": "monitor/detector.py",
        "find": "    def __init__(self, k_sigma=3.0, consecutive=2, min_baseline=8,",
        "replace": "    def __init__(self, k_sigma=3.0, consecutive=1, min_baseline=8,",
        "test": "tests/test_audit_findings.py::test_the_default_monitor_needs_two_consecutive_windows",
    },
    {
        "name": "promote moves the pointer before consulting the gate",
        "file": "registry/store.py",
        "find": "        self.admit(version)\n        prev = self.desired\n        self.desired = version",
        "replace": "        prev = self.desired\n        self.desired = version\n        self.admit(version)",
        "test": "tests/test_audit_findings.py::test_a_refused_promotion_leaves_the_desired_version_untouched",
    },
    {
        "name": "person and pallet recall are swapped",
        "file": "trainer/model.py",
        "find": '        "person_recall": round(recall[0], 6),\n        "pallet_recall": round(recall[1], 6),',
        "replace": '        "person_recall": round(recall[1], 6),\n        "pallet_recall": round(recall[0], 6),',
        "test": "tests/test_audit_findings.py::test_each_per_class_recall_is_reported_against_its_own_class",
    },
    {
        "name": "corruption stops being targeted at people",
        "file": "generator/scenes.py",
        "find": "if label == PERSON and rng.random() < fraction:",
        "replace": "if rng.random() < fraction:",
        "test": "tests/test_generator.py::test_corruption_relabels_only_people_and_never_invents_them",
    },
    {
        "name": "the abstain threshold stops being consulted",
        "file": "trainer/model.py",
        "find": "if conf < abstain_below:",
        "replace": "if False:",
        "test": "tests/test_trainer.py::test_confidence_below_the_abstain_threshold_returns_abstain",
    },
    {
        "name": "the gate stops requiring an approval record",
        "file": "registry/store.py",
        "find": "if version not in self.approvals:",
        "replace": "if False:",
        "test": "tests/test_registry.py::test_the_gate_refuses_a_model_that_has_no_approval_record",
    },
    {
        "name": "the gate stops requiring a complete lineage record",
        "file": "registry/store.py",
        "find": "if not m[\"lineage\"].get(link):",
        "replace": "if False:",
        "test": "tests/test_registry.py::test_the_gate_refuses_a_model_whose_lineage_is_missing_a_link",
    },
    {
        "name": "the audit chain stops checking the previous hash",
        "file": "registry/audit.py",
        "find": "if e.get(\"prev\") != prev or _hash(e) != e.get(\"this\"):",
        "replace": "if _hash(e) != e.get(\"this\"):",
        "test": "tests/test_registry.py::test_deleting_an_audit_entry_is_detected_at_the_entry_that_followed_it",
    },
    {
        "name": "the lineage self check stops recomputing the hash",
        "file": "registry/lineage.py",
        "find": "if expect != rec[\"lineage_sha\"]:",
        "replace": "if False:",
        "test": "tests/test_registry.py::test_editing_a_stored_lineage_record_is_caught_by_its_own_hash",
    },
    {
        "name": "the monitor alerts on a single dip",
        "file": "monitor/detector.py",
        "find": "return self._run >= self.consecutive",
        "replace": "return self._run >= 1",
        "test": "tests/test_fleet_and_monitor.py::test_the_monitor_needs_consecutive_windows_so_one_dip_is_not_an_alert",
    },
    {
        "name": "every robot polls on the same frame",
        "file": "fleet/robot.py",
        "find": "self.phase = (robot_id * 37) % poll_every",
        "replace": "self.phase = 0",
        "test": "tests/test_fleet_and_monitor.py::test_robots_do_not_poll_in_lockstep_so_convergence_is_a_distribution",
    },
    {
        "name": "frames booked to the desired version, not the running one",
        "file": "fleet/robot.py",
        "find": "            v = r.version",
        "replace": "            v = registry.desired",
        "test": "tests/test_audit_findings.py::test_frames_are_attributed_mid_rollout_when_running_and_desired_differ",
    },
    {
        "name": "the alert threshold sits above the mean instead of below",
        "file": "monitor/detector.py",
        "find": "        return mu - self.k * sd",
        "replace": "        return mu + self.k * sd",
        "test": "tests/test_audit_findings.py::test_the_alert_threshold_sits_below_the_baseline_mean_by_k_sigma",
    },
    {
        "name": "the lineage link set shrinks to one link",
        "file": "registry/lineage.py",
        "find": "LINKS = (\"dataset_manifest\", \"code_sha\", \"config_sha\",\n         \"container_digest\", \"artifact_sha\")",
        "replace": "LINKS = (\"dataset_manifest\",)",
        "test": "tests/test_audit_findings.py::test_the_lineage_link_set_still_covers_all_five_recorded_fields",
    },
    {
        "name": "the audit hash stops covering actor and action",
        "file": "registry/audit.py",
        "find": '    return hashlib.sha256(',
        "replace": '    body = {k: v for k, v in body.items() if k not in ("actor", "action")}\n    return hashlib.sha256(',
        "test": "tests/test_audit_findings.py::test_editing_any_audited_field_breaks_the_chain",
    },
    {
        "name": "rollback starts consulting the gate",
        "file": "registry/store.py",
        "find": "        prev = self.desired\n        self.desired = version\n        self.audit.append(clock, \"incident-responder\", \"rollback\",",
        "replace": "        self.admit(version)\n        prev = self.desired\n        self.desired = version\n        self.audit.append(clock, \"incident-responder\", \"rollback\",",
        "test": "tests/test_audit_findings.py::test_rollback_reverts_a_version_that_the_gate_would_now_refuse",
    },
    {
        "name": "the severity knob is clamped past the sampled points",
        "file": "generator/scenes.py",
        "find": "        if label == PERSON and rng.random() < fraction:",
        "replace": "        if label == PERSON and rng.random() < min(fraction, 0.4):",
        "test": "tests/test_audit_findings.py::test_the_severity_knob_is_strictly_monotone_across_the_whole_range",
    },
    {
        "name": "poll phases collapse at the fleet sizes M1 sweeps",
        "file": "fleet/robot.py",
        "find": "        self.phase = (robot_id * 37) % poll_every",
        "replace": "        self.phase = robot_id * 2",
        "test": "tests/test_audit_findings.py::test_poll_phases_are_spread_at_every_fleet_size_m1_publishes",
    },
    {
        "name": "poll phases collapse to two groups",
        "file": "fleet/robot.py",
        "find": "        self.phase = (robot_id * 37) % poll_every",
        "replace": "        self.phase = (robot_id % 2) * 37",
        "test": "tests/test_audit_findings.py::test_poll_phases_are_spread_across_the_interval_not_merely_unequal",
    },
    {
        "name": "the manifest stops covering the feature values",
        "file": "generator/scenes.py",
        "find": "        h.update(json.dumps([feats, label], separators=(\",\", \":\")).encode())",
        "replace": "        h.update(json.dumps([label], separators=(\",\", \":\")).encode())",
        "test": "tests/test_audit_findings.py::test_the_dataset_manifest_covers_the_feature_values_not_only_the_labels",
    },
    {
        "name": "per-class recalls are reported against the wrong classes",
        "file": "trainer/model.py",
        "find": "        \"pallet_recall\": round(recall[1], 6),\n        \"forklift_recall\": round(recall[2], 6),",
        "replace": "        \"pallet_recall\": round(recall[2], 6),\n        \"forklift_recall\": round(recall[1], 6),",
        "test": "tests/test_audit_findings.py::test_each_per_class_recall_is_reported_against_its_own_class",
    },
    {
        "name": "convergence ignores the last robot",
        "file": "fleet/robot.py",
        "find": "        return all(r.version == version for r in self.robots)",
        "replace": "        return all(r.version == version for r in self.robots[:-1])",
        "test": "tests/test_audit_findings.py::test_convergence_is_false_while_any_single_robot_still_lags",
    },
    {
        "name": "abstention only fires above a confidence of one",
        "file": "trainer/model.py",
        "find": "    if conf < abstain_below:",
        "replace": "    if abstain_below > 1.0 and conf < abstain_below:",
        "test": "tests/test_audit_findings.py::test_abstention_fires_at_ordinary_thresholds_and_not_only_above_one",
    },
    {
        "name": "an ungated direct write stops being audited",
        "file": "registry/store.py",
        "find": "        self.desired = version\n        self.audit.append(clock, \"unknown\", \"direct_write\",\n                          {\"version\": version})",
        "replace": "        self.desired = version",
        "test": "tests/test_audit_findings.py::test_an_ungated_direct_write_still_leaves_an_audit_entry",
    },
    # --- the measurement layer. The library above defends the code these
    # --- call; these defend the rows they publish.
    {
        "name": "the baseline is fitted through the partial windows",
        "file": "experiments/common.py",
        "find": "            if w[\"frames\"] >= full:\n                collected.append(w)\n            else:\n                collected.clear()",
        "replace": "            collected.append(w)",
        "test": "tests/test_experiments.py::test_the_baseline_uses_only_windows_the_whole_fleet_contributed_to",
    },
    {
        "name": "the baseline fits on whatever it managed to collect",
        "file": "experiments/common.py",
        "find": "    if len(collected) < want:\n        return None",
        "replace": "    if False:\n        return None",
        "test": "tests/test_experiments.py::test_the_baseline_gives_up_rather_than_fitting_on_a_short_run",
    },
    {
        "name": "the window total is measured from the rollback",
        "file": "experiments/m1_rollback.py",
        "find": "            \"total\": converged_clock - deploy_clock},",
        "replace": "            \"total\": converged_clock - rollback_clock},",
        "test": "tests/test_experiments.py::test_m1_the_window_parts_account_for_the_whole_window",
    },
    {
        "name": "the headline ratio is converge over detect",
        "file": "experiments/m1_rollback.py",
        "find": "            round((alert_clock - deploy_clock)\n                  / max(1, converged_clock - rollback_clock), 3)),",
        "replace": "            round((converged_clock - rollback_clock)\n                  / max(1, alert_clock - deploy_clock), 3)),",
        "test": "tests/test_experiments.py::test_m1_the_ratio_is_detect_over_converge_and_not_the_other_way_up",
    },
    {
        "name": "the frames on the bad model include the baseline",
        "file": "experiments/m1_rollback.py",
        "find": "    frames_bad = fleet.frames_on(\"v2\") - frames_before",
        "replace": "    frames_bad = fleet.frames_on(\"v1\") + fleet.frames_on(\"v2\")",
        "test": "tests/test_experiments.py::test_m1_the_frames_on_the_bad_model_span_the_whole_window",
    },
    {
        "name": "the sweep asserts dominance instead of reading it",
        "file": "experiments/m1_rollback.py",
        "find": "                     \"ratio\": r[\"detect_over_converge_ratio\"],\n"
                "                     \"detect_dominates\": w[\"detect\"] > w[\"converge\"],",
        "replace": "                     \"ratio\": r[\"detect_over_converge_ratio\"],\n"
                   "                     \"detect_dominates\": True,",
        "test": "tests/test_experiments.py::test_m1_the_sweep_reads_dominance_from_the_pair_it_measured",
    },
    {
        "name": "the published M1 result drops the fleet-size sweep",
        "file": "experiments/m1_rollback.py",
        "find": "    out[\"fleet_size_sweep\"] = sweep_fleet_sizes()\n"
                "    out[\"fleet_size_sweep_second_seed\"] = "
                "sweep_fleet_sizes(fleet_seed=4321)\n"
                "    out[\"severity_sweep\"] = severity_sweep()\n"
                "    out[\"severity_blank_cells_across_seeds\"] = "
                "blank_cells_across_seeds()\n"
                "    out[\"poll_interval_sweep\"] = sweep_poll_intervals()\n"
                "    return out",
        "replace": "    out[\"poll_interval_sweep\"] = sweep_poll_intervals()\n"
                   "    return out",
        "test": "tests/test_experiments.py::test_m1_full_assembles_the_headline_and_the_sweep_in_one_result",
    },
    {
        "name": "M1 publishes a result when the baseline never formed",
        "file": "experiments/m1_rollback.py",
        "find": "                           lambda: fleet.tick(reg, load)) is None:\n"
                "        return {\"unmeasured\": NO_BASELINE}\n"
                "    baseline_end = fleet.clock",
        "replace": "                           lambda: fleet.tick(reg, load)) is None:\n"
                   "        return {}\n"
                   "    baseline_end = fleet.clock",
        "test": "tests/test_experiments.py::test_m1_reports_nothing_when_the_baseline_never_forms",
    },
    {
        "name": "the published rate divides by the ground truth",
        "file": "fleet/robot.py",
        "find": "            row[\"person_rate\"] = (row[\"persons_found\"] / row[\"objects\"]\n                                  if row[\"objects\"] else 0.0)",
        "replace": "            row[\"person_rate\"] = (row[\"persons_found\"] / row[\"persons_true\"]\n                                  if row[\"persons_true\"] else 0.0)",
        "test": "tests/test_experiments.py::test_the_telemetry_separates_what_a_fleet_knows_from_what_it_cannot",
    },
    {
        "name": "the monitor reaches for the labels",
        "file": "monitor/detector.py",
        "find": "        self.field = field",
        "replace": "        self.field = \"person_rate_oracle\"",
        "test": "tests/test_experiments.py::test_the_monitor_watches_the_deployable_field_and_not_the_oracle",
    },
    {
        "name": "the oracle comparison quietly watches the deployable field",
        "file": "experiments/m2_monitoring.py",
        "find": "    return _sweep(good_w, cache, k_sigma, \"person_rate_oracle\")",
        "replace": "    return _sweep(good_w, cache, k_sigma, \"person_rate\")",
        "test": "tests/test_experiments.py::test_m2_the_oracle_sweep_asks_for_the_oracle_field",
    },
    {
        "name": "rollback starts refusing an unregistered version",
        "file": "registry/store.py",
        "find": "        prev = self.desired\n        self.desired = version\n        self.audit.append(clock, \"incident-responder\", \"rollback\",",
        "replace": "        if version not in self.models:\n            raise GateRefusal(\"unknown version\")\n        prev = self.desired\n        self.desired = version\n        self.audit.append(clock, \"incident-responder\", \"rollback\",",
        "test": "tests/test_experiments.py::test_m5_rollback_accepts_a_version_the_registry_never_saw",
    },
    {
        "name": "the catch rate is taken over every row",
        "file": "experiments/m2_monitoring.py",
        "find": "        \"catch_rate_overall\":\n            _rate([r for r in rows if r[\"is_real_regression\"]]),",
        "replace": "        \"catch_rate_overall\": _rate(rows),",
        "test": "tests/test_experiments.py::test_m2_each_rate_is_taken_over_the_subset_it_is_a_rate_of",
    },
    {
        "name": "the false alarm rate is taken over the real regressions",
        "file": "experiments/m2_monitoring.py",
        "find": "        \"false_alarm_rate_overall\":\n            _rate([r for r in rows if not r[\"is_real_regression\"]]),",
        "replace": "        \"false_alarm_rate_overall\":\n            _rate([r for r in rows if r[\"is_real_regression\"]]),",
        "test": "tests/test_experiments.py::test_m2_each_rate_is_taken_over_the_subset_it_is_a_rate_of",
    },
    {
        "name": "an empty subset divides by its own size",
        "file": "experiments/m2_monitoring.py",
        "find": "    return round(sum(r[\"alerts\"] for r in rows) / trials, 4) if trials else 0.0",
        "replace": "    return round(sum(r[\"alerts\"] for r in rows) / trials, 4)",
        "test": "tests/test_experiments.py::test_m2_an_empty_subset_reports_zero_rather_than_dividing_by_it",
    },
    {
        "name": "the reseeds reuse the published fleet seeds",
        "file": "experiments/m2_monitoring.py",
        "find": "RESEEDS = (50000, 62000, 74000)",
        "replace": "RESEEDS = (900, 62000, 74000)",
        "test": "tests/test_experiments.py::test_m2_the_reseeds_are_seeds_the_published_run_did_not_use",
    },
    {
        # The reseeds overlap each other, which distinct bases do not
        # prevent: a span is 1000 * (TRIALS - 1) wide, so bases closer than
        # that share seeds, and a shared seed is a bit-identical trial.
        "name": "the reseeds are spaced closer than one span",
        "file": "experiments/m2_monitoring.py",
        "find": "RESEEDS = (50000, 62000, 74000)",
        "replace": "RESEEDS = (50000, 60000, 70000)",
        "test": "tests/test_experiments.py::test_m2_the_reseeds_are_seeds_the_published_run_did_not_use",
    },
    {
        "name": "the monotone flag stops looking at the last fleet size",
        "file": "experiments/m2_monitoring.py",
        "find": "               for a, b in zip(FLEETS, FLEETS[1:]))",
        "replace": "               for a, b in zip(FLEETS[:-1], FLEETS[1:-1]))",
        "test": "tests/test_experiments.py::test_m2_the_monotone_flag_can_see_a_column_that_is_not_monotone",
    },
    {
        "name": "the null deploy quietly ships a corrupted model",
        "file": "experiments/m2_monitoring.py",
        "find": "            cache[frac] = build(frac) if frac else (good_w, None, good_m, None)",
        "replace": "            cache[frac] = build(frac or 0.10)",
        "test": "tests/test_experiments.py::test_m2_the_null_deploy_is_the_same_model_under_a_new_version",
    },
    {
        "name": "a trial with no alert reports the watch limit as a latency",
        "file": "experiments/m2_monitoring.py",
        "find": "            if mon.observe(fleet.telemetry[-1]):\n                return fleet.clock - deploy\n    return None",
        "replace": "            if mon.observe(fleet.telemetry[-1]):\n                return fleet.clock - deploy\n    return fleet.clock - deploy",
        "test": "tests/test_experiments.py::test_m2_a_trial_that_never_alerts_returns_none_and_not_a_latency",
    },
    {
        "name": "the tamper sweep shrinks back to the gate's link list",
        "file": "experiments/m3_lineage.py",
        "find": "    for link in lineage.COVERED:",
        "replace": "    for link in lineage.LINKS:",
        "test": "tests/test_experiments.py::test_m3_the_denominator_is_the_set_the_sweep_actually_walked",
    },
    {
        "name": "the sweep drops the strongest attacker",
        "file": "experiments/m3_lineage.py",
        "find": "ATTACKERS = (\"careless\", \"recompute\", \"thorough\")",
        "replace": "ATTACKERS = (\"careless\", \"recompute\")",
        "test": "tests/test_experiments.py::test_m3_every_attacker_is_swept_over_every_link",
    },
    {
        "name": "the thorough attacker forgets the redundant hash",
        "file": "experiments/m3_lineage.py",
        "find": "    if attacker == \"thorough\" and field != \"config_sha\":",
        "replace": "    if False:",
        "test": "tests/test_experiments.py::test_m3_a_thorough_attacker_gets_the_training_config_past_the_record",
    },
    {
        "name": "every attacker recomputes the record hash",
        "file": "experiments/m3_lineage.py",
        "find": "    if attacker in (\"recompute\", \"thorough\"):",
        "replace": "    if True:",
        "test": "tests/test_experiments.py::test_m3_each_attacker_defeats_more_than_the_one_before",
    },
    {
        "name": "tampering with an object field changes its type too",
        "file": "experiments/m3_lineage.py",
        "find": "    bad[field] = {\"tampered\": True} if isinstance(rec.get(field), dict) \\\n        else \"0\" * 64",
        "replace": "    bad[field] = \"0\" * 64",
        "test": "tests/test_experiments.py::test_m3_tampering_with_an_object_field_keeps_it_an_object",
    },
    {
        "name": "drift reports a check it had nothing to run against",
        "file": "experiments/m3_lineage.py",
        "find": "                    \"detected\": ((not row[\"matches\"])\n                                 and row[\"actual\"] is not None),",
        "replace": "                    \"detected\": not row[\"matches\"],",
        "test": "tests/test_experiments.py::test_m3_drift_is_blind_exactly_where_the_link_was_not_retained",
    },
    {
        "name": "drift answers from retention without comparing",
        "file": "experiments/m3_lineage.py",
        "find": "                    \"detected\": ((not row[\"matches\"])\n                                 and row[\"actual\"] is not None),",
        "replace": "                    \"detected\": row[\"actual\"] is not None,",
        "test": "tests/test_experiments.py::test_m3_a_link_that_did_not_move_is_never_reported_as_drift",
    },
    {
        "name": "the drift sweep checks only the link that moved",
        "file": "experiments/m3_lineage.py",
        "find": "            for link in RETENTION:",
        "replace": "            for link in (moved,):",
        "test": "tests/test_experiments.py::test_m3_a_link_that_did_not_move_is_never_reported_as_drift",
    },
    {
        "name": "the retained row regenerates the rows from the seed",
        "file": "experiments/m4_reproducibility.py",
        "find": "    w_retained = model.train(rows_used, rec[\"config\"])",
        "replace": "    w_retained = _train_from(_recipe(frac), rec[\"config\"])",
        "test": "tests/test_experiments.py::test_m4_the_retained_row_is_not_the_recipe_row_under_another_name",
    },
    {
        "name": "the rebuild summary asks any instead of all",
        "file": "experiments/m4_reproducibility.py",
        "find": "            all(r[\"manifest_only\"][\"bit_identical\"] for r in rows),",
        "replace": "            any(r[\"manifest_only\"][\"bit_identical\"] for r in rows),",
        "test": "tests/test_experiments.py::test_m4_the_summary_is_an_all_and_not_an_any",
    },
    {
        "name": "the recall delta is the original minus the rebuild",
        "file": "experiments/m4_reproducibility.py",
        "find": "            \"person_recall_delta\": round(\n                m_manifest[\"person_recall\"]\n                - rec[\"metrics\"][\"person_recall\"], 6)},",
        "replace": "            \"person_recall_delta\": round(\n                rec[\"metrics\"][\"person_recall\"]\n                - m_manifest[\"person_recall\"], 6)},",
        "test": "tests/test_experiments.py::test_m4_the_recall_delta_is_the_rebuild_minus_the_original",
    },
    {
        "name": "reaching the fleet is answered without running one",
        "file": "experiments/m5_governance.py",
        "find": "    return fleet.converged(version)",
        "replace": "    return True",
        "test": "tests/test_experiments.py::test_m5_reaching_the_fleet_is_answered_by_running_the_fleet",
    },
    {
        "name": "the audited column reads the setup's entry again",
        "file": "experiments/m5_governance.py",
        "find": "                  \"audit_recorded\": _audited(audit, \"promote\"),\n                  \"tamper_evident\": _tamper_evident(audit),\n                  \"truncation_evident\": _truncation_evident(audit),\n                  \"audit_entries\": len(audit.entries)})\n\n    # 3.",
        "replace": "                  \"audit_recorded\": _audited(audit, \"register\"),\n                  \"tamper_evident\": _tamper_evident(audit),\n                  \"truncation_evident\": _truncation_evident(audit),\n                  \"audit_entries\": len(audit.entries)})\n\n    # 3.",
        "test": "tests/test_experiments.py::test_m5_a_refused_promotion_leaves_no_record_of_the_attempt",
    },
    {
        "name": "a manifest entrypoint drops off the declared list",
        "file": "scripts/check_k8s_commands.py",
        "find": "    \"registry.entrypoint\",\n}",
        "replace": "}",
        "test": "tests/test_experiments.py::test_the_manifests_name_only_modules_that_exist_or_are_declared",
    },
    {
        "name": "the audited column answers without reading the log",
        "file": "experiments/m5_governance.py",
        "find": "    return bool(audit.find(action))",
        "replace": "    return True",
        "test": "tests/test_experiments.py::test_m5_a_write_that_skipped_the_log_is_reported_as_unaudited",
    },
    {
        "name": "tamper evidence is typed rather than measured",
        "file": "experiments/m5_governance.py",
        "find": "    if len(audit.entries) < 2:\n        return False",
        "replace": "    return True",
        "test": "tests/test_experiments.py::test_m5_tamper_evidence_needs_an_entry_after_the_deleted_one",
    },
    {
        "name": "measuring tamper evidence leaves the entry deleted",
        "file": "experiments/m5_governance.py",
        "find": "    audit.entries[:] = keep\n    return bool(before) and not after",
        "replace": "    return bool(before) and not after",
        "test": "tests/test_experiments.py::test_m5_measuring_tamper_evidence_leaves_the_log_as_it_found_it",
    },
    {
        "name": "the incomplete record keeps its stale hash",
        "file": "experiments/m5_governance.py",
        "find": "    thin[\"lineage_sha\"] = lineage.sha_of({k: thin[k] for k in lineage.COVERED})",
        "replace": "    thin[\"lineage_sha\"] = thin[\"lineage_sha\"]",
        "test": "tests/test_experiments.py::test_m5_the_incomplete_record_is_refused_by_the_completeness_gate",
    },
    {
        "name": "reaching the fleet is read from the pointer",
        "file": "experiments/m5_governance.py",
        "find": "    return fleet.converged(version)",
        "replace": "    return reg.desired == version",
        "test": "tests/test_experiments.py::test_m5_reaching_the_fleet_is_answered_by_running_the_fleet",
    },
    {
        "name": "tamper evidence is answered from the log's length",
        "file": "experiments/m5_governance.py",
        "find": "    if len(audit.entries) < 2:\n        return False\n    return _deletion_detected(audit, 0)",
        "replace": "    return len(audit.entries) >= 2",
        "test": "tests/test_experiments.py::test_m5_tamper_evidence_is_read_from_verify_and_not_from_the_length",
    },
    {
        "name": "the gate column stops asking whether the gate ran",
        "file": "experiments/m5_governance.py",
        "find": "    if watch.calls == 0:\n        return False",
        "replace": "    if False:\n        return False",
        "test": "tests/test_experiments.py::test_m5_the_gate_column_asks_whether_the_gate_ran_and_whether_it_held",
    },
    {
        "name": "the gate column stops asking what the pointer holds",
        "file": "experiments/m5_governance.py",
        "find": "    if reg.desired != version:\n        return True\n    try:\n        reg.admit(version)\n        return True\n    except GateRefusal:\n        return False",
        "replace": "    return True",
        "test": "tests/test_experiments.py::test_m5_the_gate_column_asks_whether_the_gate_ran_and_whether_it_held",
    },
    {
        "name": "the gate watch outlives the step it watched",
        "file": "experiments/m5_governance.py",
        "find": "        self.reg.__dict__.pop(\"admit\", None)",
        "replace": "        pass",
        "test": "tests/test_experiments.py::test_m5_the_gate_watch_puts_the_registry_back",
    },
    {
        "name": "the retained-rebuild column is a literal",
        "file": "experiments/m4_reproducibility.py",
        "find": "            all(r[\"dataset_retained\"][\"bit_identical\"] for r in rows),",
        "replace": "            True,",
        "test": "tests/test_experiments.py::test_m4_each_summary_field_answers_for_its_own_rows",
    },
    {
        "name": "the recipe-rebuild column is a literal",
        "file": "experiments/m4_reproducibility.py",
        "find": "            all(r[\"recipe_recorded\"][\"bit_identical\"] for r in rows),",
        "replace": "            True,",
        "test": "tests/test_experiments.py::test_m4_each_summary_field_answers_for_its_own_rows",
    },
    {
        "name": "both sweeps come off the same fleet seed",
        "file": "experiments/m1_rollback.py",
        "find": "    out[\"fleet_size_sweep_second_seed\"] = sweep_fleet_sizes(fleet_seed=4321)",
        "replace": "    out[\"fleet_size_sweep_second_seed\"] = sweep_fleet_sizes()",
        "test": "tests/test_experiments.py::test_m1_full_assembles_the_headline_and_the_sweep_in_one_result",
    },
    {
        "name": "M1 publishes the search limit as a detection",
        "file": "experiments/m1_rollback.py",
        "find": "    if alert_clock is None:\n"
                "        return {\"unmeasured\": NO_ALERT}",
        "replace": "    if alert_clock is None:\n        alert_clock = fleet.clock",
        "test": "tests/test_experiments.py::test_m1_reports_nothing_rather_than_a_window_when_no_alert_fires",
    },
    {
        "name": "the bad-model count stops at the rollback command",
        "file": "experiments/m1_rollback.py",
        "find": "    frames_bad = fleet.frames_on(\"v2\") - frames_before",
        "replace": "    frames_bad = frames_before_rollback",
        "test": "tests/test_experiments.py::test_m1_the_frames_on_the_bad_model_span_the_whole_window",
    },
    {
        "name": "the gate is counted over every path, not the reaching ones",
        "file": "experiments/m5_governance.py",
        "find": "                sum(1 for p in reaching if p[\"gate_enforced\"]),",
        "replace": "                sum(1 for p in paths if p[\"gate_enforced\"]),",
        "test": "tests/test_experiments.py::test_m5_the_summary_counts_only_the_paths_that_reach_the_fleet",
    },
    {
        "name": "the unregistered-version flag disagrees with its own rows",
        "file": "experiments/m5_governance.py",
        "find": "                any(p[\"reaches_fleet\"] and not p[\"registered\"]",
        "replace": "                not any(p[\"reaches_fleet\"] and not p[\"registered\"]",
        "test": "tests/test_experiments.py::test_m5_an_unregistered_version_reaching_the_fleet_is_read_from_the_rows",
    },
    {
        "name": "the truncation column is typed rather than measured",
        "file": "experiments/m5_governance.py",
        "find": "    if not audit.entries:\n        return False\n    return _deletion_detected(audit, -1)",
        "replace": "    return len(audit.entries) > 2",
        "test": "tests/test_experiments.py::test_m5_the_two_deletion_columns_ask_different_questions",
    },
    {
        "name": "the length table deletes the oldest entry as its tail",
        "file": "experiments/m5_governance.py",
        "find": "            \"tail_deletion_detected\": _delete_and_verify(n, -1),",
        "replace": "            \"tail_deletion_detected\": _delete_and_verify(n, 0),",
        "test": "tests/test_experiments.py::test_m5_truncating_a_log_is_undetected_at_every_length",
    },
    {
        "name": "the interior column deletes the newest entry instead",
        "file": "experiments/m5_governance.py",
        "find": "    return _deletion_detected(audit, 0)",
        "replace": "    return _deletion_detected(audit, -1)",
        "test": "tests/test_experiments.py::test_m5_the_two_deletion_columns_ask_different_questions",
    },
    {
        "name": "measuring truncation leaves the entry deleted",
        "file": "experiments/m5_governance.py",
        "find": "    del audit.entries[index]\n    after, _ = audit.verify()\n    audit.entries[:] = keep",
        "replace": "    del audit.entries[index]\n    after, _ = audit.verify()",
        "test": "tests/test_experiments.py::test_m5_measuring_truncation_leaves_the_log_as_it_found_it",
    },
    {
        "name": "the combined attacker leaves the world alone",
        "file": "experiments/m3_lineage.py",
        "find": "    bad[\"dataset_manifest\"] = scenes.manifest(forged)",
        "replace": "    pass",
        "test": "tests/test_experiments.py::test_m3_an_attacker_holding_the_record_and_the_world_is_not_caught",
    },
    {
        "name": "drift is only ever detected under full retention",
        "file": "experiments/m3_lineage.py",
        "find": "                    \"detected\": ((not row[\"matches\"])\n                                 and row[\"actual\"] is not None),",
        "replace": "                    \"detected\": ((not row[\"matches\"])\n                                 and row[\"actual\"] is not None\n                                 and len(retained) == 3),",
        "test": "tests/test_experiments.py::test_m3_drift_is_blind_exactly_where_the_link_was_not_retained",
    },
    {
        "name": "the mismatch column answers for the clean row too",
        "file": "experiments/m4_reproducibility.py",
        # The find text carries the line that follows the filter, so it is
        # unique beside the verdict's population count.
        "find": "                for r in rows if r[\"corrupt_fraction\"])\n"
                "            if any(r[\"corrupt_fraction\"] for r in rows) else None,",
        "replace": "                for r in rows)\n"
                   "            if any(r[\"corrupt_fraction\"] for r in rows) else None,",
        "test": "tests/test_experiments.py::test_m4_the_mismatch_column_asks_only_the_rows_that_had_a_mismatch",
    },
    {
        "name": "the frame count is taken before the window closes",
        "file": "experiments/m1_rollback.py",
        "find": "    converged_clock = fleet.clock\n    while fleet.clock % WINDOW:\n        fleet.tick(reg, load)",
        "replace": "    converged_clock = fleet.clock",
        "test": "tests/test_experiments.py::test_m1_the_frame_count_is_taken_after_the_window_closed",
    },
    {
        "name": "the severity grid collapses to one severity",
        "file": "experiments/m1_rollback.py",
        "find": "SEVERITIES = (0.10, 0.20, 0.40)",
        "replace": "SEVERITIES = (0.40,)",
        "test": "tests/test_experiments.py::test_m1_the_severity_grid_covers_both_knobs_and_disagrees_with_itself",
    },
    {
        "name": "the confidence row averages over frames instead of objects",
        "file": "fleet/robot.py",
        "find": "            row[\"mean_conf\"] = (row[\"conf_sum\"] / row[\"objects\"]\n                                if row[\"objects\"] else 0.0)",
        "replace": "            row[\"mean_conf\"] = (row[\"conf_sum\"] / row[\"frames\"]\n                                if row[\"frames\"] else 0.0)",
        "test": "tests/test_fleet_and_monitor.py::test_the_mean_confidence_row_averages_over_objects_and_not_over_frames",
    },
    {
        "name": "an abstention stops counting as an object that was looked at",
        "file": "fleet/robot.py",
        "find": "            row[\"mean_conf\"] = (row[\"conf_sum\"] / row[\"objects\"]\n                                if row[\"objects\"] else 0.0)",
        "replace": "            row[\"mean_conf\"] = (\n                row[\"conf_sum\"] / (row[\"objects\"] - row[\"abstained\"])\n                if row[\"objects\"] - row[\"abstained\"] else 0.0)",
        "test": "tests/test_fleet_and_monitor.py::test_an_abstention_is_still_an_object_the_fleet_looked_at",
    },
    {
        # Loosening the allowlist disarms a published SECURITY claim. The scan
        # is a module so this suite can aim at it; in a test file the same edit
        # would read as test maintenance.
        "name": "the capability allowlist quietly readmits socket",
        "file": "scripts/capability_scan.py",
        "find": '    "hashlib", "json", "math", "os", "pathlib", "random", "statistics", "sys",',
        "replace": '    "hashlib", "json", "math", "os", "pathlib", "random", "socket", "statistics", "sys",',
        "test": "tests/test_experiments.py::test_the_capability_scan_catches_the_forms_that_defeated_its_ancestors",
    },
    {
        "name": "the ignore-file predicate walks the disk the harness cannot edit",
        "file": "scripts/check_infra_claims.py",
        "find": '    for rel in _paths(".gitignore"):\n        if rel == ".gitignore":\n            continue\n        if not (set(pathlib.PurePosixPath(rel).parts[:-1]) & ignored_dirs):\n            return False',
        "replace": '    for found in sorted(ROOT.rglob(".gitignore")):\n        rel = found.relative_to(ROOT)\n        if rel.as_posix() == ".gitignore":\n            continue\n        if not (set(rel.parts[:-1]) & ignored_dirs):\n            return False',
        "test": "tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail",
    },
    {
        # A dependency arriving on the reproduction path. README promises a
        # clone needs python3 and nothing else, and the security record's
        # empty grype and `trivy fs` results mean nothing unless that is true:
        # those tools read a manifest, and an absent manifest reports clean.
        "name": "a third-party import lands on the reproduction path",
        "file": "scripts/run_all.py",
        "find": '"""\nimport sys',
        "replace": '"""\nimport yaml\nimport sys',
        "test": "tests/test_experiments.py::test_the_tree_depends_on_the_standard_library_pytest_and_pyyaml",
    },
    {
        # The capability rule goes back to being a spelling rule. Every check
        # in the scan asks whether a receiver is literally named `os`, so
        # `import os as x` walks past all of them.
        "name": "the capability scan keys on the spelling of a receiver again",
        "file": "scripts/capability_scan.py",
        "find": "            if isinstance(node.value, ast.Name):\n                module = bound.get(node.value.id)",
        "replace": "            if isinstance(node.value, ast.Name):\n                module = node.value.id if node.value.id == \"os\" else None",
        "test": "tests/test_experiments.py::test_the_capability_scan_catches_the_forms_that_defeated_its_ancestors",
    },
    {
        # The path constructor stops being resolved through its import alias,
        # so a scan keyed on the bare name walks straight past it.
        "name": "an aliased path constructor stops being resolved",
        "file": "scripts/capability_scan.py",
        "find": "            if bound_names.get(name, name) in _PATH_CONSTRUCTORS:",
        "replace": "            if name in _PATH_CONSTRUCTORS:",
        "test": "tests/test_experiments.py::test_the_capability_scan_catches_the_forms_that_defeated_its_ancestors",
    },
    {
        # The scan goes back to skipping dunders, which lets the
        # object.__subclasses__ reflection gadget reach __import__ with no
        # import statement.
        "name": "the capability scan skips dunder attributes again",
        "file": "scripts/capability_scan.py",
        "find": '            if (node.attr.startswith("__") and node.attr.endswith("__")\n                    and node.attr not in _ALLOWED_DUNDER_ATTRS):',
        "replace": '            if (node.attr.startswith("__") and node.attr.endswith("__")\n                    and node.attr not in _ALLOWED_DUNDER_ATTRS and False):',
        "test": "tests/test_experiments.py::test_the_capability_scan_catches_the_forms_that_defeated_its_ancestors",
    },
    {
        # THE __dict__[str] route stops being refused, so a module's namespace
        # can be subscripted to reach any attribute by name.
        "name": "the capability scan stops refusing attribute-by-string",
        "file": "scripts/capability_scan.py",
        "find": "                if reaches_dict or is_dunder:",
        "replace": "                if (reaches_dict or is_dunder) and False:",
        "test": "tests/test_experiments.py::test_the_capability_scan_catches_the_forms_that_defeated_its_ancestors",
    },
    {
        # The policy extractor goes back to skipping what it cannot parse, so
        # a write granted through any non-literal expression is invisible.
        "name": "the policy extractor skips an actions expression it cannot read",
        "file": "scripts/check_infra_claims.py",
        "find": '            raise ValueError("unreadable actions expression: "'
                ' + value[:40])\n    return actions',
        "replace": "            pass\n    return actions",
        "test": "tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail",
    },
    {
        # The seccomp check goes back to being file-wide, so a container that
        # omits the profile is hidden by another container that has it. The
        # hardening fields go back to a substring search over the whole
        # container block, which is the shape this mutation restores. A
        # container whose `securityContext` is `{}`, no hardening at all,
        # passes, because the three required strings appeared in its `args`.
        # The `k8s/emptyctx.yaml` falsifier is that manifest, so this mutation
        # stops the claim flipping and the harness says so. M2's command
        # block, held by the test named here.
        "name": "the m2 report rounds the catch rate to two places",
        "file": "experiments/m2_monitoring.py",
        "find": '    print("false alarm rate %.3f   catch rate %.3f"',
        "replace": '    print("false alarm rate %.3f   catch rate %.2f"',
        "test": "tests/test_experiments.py::test_the_sample_run_m2_block_is_what_m2_prints_for_the_published_results",
    },
    {
        # The deriver's green path. Every other deriver test doctors something
        # and requires a non-zero exit, so a rendering helper returning a
        # constant left the suite green while the script itself exited 1.
        "name": "a grid cell always reads yes",
        "file": "scripts/check_readme_numbers.py",
        "find": 'def yes(flag):\n    return "yes" if flag else "no"',
        "replace": 'def yes(flag):\n    return "yes"',
        "test": "tests/test_experiments.py::test_the_deriver_reports_no_problem_against_the_shipped_tree",
    },
    {
        # `resolves` TYPED TRUE: every module declared unimplemented "now
        # exists" and the checker exits 1. Nothing in the suite ran the
        # checker, because the test beside it RE-IMPLEMENTS the rule.
        "name": "every manifest command resolves to code that is not there",
        "file": "scripts/check_k8s_commands.py",
        "find": '    return base.with_suffix(".py").exists() or (base / "__main__.py").exists()',
        "replace": "    return True",
        "test": "tests/test_experiments.py::test_the_k8s_command_check_reports_no_problem_against_the_shipped_tree",
    },
    {
        # Typed False, which the checker cannot see. Every module the
        # manifests name is declared unimplemented, so False agrees with
        # the tree by accident and the script stays green. Only a test that
        # asks the function about a module this repository really has can tell.
        "name": "no module resolves, which today looks like the truth",
        "file": "scripts/check_k8s_commands.py",
        "find": '    return base.with_suffix(".py").exists() or (base / "__main__.py").exists()',
        "replace": "    return False",
        "test": "tests/test_experiments.py::test_resolves_answers_the_tree_rather_than_a_constant",
    },
    {
        'name': 'the seccomp check stops asking about this container',
        'file': 'scripts/check_infra_claims.py',
        'find': '                if _at(pod, "seccompProfile", "type") != "RuntimeDefault":\n                    return False\n',
        'replace': '',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        # Back to reading the presence of a literal rather than the value the
        # variable actually carries. The natural regression still fails; only
        # the decoy falsifier, a comment keeping `default = false` alive
        # beside a default of true, can tell the two predicates apart.
        "name": "the overpermissive-role default is read by presence again",
        "file": "scripts/check_infra_claims.py",
        "find": '    return _default_of("create_overpermissive_role") == "false"',
        "replace": '    return re.search(r"default\\s*=\\s*false",\n'
                   '                     _variable("create_overpermissive_role")) is not None',
        "test": "tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail",
    },
    {
        # The same reversion on the headline claim. Kept as its own entry and
        # not folded into the one above: they are separate predicates, and an
        # entry that mutated both would still score as caught with one of
        # them left unpinned.
        "name": "the public-endpoint default is read by presence again",
        "file": "scripts/check_infra_claims.py",
        "find": '    if _default_of("public_access_cidrs") != "[]":',
        "replace": '    if re.search(r"default\\s*=\\s*\\[\\s*\\]",\n'
                   '                 _variable("public_access_cidrs")) is None:',
        "test": "tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail",
    },
    {
        # The output description stops being compared with the policy, which
        # lets a read-write claim be published over a read-only policy with
        # every gate green.
        "name": "an output description may claim a write the policy withholds",
        "file": "scripts/check_infra_claims.py",
        "find": "        if claims_write and not grants_write:\n            return False",
        "replace": "        if False:\n            return False",
        "test": "tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail",
    },
    {
        # The sweep goes back to accepting a dirty tracked test file, so
        # "caught" could be decided by tests nobody has committed.
        "name": "the sweep accepts a dirty tracked test file again",
        "file": "scripts/mutation_suite.py",
        # The literal is split across adjacent string literals, which Python
        # joins at parse time into ONE constant, so ast.literal_eval reads
        # it, which `+` between two strings does NOT, and a reader that
        # cannot parse an entry cannot check it. This is not decoration. This
        # entry mutates the file it is written in, so a find string written
        # whole would occur TWICE, once in the code and once here, and
        # test_every_mutation_names_a_target_that_exists_exactly_once refuses
        # that, correctly: an entry that patches the first of two sites
        # measures something other than what it describes.
        "find": '              and l[3:].strip().start'
                'swith("tests/")',
        "replace": '              and l[3:].strip().start'
                   'swith("nowhere/")',
        "test": "tests/test_experiments.py::test_the_sweep_refuses_a_dirty_tracked_test_file_and_not_a_dirty_readme",
    },
    {
        # Sequence numbers stop being contiguous, which is the one trace a
        # re-appending writer would otherwise leave: the test that pins what
        # the chain does NOT prove asserts the rebuilt log renumbers cleanly,
        # because a reader checking for a gap has to be shown there is none.
        "name": "audit sequence numbers stop being contiguous",
        "file": "registry/audit.py",
        "find": '        e = {"seq": len(self.entries), "clock": clock, "actor": actor,',
        "replace": '        e = {"seq": len(self.entries) * 2, "clock": clock, "actor": actor,',
        "test": "tests/test_audit_findings.py::test_a_writer_who_re_appends_defeats_the_chain_and_the_readme_says_so",
    },
    {
        # The abstain sentinel collides with a real class. -1 is what keeps
        # an abstention out of `hit`, no label is -1, so moving it to 0 turns
        # every abstention into a confident "person", which is the headline
        # figure of M1. Invisible in every published figure, because no
        # experiment sets a threshold and every shipped abstain_rate is 0.0
        # by construction, so no results file can move to show it.
        "name": "the abstain sentinel collides with the person class",
        "file": "trainer/model.py",
        "find": "ABSTAIN = -1",
        "replace": "ABSTAIN = 0",
        "test": "tests/test_trainer.py::test_evaluate_aggregates_abstentions_and_never_scores_one_as_correct",
    },
    {
        # The abstention counter stops counting, so abstain_rate is 0.0
        # whatever the threshold, which is exactly what every published
        # results file already shows, and is why nothing downstream moves.
        "name": "the abstention counter stops counting",
        "file": "trainer/model.py",
        "find": "            abstained += 1",
        "replace": "            abstained += 0",
        "test": "tests/test_trainer.py::test_evaluate_aggregates_abstentions_and_never_scores_one_as_correct",
    },
    {
        # The rate is reported as a count rather than a fraction. It
        # still moves with the threshold, so a reader watching it change would
        # see nothing wrong; only the arithmetic catches this.
        "name": "the abstain rate is reported as a count not a fraction",
        "file": "trainer/model.py",
        "find": '        "abstain_rate": round(abstained / len(rows), 6),',
        "replace": '        "abstain_rate": round(float(abstained), 6),',
        "test": "tests/test_trainer.py::test_evaluate_aggregates_abstentions_and_never_scores_one_as_correct",
    },
    {
        # The loop-level bound stops refusing. `_resume_at` returns whatever
        # it was handed, so a `_heredoc_jump` replaced wholesale, which is
        # what selfcheck's `unpinned` stage does, sends both scanners back
        # to spinning on index 1. The test it names fails on its FIRST
        # assertion, before either scanner is ever run.
        "name": "the heredoc resume guard accepts a non-advancing index",
        "file": "scripts/check_infra_claims.py",
        "find": "    if type(end) is int and end > i:\n        return end\n    raise RuntimeError(",
        "replace": "    if True:\n        return end\n    raise RuntimeError(",
        "test": "tests/test_experiments.py::test_the_hcl_scanners_refuse_a_non_advancing_index_at_the_loop",
    },
    {
        # The brace counter stops routing through the bound while the
        # blanker keeps it, which is how one of two loops silently loses a
        # guard the other still advertises.
        "name": "the brace counter stops routing through the resume guard",
        "file": "scripts/check_infra_claims.py",
        "find": '                    i = _resume_at(skip, i, "brace counter")',
        "replace": "                    i = skip",
        "test": "tests/test_experiments.py::test_the_hcl_scanners_refuse_a_non_advancing_index_at_the_loop",
    },
    {
        # The Trivy reduction counts rows instead of failures. Trivy reports
        # PASS rows in the same array, so this publishes a finding count that
        # grows as the tree gets safer. Of the arithmetic errors here, this
        # one alone looks like good news.
        "name": "the trivy reduction counts passing checks as findings",
        "file": "scripts/capture_scan.py",
        "find": '            if mis.get("Status") != "FAIL":\n                continue',
        "replace": "            if False:\n                continue",
        "test": "tests/test_experiments.py::test_the_published_trivy_reading_is_a_run_of_the_pinned_image",
    },
    {
        # The image no longer has to be a digest, so a reading can
        # call a moving tag pinned with the equality check still
        # green.
        "name": "the scan capture accepts a moving tag as a pinned image",
        "file": "scripts/capture_scan.py",
        "find": '    if "@sha256:" not in ref:\n        return None',
        "replace": "    if False:\n        return None",
        "test": "tests/test_experiments.py::test_the_published_trivy_reading_is_a_run_of_the_pinned_image",
    },
    {
        # The gitleaks capture invents a date its tool never wrote.
        # Gitleaks stamps nothing, so any date here was constructed by this
        # script. The chain exists to stop exactly that untethered
        # sentence.
        "name": "the gitleaks capture constructs a date its tool never wrote",
        "file": "scripts/capture_scan.py",
        "find": '        "generated_at": None,\n        "generated_at_absent_because":',
        "replace": '        "generated_at": "2026-01-01T00:00:00Z",\n        "generated_at_absent_because":',
        "test": "tests/test_experiments.py::test_the_published_gitleaks_reading_publishes_no_date_it_cannot_check",
    },
    {
        # The gitleaks reduction no longer counts findings, so a tree
        # full of secrets reads as clean. "0" has to be a measurement.
        "name": "the gitleaks reduction reports zero whatever it was given",
        "file": "scripts/capture_scan.py",
        "find": "        by_rule[rule] = by_rule.get(rule, 0) + 1",
        "replace": "        by_rule[rule] = by_rule.get(rule, 0)",
        "test": "tests/test_experiments.py::test_the_published_gitleaks_reading_publishes_no_date_it_cannot_check",
    },
    {
        # A Trivy finding above low appears and the prose stays the same.
        # SECURITY.md justifies the CI floor of MEDIUM by saying the clean
        # tree has no MEDIUM findings, so this makes the gate's own
        # justification false while the gate stays green.
        "name": "the trivy reading grows a finding above LOW",
        "file": "security/trivy_reading.json",
        "find": '  "by_severity": {\n    "LOW": 2\n  },',
        "replace": '  "by_severity": {\n    "LOW": 2,\n    "MEDIUM": 1\n  },',
        "test": "tests/test_experiments.py::test_the_published_trivy_reading_is_a_run_of_the_pinned_image",
    },
    {
        # The audit digest goes back to a hard-coded field list, so a
        # field NOT on the list is outside the chain: an interior entry can
        # gain a waiver and a second approver while verify() stays clean.
        "name": "the audit digest covers a fixed list instead of every field",
        "file": "registry/audit.py",
        "find": '    body = {k: v for k, v in entry.items() if k != "this"}',
        "replace": '    body = {k: entry[k] for k in ("seq", "clock", "actor", "action", "payload", "prev")}',
        "test": "tests/test_audit_findings.py::test_an_interior_entry_cannot_gain_a_field_the_chain_does_not_cover",
    },
    {
        # The capture's header date stops matching the run its blocks came
        # from, which is a claim nothing else in the tree reads. This anchor
        # moves with the capture, by construction: the header date is tied to
        # bandit's own `generated_at`, so regenerating the bandit block
        # changes the string below and this entry has to be re-aimed in the
        # same edit. `mutant-anchors` in selfcheck.py reports it, because it
        # sweeps every entry, not only the ones somebody just touched.
        "name": "the sample-run header dates a different day than its blocks",
        "file": "SAMPLE_RUN.md",
        # The date here is bandit's own stamp, which is UTC, and the two
        # clocks only sometimes agree. Any capture after 19:00 local is
        # stamped tomorrow, so the test accepts either calendar date of the
        # same instant and does not match a string. The status file is named
        # by the local date, a different clock.
        "find": "Captured 2026-10-20 on Linux",
        "replace": "Captured 2026-10-02 on Linux",
        "test": "tests/test_experiments.py::test_the_sample_run_header_dates_the_capture_it_describes",
    },
    {
        # The capture script stops requiring a stamp from a tool that
        # stamps, so a hand-written file with no CreatedAt becomes a reading.
        "name": "the scan capture accepts a report with no timestamp",
        "file": "scripts/capture_scan.py",
        "find": '    if TOOLS[tool]["stamps"] and not reading["generated_at"]:',
        "replace": "    if False:",
        "test": "tests/test_experiments.py::test_the_scan_capture_refuses_rather_than_writing_a_reading_it_cannot_trust",
    },
    {
        # The abstain branch reports a constant confidence, so the value
        # a caller would threshold or rank on is a lie on exactly the rows
        # that exist because the confidence was low.
        "name": "abstaining reports a constant confidence",
        "file": "trainer/model.py",
        "find": "        return ABSTAIN, conf",
        "replace": "        return ABSTAIN, 0.0",
        "test": "tests/test_trainer.py::test_predict_reports_the_real_confidence_even_when_it_abstains",
    },
    {
        # `seen` counts answered rows instead of rows, redefining every
        # per-class recall as "recall among rows the model answered" and
        # inflating person_recall, M1's headline figure.
        "name": "per-class recall counts only answered rows",
        "file": "trainer/model.py",
        "find": "        seen[label] += 1\n        if pred == ABSTAIN:\n            abstained += 1\n        elif pred == label:\n            hit[label] += 1",
        "replace": "        if pred == ABSTAIN:\n            abstained += 1\n        else:\n            seen[label] += 1\n            if pred == label:\n                hit[label] += 1",
        "test": "tests/test_trainer.py::test_evaluate_aggregates_abstentions_and_never_scores_one_as_correct",
    },
    {
        # The sweep capture loses a line while its totals stand still.
        # The block states a total above the list and repeats it below; the
        # list is what those totals summarize. Dropping one itemized line
        # leaves the totals standing.
        "name": "the sweep capture loses an itemized line",
        "file": "SAMPLE_RUN.md",
        "find": "  a shipped module reads a credential the scan cannot spell caught\n",
        "replace": "",
        "test": "tests/test_experiments.py::test_the_sample_run_sweep_block_itemizes_every_entry_it_counts",
    },
    {
        # The per-rule breakdown in SAMPLE_RUN.md drifts from the run it
        # claims to be. Dropping one B603 makes the block enumerate one
        # fewer finding than the total it states one line above, which is
        # what a hand-edited capture looks like: a single bandit invocation
        # prints both lines and they cannot disagree. No figure is written
        # here, so this comment cannot go stale when the counts move.
        "name": "the sample-run bandit breakdown stops matching the run",
        "file": "SAMPLE_RUN.md",
        "find": "By test: B101 x828, B311 x3, B404 x1, B603 x6, B607 x2.",
        "replace": "By test: B101 x788, B105 x1, B311 x3, B404 x1, B603 x5, B607 x2.",
        "test": "tests/test_experiments.py::test_the_sample_run_bandit_block_is_the_same_run_as_the_reading",
    },
    {
        # The same drift in the other direction, in the TOTAL rather than
        # the breakdown. A capture whose total moves while its enumeration
        # stands still is the same lie with the halves swapped, and the
        # self-consistency assertion has to catch both or it catches neither.
        "name": "the sample-run bandit total stops matching its own breakdown",
        "file": "SAMPLE_RUN.md",
        "find": "Total issues by severity: low 840, medium 0, high 0.",
        "replace": "Total issues by severity: low 841, medium 0, high 0.",
        "test": "tests/test_experiments.py::test_the_sample_run_bandit_block_is_the_same_run_as_the_reading",
    },
    {
        # The brace counter stops skipping HEREDOCS, so a `}` in a description
        # closes a resource block early and hides what follows it.
        "name": "the block finder stops skipping heredoc bodies",
        "file": "scripts/check_infra_claims.py",
        "find": "            if body[i:i + 2] == \"<<\":",
        "replace": "            if False:",
        "test": "tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail",
    },
    {
        # The comment blanker stops skipping HEREDOCS, so an unpaired quote in
        # a description swallows the `/* */` around a decoy variable.
        "name": "the comment blanker stops skipping heredoc bodies",
        "file": "scripts/check_infra_claims.py",
        "find": "        if text[i:i + 2] == \"<<\":",
        "replace": "        if False:",
        "test": "tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail",
    },
    {
        # THE NESTED inline_policy route stops being read.
        "name": "the nested inline policy route stops being read",
        "file": "scripts/check_infra_claims.py",
        "find": '            if "inline_policy" in block:',
        "replace": "            if False:",
        "test": "tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail",
    },
    {
        # A gate script reaches the environment through a tuple unpack.
        # PLANTS the offense, for the reason the getattr entry below gives.
        "name": "a gate script reads the environment through a tuple unpack",
        "file": "scripts/check_k8s_commands.py",
        "find": "def main():",
        "replace": "def _runtime_setting(name):\n    import os, sys\n"
                   "    _a, _b = os, sys\n"
                   "    return getattr(_a, 'envi' + 'ron').get(name)\n\n\ndef main():",
        "test": "tests/test_experiments.py::test_nothing_in_the_repository_reads_the_environment",
    },
    {
        # The approval stops binding to the artifact, so re-registering
        # different weights under an approved version string passes the gate.
        "name": "an approval stops naming the artifact it approved",
        "file": "registry/store.py",
        "find": '        approved = self.approved_artifact.get(version)',
        "replace": '        approved = None',
        "test": "tests/test_audit_findings.py::test_an_approval_does_not_survive_re_registration_of_the_version",
    },
    {
        # The approval stops binding the weights, so a rebind that reuses the
        # approved lineage record passes the gate.
        "name": "an approval stops naming the weights it approved",
        "file": "registry/store.py",
        "find": "        approved_weights = self.approved_weights.get(version)",
        "replace": "        approved_weights = None",
        "test": "tests/test_registry.py::test_an_approval_does_not_admit_different_weights_under_the_approved_record",
    },
    {
        'name': 'a repeated hardening key is accepted',
        'file': 'scripts/check_infra_claims.py',
        'find': '        if key in seen:\n            raise yaml.constructor.ConstructorError(\n                None, None, "the key %r is written twice" % (key,),\n                key_node.start_mark)\n        seen.add(key)\n    return loader.construct_mapping(node, deep=deep)\n\n\n_StrictLoader.add_constructor(\n    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _no_repeated_keys)\n\n\ndef _manifest(rel):',
        'replace': '        seen.add(key)\n    return loader.construct_mapping(node, deep=deep)\n\n\n_StrictLoader.add_constructor(\n    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _no_repeated_keys)\n\n\ndef _manifest(rel):',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        # The trainer's statements stop being read as a whitelist, so any
        # write action or resource spelling reaches the pointer unnoticed.
        "name": "the trainer policy stops being read statement by statement",
        "file": "scripts/check_infra_claims.py",
        "find": "        if not any(resources == want and actions <= allowed",
        "replace": "        if False and any(resources == want and actions <= allowed",
        "test": "tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail",
    },
    {
        # The capture's bandit total drifts from SECURITY.md's. This plants
        # the disagreement and leaves the check in place: the check only
        # fires when the two documents differ, so deleting it on a tree where
        # they agree changes nothing and the entry scores as survived.
        "name": "the sample run's bandit total drifts from SECURITY.md",
        "file": "SAMPLE_RUN.md",
        # The target is the label and not the number. An entry anchored on
        # the count itself has to be retargeted every time bandit's total
        # moves, which is every time a test is added, and an entry that
        # needs hand-maintenance to stay aimed is an entry that will one day
        # be silently unaimed. Prefixing a digit disagrees with SECURITY.md
        # whatever the real total is.
        "find": "Total issues by severity: low ",
        "replace": "Total issues by severity: low 9",
        "test": "tests/test_experiments.py::test_the_sample_run_capture_is_of_this_tree",
    },
    {
        # The in-block attachment route stops being read, so a managed policy
        # named inside the role block reaches a workload identity again.
        "name": "the in-block managed policy route stops being read",
        "file": "scripts/check_infra_claims.py",
        "find": '            if "managed_policy_arns" in block:',
        "replace": '            if False:',
        "test": "tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail",
    },
    {
        # The IAM attachment reader goes back to the layout regex, so a
        # managed policy attached to a workload identity is invisible when its
        # closing brace is indented. This is the same shape as the entry
        # below, on a different and more dangerous claim.
        "name": "the IAM attachment reader depends on layout again",
        "file": "scripts/check_infra_claims.py",
        "find": '        for _label, block in _hcl_blocks(\n'
                '                body, "resource", "aws_iam_role_policy_attachment"):',
        "replace": "        for block in re.findall(\n"
                   "                r'resource\\s+\"aws_iam_role_policy_attachment\\\"\\s+\"[^\"]*\"\\s*'\n"
                   "                r'\\{(.*?)\\n\\}', body, re.S):",
        "test": "tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail",
    },
    {
        # The output block finder goes back to requiring `}` AT COLUMN ZERO,
        # so an indented closing brace hides a role output's description,
        # and with it a "read-only" claim on the role holding dynamodb:*.
        "name": "the output block finder depends on layout again",
        "file": "scripts/check_infra_claims.py",
        "find": '        for name, inner in _hcl_blocks(_tf(rel), "output"):',
        "replace": "        for name, inner in re.findall("
                   "r'output \"(\\w+)\" \\{(.*?)\\n\\}',\n"
                   "                                      _tf(rel), re.S):",
        "test": "tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail",
    },
    {
        # The variable reader stops blanking comments, so a commented-out copy
        # of a variable placed before the real one aims it at dead text.
        "name": "the variable reader trusts a commented-out decoy again",
        "file": "scripts/check_infra_claims.py",
        "find": '    return _block(_without_hcl_comments(_text("terraform/variables.tf")),\n'
                "                  'variable \"%s\"' % name)",
        "replace": '    return _block(_text("terraform/variables.tf"), '
                   "'variable \"%s\"' % name)",
        "test": "tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail",
    },
    {
        # A gate script reaches the environment through a name bound by plain
        # assignment. `import os as _o` was resolved; `_alias = os` was not.
        # This PLANTS the offense, for the reason the entry below gives.
        "name": "a gate script reads the environment through an assigned alias",
        "file": "scripts/check_k8s_commands.py",
        "find": "def main():",
        "replace": "_alias = os\n\n\ndef _runtime_setting(name):\n"
                   "    return getattr(_alias, 'envi' + 'ron').get(name)\n\n\ndef main():",
        "test": "tests/test_experiments.py::test_nothing_in_the_repository_reads_the_environment",
    },
    {
        # The porcelain unquoting, so a path git quotes is read as the
        # path it is rather than one ending in `.py"`.
        "name": "the sweep reads a quoted porcelain path literally again",
        "file": "scripts/mutation_suite.py",
        "find": "    lines = [_unquote(l) for l in r.stdout.split"
                "lines()]",
        # Adjacent literals, not `+`. Python joins adjacent literals at parse
        # time into ONE constant, which ast.literal_eval reads; `a + b` it
        # refuses, and a reader that cannot parse an entry cannot check it.
        "replace": "    lines = r.stdout.split"
                   "lines()",
        "test": "tests/test_experiments.py::test_the_sweep_refuses_a_dirty_tracked_test_file_and_not_a_dirty_readme",
    },
    {
        # The same read with the receiver renamed, which is the half the
        # spelling test could not see: `getattr(os, "environ")` is refused
        # because the receiver is spelled `os`, and `import os as _o;
        # getattr(_o, "envi" + "ron")` is not. Both the receiver and the
        # attribute are hidden here. The attribute is computed, which hides
        # it from the constant branch, and the receiver is renamed, which
        # hides it from the module branch. So this plants the offense and
        # leaves the detector intact, for the reason the entry below gives.
        "name": "a gate script reads the environment through an aliased getattr",
        "file": "scripts/check_readme_numbers.py",
        "find": "def main():",
        "replace": 'def _runtime_setting(name):\n    import os as _o\n'
                   '    return getattr(_o, "envi" + "ron").get(name)\n\n\ndef main():',
        "test": "tests/test_experiments.py::test_nothing_in_the_repository_reads_the_environment",
    },
    {
        # An environment read spelled as a string, in a gate script. This
        # plants the offense and leaves the detector intact, the only shape
        # that works for a detector: mutating the walk on a tree with nothing
        # to find leaves the test green and the entry would score as survived.
        # `getattr(os, "environ")` is neither an Attribute nor a Name, so it
        # reads the environment inside a gate script with every test passing.
        "name": "a gate script reads the environment through getattr",
        "file": "scripts/check_readme_numbers.py",
        "find": "def main():",
        "replace": 'def _runtime_setting(name):\n    import os\n    return getattr(os, "environ").get(name)\n\n\ndef main():',
        "test": "tests/test_experiments.py::test_nothing_in_the_repository_reads_the_environment",
    },
    # --- Entries that each have a covered sibling catching the same edit.
    # Each is still worth an entry, because the sibling proves the BEHAVIOR and
    # this proves the README-CITED TEST is not decoration.
    {
        "name": 'an unregistered version is admitted by the gate',
        "file": 'registry/store.py',
        "find": '        if m is None:\n            raise GateRefusal("unknown version")',
        "replace": '        if m is None:\n            return True',
        "test": 'tests/test_registry.py::test_the_gate_refuses_a_version_that_was_never_registered',
    },
    {
        "name": 'promote records the move without making it',
        "file": 'registry/store.py',
        "find": '        self.desired = version\n        self.audit.append(clock, "release-pipeline", "promote",',
        "replace": '        self.audit.append(clock, "release-pipeline", "promote",',
        "test": 'tests/test_registry.py::test_an_approved_and_complete_model_promotes_and_becomes_desired',
    },
    {
        "name": 'a rollback stops saying it bypassed the gate',
        "file": 'registry/store.py',
        "find": '"reason": reason, "gate": "bypassed-by-design"})',
        "replace": '"reason": reason})',
        "test": 'tests/test_registry.py::test_rollback_skips_the_gate_and_records_that_it_did',
    },
    {
        "name": 'an empty lineage link counts as present',
        "file": 'registry/store.py',
        "find": '            if not m["lineage"].get(link):',
        "replace": '            if m["lineage"].get(link) is None:',
        "test": 'tests/test_audit_findings.py::test_the_m5_incomplete_lineage_row_is_refused_by_the_completeness_gate',
    },
    {
        "name": 'the audit payload drops out of the hashed body',
        "file": 'registry/audit.py',
        "find": '    body = {k: v for k, v in entry.items() if k != "this"}',
        "replace": '    body = {k: v for k, v in entry.items() if k not in ("this", "payload")}',
        "test": 'tests/test_registry.py::test_editing_an_audit_payload_breaks_the_chain_without_deleting_anything',
    },
    {
        "name": 'the anchor stops being compared to the head',
        "file": 'registry/audit.py',
        "find": '        if expected_head is not None and prev != expected_head:',
        "replace": '        if False:',
        "test": 'tests/test_experiments.py::test_the_newest_audit_entry_can_be_edited_and_only_an_anchor_catches_it',
    },
    {
        "name": 'people stop being the minority class',
        "file": 'generator/scenes.py',
        "find": 'CLASS_MIX = ((PERSON, 0.18), (PALLET, 0.62), (FORKLIFT, 0.20))',
        "replace": 'CLASS_MIX = ((PERSON, 0.62), (PALLET, 0.18), (FORKLIFT, 0.20))',
        "test": 'tests/test_generator.py::test_people_are_the_minority_class_which_is_what_makes_the_asymmetry',
    },
    {
        "name": 'the person class becomes trivially separable',
        "file": 'generator/scenes.py',
        "find": '    PERSON:   ((1.72, 0.30), (0.62, 0.20), (3.10, 1.05), (0.90, 0.50)),',
        "replace": '    PERSON:   ((9.72, 0.01), (0.62, 0.20), (3.10, 1.05), (0.90, 0.50)),',
        "test": 'tests/test_trainer.py::test_the_task_is_hard_enough_that_a_perfect_score_is_not_available',
    },
    {
        "name": 'a telemetry window is emitted off the boundary',
        "file": 'fleet/robot.py',
        "find": '        if self.clock % WINDOW == 0:',
        "replace": '        if self.clock % WINDOW == 1:',
        "test": 'tests/test_fleet_and_monitor.py::test_a_telemetry_window_is_emitted_every_window_frames_and_not_sooner',
    },
    {
        "name": 'frames stop being attributed to the version that processed them',
        "file": 'fleet/robot.py',
        "find": '            v = r.version',
        "replace": '            v = "v-static"',
        "test": 'tests/test_fleet_and_monitor.py::test_frames_are_attributed_to_the_version_that_processed_them',
    },
    {
        "name": 'one robot is enough for the fleet to count as converged',
        "file": 'fleet/robot.py',
        "find": '        return all(r.version == version for r in self.robots)',
        "replace": '        return any(r.version == version for r in self.robots)',
        "test": 'tests/test_fleet_and_monitor.py::test_a_fleet_converges_only_when_every_robot_has_the_new_version',
    },
    {
        "name": 'the monitor fits on any number of baseline windows',
        "file": 'monitor/detector.py',
        "find": '        if len(rates) < self.min_baseline:\n            raise ValueError("baseline needs >= %d windows" % self.min_baseline)\n',
        "replace": '',
        "test": 'tests/test_fleet_and_monitor.py::test_the_monitor_refuses_to_fit_on_too_few_baseline_windows',
    },
    {
        "name": 'a recovering window stops resetting the alert run',
        "file": 'monitor/detector.py',
        "find": '        else:\n            self._run = 0',
        "replace": '        else:\n            pass',
        "test": 'tests/test_fleet_and_monitor.py::test_a_recovering_window_resets_the_run_so_alerts_need_a_real_streak',
    },
    {
        "name": 'the alert threshold becomes the mean itself',
        "file": 'monitor/detector.py',
        "find": '        return mu - self.k * sd',
        "replace": '        return mu',
        "test": 'tests/test_audit_findings.py::test_a_window_between_the_mean_and_the_threshold_is_not_an_alert',
    },
    {
        "name": 'the sweep patches before it records its recovery',
        "file": 'scripts/mutation_suite.py',
        "find": '    _record_mutation(m, original)\n    p.write_text(original.replace(m["find"], m["replace"], 1))',
        "replace": '    p.write_text(original.replace(m["find"], m["replace"], 1))',
        "test": 'tests/test_experiments.py::test_the_sweep_installs_its_recovery_before_it_patches_anything',
    },
    {
        "name": 'the signal handler is read instead of installed',
        "file": 'scripts/mutation_suite.py',
        "find": '        try:\n            previous[sig] = signal.signal(sig, handler)',
        "replace": '        try:\n            previous[sig] = signal.getsignal(sig)',
        "test": 'tests/test_experiments.py::test_the_sweep_installs_its_recovery_before_it_patches_anything',
    },
    {
        "name": 'the sentinel is cleared before the file is back',
        "file": 'scripts/mutation_suite.py',
        "find": '    p.write_text(original)\n    SENTINEL.unlink(missing_ok=True)',
        "replace": '    SENTINEL.unlink(missing_ok=True)\n    p.write_text(original)',
        "test": 'tests/test_experiments.py::test_the_sweep_clears_the_sentinel_only_after_the_file_is_back',
    },
    {
        "name": 'a killed sweep dies without re-raising what killed it',
        "file": 'scripts/mutation_suite.py',
        "find": '        signal.signal(signum, signal.SIG_DFL)\n        signal.raise_signal(signum)',
        "replace": '        signal.signal(signum, signal.SIG_DFL)',
        "test": 'tests/test_experiments.py::test_a_killed_sweep_is_undone_by_the_signal_handler_it_installs',
    },
    {
        "name": 'the signal handler stops putting the file back',
        "file": 'scripts/mutation_suite.py',
        "find": '    def on_signal(signum, _frame):\n        restore_target(p, original)\n        purge_bytecode()',
        "replace": '    def on_signal(signum, _frame):\n        purge_bytecode()',
        "test": 'tests/test_experiments.py::test_a_killed_sweep_is_undone_by_the_signal_handler_it_installs',
    },
    {
        "name": 'a repair it cannot verify is applied anyway',
        "file": 'scripts/mutation_suite.py',
        "find": '    if hashlib.sha256(undone.encode()).hexdigest() != rec["sha256_before"]:\n        if hashlib.sha256(current.encode()).hexdigest() == rec["sha256_before"]:',
        "replace": '    if False:\n        if hashlib.sha256(current.encode()).hexdigest() == rec["sha256_before"]:',
        "test": 'tests/test_experiments.py::test_a_killed_sweep_names_its_patch_and_the_next_run_undoes_it',
    },
    {
        "name": 'a failed git status in a real repository reads as clean',
        "file": 'scripts/mutation_suite.py',
        "find": '        if (ROOT / ".git").exists():\n            first =',
        "replace": '        if False:\n            first =',
        "test": 'tests/test_experiments.py::test_the_dirty_tree_refusal_runs_a_git_command_git_will_accept',
    },
    {
        "name": 'the recomputing attacker hides the same edits as the thorough one',
        "file": 'experiments/m3_lineage.py',
        "find": '    if attacker == "thorough" and field != "config_sha":',
        "replace": '    if attacker in ("recompute", "thorough") and field != "config_sha":',
        "test": 'tests/test_experiments.py::test_m3_the_survivors_of_a_recomputed_hash_are_the_redundant_pair',
    },
    {
        "name": 'the bandit capture drops the stamp it publishes',
        "file": 'scripts/capture_bandit.py',
        "find": '        "generated_at": raw.get("generated_at"),',
        "replace": '        "generated_at": None,',
        "test": 'tests/test_experiments.py::test_the_published_bandit_reading_is_a_run_of_the_pinned_image',
    },
    {
        "name": "SECURITY.md's invariant count drifts from the checker's",
        "file": 'SECURITY.md',
        "find": 'holds 56 invariants',
        "replace": 'holds 55 invariants',
        "test": 'tests/test_experiments.py::test_security_md_publishes_the_number_of_invariants_that_exist',
    },
    {
        # The sentence under M2's oracle table. "Both come from the same
        # trials at the same seeds, so the difference between them is the
        # value of the labels and nothing else", which is what makes the
        # 2.1-point gap mean anything. One expression written out twice holds
        # that sentence up only until somebody edits one of the copies.
        "name": "the oracle column is drawn at different fleet seeds",
        "file": "experiments/m2_monitoring.py",
        "find": "                        if _trial(good_w, cand_w, n, _fleet_seed(t), k_sigma,\n                                  field=field) is not None)",
        "replace": "                        if _trial(good_w, cand_w, n, 1900 + 1000 * t, k_sigma,\n                                  field=field) is not None)",
        "test": "tests/test_experiments.py::test_m2_the_two_columns_are_run_at_the_same_fleet_seeds",
    },
    # --- Further readme-cited tests, each named by an entry so it cannot be
    # decoration.
    {
        "name": 'the no-alert reason stops naming the window it waited',
        "file": 'experiments/m1_rollback.py',
        "find": 'NO_ALERT = "no alert fired within %d frames of the deploy" % MAX_FRAMES',
        "replace": 'NO_ALERT = "no alert fired within the window after the deploy"',
        "test": 'tests/test_experiments.py::test_the_three_reasons_are_distinct_sentences',
    },
    {
        "name": 'the bypassing rollback row claims the gate ran',
        "file": 'experiments/m5_governance.py',
        "find": '    paths.append({"path": "rollback, deliberate bypass", "version": "v1",\n                  "registered": "v1" in reg.models,\n                  "reaches_fleet": _reaches(reg, "v1"),\n                  "gate_enforced": _gate_enforced(watch, reg, "v1"),',
        "replace": '    paths.append({"path": "rollback, deliberate bypass", "version": "v1",\n                  "registered": "v1" in reg.models,\n                  "reaches_fleet": _reaches(reg, "v1"),\n                  "gate_enforced": True,',
        "test": 'tests/test_experiments.py::test_m5_a_path_that_never_consults_the_gate_is_not_gated',
    },
    {
        "name": 'the unregistered rollback row claims the version is registered',
        "file": 'experiments/m5_governance.py',
        "find": '    paths.append({"path": "rollback to an unregistered version",\n                  "version": "v-unregistered",\n                  "registered": "v-unregistered" in reg.models,',
        "replace": '    paths.append({"path": "rollback to an unregistered version",\n                  "version": "v-unregistered",\n                  "registered": True,',
        "test": 'tests/test_experiments.py::test_m5_the_unregistered_rollback_row_says_what_the_registry_does',
    },
    {
        "name": 'the thorough attacker starts hiding the config hash too',
        "file": 'experiments/m3_lineage.py',
        "find": '    if attacker == "thorough" and field != "config_sha":',
        "replace": '    if attacker == "thorough":',
        "test": 'tests/test_experiments.py::test_m3_the_one_edit_a_thorough_attacker_cannot_hide_is_a_pointless_one',
    },
    {
        "name": 'the dirty-tree check puts a global option after the subcommand',
        "file": 'scripts/mutation_suite.py',
        "find": '    r = subprocess.run(["git", "-c", "core.quotePath=false", "-C", str(ROOT),\n                        "status", "--porcelain"],',
        "replace": '    r = subprocess.run(["git", "-C", str(ROOT),\n                        "status", "-c", "core.quotePath=false", "--porcelain"],',
        "test": 'tests/test_experiments.py::test_the_dirty_tree_argv_is_one_git_actually_accepts',
    },
    {
        "name": 'the sentinel is never cleared at all',
        "file": 'scripts/mutation_suite.py',
        "find": '    p.write_text(original)\n    SENTINEL.unlink(missing_ok=True)\n\n\ndef restoring_signal_handler',
        "replace": '    p.write_text(original)\n\n\ndef restoring_signal_handler',
        "test": 'tests/test_experiments.py::test_the_sweep_leaves_the_file_back_and_the_sentinel_gone',
    },
    {
        "name": 'the published null-deploy flag stops being true',
        "file": 'results/m2_monitoring.json',
        "find": '  "null_deploy_is_the_baseline_model": true,',
        "replace": '  "null_deploy_is_the_baseline_model": false,',
        "test": 'tests/test_experiments.py::test_m2_the_published_null_deploy_flag_is_true_on_the_shipped_run',
    },
    # --- Guards for tests no other entry names. Each entry below seeds the
    # defect its test pins.
    {
        'name': 'the published loc stops being the size of the tree',
        'file': 'security/bandit_reading.json',
        'find': '"loc": 17513,',
        'replace': '"loc": 13576,',
        'test': 'tests/test_experiments.py::test_the_published_loc_is_the_size_of_the_tree_it_claims_to_be',
    },
    {
        'name': 'the reseeds watch a different regression from the light table',
        'file': 'experiments/m2_monitoring.py',
        'find': 'LIGHT_FRACTION = FRACTIONS[2]',
        'replace': 'LIGHT_FRACTION = FRACTIONS[3]',
        'test': 'tests/test_experiments.py::test_m2_the_reseeds_watch_the_same_regression_the_light_table_publishes',
    },
    {
        'name': "the reseeds start re-running the published run's own trials",
        'file': 'experiments/m2_monitoring.py',
        'find': 'SEED_BASE = 900',
        'replace': 'SEED_BASE = 50000',
        'test': 'tests/test_experiments.py::test_m2_the_reseeds_are_seeds_the_published_run_did_not_use',
    },
    {
        'name': 'the blank-cell sweep returns a frozen answer instead of measuring',
        'file': 'experiments/m1_rollback.py',
        'find': '    rows = []\n    for seed in seeds:\n        for n in sizes:',
        'replace': '    return []\n    rows = []\n    for seed in seeds:\n        for n in sizes:',
        'test': 'tests/test_experiments.py::test_the_blank_cell_sweep_answers_to_its_seeds_and_is_not_a_frozen_copy',
    },
    {
        'name': 'the sweep installs its recovery after the mutant is already on disk',
        'file': 'scripts/mutation_suite.py',
        'find': '    handler = restoring_signal_handler(p, original)\n    previous = {}\n    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):\n        try:\n            previous[sig] = signal.signal(sig, handler)\n        except (ValueError, OSError):\n            pass\n    _record_mutation(m, original)\n    p.write_text(original.replace(m["find"], m["replace"], 1))',
        'replace': '    _record_mutation(m, original)\n    p.write_text(original.replace(m["find"], m["replace"], 1))\n    handler = restoring_signal_handler(p, original)\n    previous = {}\n    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):\n        try:\n            previous[sig] = signal.signal(sig, handler)\n        except (ValueError, OSError):\n            pass',
        'test': 'tests/test_experiments.py::test_the_sweep_installs_its_recovery_before_the_mutant_reaches_disk',
    },
    {
        'name': 'a robot ignores the target it was handed and takes the registry pointer',
        'file': 'fleet/robot.py',
        'find': '        wanted = registry.desired if target is None else target(self, registry)',
        'replace': '        wanted = registry.desired',
        'test': 'tests/test_experiments.py::test_m6_only_the_canary_runs_the_candidate',
    },
    {
        'name': 'the frame count follows the watched subset instead of the whole fleet',
        'file': 'fleet/robot.py',
        'find': '            v = r.version\n            self._acc["frames_by_version"][v] = \\\n                self._acc["frames_by_version"].get(v, 0) + 1\n            if self.watch_ids is not None and r.id not in self.watch_ids:\n                continue',
        'replace': '            v = r.version\n            if self.watch_ids is not None and r.id not in self.watch_ids:\n                continue\n            self._acc["frames_by_version"][v] = \\\n                self._acc["frames_by_version"].get(v, 0) + 1',
        'test': 'tests/test_experiments.py::test_m6_counts_the_whole_fleets_frames_and_not_the_canarys',
    },
    {
        # The name is what the mutant does. Narrowing to the canary BEFORE
        # the full-fleet fit means that fit can never fill FLEET_SIZE
        # windows, so every trial returns at the fit and no soak ever
        # happens. The mutant has no degraded baseline at all.
        'name': 'M6 narrows the fleet before the full-fleet baseline is taken',
        'file': 'experiments/m6_canary.py',
        'find': '    full_mon = RateMonitor(k_sigma=k_sigma)\n    if fit_on_full_windows(fleet, full_mon, FLEET_SIZE, BASELINE_WINDOWS,\n                           lambda: fleet.tick(reg, load)) is None:\n        return {"unmeasured": NO_BASELINE_FLEET}\n    fleet.watch_ids = canary',
        'replace': '    fleet.watch_ids = canary\n    full_mon = RateMonitor(k_sigma=k_sigma)\n    if fit_on_full_windows(fleet, full_mon, FLEET_SIZE, BASELINE_WINDOWS,\n                           lambda: fleet.tick(reg, load)) is None:\n        return {"unmeasured": NO_BASELINE_FLEET}',
        'test': 'tests/test_experiments.py::test_m6_fits_the_fleet_monitor_before_the_canary_soak_degrades_it',
    },
    {
        'name': 'M6 grid ignores the seeds it was handed',
        'file': 'experiments/m6_canary.py',
        'find': '            at_seed = [run(c, corrupt_fraction=f, fleet_seed=s) for s in seeds]',
        'replace': '            at_seed = [run(c, corrupt_fraction=f, fleet_seed=s)\n                       for s in CANARY_SEEDS]',
        'test': 'tests/test_experiments.py::test_m6_the_grid_answers_to_the_sizes_and_seeds_it_is_handed',
    },
    {
        'name': 'M6 counts an unmeasurable trial in the denominator',
        'file': 'experiments/m6_canary.py',
        'find': '                "measured": len(judged),',
        'replace': '                "measured": len(at_seed),',
        'test': 'tests/test_experiments.py::test_m6_an_unmeasured_trial_is_excluded_from_the_denominator',
    },
    {
        'name': 'the canary-size verdict is asserted instead of computed',
        'file': 'experiments/m6_canary.py',
        'find': '        "catch_rises_with_canary_size": _non_decreasing(\n            [by_size[str(c)]["caught"] for c in CANARY_SIZES\n             if str(c) in by_size]),',
        'replace': '        "catch_rises_with_canary_size": True,',
        'test': 'tests/test_experiments.py::test_m6_the_monotonic_verdict_is_computed_and_can_come_out_false',
    },
    {
        'name': 'both M6 cost medians are taken over the same pool',
        'file': 'experiments/m6_canary.py',
        'find': '        "median_frames_in_cells_that_ever_escaped": _median(frames_escaped),',
        'replace': '        "median_frames_in_cells_that_ever_escaped": _median(frames_caught),',
        'test': 'tests/test_experiments.py::test_m6_the_two_medians_split_on_whether_the_canary_always_caught_it',
    },
    {
        'name': 'M6 publishes a grid with no summary computed from it',
        'file': 'experiments/m6_canary.py',
        'find': '            "rows": rows, "summary": summarize(rows)}',
        'replace': '            "rows": rows, "summary": {"trials_measured": 0}}',
        'test': 'tests/test_experiments.py::test_m6_full_assembles_the_grid_and_its_summary',
    },
    {
        'name': 'the runner stops writing the M6 result',
        'file': 'scripts/run_all.py',
        'find': '            ("m6_canary.json", m6_canary.full())]',
        'replace': '            ]',
        'test': 'tests/test_experiments.py::test_m6_is_one_of_the_files_run_all_writes',
    },
    {
        'name': 'the poll sweep ignores the intervals it is handed',
        'file': 'experiments/m1_rollback.py',
        'find': '    rows = []\n    for poll in polls:',
        'replace': '    rows = []\n    for poll in POLL_INTERVALS:',
        'test': 'tests/test_experiments.py::test_the_poll_sweep_answers_to_the_intervals_it_is_handed',
    },
    {
        'name': "the poll sweep's ratio column stops reading its own row",
        'file': 'results/m1_rollback.json',
        'find': '      "fleet_frames_on_bad_model": 810,\n      "frames_per_robot_interval": 3.375,',
        'replace': '      "fleet_frames_on_bad_model": 810,\n      "frames_per_robot_interval": 1.0,',
        'test': 'tests/test_experiments.py::test_the_poll_sweeps_last_column_is_computed_from_its_own_row',
    },
    {
        'name': 'the fleet-size sweep stops publishing what each row cost',
        'file': 'results/m1_rollback.json',
        'find': '"fleet_size_sweep": [\n    {\n      "n_robots": 2,\n      "detect": 125,\n      "converge": 109,\n      "ratio": 1.147,\n      "detect_dominates": true,\n      "fleet_frames_on_bad_model": 360,\n      "frames_per_robot_interval": 1.5',
        'replace': '"fleet_size_sweep": [\n    {\n      "n_robots": 2,\n      "detect": 125,\n      "converge": 109,\n      "ratio": 1.147,\n      "detect_dominates": true,\n      "fleet_frames_on_bad_model": 360,\n      "frames_per_robot_interval": 1.0',
        'test': 'tests/test_experiments.py::test_the_fleet_size_sweep_publishes_what_each_row_cost',
    },
    {
        'name': 'drift zero stops taking the original code path',
        'file': 'generator/scenes.py',
        'find': '    if not person_drift:\n        return [frame(rng, objects_per_frame) for _ in range(n_frames)]',
        'replace': '    if True:\n        return [frame(rng, objects_per_frame) for _ in range(n_frames)]',
        'test': 'tests/test_experiments.py::test_drift_zero_is_the_original_code_path_and_not_an_equivalent_one',
    },
    {
        'name': 'the drifted mix stops being a distribution',
        'file': 'generator/scenes.py',
        'find': '                   else (cls, rest * w / total))',
        'replace': '                   else (cls, w))',
        'test': 'tests/test_experiments.py::test_the_drifted_mix_is_still_a_distribution',
    },
    {
        'name': 'the drift sweep is pointed away from the falsifiable direction',
        'file': 'experiments/m2_monitoring.py',
        'find': 'DRIFTS = (-0.50, -0.25, 0.0, 0.25, 0.50)',
        'replace': 'DRIFTS = (0.0, 0.25, 0.50, 1.00)',
        'test': 'tests/test_experiments.py::test_the_drift_sweep_runs_the_direction_that_can_false_alarm',
    },
    {
        'name': 'the published drift column stops separating the two directions',
        'file': 'results/m2_monitoring.json',
        'find': '      "person_drift": 0.0,\n      "null_alerts": 0,\n      "null_trials": 48,\n      "false_alarm_rate": 0.0',
        'replace': '      "person_drift": 0.0,\n      "null_alerts": 7,\n      "null_trials": 48,\n      "false_alarm_rate": 0.0',
        'test': 'tests/test_experiments.py::test_the_published_drift_column_still_separates_the_two_directions',
    },
    {
        'name': 'the sensitivity sweep ignores the thresholds it is handed',
        'file': 'experiments/m2_monitoring.py',
        'find': 'def sensitivity_sweep(ks=K_SIGMAS):',
        'replace': 'def sensitivity_sweep(ks=K_SIGMAS):\n    ks = K_SIGMAS',
        'test': 'tests/test_experiments.py::test_the_sensitivity_sweep_answers_to_the_thresholds_it_is_handed',
    },
    {
        'name': 'domination stops requiring both columns',
        'file': 'experiments/m2_monitoring.py',
        'find': '            and r["light_alerts"] > base["light_alerts"]\n            and r["null_alerts"] <= base["null_alerts"]]',
        'replace': '            and r["light_alerts"] > base["light_alerts"]]',
        'test': 'tests/test_experiments.py::test_a_dominating_threshold_is_one_that_wins_on_both_columns',
    },
    {
        'name': 'the reseed rows stop recording the stride they walked',
        'file': 'results/m2_monitoring.json',
        'find': '"fleet_seed_base": 50000,\n      "corrupt_fraction": 0.1,\n      "seed_stride": 1000,',
        'replace': '"fleet_seed_base": 50000,\n      "corrupt_fraction": 0.1,\n      "seed_stride": 999,',
        'test': 'tests/test_experiments.py::test_the_reseed_and_oracle_rows_record_what_they_watched',
    },
    {
        # The rows and not the README, because a mutation target in README.md
        # makes tree_is_clean() refuse the sweep on any dirty README, and a
        # sweep that cannot run during ordinary work is a sweep that gets
        # switched off. CLAIMS.md is already coupled to this suite:
        # readme_label_problems() refuses to start when its rows and these
        # entries disagree, so this adds no new way to block a run.
        'name': "the README's claim subtotals stop being the rows CLAIMS.md has",
        'file': 'CLAIMS.md',
        'find': '\n| The same seed reproduces the same dataset bytes |',
        'replace': '\n | The same seed reproduces the same dataset bytes |',
        'test': 'tests/test_experiments.py::test_the_readmes_claim_counts_are_the_rows_claims_md_has',
    },
    {
        'name': 'a result file stops being a case of the rebuild check',
        'file': 'scripts/run_all.py',
        'find': '            ("m5_governance.json", m5_governance.run()),',
        'replace': '',
        'test': 'tests/test_experiments.py::test_every_result_file_is_a_case_of_the_rebuild_check',
    },
    {
        'name': 'the rebuild check shares one scratch directory between runs',
        'file': 'scripts/run_all.py',
        'find': '            scratch.mkdir(parents=True)',
        'replace': '            scratch.mkdir(parents=True, exist_ok=True)\n            scratch = shipped.parent / ".results_rebuild"\n            scratch.mkdir(exist_ok=True)',
        'test': 'tests/test_experiments.py::test_two_rebuild_checks_do_not_share_a_scratch_directory',
    },
    {
        'name': 'the published dominating threshold stops being the one the README names',
        'file': 'results/m2_monitoring.json',
        'find': '"thresholds_dominating_the_published_one": [\n    2.5\n  ]',
        'replace': '"thresholds_dominating_the_published_one": [\n    2.0\n  ]',
        'test': 'tests/test_experiments.py::test_the_published_dominating_threshold_is_the_one_the_readme_names',
    },
    {
        'name': 'the CI test job times out before the work it runs can finish',
        'file': '.github/workflows/ci.yml',
        'find': '    timeout-minutes: 120\n',
        'replace': '    timeout-minutes: 20\n',
        'test': 'tests/test_experiments.py::test_the_ci_test_job_timeout_covers_the_work_the_readme_says_it_runs',
    },
    {
        'name': 'M6 rolls back on the fleet alert tick with no decide step',
        'file': 'experiments/m6_canary.py',
        'find': '    for _ in range(DECIDE_FRAMES):\n        fleet.tick(reg, load)\n    reg.rollback(fleet.clock, "v1", "fleet person rate below baseline")',
        'replace': '    reg.rollback(fleet.clock, "v1", "fleet person rate below baseline")',
        'test': 'tests/test_experiments.py::test_each_sample_run_experiment_block_is_that_command_s_own_output',
    },
    {
        'name': 'M6 stops counting the trials its medians leave out',
        'file': 'experiments/m6_canary.py',
        'find': '                uncosted += 1\n',
        'replace': '',
        'test': 'tests/test_experiments.py::test_m6_reports_how_many_trials_its_cost_medians_leave_out',
    },
    {
        'name': 'the manifest checker stops reporting a command that names no module',
        'file': 'scripts/check_k8s_commands.py',
        'find': '            out.append(", ".join(command))\n',
        'replace': '            pass\n',
        'test': 'tests/test_experiments.py::test_a_command_that_names_no_module_is_reported',
    },
    {
        'name': 'M1 formats an unmeasured sweep row as if it had figures',
        'file': 'experiments/m1_rollback.py',
        'find': '        if row.get("unmeasured"):\n            print("  %2d robots  unmeasured: %s"\n                  % (row["n_robots"], row["unmeasured"]))\n            continue\n',
        'replace': '',
        'test': 'tests/test_experiments.py::test_m1_prints_an_unmeasured_fleet_size_row_by_its_reason',
    },
    {
        'name': 'the largest ratio stops reading the poll-interval sweep',
        'file': 'scripts/check_readme_numbers.py',
        'find': '                                   "severity_sweep",\n                                   "poll_interval_sweep")',
        'replace': '                                   "severity_sweep")',
        'test': 'tests/test_experiments.py::test_the_largest_ratio_the_deriver_reports_reads_every_m1_sweep',
    },
    {
        'name': 'M3 retypes the training seed',
        'file': 'experiments/m3_lineage.py',
        'find': '    rows_live = scenes.dataset(TRAIN_SEED)',
        'replace': '    rows_live = scenes.dataset(11)',
        'test': 'tests/test_experiments.py::test_the_experiments_take_the_training_and_corruption_seeds_from_common',
    },
    {
        'name': 'the published canary-of-one cost drops below no staging on a second seed',
        'file': 'results/m6_canary.json',
        'find': '"frames_by_seed": [\n        3360,',
        'replace': '"frames_by_seed": [\n        3000,',
        'test': 'tests/test_experiments.py::test_m6_compares_with_no_staging_under_m1s_protocol_seed_by_seed',
    },
    {
        'name': 'the claims check passes a claim that is neither promised nor done',
        'file': 'scripts/check_infra_claims.py',
        'find': '        elif not stated:\n            problems.append(',
        'replace': '        elif False:\n            problems.append(',
        'test': 'tests/test_experiments.py::test_the_claims_check_fails_a_claim_that_is_neither_stated_nor_held',
    },
    {
        'name': 'the claims check reads a re-cased promise as gone',
        'file': 'scripts/check_infra_claims.py',
        'find': '        stated = _flat(promise).lower() in _flat(_text(where)).lower()',
        'replace': '        stated = _flat(promise) in _flat(_text(where))',
        'test': 'tests/test_experiments.py::test_the_claims_check_fails_a_claim_that_is_neither_stated_nor_held',
    },
    {
        'name': 'the attachment exception matches a role whose label only begins like an allowed one',
        'file': 'scripts/check_infra_claims.py',
        'find': '                    and _ATTACHABLE_REF.fullmatch(role.group(1).strip())):',
        'replace': '                    and any(a in role.group(1) for a in ATTACHABLE_ROLES)):',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the hardening check reads only `true` as true',
        'file': 'scripts/check_infra_claims.py',
        'find': 'if any(k in m and m[k] is not False for k in _ESCALATION_FLAGS):',
        'replace': 'if any(k in m and m[k] is True for k in _ESCALATION_FLAGS):',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the multiplied-block check requires only the listed blocks to be present',
        'file': 'scripts/check_infra_claims.py',
        'find': '    return found == MULTIPLIED',
        'replace': '    return set(found) >= set(MULTIPLIED)',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the resume check accepts a RoleBinding to a ClusterRole',
        'file': 'scripts/check_infra_claims.py',
        'find': '            if not isinstance(ref, dict) or ref.get("kind") != "Role":',
        'replace': '            if not isinstance(ref, dict):',
        'test': 'tests/test_experiments.py::test_the_resume_check_reads_a_repinned_rbac_file',
    },
    {
        'name': 'the resume check accepts any group on the approver binding',
        'file': 'scripts/check_infra_claims.py',
        'find': '    return approver_bindings == [[("Group", "fleetrb-approvers", "")]]',
        'replace': '    return all(k == "Group" for b in approver_bindings for k, _, _ in b)',
        'test': 'tests/test_experiments.py::test_the_resume_check_reads_a_repinned_rbac_file',
    },
    {
        'name': 'the resume check stops counting create as a workflow write',
        'file': 'scripts/check_infra_claims.py',
        'find': 'WORKFLOW_WRITES = {"create", "patch", "update", "*"}',
        'replace': 'WORKFLOW_WRITES = {"patch", "update", "*"}',
        'test': 'tests/test_experiments.py::test_the_resume_check_reads_a_repinned_rbac_file',
    },
    {
        'name': 'the executor check stops requiring the executor binding',
        'file': 'scripts/check_infra_claims.py',
        'find': '    return bound == [[("ServiceAccount", executor, NAMESPACE)]] and token',
        'replace': '    return token',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the executor check stops requiring a token Secret',
        'file': 'scripts/check_infra_claims.py',
        'find': '    return bound == [[("ServiceAccount", executor, NAMESPACE)]] and token',
        'replace': '    return bound == [[("ServiceAccount", executor, NAMESPACE)]]',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the CNI check accepts any NetworkPolicy setting',
        'file': 'scripts/check_infra_claims.py',
        'find': 'r\'\\s*enableNetworkPolicy\\s*=\\s*"true"\\s*\\}\\)\'',
        'replace': 'r\'\\s*enableNetworkPolicy\\s*=\\s*"\\w+"\\s*\\}\\)\'',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'M1 formats an unmeasured poll row as if it had figures',
        'file': 'experiments/m1_rollback.py',
        'find': '        if row.get("unmeasured"):\n            print("  poll %3d  unmeasured: %s"\n                  % (row["poll_every"], row["unmeasured"]))\n            continue\n',
        'replace': '',
        'test': 'tests/test_experiments.py::test_m1_prints_an_unmeasured_fleet_size_row_by_its_reason',
    },
    {
        'name': 'M6 publishes a cost for a canary rollback that never converged',
        'file': 'experiments/m6_canary.py',
        'find': '            fleet.tick(reg, load)\n        if not fleet.converged("v1"):\n            return {"unmeasured": m1_rollback.NO_CONVERGE,\n                    "caught_in_canary": True}\n',
        'replace': '            fleet.tick(reg, load)\n',
        'test': 'tests/test_experiments.py::test_m6_publishes_no_cost_for_a_fleet_that_never_finished_reverting',
    },
    {
        'name': 'M6 publishes a cost for a full-fleet rollback that never converged',
        'file': 'experiments/m6_canary.py',
        'find': '        fleet.tick(reg, load)\n    if not fleet.converged("v1"):\n        return {"unmeasured": m1_rollback.NO_CONVERGE,\n                "caught_in_canary": False}\n',
        'replace': '        fleet.tick(reg, load)\n',
        'test': 'tests/test_experiments.py::test_m6_publishes_no_cost_for_a_fleet_that_never_finished_reverting',
    },
    {
        'name': 'M6 fits the full-fleet monitor after the canary stage',
        'file': 'experiments/m6_canary.py',
        'find': '    full_mon = RateMonitor(k_sigma=k_sigma)\n    if fit_on_full_windows(fleet, full_mon, FLEET_SIZE, BASELINE_WINDOWS,\n                           lambda: fleet.tick(reg, load)) is None:\n        return {"unmeasured": NO_BASELINE_FLEET}\n    fleet.watch_ids = canary\n    mon = RateMonitor(k_sigma=k_sigma)\n    if fit_on_full_windows(fleet, mon, canary_size, BASELINE_WINDOWS,\n                           lambda: fleet.tick(reg, load)) is None:\n        return {"unmeasured": NO_BASELINE}\n',
        'replace': '    full_mon = RateMonitor(k_sigma=k_sigma)\n    fleet.watch_ids = canary\n    mon = RateMonitor(k_sigma=k_sigma)\n    if fit_on_full_windows(fleet, mon, canary_size, BASELINE_WINDOWS,\n                           lambda: fleet.tick(reg, load)) is None:\n        return {"unmeasured": NO_BASELINE}\n    if fit_on_full_windows(fleet, full_mon, FLEET_SIZE, BASELINE_WINDOWS,\n                           lambda: fleet.tick(reg, load)) is None:\n        return {"unmeasured": NO_BASELINE_FLEET}\n',
        'test': 'tests/test_experiments.py::test_m6_fits_the_fleet_monitor_before_the_canary_soak_degrades_it',
    },
    {
        'name': 'M4 keeps its own copy of the corruption seed',
        'file': 'experiments/m4_reproducibility.py',
        'find': 'from trainer import model\n',
        'replace': 'from trainer import model\n\nCORRUPT_SEED = 5\n',
        'test': 'tests/test_experiments.py::test_the_experiments_take_the_training_and_corruption_seeds_from_common',
    },
    {
        'name': 'M4 retypes the test seed',
        'file': 'experiments/m4_reproducibility.py',
        'find': 'model.evaluate(w_manifest, scenes.dataset(TEST_SEED))',
        'replace': 'model.evaluate(w_manifest, scenes.dataset(12))',
        'test': 'tests/test_experiments.py::test_the_experiments_take_the_training_and_corruption_seeds_from_common',
    },
    {
        'name': "a drifted mix's rounding shortfall raises again",
        'file': 'generator/scenes.py',
        'find': '    if 1.0 - acc <= MIX_ROUNDING:\n        return mix[-1][0]\n',
        'replace': '',
        'test': 'tests/test_experiments.py::test_a_draw_past_a_mix_short_only_by_rounding_falls_in_the_last_class',
    },
    {
        'name': 'the scan capture reads JSON of any shape',
        'file': 'scripts/capture_scan.py',
        'find': '    if not isinstance(raw, TOOLS[tool]["shapes"]) or (',
        'replace': '    if False and (',
        'test': 'tests/test_experiments.py::test_the_scan_capture_refuses_rather_than_writing_a_reading_it_cannot_trust',
    },
    {
        'name': 'the bandit capture reads JSON of any shape',
        'file': 'scripts/capture_bandit.py',
        'find': '    if not isinstance(raw, dict):\n',
        'replace': '    if False:\n',
        'test': 'tests/test_experiments.py::test_the_bandit_capture_refuses_a_missing_or_truncated_run',
    },
    {
        'name': 'the manifest checker exempts every bare interpreter',
        'file': 'scripts/check_k8s_commands.py',
        'find': '        if module_of(command + (args or [])) is None:',
        'replace': '        if len(command) == 1 and command[0] in INTERPRETERS:\n            continue\n        if module_of(command + (args or [])) is None:',
        'test': 'tests/test_experiments.py::test_a_command_that_names_no_module_is_reported',
    },
    {
        'name': 'the principal check reads only a Principal that starts a line',
        'file': 'scripts/check_infra_claims.py',
        'find': 're.finditer(r\'(?<![\\w"])"?Principal"?\\s*[=:]\\s*(\\S.*)\', body)',
        'replace': 're.finditer(r\'(?m)^\\s*"?Principal"?\\s*[=:]\\s*(\\S.*)\', body)',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the principal check accepts any key beside Service',
        'file': 'scripts/check_infra_claims.py',
        'find': '            if set(keys) != {"Service"}:',
        'replace': '            if "Service" not in keys:',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the attachment exception matches the node label in any module',
        'file': 'scripts/check_infra_claims.py',
        'find': '            if not (rel.startswith("terraform/modules/cluster/")\n                    and _ATTACHABLE_REF.fullmatch(role.group(1).strip())):',
        'replace': '            if not _ATTACHABLE_REF.fullmatch(role.group(1).strip()):',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': "the executor check stops reading the Secret's namespace",
        'file': 'scripts/check_infra_claims.py',
        'find': '                and _at(doc, "metadata", "namespace") == NAMESPACE \\\n',
        'replace': '',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the multiplied-block check stops reading the zones',
        'file': 'scripts/check_infra_claims.py',
        'find': '    return found == MULTIPLIED and stated == [local]',
        'replace': '    return found == MULTIPLIED',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': "the multiplied-block check reads only the meta-argument's first line",
        'file': 'scripts/check_infra_claims.py',
        'find': '                    m.group(1) + "=" + _expression(block, m.end()))',
        'replace': '                    m.group(1) + "=" + re.sub(r"\\s+", "", block[m.end():].split("\\n")[0]))',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'a lookup that misses its opener raises again',
        'file': 'scripts/check_infra_claims.py',
        'find': '    if opener not in body:\n        return ""\n',
        'replace': '',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the harness counts an incidental crash as a predicate failing',
        'file': 'scripts/check_infra_claims.py',
        'find': '    return (isinstance(exc, (KeyError, IndexError))\n            or str(exc) == "substring not found")',
        'replace': '    return False',
        'test': 'tests/test_experiments.py::test_a_falsifier_that_only_crashes_its_predicate_proves_nothing',
    },
    {
        'name': 'the rotation check accepts a key without rotation',
        'file': 'scripts/check_infra_claims.py',
        'find': '    return bool(keys) and all(\n        re.search(r"(?<!\\w)enable_key_rotation',
        'replace': '    return bool(keys) or all(\n        re.search(r"(?<!\\w)enable_key_rotation',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the capability scan lets a module come out of an own package',
        'file': 'scripts/capability_scan.py',
        'find': '                    if alias.name in sys.stdlib_module_names:',
        'replace': '                    if False:',
        'test': 'tests/test_experiments.py::test_the_capability_scan_catches_the_forms_that_defeated_its_ancestors',
    },
    {
        'name': 'the capability scan budgets every .parent chain from __file__',
        'file': 'scripts/capability_scan.py',
        'find': '                    budget = _PATH_DEPTHS.get(start, 0)',
        'replace': '                    budget = len(pathlib.PurePosixPath(where).parts)',
        'test': 'tests/test_experiments.py::test_the_capability_scan_catches_the_forms_that_defeated_its_ancestors',
    },
    {
        'name': 'the manifest checker stops reading .yml',
        'file': 'scripts/check_k8s_commands.py',
        'find': '    return sorted(set(K8S.glob("*.yaml")) | set(K8S.glob("*.yml")))',
        'replace': '    return sorted(K8S.glob("*.yaml"))',
        'test': 'tests/test_experiments.py::test_a_command_that_names_no_module_is_reported',
    },
    {
        'name': 'the scan capture accepts a trivy run that read nothing',
        'file': 'scripts/capture_scan.py',
        'find': '    if tool == "trivy" and not raw.get("Results"):',
        'replace': '    if False:',
        'test': 'tests/test_experiments.py::test_the_scan_capture_refuses_rather_than_writing_a_reading_it_cannot_trust',
    },
    {
        'name': 'the scan capture accepts a gitleaks finding with no rule',
        'file': 'scripts/capture_scan.py',
        'find': '\n                                              and f.get("RuleID") for f in raw)):',
        'replace': ' for f in raw)):',
        'test': 'tests/test_experiments.py::test_the_scan_capture_refuses_rather_than_writing_a_reading_it_cannot_trust',
    },
    {
        'name': 'the bandit capture accepts a run that could not read its files',
        'file': 'scripts/capture_bandit.py',
        'find': '    if raw.get("errors") or not loc:',
        'replace': '    if False:',
        'test': 'tests/test_experiments.py::test_the_bandit_capture_refuses_a_missing_or_truncated_run',
    },
    {
        'name': 'M6 leaves a never-converged trial out of the judged count',
        'file': 'experiments/m6_canary.py',
        'find': '                      or r["unmeasured"] in (NO_ALERT,\n                                             m1_rollback.NO_CONVERGE)]',
        'replace': '                      or r["unmeasured"] == NO_ALERT]',
        'test': 'tests/test_experiments.py::test_m6_counts_a_trial_whose_rollback_never_converged_as_judged',
    },
    {
        'name': 'the audit log raises on an entry missing a chain field',
        'file': 'registry/audit.py',
        'find': '            if e.get("prev") != prev or _hash(e) != e.get("this"):\n                return False, e.get("seq", i)',
        'replace': '            if e["prev"] != prev or _hash(e) != e["this"]:\n                return False, e["seq"]',
        'test': 'tests/test_registry.py::test_verify_reports_an_entry_missing_a_chain_field',
    },
    {
        'name': 'evaluate divides by an empty set',
        'file': 'trainer/model.py',
        'find': '    if not rows:\n        raise ValueError("evaluate needs at least one row")\n',
        'replace': '',
        'test': 'tests/test_trainer.py::test_evaluate_refuses_an_empty_set_by_name',
    },
    {
        'name': 'an unfitted monitor fails without saying why',
        'file': 'monitor/detector.py',
        'find': '        if self.baseline is None:\n            raise ValueError("fit the monitor before observing a window")\n',
        'replace': '',
        'test': 'tests/test_fleet_and_monitor.py::test_an_unfitted_monitor_says_it_must_be_fitted',
    },
    {
        'name': "a manifest that does not parse escapes the checker's refusal",
        'file': 'scripts/check_infra_claims.py',
        'find': '    except yaml.YAMLError as exc:\n        raise ValueError("%s does not parse as YAML: %s"',
        'replace': '    except ValueError as exc:\n        raise ValueError("%s does not parse as YAML: %s"',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the manifest checker reads a key written twice',
        'file': 'scripts/check_k8s_commands.py',
        'find': '        if key in seen:\n            raise yaml.constructor.ConstructorError(',
        'replace': '        if False:\n            raise yaml.constructor.ConstructorError(',
        'test': 'tests/test_experiments.py::test_a_command_that_names_no_module_is_reported',
    },
    {
        'name': 'the manifest checker raises on a manifest it cannot parse',
        'file': 'scripts/check_k8s_commands.py',
        'find': '        except ValueError as exc:\n            problems.append("%s %s, so this check cannot read it"',
        'replace': '        except KeyError as exc:\n            problems.append("%s %s, so this check cannot read it"',
        'test': 'tests/test_experiments.py::test_a_command_that_names_no_module_is_reported',
    },
    {
        'name': "the manifest checker stops reading a container's command list",
        'file': 'scripts/check_k8s_commands.py',
        'find': '    return [part for pair in _containers(text) for part in pair if part]',
        'replace': '    return [pair[1] for pair in _containers(text) if pair[1]]',
        'test': 'tests/test_experiments.py::test_a_command_written_as_a_block_sequence_is_not_invisible',
    },
    {
        'name': 'a container with no securityContext passes the hardening check',
        'file': 'scripts/check_infra_claims.py',
        'find': '            ctx = container.get("securityContext")\n            if not isinstance(ctx, dict):\n                return False',
        'replace': '            ctx = container.get("securityContext")\n            if not isinstance(ctx, dict):\n                continue',
        'test': 'tests/test_experiments.py::test_a_hardened_container_is_accepted_whichever_key_it_lists_first',
    },
    {
        'name': 'the hardening check stops refusing a capability added back',
        'file': 'scripts/check_infra_claims.py',
        'find': '            if keys[-1:] == ("capabilities",) and "add" in m:\n                return False\n',
        'replace': '',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the manifest reader stops expanding a list into its items',
        'file': 'scripts/check_infra_claims.py',
        'find': '            if "items" in doc:\n',
        'replace': '            if False:\n',
        'test': 'tests/test_experiments.py::test_a_list_item_with_no_kind_is_refused',
    },
    {
        'name': 'the manifest reader accepts an object with no kind',
        'file': 'scripts/check_infra_claims.py',
        'find': '            if not isinstance(doc.get("kind"), str):\n                raise ValueError("%s holds an object with no kind" % rel)\n',
        'replace': '',
        'test': 'tests/test_experiments.py::test_a_list_item_with_no_kind_is_refused',
    },
    {
        'name': 'the namespace check reads only the namespace manifest',
        'file': 'scripts/check_infra_claims.py',
        'find': '    spaces = [(rel, d) for rel, d in _k8s_documents()\n              if d["kind"] == "Namespace"]\n',
        'replace': '    spaces = [(rel, d) for rel, d in _k8s_documents()\n              if d["kind"] == "Namespace" and rel == "k8s/namespace.yaml"]\n',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the approval check lets another step run beside approve',
        'file': 'scripts/check_infra_claims.py',
        'find': '    if [[step.get("template") for step in group] for group in steps] \\\n            != [[name] for name in PIPELINE]:',
        'replace': '    if [[step.get("template") for step in group][:1] for group in steps] \\\n            != [[name] for name in PIPELINE]:',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the approval check ignores when and continueOn',
        'file': 'scripts/check_infra_claims.py',
        'find': '    return all(set(step) <= STEP_FIELDS for group in steps for step in group)',
        'replace': '    return True',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the approval check accepts any field in the Workflow spec',
        'file': 'scripts/check_infra_claims.py',
        'find': '    if not isinstance(spec, dict) or not set(spec) <= WORKFLOW_SPEC_FIELDS:',
        'replace': '    if not isinstance(spec, dict):',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the approval check lets a template carry fields beyond its own',
        'file': 'scripts/check_infra_claims.py',
        'find': '        if fields is None or not fields <= set(t) <= fields | TEMPLATE_OPTIONS:',
        'replace': '        if fields is None or not fields <= set(t):',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'approve may carry memoize',
        'file': 'scripts/check_infra_claims.py',
        'find': '    "approve": {"name", "suspend"},',
        'replace': '    "approve": {"name", "suspend", "memoize"},',
        'test': 'tests/test_experiments.py::test_the_workflow_carries_exactly_the_fields_named',
    },
    {
        'name': 'the workflow reader counts only Workflows among Argo objects',
        'file': 'scripts/check_infra_claims.py',
        'find': '             if str(d.get("apiVersion", "")).startswith("argoproj.io/")]',
        'replace': '             if d["kind"] == "Workflow"]',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the hardening check reads a manifest that carries a pod rewrite',
        'file': 'scripts/check_infra_claims.py',
        'find': '            if rewrite:\n                raise ValueError("%s carries %s, which Argo applies after "',
        'replace': '            if False:\n                raise ValueError("%s carries %s, which Argo applies after "',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the hardening check calls a container only a mapping with an image',
        'file': 'scripts/check_infra_claims.py',
        'find': 'if isinstance(m.get("image"), str)\n                      or keys[-1:] in [(k,) for k in _CONTAINER_KEYS\n                                       + _CONTAINER_LISTS]]',
        'replace': 'if "image" in m]',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the hardening check reads labels and ConfigMap data as configuration',
        'file': 'scripts/check_infra_claims.py',
        'find': '        mappings = [(m, keys, up) for m, keys, up in mappings\n                    if not _opaque(keys, up)]\n',
        'replace': '',
        'test': 'tests/test_experiments.py::test_data_labels_and_image_volumes_are_not_read_as_workload_fields',
    },
    {
        'name': 'the infrastructure loader lets a non-scalar key through',
        'file': 'scripts/check_infra_claims.py',
        'find': '        if not isinstance(key, collections.abc.Hashable):',
        'replace': '        if False:',
        'test': 'tests/test_experiments.py::test_a_mapping_key_that_is_not_a_scalar_is_refused_by_both_checkers',
    },
    {
        'name': 'the command check lets a non-scalar key through',
        'file': 'scripts/check_k8s_commands.py',
        'find': '        if not isinstance(key, collections.abc.Hashable):',
        'replace': '        if False:',
        'test': 'tests/test_experiments.py::test_a_mapping_key_that_is_not_a_scalar_is_refused_by_both_checkers',
    },
    {
        'name': 'the command check reads a manifest that carries a pod rewrite',
        'file': 'scripts/check_k8s_commands.py',
        'find': '            if rewrite:\n                raise ValueError("carries %s',
        'replace': '            if False:\n                raise ValueError("carries %s',
        'test': 'tests/test_experiments.py::test_a_pod_rewrite_is_refused_by_the_command_check',
    },
    {
        'name': "the command check reads a ConfigMap's data as a container",
        'file': 'scripts/check_k8s_commands.py',
        'find': '            stack.extend(value for key, value in node.items()\n                         if not _opaque(key, node))',
        'replace': '            stack.extend(node.values())',
        'test': 'tests/test_experiments.py::test_data_labels_and_image_volumes_are_not_read_as_workload_fields',
    },
    {
        'name': 'the gitleaks capture accepts a JSON object as its report',
        'file': 'scripts/capture_scan.py',
        'find': '"gitleaks": {"var": "GITLEAKS", "stamps": False, "shapes": (list,)},',
        'replace': '"gitleaks": {"var": "GITLEAKS", "stamps": False, "shapes": (dict, list)},',
        'test': 'tests/test_experiments.py::test_the_scan_capture_refuses_rather_than_writing_a_reading_it_cannot_trust',
    },
    {
        'name': 'the trivy capture accepts a scan that is not a config scan',
        'file': 'scripts/capture_scan.py',
        'find': '    if tool == "trivy" and not all(isinstance(r, dict)',
        'replace': '    if False and not all(isinstance(r, dict)',
        'test': 'tests/test_experiments.py::test_the_scan_capture_refuses_rather_than_writing_a_reading_it_cannot_trust',
    },
    {
        'name': 'the deriver compares an unmeasured M1 sweep row',
        'file': 'scripts/check_readme_numbers.py',
        'find': '            if r.get("unmeasured") or r.get("alerted") is False:',
        'replace': '            if r.get("alerted") is False:',
        'test': 'tests/test_experiments.py::test_the_deriver_skips_an_unmeasured_fleet_size_row',
    },
    {
        'name': 'the approval check lets approve loop over an empty list',
        'file': 'scripts/check_infra_claims.py',
        'find': 'STEP_FIELDS = {"name", "template"}',
        'replace': 'STEP_FIELDS = {"name", "template", "withItems", "withParam", "withSequence"}',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the opaque rule reads only a top-level ConfigMap',
        'file': 'scripts/check_infra_claims.py',
        'find': '    return any(key in ("data", "stringData", "binaryData")\n               and parent.get("kind") in ("ConfigMap", "Secret")\n               for key, parent in zip(keys, parents))',
        'replace': '    return bool(parents) and keys[:1] == ("data",) \\\n        and parents[0].get("kind") in ("ConfigMap", "Secret")',
        'test': 'tests/test_experiments.py::test_data_labels_and_image_volumes_are_not_read_as_workload_fields',
    },
    {
        'name': "the command check's opaque rule reads only a top-level ConfigMap",
        'file': 'scripts/check_k8s_commands.py',
        'find': '    return node.get("kind") in ("ConfigMap", "Secret") \\\n        and key in ("data", "stringData", "binaryData")',
        'replace': '    return False',
        'test': 'tests/test_experiments.py::test_data_labels_and_image_volumes_are_not_read_as_workload_fields',
    },
    {
        'name': 'the infrastructure loader reads a merge key',
        'file': 'scripts/check_infra_claims.py',
        'find': '        if key_node.tag == _MERGE_TAG:',
        'replace': '        if False:',
        'test': 'tests/test_experiments.py::test_a_merge_key_is_refused_by_both_checkers',
    },
    {
        'name': 'the command check reads a merge key',
        'file': 'scripts/check_k8s_commands.py',
        'find': '        if key_node.tag == "tag:yaml.org,2002:merge":',
        'replace': '        if False:',
        'test': 'tests/test_experiments.py::test_a_merge_key_is_refused_by_both_checkers',
    },
    {
        'name': 'the reader accepts two objects of one kind and name',
        'file': 'scripts/check_infra_claims.py',
        'find': '        if key in seen:\n            raise ValueError("%s and %s both declare %s %r"',
        'replace': '        if False:\n            raise ValueError("%s and %s both declare %s %r"',
        'test': 'tests/test_experiments.py::test_two_objects_of_one_kind_and_name_are_refused',
    },
    {
        'name': 'the duplicate rule ignores the namespace',
        'file': 'scripts/check_infra_claims.py',
        'find': '        key = (doc["kind"], namespace, name)',
        'replace': '        key = (doc["kind"], name)',
        'test': 'tests/test_experiments.py::test_two_objects_of_one_kind_and_name_are_refused',
    },
    {
        'name': 'the namespace rule is dropped from the namespace check',
        'file': 'scripts/check_infra_claims.py',
        'find': '    """\n    if _outside_the_namespace():\n        return False\n    spaces = [',
        'replace': '    """\n    spaces = [',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the MLflow check reads one NetworkPolicy file only',
        'file': 'scripts/check_infra_claims.py',
        'find': '                      if d["kind"] == "NetworkPolicy")',
        'replace': '                      if d["kind"] == "NetworkPolicy" and rel == "k8s/networkpolicy.yaml")',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the MLflow check lets MLflow leave the namespace',
        'file': 'scripts/check_infra_claims.py',
        'find': '        return False\n    if _outside_the_namespace():\n        return False\n    carriers = ',
        'replace': '        return False\n    carriers = ',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the replica check reads only k8s/fleet.yaml for the fleet',
        'file': 'scripts/check_infra_claims.py',
        'find': '            if _at(d, "metadata", "name") == "fleet"] != ["k8s/fleet.yaml"]:',
        'replace': '            if _at(d, "metadata", "name") == "fleet"][:1] != ["k8s/fleet.yaml"]:',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the RBAC check accepts a grant outside rbac.yaml',
        'file': 'scripts/check_infra_claims.py',
        'find': '    if any(rel != "k8s/rbac.yaml" for rel, d in _k8s_documents()',
        'replace': '    if any(False for rel, d in _k8s_documents()',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the account check accepts a parameter as an account',
        'file': 'scripts/check_infra_claims.py',
        'find': '    if any(not isinstance(v, str) or v not in declared for _, v in uses):',
        'replace': '    if any(not isinstance(v, str) for _, v in uses):',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the executor check reads only the Workflow-level token',
        'file': 'scripts/check_infra_claims.py',
        'find': '    if any(m["automountServiceAccountToken"] is not False\n           for m, _ in _walk(flow) if "automountServiceAccountToken" in m):\n        return False\n',
        'replace': '',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the executor check accepts a Workflow with its token on',
        'file': 'scripts/check_infra_claims.py',
        'find': '    if spec.get("automountServiceAccountToken") is not False:\n        return False\n',
        'replace': '    if spec.get("automountServiceAccountToken") is not False:\n        return True\n',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the executor check accepts a second minted token',
        'file': 'scripts/check_infra_claims.py',
        'find': '    if len(minted) != 1:',
        'replace': '    if not minted:',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the hardening check accepts any volume source',
        'file': 'scripts/check_infra_claims.py',
        'find': '                    or not set(m) - {"name"} <= _PERMITTED_VOLUMES):',
        'replace': '                    or False):',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the hardening check accepts volumeClaimTemplates',
        'file': 'scripts/check_infra_claims.py',
        'find': '            if "volumeClaimTemplates" in m:\n                return False\n',
        'replace': '',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the narrowed-run check treats a path inside tests/ as the whole suite',
        'file': 'tests/test_experiments.py',
        'find': '                or any(path != tests_dir and path not in tests_dir.parents\n                       for path in paths))',
        'replace': '                or any(tests_dir != path and tests_dir not in path.parents\n                       for path in paths))',
        'test': 'tests/test_experiments.py::test_a_run_of_one_file_is_narrowed_and_a_run_of_the_suite_is_not',
    },
    {
        'name': 'the approval check lets a step be added before register',
        'file': 'scripts/check_infra_claims.py',
        'find': '            != [[name] for name in PIPELINE]:',
        'replace': '            [-3:] != [[name] for name in PIPELINE][-3:]:',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the Workflow reader returns nothing for an unrelated Argo object',
        'file': 'scripts/check_infra_claims.py',
        'find': '        raise ValueError("k8s/ holds argoproj.io objects %s; these checks read "',
        'replace': '        return None\n        raise ValueError("k8s/ holds argoproj.io objects %s; these checks read "',
        'test': 'tests/test_experiments.py::test_an_unrelated_argo_object_is_reported_as_unreadable',
    },
    {
        'name': 'the RBAC pin reports an edit as a false claim',
        'file': 'scripts/check_infra_claims.py',
        'find': '        raise ValueError("k8s/rbac.yaml is not the file EXPECTED_RBAC_SHA256 "',
        'replace': '        return False\n        raise ValueError("k8s/rbac.yaml is not the file EXPECTED_RBAC_SHA256 "',
        'test': 'tests/test_experiments.py::test_an_edit_to_the_pinned_rbac_file_is_reported_as_unpinned',
    },
    {
        'name': 'the NetworkPolicy pin reports an edit as a false claim',
        'file': 'scripts/check_infra_claims.py',
        'find': '        raise ValueError("k8s/networkpolicy.yaml is not the file "',
        'replace': '        return False\n        raise ValueError("k8s/networkpolicy.yaml is not the file "',
        'test': 'tests/test_experiments.py::test_an_edit_to_the_pinned_networkpolicy_file_is_reported_as_unpinned',
    },
    {
        'name': 'the reader accepts an apiVersion that is not a string',
        'file': 'scripts/check_infra_claims.py',
        'find': '            if not isinstance(doc.get("apiVersion"), str):\n                raise ValueError(',
        'replace': '            if False:\n                raise ValueError(',
        'test': 'tests/test_experiments.py::test_an_api_version_that_is_not_a_string_is_refused',
    },
    {
        'name': 'a cluster-scoped kind is permitted',
        'file': 'scripts/check_infra_claims.py',
        'find': '    ("argoproj.io/v1alpha1", "Workflow"),\n}',
        'replace': '    ("argoproj.io/v1alpha1", "Workflow"),\n    ("scheduling.k8s.io/v1", "PriorityClass"),\n}',
        'test': 'tests/test_experiments.py::test_the_permitted_kinds_are_exactly_the_nine_named',
    },
    {
        'name': 'the account rule counts any object as declaring an account',
        'file': 'scripts/check_infra_claims.py',
        'find': '                if d["kind"] == "ServiceAccount"}',
        'replace': '                if True}',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the hardening check lets a container read envFrom',
        'file': 'scripts/check_infra_claims.py',
        'find': '            if "envFrom" in m:\n                return False\n',
        'replace': '',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the hardening check lets env read a Secret',
        'file': 'scripts/check_infra_claims.py',
        'find': '<= {"fieldRef"}:',
        'replace': '<= {"fieldRef", "secretKeyRef"}:',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the MLflow check lets another pod carry app: mlflow',
        'file': 'scripts/check_infra_claims.py',
        'find': '    if servers != ["k8s/mlflow.yaml"]:',
        'replace': '    if False:',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the MLflow check accepts any Service',
        'file': 'scripts/check_infra_claims.py',
        'find': '    if services != [("k8s/mlflow.yaml", "mlflow", MLFLOW_SERVICE_SPEC)]:',
        'replace': '    if not services:',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the MLflow check lets a pod set hostAliases',
        'file': 'scripts/check_infra_claims.py',
        'find': '_POD_NAME_RESOLUTION = ("hostAliases", "dnsConfig")',
        'replace': '_POD_NAME_RESOLUTION = ("dnsConfig",)',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': "the command check forgets a Secret's binaryData",
        'file': 'scripts/check_k8s_commands.py',
        'find': '        and key in ("data", "stringData", "binaryData")',
        'replace': '        and key in ("data", "stringData")',
        'test': 'tests/test_experiments.py::test_data_labels_and_image_volumes_are_not_read_as_workload_fields',
    },
    {
        'name': 'the command check reads -m at any position',
        'file': 'scripts/check_k8s_commands.py',
        'find': '    while parts:\n        option = parts.pop(0)\n',
        'replace': '    for i, part in enumerate(parts[:-1]):\n        if part == "-m":\n            return parts[i + 1]\n    while parts:\n        option = parts.pop(0)\n',
        'test': 'tests/test_experiments.py::test_a_module_is_read_only_where_python_reads_it',
    },
    {
        'name': 'the namespace rule judges a kind it has not listed',
        'file': 'scripts/check_infra_claims.py',
        'find': '    if unjudged:\n        raise ValueError("k8s/ holds %s, a kind',
        'replace': '    if False:\n        raise ValueError("k8s/ holds %s, a kind',
        'test': 'tests/test_experiments.py::test_an_unlisted_kind_is_reported_as_unreadable',
    },
    {
        'name': "the account rule reads a ConfigMap's data",
        'file': 'scripts/check_infra_claims.py',
        'find': '            for m, keys, up in _walk_keyed(doc) if not _opaque(keys, up)\n            for k in ("serviceAccountName", "serviceAccount") if k in m]',
        'replace': '            for m, keys, up in _walk_keyed(doc)\n            for k in ("serviceAccountName", "serviceAccount") if k in m]',
        'test': 'tests/test_experiments.py::test_data_labels_and_image_volumes_are_not_read_as_workload_fields',
    },
    {
        'name': 'a projected volume is permitted',
        'file': 'scripts/check_infra_claims.py',
        'find': '_PERMITTED_VOLUMES = {"emptyDir", "configMap", "downwardAPI", "image"}',
        'replace': '_PERMITTED_VOLUMES = {"emptyDir", "configMap", "downwardAPI", "image", "projected"}',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'an ephemeral or NFS volume is permitted',
        'file': 'scripts/check_infra_claims.py',
        'find': '_PERMITTED_VOLUMES = {"emptyDir", "configMap", "downwardAPI", "image"}',
        'replace': '_PERMITTED_VOLUMES = {"emptyDir", "configMap", "downwardAPI", "image", "ephemeral", "nfs"}',
        'test': 'tests/test_experiments.py::test_the_permitted_volume_sources_are_exactly_the_four_named',
    },
    {
        'name': 'the opaque rule forgets the Secret',
        'file': 'scripts/check_infra_claims.py',
        'find': '               and parent.get("kind") in ("ConfigMap", "Secret")\n               for key, parent in zip(keys, parents))',
        'replace': '               and parent.get("kind") in ("ConfigMap",)\n               for key, parent in zip(keys, parents))',
        'test': 'tests/test_experiments.py::test_data_labels_and_image_volumes_are_not_read_as_workload_fields',
    },
    {
        'name': 'the opaque rule forgets stringData and binaryData',
        'file': 'scripts/check_infra_claims.py',
        'find': '    return any(key in ("data", "stringData", "binaryData")\n               and parent.get("kind")',
        'replace': '    return any(key in ("data",)\n               and parent.get("kind")',
        'test': 'tests/test_experiments.py::test_data_labels_and_image_volumes_are_not_read_as_workload_fields',
    },
    {
        'name': 'the opaque rule forgets annotations',
        'file': 'scripts/check_infra_claims.py',
        'find': '    if "labels" in keys or "annotations" in keys:\n        return True\n    return any(',
        'replace': '    if "labels" in keys:\n        return True\n    return any(',
        'test': 'tests/test_experiments.py::test_data_labels_and_image_volumes_are_not_read_as_workload_fields',
    },
    {
        'name': "the command check forgets a Secret's stringData",
        'file': 'scripts/check_k8s_commands.py',
        'find': '    return node.get("kind") in ("ConfigMap", "Secret") \\\n        and key in ("data", "stringData", "binaryData")',
        'replace': '    return node.get("kind") in ("ConfigMap",) \\\n        and key in ("data",)',
        'test': 'tests/test_experiments.py::test_data_labels_and_image_volumes_are_not_read_as_workload_fields',
    },
    {
        'name': 'the narrowed-run check forgets --ignore',
        'file': 'tests/test_experiments.py',
        'find': '                or getattr(cfg.option, "ignore", None)\n',
        'replace': '',
        'test': 'tests/test_experiments.py::test_a_run_of_one_file_is_narrowed_and_a_run_of_the_suite_is_not',
    },
    {
        'name': 'the narrowed-run check forgets --lf and --sw',
        'file': 'tests/test_experiments.py',
        'find': '                or getattr(cfg.option, "lf", False)\n                or getattr(cfg.option, "stepwise", False)\n',
        'replace': '',
        'test': 'tests/test_experiments.py::test_a_run_of_one_file_is_narrowed_and_a_run_of_the_suite_is_not',
    },
    {
        'name': 'the narrowed-run check forgets -m and --deselect',
        'file': 'tests/test_experiments.py',
        'find': '                or getattr(cfg.option, "markexpr", "")\n                or getattr(cfg.option, "deselect", None)\n',
        'replace': '',
        'test': 'tests/test_experiments.py::test_a_run_of_one_file_is_narrowed_and_a_run_of_the_suite_is_not',
    },
    {
        'name': 'the command check stops at a flag option before -m',
        'file': 'scripts/check_k8s_commands.py',
        'find': 'FLAG_LETTERS = set("bBdEiIOPqRsSuvx")',
        'replace': 'FLAG_LETTERS = set()',
        'test': 'tests/test_experiments.py::test_a_module_is_read_only_where_python_reads_it',
    },
    {
        'name': 'the command check forgets that -X takes a value',
        'file': 'scripts/check_k8s_commands.py',
        'find': 'VALUE_LETTERS = set("XW")',
        'replace': 'VALUE_LETTERS = set("W")',
        'test': 'tests/test_experiments.py::test_a_module_is_read_only_where_python_reads_it',
    },
    {
        'name': 'the command check strips an interpreter from args',
        'file': 'scripts/check_k8s_commands.py',
        'find': '    if interpreter:\n        if not parts or parts[0] not in INTERPRETERS:\n            return None\n        parts = parts[1:]\n',
        'replace': '    if parts[:1] and parts[0] in INTERPRETERS:\n        parts = parts[1:]\n',
        'test': 'tests/test_experiments.py::test_a_module_is_read_only_where_python_reads_it',
    },
    {
        'name': 'the command check reads a command without its args',
        'file': 'scripts/check_k8s_commands.py',
        'find': '        if module_of(command + (args or [])) is None:',
        'replace': '        if module_of(command) is None:',
        'test': 'tests/test_experiments.py::test_a_module_is_read_only_where_python_reads_it',
    },
    {
        'name': 'the command check reads args alone as a command',
        'file': 'scripts/check_k8s_commands.py',
        'find': '            module = module_of(args, interpreter=False)',
        'replace': '            module = module_of(args)',
        'test': 'tests/test_experiments.py::test_a_module_is_read_only_where_python_reads_it',
    },
    {
        'name': 'the approval check reads a template name of any type',
        'file': 'scripts/check_infra_claims.py',
        'find': '        if not isinstance(t.get("name"), str):\n            raise ValueError(',
        'replace': '        if False:\n            raise ValueError(',
        'test': 'tests/test_experiments.py::test_a_template_name_that_is_not_a_string_is_refused',
    },
    {
        'name': "the MLflow check counts an object's own labels as a server",
        'file': 'scripts/check_infra_claims.py',
        'find': '               if not (keys == ("metadata",) and doc["kind"] != "Pod")\n               and isinstance(m.get("labels"), dict)',
        'replace': '               if isinstance(m.get("labels"), dict)',
        'test': 'tests/test_experiments.py::test_kubernetes_defaults_written_out_keep_the_mlflow_and_approval_claims',
    },
    {
        'name': 'the MLflow check keeps a Service type of ClusterIP',
        'file': 'scripts/check_infra_claims.py',
        'find': '           if not (k in SERVICE_DEFAULTS and v == SERVICE_DEFAULTS[k])}',
        'replace': '           if True}',
        'test': 'tests/test_experiments.py::test_kubernetes_defaults_written_out_keep_the_mlflow_and_approval_claims',
    },
    {
        'name': 'the MLflow check drops any port protocol',
        'file': 'scripts/check_infra_claims.py',
        'find': '                if k != "name" and not (k == "protocol" and v == "TCP")}}',
        'replace': '                if k not in ("name", "protocol")}}',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the MLflow check lets a pod set dnsConfig',
        'file': 'scripts/check_infra_claims.py',
        'find': '_POD_NAME_RESOLUTION = ("hostAliases", "dnsConfig")',
        'replace': '_POD_NAME_RESOLUTION = ("hostAliases",)',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': "the MLflow check lets a pod use the node's resolver",
        'file': 'scripts/check_infra_claims.py',
        'find': '        and all(m["dnsPolicy"] == "ClusterFirst" for m in pods',
        'replace': '        and all(m["dnsPolicy"] in ("ClusterFirst", "Default") for m in pods',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the hardening check lets a token be turned on',
        'file': 'scripts/check_infra_claims.py',
        'find': '                    and m["automountServiceAccountToken"] is not False:',
        'replace': '                    and m["automountServiceAccountToken"] is None:',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the hardening check lets a pod spec omit the token setting',
        'file': 'scripts/check_infra_claims.py',
        'find': '            if "containers" in m \\\n                    and m.get("automountServiceAccountToken") is not False:',
        'replace': '            if "containers" in m \\\n                    and m.get("automountServiceAccountToken") is True:',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the command check splits an argument on its commas',
        'file': 'scripts/check_k8s_commands.py',
        'find': '    parts = list(argv)\n',
        'replace': '    parts = [p for a in argv for p in a.split(",")]\n',
        'test': 'tests/test_experiments.py::test_a_module_is_read_only_where_python_reads_it',
    },
    {
        'name': 'the command check reads past any long option',
        'file': 'scripts/check_k8s_commands.py',
        'find': '        if option in LONG_VALUES:\n            if not parts or parts.pop(0) not in LONG_VALUES[option]:\n                return None\n            continue\n',
        'replace': '        if option.startswith("--") and option != "--":\n            continue\n',
        'test': 'tests/test_experiments.py::test_a_module_is_read_only_where_python_reads_it',
    },
    {
        'name': 'the command check takes any value for a long option',
        'file': 'scripts/check_k8s_commands.py',
        'find': '            if not parts or parts.pop(0) not in LONG_VALUES[option]:\n',
        'replace': '            if not parts or not parts.pop(0):\n',
        'test': 'tests/test_experiments.py::test_a_module_is_read_only_where_python_reads_it',
    },
    {
        'name': 'the command check runs main() on commands without their args',
        'file': 'scripts/check_k8s_commands.py',
        'find': '            listed = modules(path.read_text())\n',
        'replace': '            listed = [m for m in map(module_of, commands(path.read_text())) if m]\n',
        'test': 'tests/test_experiments.py::test_the_command_check_fails_on_a_missing_module_named_in_args',
    },
    {
        'name': "the MLflow check skips an object's own labels by identity",
        'file': 'scripts/check_infra_claims.py',
        'find': '_walk_keyed(doc)\n               if not (keys == ("metadata",) and doc["kind"] != "Pod")\n',
        'replace': '_walk_keyed(doc)\n               if m is not doc.get("metadata")\n',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': "the MLflow check skips a Pod's own labels",
        'file': 'scripts/check_infra_claims.py',
        'find': '_walk_keyed(doc)\n               if not (keys == ("metadata",) and doc["kind"] != "Pod")\n',
        'replace': '_walk_keyed(doc)\n               if keys != ("metadata",)\n',
        'test': 'tests/test_experiments.py::test_a_pods_own_labels_count_where_a_pod_is_permitted',
    },
    {
        'name': 'an MLflow falsifier is aimed at the whole port block',
        'file': 'scripts/check_infra_claims.py',
        'find': '      ("k8s/mlflow.yaml", "      targetPort: 5000\\n",\n       "      targetPort: 5000\\n      protocol: UDP\\n"),\n',
        'replace': '      ("k8s/mlflow.yaml", "    - port: 5000\\n      targetPort: 5000\\n",\n       "    - port: 5000\\n      protocol: UDP\\n      targetPort: 5000\\n"),\n',
        'test': 'tests/test_experiments.py::test_kubernetes_defaults_written_out_keep_the_mlflow_and_approval_claims',
    },
    {
        'name': 'the command check resolves a name python cannot import',
        'file': 'scripts/check_k8s_commands.py',
        'find': '    if not all(part.isidentifier() for part in parts):\n        return False\n',
        'replace': '',
        'test': 'tests/test_experiments.py::test_a_module_name_python_cannot_import_resolves_to_nothing',
    },
    {
        'name': 'the command check reads a non-string argument as its text',
        'file': 'scripts/check_k8s_commands.py',
        'find': '    if not all(isinstance(v, str) for v in value):',
        'replace': '    if False:',
        'test': 'tests/test_experiments.py::test_the_command_check_cannot_read_an_argument_that_is_not_a_string',
    },
    {
        'name': 'the MLflow check needs a targetPort written out',
        'file': 'scripts/check_infra_claims.py',
        'find': '            {"targetPort": port.get("port"),\n             **{k: v',
        'replace': '            {**{k: v',
        'test': 'tests/test_experiments.py::test_kubernetes_defaults_written_out_keep_the_mlflow_and_approval_claims',
    },
    {
        'name': 'the MLflow check ignores a written targetPort',
        'file': 'scripts/check_infra_claims.py',
        'find': '                if k != "name" and not',
        'replace': '                if k not in ("name", "targetPort") and not',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the MLflow check keeps a sessionAffinity of None',
        'file': 'scripts/check_infra_claims.py',
        'find': 'SERVICE_DEFAULTS = {"type": "ClusterIP", "sessionAffinity": "None",',
        'replace': 'SERVICE_DEFAULTS = {"type": "ClusterIP",',
        'test': 'tests/test_experiments.py::test_kubernetes_defaults_written_out_keep_the_mlflow_and_approval_claims',
    },
    {
        'name': 'the MLflow check keeps an internalTrafficPolicy of Cluster',
        'file': 'scripts/check_infra_claims.py',
        'find': '                    "internalTrafficPolicy": "Cluster"}',
        'replace': '                    }',
        'test': 'tests/test_experiments.py::test_kubernetes_defaults_written_out_keep_the_mlflow_and_approval_claims',
    },
    {
        'name': 'the MLflow check drops a Service type of any value',
        'file': 'scripts/check_infra_claims.py',
        'find': '           if not (k in SERVICE_DEFAULTS and v == SERVICE_DEFAULTS[k])}',
        'replace': '           if k not in SERVICE_DEFAULTS}',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': "the MLflow check counts an object's own client label",
        'file': 'scripts/check_infra_claims.py',
        'find': '                       if not (keys == ("metadata",) and doc["kind"] != "Pod")\n                       and isinstance(m.get("labels"), dict)\n                       and MLFLOW_CLIENT_LABEL',
        'replace': '                       if isinstance(m.get("labels"), dict)\n                       and MLFLOW_CLIENT_LABEL',
        'test': 'tests/test_experiments.py::test_the_mlflow_client_label_counts_only_where_it_reaches_a_pod',
    },
    {
        'name': "the MLflow check skips a Pod's own client label",
        'file': 'scripts/check_infra_claims.py',
        'find': '                       if not (keys == ("metadata",) and doc["kind"] != "Pod")\n                       and isinstance(m.get("labels"), dict)\n                       and MLFLOW_CLIENT_LABEL',
        'replace': '                       if keys != ("metadata",)\n                       and isinstance(m.get("labels"), dict)\n                       and MLFLOW_CLIENT_LABEL',
        'test': 'tests/test_experiments.py::test_a_pods_own_labels_count_where_a_pod_is_permitted',
    },
    {
        'name': 'an MLflow selector falsifier is aimed at the line above the selector',
        'file': 'scripts/check_infra_claims.py',
        'find': '      ("k8s/mlflow.yaml", "  selector:\\n    app: mlflow\\n",\n       "  selector:\\n    app: robot\\n"),',
        'replace': '      ("k8s/mlflow.yaml", "spec:\\n  selector:\\n    app: mlflow\\n",\n       "spec:\\n  selector:\\n    app: robot\\n"),',
        'test': 'tests/test_experiments.py::test_kubernetes_defaults_written_out_keep_the_mlflow_and_approval_claims',
    },
]


def python_bin():
    venv = ROOT / ".venv" / "bin" / "python"
    return str(venv) if venv.exists() else sys.executable


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


SENTINEL = ROOT / ".mutation-sweep-mutating"


def _record_mutation(m, original):
    """Name the file this sweep is about to patch, and how to undo it.

    A restore in a `finally` does not restore. Python's default disposition
    for SIGTERM terminates the process immediately, no `finally`, no `atexit`,
    no context manager `__exit__`, and SIGKILL cannot be caught at all. So an
    interrupted sweep can leave a mutation in a tracked shipped module with
    nothing on disk saying so. The `sha(p) != before` check below cannot fire,
    because the process that would run it is gone, and a security gate stubbed
    to `return True` would go on exiting 0.

    No backup copy is kept. A copy inside the tree is an untracked .py that
    this suite's own dirty-tree rule would refuse and that every rglob-based
    test would scan twice; a copy in /tmp does not survive the reboot that is
    one of the ways a sweep dies. The mutation is a single `find` ->
    `replace`, so its inverse plus the sha256 of the original is a complete
    and verifiable recipe in a few hundred bytes, and it lives in the
    repository where a reboot cannot take it.
    """
    # The offset, because `str.replace` is not an inverse. Undoing a patch
    # with `current.replace(replace, find, 1)` rewrites the FIRST occurrence
    # of the replacement text, which need not be the one that was patched: a
    # `replace` that is the empty string (a deletion, where the inverse
    # inserts at offset 0), or whose text already appears earlier in the file,
    # cannot be undone that way. The sha256 guard would refuse those, which is
    # safe but is the opposite of the repair this is for: the mutant stays on
    # disk and the next run will not start. An offset is exact for every entry.
    SENTINEL.write_text(json.dumps({
        "file": m["file"], "name": m["name"],
        "find": m["find"], "replace": m["replace"],
        "offset": original.find(m["find"]),
        "sha256_before": hashlib.sha256(original.encode()).hexdigest(),
    }, indent=2) + "\n")


def repair_interrupted_sweep():
    """Undo a mutation a killed sweep left behind. (ok, detail).

    Repairs rather than only refusing. Refusing leaves the mutant in the tree,
    where every other gate here, the suite, the claim checker, the figure
    deriver, goes on reading it and exiting 0. The repair is only applied when
    it can be PROVEN right: the inverse replacement must reproduce the exact
    sha256 recorded before the patch. If it does not, nothing is written and
    the sweep refuses, because a repair that guesses is worse than one that
    stops.
    """
    if not SENTINEL.exists():
        return True, ""
    try:
        rec = json.loads(SENTINEL.read_text())
        p = ROOT / rec["file"]
        current = p.read_text()
    except (ValueError, OSError, KeyError) as exc:
        return False, ("%s is unreadable (%s). A previous sweep was killed "
                       "mid-patch; restore the file it names by hand and "
                       "delete the sentinel." % (SENTINEL, exc))
    # Containment first. `rec["file"]` comes out of a JSON file on disk, and
    # `ROOT / "/etc/x"` is `/etc/x`, an absolute string discards the left
    # operand, so without this the repair reads and rewrites wherever the
    # sentinel says, before `tree_is_clean` has run.
    try:
        if not p.resolve().is_relative_to(ROOT.resolve()):
            return False, ("%s names %r, which is not inside %s. Restore that "
                           "file by hand and delete the sentinel."
                           % (SENTINEL, rec["file"], ROOT))
    except (OSError, ValueError) as exc:
        return False, "%s names a path that cannot be resolved (%s)" % (SENTINEL, exc)
    offset = rec.get("offset")
    if isinstance(offset, int) and offset >= 0:
        undone = (current[:offset] + rec["find"]
                  + current[offset + len(rec["replace"]):])
    else:
        # A sentinel with no recorded offset. Best effort, and the
        # sha256 below is what decides whether it may be applied.
        undone = current.replace(rec["replace"], rec["find"], 1)
    if hashlib.sha256(undone.encode()).hexdigest() != rec["sha256_before"]:
        if hashlib.sha256(current.encode()).hexdigest() == rec["sha256_before"]:
            SENTINEL.unlink()
            return True, "%s was already back to its pre-sweep content" % rec["file"]
        return False, (
            "A PREVIOUS SWEEP WAS KILLED while %s was patched by %r, and this "
            "run CANNOT prove how to undo it: reversing the replacement does "
            "not reproduce the sha256 recorded before the patch. Restore that "
            "file by hand, then delete %s." % (rec["file"], rec["name"], SENTINEL))
    p.write_text(undone)
    SENTINEL.unlink()
    return True, ("A PREVIOUS SWEEP WAS KILLED while %s was patched by %r. "
                  "THE MUTATION HAS BEEN UNDONE and the file matches its "
                  "pre-sweep sha256." % (rec["file"], rec["name"]))


def restore_target(p, original):
    """Put the file back, THEN clear the sentinel. The order is the point.

    Clearing first leaves an instant in which a mutant is on disk with nothing
    naming it, which is the state the sentinel exists to make impossible.
    """
    p.write_text(original)
    SENTINEL.unlink(missing_ok=True)


def restoring_signal_handler(p, original):
    """A handler that undoes the patch and then dies of what killed it.

    Python can catch SIGTERM, SIGINT and SIGHUP, and under its default
    disposition SIGTERM and SIGHUP run no `finally`, no `atexit` and no
    context manager `__exit__`, so without this the tree keeps whatever was
    written into it. The handler restores, drops the signal back to its
    default disposition and re-raises it, so the process still exits the way
    the caller asked and this does not swallow a stop.

    Hoisted out of run_one so it can be tested. As a closure it could only be
    exercised by killing a real sweep mid-patch; as a factory, a test can call
    the handler it returns and watch the file come back.
    """
    def on_signal(signum, _frame):
        restore_target(p, original)
        purge_bytecode()
        signal.signal(signum, signal.SIG_DFL)
        signal.raise_signal(signum)
    return on_signal


def purge_bytecode():
    """Delete every __pycache__ under the repository.

    This is not tidiness. A one-character mutation such as `-` to `+` leaves
    the file the same size, and the restore lands in the same second, so the
    source mtime and size both match what the .pyc recorded. Python then
    treats its cache as valid and imports the MUTATED bytecode against
    restored source. The tree reads clean, git reports nothing, and the next
    test run is scored against code that is not on disk.
    """
    for d in ROOT.rglob("__pycache__"):
        if ".venv" not in d.parts:
            shutil.rmtree(d, ignore_errors=True)


def _unquote(line):
    """One porcelain line with a quoted path field unquoted.

    The status field is the first three characters and is never quoted; only
    the path after it can be. A path containing a `"` is escaped by git, so
    the decode is done by the same rules git encoded with.
    """
    head, path = line[:3], line[3:]
    if path.startswith('"') and path.endswith('"') and len(path) > 1:
        try:
            path = path[1:-1].encode("latin-1", "backslashreplace").decode(
                "unicode_escape").encode("latin-1").decode("utf-8", "replace")
        except (UnicodeDecodeError, UnicodeEncodeError):
            path = path[1:-1]
    return head + path


def tree_is_clean():
    """Refuse to run on a dirty tree, so a crash cannot be mistaken for a pass.

    A previous run killed mid-patch leaves a mutation on disk. Starting from
    there measures the wrong code and every result is suspect.

    Only the MODIFICATIONS this suite patches are checked. An edited README
    does not change what a mutation measures, and refusing on it would make
    the suite unusable during ordinary work, which is how a check gets
    disabled.

    A MODIFIED tracked test file is refused, and the README argument above
    does not cover it. An edited README cannot change what a mutation
    measures; an edited test decides what "caught" MEANS, because "caught" is
    exactly "the named test failed". That is the same argument this function
    already makes one paragraph down about untracked Python, and it applies
    with no less force to a tracked test somebody has edited and not
    committed. suite_is_green and named_tests_pass_alone do backstop the
    clean-sweep exploit, a gutted test makes the sweep go red, so the gap is
    one of integrity and not of a false claim. It is refused anyway because
    refusing costs nothing: the sweep procedure commits the tree into a
    disposable copy before running, so no ordinary sweep can trip this.

    Untracked Python is a different matter and is refused outright. Asking
    git to skip untracked files and then filtering to this suite's own
    targets leaves a hole: pytest imports a conftest.py it finds whether or
    not git tracks it, so an untracked file can supply the redness a gutted
    test no longer supplies and every entry scores as caught. An untracked
    file must not be able to decide what "caught" means while this check
    looks away from it by construction. A directory is refused too, because
    git reports an untracked directory as one entry and the .py inside it
    would never be named.
    """
    # `-c` is a global option and must come before the subcommand. Placed
    # after `status`, git answers `unknown switch \`c\'` and exits 129 without
    # reading the tree at all, and an exit code is the only thing this
    # function has to go on, so a misplaced global option produces no answer
    # while the branch below turns that result into "clean". README.md and
    # SAMPLE_RUN.md both tell a reader this function refuses a dirty tree, so
    # it has to be able to.
    # Where root sits inside the repository, because `git status --porcelain`
    # reports paths relative to the REPOSITORY root and not to `-C`. Check
    # this tree out inside another git repository (a vendored copy, a
    # monorepo, a portfolio directory) and every line reads
    # `sub/registry/store.py`, which matches no entry in `targets`, does not
    # start with `tests/`, and is not `??`. git exits 0 so the exit-code guard
    # does not fire, and `(ROOT/".git").exists()` is False so the .git guard
    # does not either: the refusal simply becomes unreachable, which is the
    # same silent pass as the misplaced global option, reached by a checkout
    # layout rather than by an edit.
    prefix = subprocess.run(["git", "-C", str(ROOT), "rev-parse",
                             "--show-prefix"], capture_output=True, text=True)
    where = prefix.stdout.strip() if prefix.returncode == 0 else ""
    r = subprocess.run(["git", "-c", "core.quotePath=false", "-C", str(ROOT),
                        "status", "--porcelain"],
                       capture_output=True, text=True)
    if r.returncode != 0:
        # A FAILED `git status` in a tree that has a .git is a broken check,
        # not an absent one. "not a git work tree" is a fair reason to skip,
        # since a tarball download has no history to read. A repository that
        # HAS a .git and whose `git status` failed is a different fact: the
        # refusal this function exists to perform cannot be performed, and
        # answering "clean" would be a silent pass.
        if (ROOT / ".git").exists():
            first = ((r.stderr or "").strip().splitlines() or [""])[0]
            return False, ("`git status` FAILED in a tree that has a .git: "
                           "exit %d, %s\nThe dirty-tree refusal cannot run, "
                           "so this sweep cannot say what code it measured."
                           % (r.returncode, first))
        return True, "not a git work tree, cannot check"
    targets = {m["file"] for m in MUTATIONS}
    # Git quotes a path that is not plain ASCII and the tests below read the
    # raw field, so `?? "tests/test_caf\303\251.py"` ends in `.py"` and the
    # untracked-Python refusal would not fire on it. core.quotePath=false stops
    # the quoting; the strip is the belt to that braces, because the config
    # can be overridden by a caller's environment and a refusal that depends
    # on configuration is not a refusal.
    lines = [_unquote(l) for l in r.stdout.splitlines()]
    if where:
        # Paths outside this subtree belong to the OUTER repository and are
        # none of this sweep's business; paths inside it are re-expressed
        # relative to ROOT so every rule below reads what it was written to
        # read.
        lines = [l[:3] + l[3:][len(where):] for l in lines
                 if l[3:].startswith(where)]
    dirty = [l for l in lines
             if not l.startswith("??") and l[3:].strip() in targets]
    dirty += [l for l in lines
              if not l.startswith("??")
              and l[3:].strip().startswith("tests/")
              and l[3:].strip().endswith(".py")
              and l[3:].strip() not in targets]
    dirty += [l for l in lines
              if l.startswith("??")
              and (l[3:].strip().endswith(".py") or l[3:].strip().endswith("/"))]
    return (not dirty), "\n".join(dirty)


LABEL = re.compile(r"\(mutation-checked\b")


def defined_tests():
    """Every test the suite defines, by the file that defines it."""
    return {path.name: set(re.findall(r"^def (test_[a-z0-9_]+)",
                                      path.read_text(), re.M))
            for path in sorted((ROOT / "tests").glob("test_*.py"))}


def readme_label_problems():
    """The README labels some claims mutation-checked. That label is a claim.

    It goes stale in both directions: an entry removed here leaves the label
    behind, and an entry added here leaves a defended claim reading as
    undefended. Neither is visible from either file alone, and the label is
    the only thing a reader has to go on.

    Narrower ways it drifts, each of which is refused:

      The label is the parenthesized token and not a substring, so "NOT
      mutation-checked, see issue 12" is not the label.

      A row names one test; a second name added to a labeled row is
      refused, and the check stays on the named test.

      A row naming a test that does not exist, which is what a rename leaves
      behind, is refused. Every name is looked up in the suite, in the file
      the row names as well as by function, because a test that moved files
      still resolves by name alone.

      A row written without the space after its opening pipe is read like
      any other.

      Two rows could name the same test, which leaves whichever claim is
      wrong backed by a test that answers the other one.

      The label may not sit in prose outside any row, where nothing reads it.

    What it still cannot see is whether the claim text describes what the
    test asserts. That is a reading job and is left as one.
    """
    # the rows live in CLAIMS.md and the label is forbidden anywhere else.
    # Both files are read: the rows come from CLAIMS.md, and the stray-label
    # check below spans both, because a `(mutation-checked)` written into the
    # README is a claim with no row behind it.
    claims = (ROOT / "CLAIMS.md").read_text()
    readme = claims + "\n" + (ROOT / "README.md").read_text()
    covered = {m["test"].split("::")[-1] for m in MUTATIONS}
    by_file = defined_tests()
    defined = {n for names in by_file.values() for n in names}
    named = set()
    problems = []
    for line in readme.splitlines():
        if not line.startswith("|") or "test_" not in line:
            continue
        # The older rows carry the file as well as the function, and the file
        # half is a claim too.
        for path, func in re.findall(
                r"tests/(test_[a-z0-9_]+\.py)::(test_[a-z0-9_]+)", line):
            if func not in by_file.get(path, ()):
                problems.append("a claim names %s in %s and it is not there"
                                % (func, path))
        bare = re.sub(r"tests/test_[a-z0-9_]+\.py::", "", line)
        found = sorted(set(re.findall(r"test_[a-z0-9_]+", bare)))
        if len(found) != 1:
            problems.append("a claim row names %d tests, so which one backs "
                            "it is a reading job: %s"
                            % (len(found), line.strip()[:60]))
            continue
        name = found[0]
        if name in named:
            problems.append("two claim rows name the same test, so one of "
                            "them is backed by nothing: " + name)
        named.add(name)
        if name not in defined:
            problems.append("a claim names a test the suite does not define: "
                            + name)
        labeled = bool(LABEL.search(line))
        if "mutation-checked" in line and not labeled:
            problems.append("the label is worded so the gate cannot read it: "
                            + name)
        if labeled and name not in covered:
            problems.append("README calls it mutation-checked and no entry "
                            "patches for it: " + name)
        if not labeled and name in covered:
            problems.append("an entry patches for it and the README does not "
                            "say so: " + name)
    for name in sorted(covered - named):
        problems.append("no README row names the test this entry runs: " + name)
    # The label carries weight wherever it appears, so it may not appear
    # anywhere a claim row is not.
    stray = len(LABEL.findall(readme)) - sum(
        1 for line in readme.splitlines()
        if line.startswith("|") and LABEL.search(line))
    if stray:
        problems.append("%d use(s) of the label outside a claim row, where "
                        "nothing checks them" % stray)
    return problems


def refuse_unless_ready():
    """Both halves of every entry, checked before anything is patched."""
    problems = readme_label_problems()
    for m in MUTATIONS:
        p = ROOT / m["file"]
        if not p.exists():
            problems.append("missing file: " + m["file"])
        elif m["find"] not in p.read_text():
            problems.append("target text absent: %s in %s"
                            % (m["name"], m["file"]))
    proc = subprocess.run(
        [python_bin(), "-m", "pytest", "--collect-only", "-q"]
        + [m["test"] for m in MUTATIONS],
        cwd=ROOT, capture_output=True, text=True,
        env={"PYTHONPATH": str(ROOT), "PATH": "/usr/bin:/bin",
             "PYTHONDONTWRITEBYTECODE": "1"})
    if proc.returncode != 0:
        problems.append("one or more named tests do not collect:\n"
                        + proc.stdout[-2000:])
    if problems:
        print("REFUSING TO START. A sweep with holes reads like a clean one.")
        for pr in problems:
            print("  " + pr)
        sys.exit(2)


def run_one(m):
    p = ROOT / m["file"]
    original = p.read_text()
    before = sha(p)

    # The half that can be caught. Only SIGKILL is exempt, and that is what
    # the sentinel and repair_interrupted_sweep() above are for.
    handler = restoring_signal_handler(p, original)
    previous = {}
    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        try:
            previous[sig] = signal.signal(sig, handler)
        except (ValueError, OSError):
            pass
    _record_mutation(m, original)
    p.write_text(original.replace(m["find"], m["replace"], 1))
    try:
        proc = subprocess.run(
            [python_bin(), "-m", "pytest", m["test"], "-q", "--tb=no"],
            cwd=ROOT, capture_output=True, text=True,
            env={"PYTHONPATH": str(ROOT), "PATH": "/usr/bin:/bin",
                 "PYTHONDONTWRITEBYTECODE": "1"})
        # A catch is a test that FAILED, which is pytest's word for an
        # assertion that did not hold or an exception raised inside the test
        # body. It is not an ERROR, which is what pytest reports when a
        # fixture blew up before the test ran: nothing was asserted, and a
        # sweep that scored those would be reporting on runs that never
        # reached the claim. Nor is it a usage error, an empty collection or
        # an interrupted run, all of which also exit non-zero.
        caught = (proc.returncode == 1
                  and re.search(r"\d+ failed", proc.stdout) is not None)
        if proc.returncode != 0 and not caught:
            print("      (not scored: %s)"
                  % (proc.stdout.strip().splitlines() or ["no output"])[-1])
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)
        restore_target(p, original)
        purge_bytecode()
    if sha(p) != before:
        sys.exit("RESTORE FAILED for %s; the tree is dirty" % m["file"])
    return caught


def named_tests_pass_alone():
    """Every named test, run by itself, on the unmutated tree.

    An entry is scored by its test going red. A test that passes only when
    something before it has run is red on its own, and then the entry scores
    as caught whatever the mutation did. The whole suite being green does not
    show this: order dependence is invisible until something runs the test
    alone, and run_one() runs it alone only after patching.

    One process per test, because that is what isolation means.
    """
    bad = []
    for name in sorted({m["test"] for m in MUTATIONS}):
        proc = subprocess.run(
            [python_bin(), "-m", "pytest", name, "-q", "--tb=no"],
            cwd=ROOT, capture_output=True, text=True,
            env={"PYTHONPATH": str(ROOT), "PATH": "/usr/bin:/bin",
                 "PYTHONDONTWRITEBYTECODE": "1"})
        if proc.returncode != 0:
            bad.append("%s\n      %s" % (
                name, (proc.stdout.strip().splitlines() or ["?"])[-1]))
    return bad


def suite_is_green():
    """The whole suite, before anything has been patched.

    An entry is scored by its named test going red, so a test that was
    already red scores as caught while the mutation does nothing. Nothing
    else here would notice: the test files are not patch targets, so
    tree_is_clean() does not refuse on an edit to one, and --collect-only
    says a test exists rather than that it passes.
    """
    proc = subprocess.run(
        [python_bin(), "-m", "pytest", "tests/", "-q"],
        cwd=ROOT, capture_output=True, text=True,
        env={"PYTHONPATH": str(ROOT), "PATH": "/usr/bin:/bin",
             "PYTHONDONTWRITEBYTECODE": "1"})
    return proc.returncode == 0, proc.stdout[-2000:]


def main():
    # BEFORE tree_is_clean(), because a mutation a killed sweep left behind is
    # exactly the dirt that rule would report, and reporting it as "the tree
    # is dirty, go and look" when the sentinel names the file and the recipe
    # to undo it is a worse answer than undoing it.
    repaired, detail = repair_interrupted_sweep()
    if not repaired:
        print("REFUSING TO START.")
        print(detail)
        sys.exit(2)
    if detail:
        print(detail)
    clean, detail = tree_is_clean()
    if not clean:
        print("REFUSING TO START. The tree is dirty, so a previous run may "
              "have died mid-patch and left a mutation on disk:")
        print(detail)
        sys.exit(2)
    # A check that was skipped must say so, out loud. `tree_is_clean()`
    # returns (True, "not a git work tree, cannot check") for a tree with no
    # .git, a ZIP download, so the reason is printed on the clean branch too,
    # not only the not-clean one. Otherwise the sweep would patch a tree it
    # has no way to restore from, while the README says it "refuses to start
    # if the tree is dirty": the verdict is clean and the examination never
    # happened.
    if detail:
        print("THE DIRTY-TREE REFUSAL DID NOT RUN: %s" % detail)
        print("  Nothing here can tell a mutation left by a killed run from "
              "your own edit, and there is no git to restore from if this "
              "run dies mid-patch. The sweep continues; the check did not.")
    purge_bytecode()
    refuse_unless_ready()
    green, detail = suite_is_green()
    if not green:
        print("REFUSING TO START. The suite is red before any mutation, so "
              "every entry would score as caught without patching anything:")
        print(detail)
        sys.exit(2)
    alone = named_tests_pass_alone()
    if alone:
        print("REFUSING TO START. These tests do not pass on their own, so "
              "their entries would score as caught whatever the mutation did:")
        for line in alone:
            print("  " + line)
        sys.exit(2)
    print("%d mutations, each with its own named test\n" % len(MUTATIONS))
    missed = []
    for m in MUTATIONS:
        caught = run_one(m)
        print("  %-52s %s" % (m["name"], "caught" if caught else "NOT CAUGHT"))
        if not caught:
            missed.append(m["name"])
    print("\n%d of %d caught" % (len(MUTATIONS) - len(missed), len(MUTATIONS)))
    if missed:
        sys.exit(1)


if __name__ == "__main__":
    main()
