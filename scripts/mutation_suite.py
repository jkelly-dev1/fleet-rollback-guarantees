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
        "find": "    the figure check below reports it.\n"
                "    \"\"\"\n",
        "replace": "    the figure check below reports it.\n"
                   "    \"\"\"\n    return []\n",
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
        "name": "the M7 check reads no replica's start",
        "file": "tests/test_experiments.py",
        "find": 'return (start == "v1" and through',
        "replace": 'return (True and through',
        "test": "tests/test_experiments.py::test_the_m7_predicate_fails_on_each_replica_clause_its_sentence_names",
    },
    {
        "name": "the M7 check reads no promote through the replicated registry",
        "file": "tests/test_experiments.py",
        "find": 'and through == "v2" and back',
        "replace": 'and back',
        "test": "tests/test_experiments.py::test_the_m7_predicate_fails_on_each_replica_clause_its_sentence_names",
    },
    {
        "name": "the M7 check reads no rollback through the replicated registry",
        "file": "tests/test_experiments.py",
        "find": 'and back == "v1" and around',
        "replace": 'and around',
        "test": "tests/test_experiments.py::test_the_m7_predicate_fails_on_each_replica_clause_its_sentence_names",
    },
    {
        "name": "the M7 check reads no write around it after the acknowledgement",
        "file": "tests/test_experiments.py",
        "find": 'and around == ("v2", "v1")\n            and pending',
        "replace": '\n            and pending',
        "test": "tests/test_experiments.py::test_the_m7_predicate_fails_on_each_replica_clause_its_sentence_names",
    },
    {
        "name": "the M7 check reads no resend still pending",
        "file": "tests/test_experiments.py",
        "find": 'and pending == "v2" and len(built_at)',
        "replace": 'and len(built_at)',
        "test": "tests/test_experiments.py::test_the_m7_predicate_fails_on_each_replica_clause_its_sentence_names",
    },
    {
        "name": "the M7 census records no store of the pointer",
        "file": "tests/test_experiments.py",
        "find": 'stores.append(("store", state["built"], state["inside"] > 0))',
        "replace": 'pass',
        "test": "tests/test_experiments.py::test_m7_s_writes_at_run_time_are_only_through_the_replicated_registry",
    },
    {
        "name": "the M7 census takes any run as read at the replicas",
        "file": "tests/test_experiments.py",
        "find": '("read at the replica", state["reads"] > 0)',
        "replace": '("read at the replica", True)',
        "test": "tests/test_experiments.py::test_m7_s_writes_at_run_time_are_only_through_the_replicated_registry",
    },
    {
        "name": "the rollback check lets an attribute of the registry be dropped",
        "file": "tests/test_experiments.py",
        "find": 'if set(vars(reg)) != set(held) or reg.desired != "v1" or any(',
        "replace": 'if not set(vars(reg)) <= set(held) or reg.desired != "v1" or any(',
        "test": "tests/test_experiments.py::test_the_no_state_predicates_fail_on_each_change_their_paragraph_names",
    },
    {
        "name": "the rollback check leaves the log's earlier entries unread",
        "file": "tests/test_experiments.py",
        "find": 'if len(log.entries) != 7 or _held_by(log.entries[:-1]) != entries_held:',
        "replace": 'if len(log.entries) != 7:',
        "test": "tests/test_experiments.py::test_the_no_state_predicates_fail_on_each_change_their_paragraph_names",
    },
    {
        "name": "the rollback check takes any appended entry as the stated one",
        "file": "tests/test_experiments.py",
        "find": 'if _held_by(log.entries[-1]) != _held_by(stated):',
        "replace": 'if False:',
        "test": "tests/test_experiments.py::test_the_no_state_predicates_fail_on_each_change_their_paragraph_names",
    },
    {
        "name": "the rollback check reads the appended entry without its payload",
        "file": "tests/test_experiments.py",
        "find": '"gate": "bypassed-by-design"},\n                  "prev": log.entries[-2]["this"]}\n        stated["this"] = audit_hash(stated)\n        if _held_by(log.entries[-1]) != _held_by(stated):',
        "replace": '"gate": "bypassed-by-design"},\n                  "prev": log.entries[-2]["this"]}\n        stated["this"] = audit_hash(stated)\n        if _held_by({k: v for k, v in log.entries[-1].items() if k not in ("payload", "this")}) != _held_by({k: v for k, v in stated.items() if k not in ("payload", "this")}):',
        "test": "tests/test_experiments.py::test_the_no_state_predicates_fail_on_each_change_their_paragraph_names",
    },
    {
        "name": "the capability scan lets the root alone through as a path",
        "file": "scripts/capability_scan.py",
        "find": '            if value.startswith("/"):\n',
        "replace": '            if value.startswith("/") and len(value) > 1:\n',
        "test": "tests/test_experiments.py::test_the_capability_scan_catches_the_forms_that_defeated_its_ancestors",
    },
    {
        "name": "the capability scan lets a builtin be taken out of __builtins__ by name",
        "file": "scripts/capability_scan.py",
        "find": "                if reaches_dict or is_dunder or reaches_builtins:\n",
        "replace": "                if reaches_dict or is_dunder:\n",
        "test": "tests/test_experiments.py::test_the_capability_scan_catches_the_forms_that_defeated_its_ancestors",
    },
    {
        "name": "the SAMPLE_RUN block check takes any first line as the command",
        "file": "tests/test_experiments.py",
        "find": '        if not re.fullmatch(r"\\$ \\S.*", first):\n',
        "replace": '        if not first:\n',
        "test": "tests/test_experiments.py::test_every_sample_run_block_opens_with_the_command_whose_output_it_is",
    },
    {
        "name": 'the capability scan refuses only a path computed by a call',
        "file": 'scripts/capability_scan.py',
        "find": '                    if not isinstance(arg, (ast.Constant, ast.Name, ast.Attribute)):\n',
        "replace": '                    if isinstance(arg, ast.Call):\n',
        "test": 'tests/test_experiments.py::test_the_capability_scan_catches_the_forms_that_defeated_its_ancestors',
    },
    {
        "name": 'the capability scan reads no starred or keyword path argument',
        "file": 'scripts/capability_scan.py',
        "find": '                for arg in list(node.args) + [k.value for k in node.keywords]:\n',
        "replace": '                for arg in [a for a in node.args if not isinstance(a, ast.Starred)]:\n',
        "test": 'tests/test_experiments.py::test_the_capability_scan_catches_the_forms_that_defeated_its_ancestors',
    },
    {
        "name": 'the capability scan lets the name __builtins__ through',
        "file": 'scripts/capability_scan.py',
        "find": '                    and (hasattr(builtins, node.id) or node.id == "__builtins__")\n',
        "replace": '                    and hasattr(builtins, node.id)\n',
        "test": 'tests/test_experiments.py::test_the_capability_scan_catches_the_forms_that_defeated_its_ancestors',
    },
    {
        "name": 'the deriver anchors a figure in either document',
        "file": 'scripts/check_readme_numbers.py',
        "find": "        own = claims_text if label in CLAIMS_FIGURES else readme_text\n",
        "replace": '        own = readme_text + " " + claims_text\n',
        "test": 'tests/test_experiments.py::test_the_deriver_reports_a_readme_holding_its_wrong_value_as_a_wrong_figure',
    },
    {
        "name": 'the deriver never runs the home check',
        "file": 'scripts/check_readme_numbers.py',
        "find": '    if not bad:\n        bad = home_problems(',
        "replace": '    if False:\n        bad = home_problems(',
        "test": 'tests/test_experiments.py::test_the_deriver_reports_a_readme_holding_its_wrong_value_as_a_wrong_figure',
    },
    {
        "name": 'the function check reads the classes of no file',
        "file": 'tests/test_experiments.py',
        "find": '                if isinstance(node, ast.ClassDef) and owner is module and node.name in held:\n',
        "replace": '                if False:\n',
        "test": 'tests/test_experiments.py::test_the_function_check_fails_on_a_function_replaced_added_or_removed_at_run_time',
    },
    {
        "name": "the refusal check takes another log in the registry's place",
        "file": 'tests/test_experiments.py',
        "find": ', vars(reg).get("audit") is log)\n',
        "replace": ')\n',
        "test": 'tests/test_experiments.py::test_the_no_state_predicates_fail_on_each_change_their_paragraph_names',
    },
    {
        "name": 'the rollback check reads the appended entry without its actor',
        "file": 'tests/test_experiments.py',
        "find": '        stated = {"seq": 6, "clock": log.entries[-1]["clock"], "actor": "incident-responder",\n',
        "replace": '        stated = {"seq": 6, "clock": log.entries[-1]["clock"], "actor": log.entries[-1]["actor"],\n',
        "test": 'tests/test_experiments.py::test_the_no_state_predicates_fail_on_each_change_their_paragraph_names',
    },
    {
        "name": 'the function check reads no code',
        "file": 'tests/test_experiments.py',
        "find": '                        and value.__code__ == codes.get(prefix + node.name)\n',
        "replace": '',
        "test": 'tests/test_experiments.py::test_the_function_check_fails_on_a_function_replaced_added_or_removed_at_run_time',
    },
    {
        "name": 'the function check reads no globals',
        "file": 'tests/test_experiments.py',
        "find": '                        and value.__globals__ is held_globals):\n',
        "replace": '                        ):\n',
        "test": 'tests/test_experiments.py::test_the_function_check_fails_on_a_function_replaced_added_or_removed_at_run_time',
    },
    {
        "name": 'the function check lets a file be dropped from its list',
        "file": 'tests/test_experiments.py',
        "find": '    return (set(rels) == set(_ROLLBACK_PATH_SHA256) | set(_M7_PATH_SHA256)\n            | {"registry/lineage.py"} and _functions_not_run_from_their_files(rels) == []\n',
        "replace": '    return (_functions_not_run_from_their_files(rels) == []\n',
        "test": 'tests/test_experiments.py::test_the_function_check_fails_on_a_function_replaced_added_or_removed_at_run_time',
    },
    {
        "name": 'the claims check reads a promise inside an HTML comment',
        "file": 'scripts/check_infra_claims.py',
        "find": '        prose = re.sub(r"<!--.*?(?:-->|\\Z)", " ", _text(where), flags=re.S)\n',
        "replace": '        prose = _text(where)\n',
        "test": 'tests/test_experiments.py::test_the_claims_check_fails_a_claim_that_is_neither_stated_nor_held',
    },
    {
        "name": 'the rebuild check reads only the JSON in results/',
        "file": 'scripts/run_all.py',
        "find": '        for path in sorted(shipped.glob("*")):\n',
        "replace": '        for path in sorted(shipped.glob("*.json")):\n',
        "test": 'tests/test_experiments.py::test_the_rebuild_check_refuses_a_shipped_file_or_folder_it_does_not_write',
    },
    {
        "name": 'the capability scan reads no keyword path argument',
        "file": 'scripts/capability_scan.py',
        "find": '                for arg in list(node.args) + [k.value for k in node.keywords]:\n',
        "replace": '                for arg in list(node.args):\n',
        "test": 'tests/test_experiments.py::test_the_capability_scan_catches_the_forms_that_defeated_its_ancestors',
    },
    {
        "name": 'the run-time watch reads no read_text',
        "file": 'tests/test_experiments.py',
        "find": '        for name, real in (("read_bytes", pathlib.Path.read_bytes),\n                           ("read_text", pathlib.Path.read_text)):\n',
        "replace": '        for name, real in (("read_bytes", pathlib.Path.read_bytes),):\n',
        "test": 'tests/test_experiments.py::test_no_file_outside_the_repository_is_read_during_a_run',
    },
    {
        "name": 'the run-time watch never runs common.write',
        "file": 'tests/test_experiments.py',
        "find": '        written = common.write("scratch_probe.json", {"probe": True})\n        written.unlink(missing_ok=True)\n',
        "replace": '',
        "test": 'tests/test_experiments.py::test_no_file_outside_the_repository_is_read_during_a_run',
    },
    {
        "name": 'the capability scan lets a home-relative path through',
        "file": 'scripts/capability_scan.py',
        "find": '            elif value.startswith("~"):\n',
        "replace": '            elif False:\n',
        "test": 'tests/test_experiments.py::test_the_capability_scan_catches_the_forms_that_defeated_its_ancestors',
    },
    {
        "name": 'the capability scan lets a climbing path through',
        "file": 'scripts/capability_scan.py',
        "find": '            elif value == ".." or (".." in value and "/" in value):\n',
        "replace": '            elif False:\n',
        "test": 'tests/test_experiments.py::test_the_capability_scan_catches_the_forms_that_defeated_its_ancestors',
    },
    {
        "name": 'the claims check reads past an unclosed HTML comment',
        "file": 'scripts/check_infra_claims.py',
        "find": '        prose = re.sub(r"<!--.*?(?:-->|\\Z)", " ", _text(where), flags=re.S)\n',
        "replace": '        prose = re.sub(r"<!--.*?-->", " ", _text(where), flags=re.S)\n',
        "test": 'tests/test_experiments.py::test_the_claims_check_fails_a_claim_that_is_neither_stated_nor_held',
    },
    {
        "name": 'the function check reads no class its file defines',
        "file": 'tests/test_experiments.py',
        "find": '                    if not (inspect.isclass(value) and value.__qualname__ == prefix + node.name\n',
        "replace": '                    if not (True or inspect.isclass(value) and value.__qualname__ == prefix + node.name\n',
        "test": 'tests/test_experiments.py::test_the_function_check_fails_on_a_function_replaced_added_or_removed_at_run_time',
    },
    {
        "name": "the function check reads no name added beside the file's own",
        "file": 'tests/test_experiments.py',
        "find": '                if k not in bound:\n',
        "replace": '                if False:\n',
        "test": 'tests/test_experiments.py::test_the_function_check_fails_on_a_function_replaced_added_or_removed_at_run_time',
    },
    {
        "name": 'the function check takes any value under an imported name',
        "file": 'tests/test_experiments.py',
        "find": '                    if source_module is None or vars(source_module).get(imported[k][1]) is not v:\n',
        "replace": '                    if source_module is None:\n',
        "test": 'tests/test_experiments.py::test_the_function_check_fails_on_a_function_replaced_added_or_removed_at_run_time',
    },
    {
        "name": "the function check takes any value under an imported module's name",
        "file": 'tests/test_experiments.py',
        "find": '                    if not (inspect.ismodule(v) and v.__name__ == modules_imported[k]):\n',
        "replace": '                    if False:\n',
        "test": 'tests/test_experiments.py::test_the_function_check_fails_on_a_function_replaced_added_or_removed_at_run_time',
    },
    {
        "name": 'the import pins read no key set',
        "file": 'tests/test_experiments.py',
        "find": '    return (set(_IMPORTED_BY_THE_NINE_SHA256) == _repository_modules_imported(rels, root) - pinned_elsewhere\n',
        "replace": '    return (True\n',
        "test": 'tests/test_experiments.py::test_the_import_pins_fail_on_a_pin_dropped_or_wrong_an_edited_module_or_a_new_import',
    },
    {
        "name": 'the import pins compare no digest',
        "file": 'tests/test_experiments.py',
        "find": '                    .hexdigest() == sha for rel, sha in _IMPORTED_BY_THE_NINE_SHA256.items()))\n',
        "replace": '                    .hexdigest() == sha or True for rel, sha in _IMPORTED_BY_THE_NINE_SHA256.items()))\n',
        "test": 'tests/test_experiments.py::test_the_import_pins_fail_on_a_pin_dropped_or_wrong_an_edited_module_or_a_new_import',
    },
    {
        "name": 'the import closure leaves out packages',
        "file": 'tests/test_experiments.py',
        "find": '                    elif (root / path / "__init__.py").is_file():\n                        todo.append(path + "/__init__.py")\n',
        "replace": '',
        "test": 'tests/test_experiments.py::test_the_import_pins_fail_on_a_pin_dropped_or_wrong_an_edited_module_or_a_new_import',
    },
    {
        "name": 'the function check skips every dunder',
        "file": 'tests/test_experiments.py',
        "find": '                if k in implicit:\n',
        "replace": '                if k.startswith("__") and k.endswith("__"):\n',
        "test": 'tests/test_experiments.py::test_the_function_check_fails_on_a_function_replaced_added_or_removed_at_run_time',
    },
    {
        "name": "the function check reads no class's qualified name",
        "file": 'tests/test_experiments.py',
        "find": '                    if not (inspect.isclass(value) and value.__qualname__ == prefix + node.name\n',
        "replace": '                    if not (inspect.isclass(value)\n',
        "test": 'tests/test_experiments.py::test_the_function_check_fails_on_a_function_replaced_added_or_removed_at_run_time',
    },
    {
        "name": 'the function check holds no name to the object it held at import',
        "file": 'tests/test_experiments.py',
        "find": '                    if v is not anchored[k]:\n',
        "replace": '                    if False:\n',
        "test": 'tests/test_experiments.py::test_the_function_check_fails_on_a_function_replaced_added_or_removed_at_run_time',
    },
    {
        "name": 'the function check lets a name it did not bind hold a function, class or module',
        "file": 'tests/test_experiments.py',
        "find": '                elif inspect.isfunction(v) or inspect.isclass(v) or inspect.ismodule(v):\n',
        "replace": '                elif False:\n',
        "test": 'tests/test_experiments.py::test_the_function_check_fails_on_a_function_replaced_added_or_removed_at_run_time',
    },
    {
        "name": 'the function check misses a name gone since import',
        "file": 'tests/test_experiments.py',
        "find": '            for k in sorted(set(anchored) - set(held)):\n',
        "replace": '            for k in ():\n',
        "test": 'tests/test_experiments.py::test_the_function_check_fails_on_a_function_replaced_added_or_removed_at_run_time',
    },
    {
        "name": "the git test's skip check allows a skip mark",
        "file": 'tests/test_experiments.py',
        "find": '    if len(found) != 1 or found[0].decorator_list:\n',
        "replace": '    if len(found) != 1:\n',
        "test": 'tests/test_experiments.py::test_the_git_test_s_skip_check_fails_on_a_mark_a_second_skip_or_another_guard',
    },
    {
        "name": "the git test's skip check allows a module-level mark",
        "file": 'tests/test_experiments.py',
        "find": '    if any(isinstance(t, ast.Name) and t.id == "pytestmark"\n',
        "replace": '    if False and any(isinstance(t, ast.Name) and t.id == "pytestmark"\n',
        "test": 'tests/test_experiments.py::test_the_git_test_s_skip_check_fails_on_a_mark_a_second_skip_or_another_guard',
    },
    {
        "name": "the git test's skip check takes any guard",
        "file": 'tests/test_experiments.py',
        "find": '              and re.fullmatch(r"[\\w.]+\\.which\\(\'git\'\\) is None", ast.unparse(n.test))\n',
        "replace": '              and n.test is not None\n',
        "test": 'tests/test_experiments.py::test_the_git_test_s_skip_check_fails_on_a_mark_a_second_skip_or_another_guard',
    },
    {
        "name": "the git test's skip check allows an else beside the guard",
        "file": 'tests/test_experiments.py',
        "find": '    guards = [n for n in found[0].body if isinstance(n, ast.If) and not n.orelse\n',
        "replace": '    guards = [n for n in found[0].body if isinstance(n, ast.If)\n',
        "test": 'tests/test_experiments.py::test_the_git_test_s_skip_check_fails_on_a_mark_a_second_skip_or_another_guard',
    },
    {
        "name": "the git test's skip check allows a second skip",
        "file": 'tests/test_experiments.py',
        "find": '    return len(skips) == 1 and len(guards) == 1\n',
        "replace": '    return len(skips) >= 1 and len(guards) == 1\n',
        "test": 'tests/test_experiments.py::test_the_git_test_s_skip_check_fails_on_a_mark_a_second_skip_or_another_guard',
    },
    {
        "name": "the sweep's parse check reads .yaml but not .yml",
        "file": 'scripts/mutation_suite.py',
        "find": '        elif suffix in (".yaml", ".yml"):\n',
        "replace": '        elif suffix == ".yaml":\n',
        "test": 'tests/test_experiments.py::test_the_sweep_refuses_a_target_that_is_not_unique_or_a_mutant_that_does_not_parse',
    },
    {
        "name": 'the sweep reads only YAML files as they stand',
        "file": 'scripts/mutation_suite.py',
        "find": '        why = parse_problem(p, text)\n        if why:\n            problems.append("the file does not parse as it stands',
        "replace": '        why = parse_problem(p, text) if p.suffix == ".yaml" else None\n        if why:\n            problems.append("the file does not parse as it stands',
        "test": 'tests/test_experiments.py::test_the_sweep_refuses_a_target_that_is_not_unique_or_a_mutant_that_does_not_parse',
    },
    {
        "name": 'the sweep passes a file whose parser cannot run',
        "file": 'scripts/mutation_suite.py',
        "find": '    except Exception as e:  # each parser raises its own error type\n',
        "replace": '    except ImportError:\n        return None\n    except Exception as e:  # each parser raises its own error type\n',
        "test": 'tests/test_experiments.py::test_the_sweep_refuses_a_target_that_is_not_unique_or_a_mutant_that_does_not_parse',
    },
    {
        "name": "the rebuild check prints another line than README shows",
        "file": 'scripts/run_all.py',
        "find": '    print("results/ rebuilds byte-identically from this code")\n',
        "replace": '    print("results/ rebuilds byte-identically from this code, give or take a byte")\n',
        "test": 'tests/test_experiments.py::test_the_rebuild_check_passes_when_nothing_moved',
    },
    {
        "name": "the type comparison reads the type's name only",
        "file": 'tests/test_experiments.py',
        "find": '        if type(module) is not conftest.TYPE_AT_IMPORT[module.__name__]:\n',
        "replace": '        if type(module).__name__ != conftest.TYPE_AT_IMPORT[module.__name__].__name__:\n',
        "test": 'tests/test_experiments.py::test_the_function_check_fails_on_a_function_replaced_added_or_removed_at_run_time',
    },
    {
        "name": "the type comparison holds the lineage module only",
        "file": 'tests/test_experiments.py',
        "find": '        if type(module) is not conftest.TYPE_AT_IMPORT[module.__name__]:\n',
        "replace": '        if rel == "registry/lineage.py" and type(module) is not conftest.TYPE_AT_IMPORT[module.__name__]:\n',
        "test": 'tests/test_experiments.py::test_the_function_check_fails_on_a_function_replaced_added_or_removed_at_run_time',
    },
    {
        "name": 'the function check does not compare what had loaded when the record was taken',
        "file": 'tests/test_experiments.py',
        "find": '            and conftest.LOADED_AT_RECORD == _repository_modules_imported(_RUN_FROM_THEIR_FILES)\n',
        "replace": '',
        "test": 'tests/test_experiments.py::test_the_function_check_fails_on_a_function_replaced_added_or_removed_at_run_time',
    },
    {
        "name": 'the function check allows more loaded files than the nine and their imports',
        "file": 'tests/test_experiments.py',
        "find": '            and conftest.LOADED_AT_RECORD == _repository_modules_imported(_RUN_FROM_THEIR_FILES)\n',
        "replace": '            and conftest.LOADED_AT_RECORD >= _repository_modules_imported(_RUN_FROM_THEIR_FILES)\n',
        "test": 'tests/test_experiments.py::test_the_function_check_fails_on_a_function_replaced_added_or_removed_at_run_time',
    },
    {
        "name": "M3's combined attacker names the real dataset again",
        "file": 'experiments/m3_lineage.py',
        "find": '    forged = scenes.dataset(99)\n',
        "replace": '    forged = scenes.dataset(TRAIN_SEED)\n',
        "test": 'tests/test_experiments.py::test_m3_an_attacker_holding_the_record_and_the_world_is_not_caught',
    },
    {
        "name": "M4's retained rebuild trains from a fixed config, not the record's",
        "file": 'experiments/m4_reproducibility.py',
        "find": '    w_retained = model.train(rows_used, rec["config"])\n',
        "replace": '    w_retained = model.train(rows_used, {"learning_rate": 0.5, "epochs": 400, "seed": 7})\n',
        "test": 'tests/test_experiments.py::test_m4_the_rebuilds_follow_the_record_s_config_and_quote_its_metrics',
    },
    {
        "name": "M4's manifest rebuild trains from a fixed config, not the record's",
        "file": 'experiments/m4_reproducibility.py',
        "find": '    w_manifest = model.train(scenes.dataset(TRAIN_SEED), rec["config"])\n',
        "replace": '    w_manifest = model.train(scenes.dataset(TRAIN_SEED), {"learning_rate": 0.5, "epochs": 400, "seed": 7})\n',
        "test": 'tests/test_experiments.py::test_m4_the_rebuilds_follow_the_record_s_config_and_quote_its_metrics',
    },
    {
        "name": "M4's recipe rebuild trains from a fixed config, not the record's",
        "file": 'experiments/m4_reproducibility.py',
        "find": '    w_recipe = _train_from(_recipe(frac), rec["config"])\n',
        "replace": '    w_recipe = _train_from(_recipe(frac), {"learning_rate": 0.5, "epochs": 400, "seed": 7})\n',
        "test": 'tests/test_experiments.py::test_m4_the_rebuilds_follow_the_record_s_config_and_quote_its_metrics',
    },
    {
        "name": "M4 measures the original's recall instead of quoting the record",
        "file": 'experiments/m4_reproducibility.py',
        "find": '            "person_recall_of_original": rec["metrics"]["person_recall"],\n',
        "replace": '            "person_recall_of_original": model.evaluate(build(frac)[0], scenes.dataset(TEST_SEED))["person_recall"],\n',
        "test": 'tests/test_experiments.py::test_m4_the_rebuilds_follow_the_record_s_config_and_quote_its_metrics',
    },
    {
        "name": 'the deriver prints another line than README shows',
        "file": 'scripts/check_readme_numbers.py',
        "find": '    print("  (README.md and CLAIMS.md are both read; each figure is held to "\n',
        "replace": '    print("  (README.md alone is read; each figure is held to "\n',
        "test": 'tests/test_experiments.py::test_the_deriver_reports_no_problem_against_the_shipped_tree',
    },
    {
        "name": "M4's retained rebuild reads only the record's epoch count",
        "file": 'experiments/m4_reproducibility.py',
        "find": '    w_retained = model.train(rows_used, rec["config"])\n',
        "replace": '    w_retained = model.train(rows_used, dict(rec["config"], learning_rate=0.5, seed=7))\n',
        "test": 'tests/test_experiments.py::test_m4_the_rebuilds_follow_the_record_s_config_and_quote_its_metrics',
    },
    {
        "name": "M5's fleet has one robot",
        "file": 'experiments/m5_governance.py',
        "find": '    fleet = Fleet(2, poll_every=poll_every)\n',
        "replace": '    fleet = Fleet(1, poll_every=poll_every)\n',
        "test": 'tests/test_experiments.py::test_m5_reaching_the_fleet_is_answered_by_running_the_fleet',
    },
    {
        "name": 'the function check allows a startup hook in the tree',
        "file": 'tests/test_experiments.py',
        "find": '            and _startup_hooks_in_the_tree(root) == [])\n',
        "replace": '            )\n',
        "test": 'tests/test_experiments.py::test_the_function_check_fails_on_a_function_replaced_added_or_removed_at_run_time',
    },
    {
        "name": 'the startup-hook scan misses .pth files',
        "file": 'tests/test_experiments.py',
        "find": '        if (path.name in ("sitecustomize.py", "usercustomize.py") or path.suffix == ".pth"\n',
        "replace": '        if (path.name in ("sitecustomize.py", "usercustomize.py")\n',
        "test": 'tests/test_experiments.py::test_the_function_check_fails_on_a_function_replaced_added_or_removed_at_run_time',
    },
    {
        "name": 'the startup-hook scan misses another conftest.py',
        "file": 'tests/test_experiments.py',
        "find": '                or (path.name == "conftest.py" and rel != "tests/conftest.py")):\n',
        "replace": '                ):\n',
        "test": 'tests/test_experiments.py::test_the_function_check_fails_on_a_function_replaced_added_or_removed_at_run_time',
    },
    {
        "name": 'the startup-hook scan reads the top folder only',
        "file": 'tests/test_experiments.py',
        "find": '    test_*.py modules and __pycache__ (so no pytest.ini there)."""\n    found = []\n    for path in sorted(root.rglob("*")):\n',
        "replace": '    test_*.py modules and __pycache__ (so no pytest.ini there)."""\n    found = []\n    for path in sorted(root.glob("*")):\n',
        "test": 'tests/test_experiments.py::test_the_function_check_fails_on_a_function_replaced_added_or_removed_at_run_time',
    },
    {
        "name": 'M5 answers reaching the fleet from any robot, not every robot',
        "file": 'experiments/m5_governance.py',
        "find": '    return fleet.converged(version)\n',
        "replace": '    return any(r.version == version for r in fleet.robots)\n',
        "test": 'tests/test_experiments.py::test_m5_reaching_the_fleet_is_answered_by_running_the_fleet',
    },
    {
        "name": 'the startup-hook scan takes any top-level entry',
        "file": 'tests/test_experiments.py',
        "find": '        if not (path.name in _TOP_LEVEL_ENTRIES or path.name in _UNTRACKED_TOP_LEVEL\n',
        "replace": '        if not (True or path.name in _TOP_LEVEL_ENTRIES or path.name in _UNTRACKED_TOP_LEVEL\n',
        "test": 'tests/test_experiments.py::test_the_function_check_fails_on_a_function_replaced_added_or_removed_at_run_time',
    },
    {
        "name": 'the startup-hook scan takes any entry of tests/',
        "file": 'tests/test_experiments.py',
        "find": '            if not (path.name == "__pycache__" or (path.is_file() and (\n',
        "replace": '            if not (True or path.name == "__pycache__" or (path.is_file() and (\n',
        "test": 'tests/test_experiments.py::test_the_function_check_fails_on_a_function_replaced_added_or_removed_at_run_time',
    },
    {
        "name": "the load record ignores a module's spec origin",
        "file": 'tests/conftest.py',
        "find": '        for name in (held.get("__file__"), spec.origin if spec is not None else None):\n',
        "replace": '        for name in (held.get("__file__"),):\n',
        "test": 'tests/test_experiments.py::test_the_function_check_fails_on_a_function_replaced_added_or_removed_at_run_time',
    },
    {
        "name": 'the function check accepts bytecode cached beside its source',
        "file": 'tests/test_experiments.py',
        "find": '            and conftest.CACHED_ELSEWHERE == set()\n',
        "replace": '',
        "test": 'tests/test_experiments.py::test_the_function_check_fails_on_a_function_replaced_added_or_removed_at_run_time',
    },
    {
        "name": 'the import-time record reads bytecode beside the sources',
        "file": 'tests/conftest.py',
        "find": 'sys.pycache_prefix = NO_BYTECODE\n',
        "replace": '',
        "test": 'tests/test_experiments.py::test_each_control_sentence_is_published_once_and_holds_in_the_tree',
    },
    {
        "name": 'the cache check finds no module',
        "file": 'tests/conftest.py',
        "find": '            files.add(pathlib.Path(origin).resolve().relative_to(tree).as_posix())\n    return {rel for rel in files if rel != "tests/conftest.py" and not rel.startswith(".venv/")}\n',
        "replace": '            pass\n    return {rel for rel in files if rel != "tests/conftest.py" and not rel.startswith(".venv/")}\n',
        "test": 'tests/test_experiments.py::test_the_function_check_fails_on_a_function_replaced_added_or_removed_at_run_time',
    },
    {
        "name": 'M5 answers reaching the fleet from its last robot',
        "file": 'experiments/m5_governance.py',
        "find": '    return fleet.converged(version)\n',
        "replace": '    return fleet.robots[-1].version == version\n',
        "test": 'tests/test_experiments.py::test_m5_reaching_the_fleet_is_answered_by_running_the_fleet',
    },
    {
        "name": 'the M7 latency check takes a value the comprehension binds',
        "file": 'tests/test_experiments.py',
        "find": '    return isinstance(comp.value, ast.Name) and comp.value.id not in bound\n',
        "replace": '    return isinstance(comp.value, ast.Name)\n',
        "test": 'tests/test_experiments.py::test_the_m7_latency_check_fails_on_a_link_with_a_latency_of_its_own',
    },
    {
        "name": 'the M7 latency check takes any value',
        "file": 'tests/test_experiments.py',
        "find": '    return isinstance(comp.value, ast.Name) and comp.value.id not in bound\n',
        "replace": '    return True\n',
        "test": 'tests/test_experiments.py::test_the_m7_latency_check_fails_on_a_link_with_a_latency_of_its_own',
    },
    {
        "name": 'the README pin compares no digest',
        "file": 'tests/test_experiments.py',
        "find": '    return sorted(k for k in set(digests) | set(pins) if digests.get(k) != pins.get(k))\n',
        "replace": '    return []\n',
        "test": 'tests/test_experiments.py::test_each_readme_section_is_pinned_with_its_derived_figures_masked',
    },
    {
        "name": 'the README pin compares section names only',
        "file": 'tests/test_experiments.py',
        "find": '    return sorted(k for k in set(digests) | set(pins) if digests.get(k) != pins.get(k))\n',
        "replace": '    return sorted(set(digests) ^ set(pins))\n',
        "test": 'tests/test_experiments.py::test_each_readme_section_is_pinned_with_its_derived_figures_masked',
    },
    {
        "name": 'the README digest masks no derived figure',
        "file": 'tests/test_experiments.py',
        "find": '        for anchor, value in anchors:\n            body = re.sub(',
        "replace": '        for anchor, value in []:\n            body = re.sub(',
        "test": 'tests/test_experiments.py::test_each_readme_section_is_pinned_with_its_derived_figures_masked',
    },
    {
        "name": 'the README digest reads one section only',
        "file": 'tests/test_experiments.py',
        "find": '        if line.startswith("## "):\n            key = line.strip()\n',
        "replace": '        if False:\n            key = line.strip()\n',
        "test": 'tests/test_experiments.py::test_each_readme_section_is_pinned_with_its_derived_figures_masked',
    },
    {
        "name": 'the SECURITY.md digest masks every digit',
        "file": 'tests/test_experiments.py',
        "find": '        for pattern in _BANDIT_REWRITTEN:\n            body = re.sub(pattern, lambda m: re.sub(r"\\d+", "#", m.group(0)), body)\n',
        "replace": '        body = re.sub(r"\\d", "#", body)\n',
        "test": 'tests/test_experiments.py::test_each_security_section_is_pinned_with_its_bandit_figures_masked',
    },
    {
        "name": "the cache check counts the virtual environment",
        "file": 'tests/conftest.py',
        "find": '    return {rel for rel in files if rel != "tests/conftest.py" and not rel.startswith(".venv/")}\n\n\n_LOADED_NOW',
        "replace": '    return {rel for rel in files if rel != "tests/conftest.py"}\n\n\n_LOADED_NOW',
        "test": 'tests/test_experiments.py::test_the_function_check_fails_on_a_function_replaced_added_or_removed_at_run_time',
    },
    {
        "name": "the state reader trusts what an object's class says its attribute dictionary is",
        "file": 'tests/test_experiments.py',
        "find": '    if any(hook in vars(c) for c in classes for hook in ("__getattr__", "__getattribute__")) or any(\n',
        "replace": '    if False and any(hook in vars(c) for c in classes for hook in ("__getattr__", "__getattribute__")) or any(\n',
        "test": 'tests/test_experiments.py::test_the_module_state_walk_sees_dunders_defaults_closures_and_nested_classes',
    },
    {
        "name": 'the scan capture accepts a report with one config result among others',
        "file": 'scripts/capture_scan.py',
        "find": '    if tool == "trivy" and not all(isinstance(r, dict)\n',
        "replace": '    if tool == "trivy" and not any(isinstance(r, dict)\n',
        "test": 'tests/test_experiments.py::test_the_scan_capture_refuses_rather_than_writing_a_reading_it_cannot_trust',
    },
    {
        "name": 'the bandit capture takes any results key as a list',
        "file": 'scripts/capture_bandit.py',
        "find": '    if not isinstance(raw.get("results"), list):\n',
        "replace": '    if "results" not in raw:\n',
        "test": 'tests/test_experiments.py::test_the_bandit_capture_refuses_a_missing_or_truncated_run',
    },
    {
        "name": 'the bandit capture reads only a missing file as unreadable',
        "file": 'scripts/capture_bandit.py',
        "find": '    except OSError as exc:\n        print("cannot read %s',
        "replace": '    except FileNotFoundError as exc:\n        print("cannot read %s',
        "test": 'tests/test_experiments.py::test_the_bandit_capture_refuses_a_missing_or_truncated_run',
    },
    {
        "name": 'the file-kind check reads no content',
        "file": 'tests/test_experiments.py',
        "find": '        try:\n            path.read_bytes().decode("utf-8")\n        except UnicodeDecodeError:\n            found.append(rel)\n            continue\n',
        "replace": '',
        "test": 'tests/test_experiments.py::test_the_file_kind_check_fails_on_an_image_a_data_file_or_a_result_of_another_kind',
    },
    {
        "name": 'the file-kind check follows a symlink',
        "file": 'tests/test_experiments.py',
        "find": '        if path.is_symlink():\n            found.append(rel)\n            continue\n',
        "replace": '',
        "test": 'tests/test_experiments.py::test_the_file_kind_check_fails_on_an_image_a_data_file_or_a_result_of_another_kind',
    },
    {
        "name": 'the file-kind check takes any top-level file',
        "file": 'tests/test_experiments.py',
        "find": '            if path.name not in _TOP_LEVEL_FILES:\n                found.append(rel)\n',
        "replace": '            pass\n',
        "test": 'tests/test_experiments.py::test_the_file_kind_check_fails_on_an_image_a_data_file_or_a_result_of_another_kind',
    },
    {
        "name": 'the file-kind check takes a document below the top level',
        "file": 'tests/test_experiments.py',
        "find": '        elif (path.suffix not in _FILE_KINDS or path.suffix in (".md", ".txt")\n',
        "replace": '        elif (path.suffix not in _FILE_KINDS\n',
        "test": 'tests/test_experiments.py::test_the_file_kind_check_fails_on_an_image_a_data_file_or_a_result_of_another_kind',
    },
    {
        "name": 'the file-kind check takes a .json anywhere',
        "file": 'tests/test_experiments.py',
        "find": '              or (path.suffix == ".json" and parts[0] not in ("results", "security"))\n',
        "replace": '              or False\n',
        "test": 'tests/test_experiments.py::test_the_file_kind_check_fails_on_an_image_a_data_file_or_a_result_of_another_kind',
    },
    {
        "name": 'the file-kind check takes anything in __pycache__',
        "file": 'tests/test_experiments.py',
        "find": '        if "__pycache__" in parts:\n            if path.suffix != ".pyc":\n',
        "replace": '        if "__pycache__" in parts:\n            if False:\n',
        "test": 'tests/test_experiments.py::test_the_file_kind_check_fails_on_an_image_a_data_file_or_a_result_of_another_kind',
    },
    {
        "name": 'the state reader reads a class of another metaclass',
        "file": 'tests/test_experiments.py',
        "find": '        if type(value) is not type:\n            raise TypeError("a class made by another metaclass',
        "replace": '        if False:\n            raise TypeError("a class made by another metaclass',
        "test": 'tests/test_experiments.py::test_the_module_state_walk_sees_dunders_defaults_closures_and_nested_classes',
    },
    {
        "name": 'the command check reads -c as a flag that takes no argument',
        "file": 'scripts/check_k8s_commands.py',
        "find": 'FLAG_LETTERS = set("bBdEiIOPqRsSuvx")\n',
        "replace": 'FLAG_LETTERS = set("bBdEiIOPqRsSuvxc")\n',
        "test": 'tests/test_experiments.py::test_a_module_is_read_only_where_python_reads_it',
    },
    {
        "name": 'the state reader reads an instance of a class of another metaclass',
        "file": 'tests/test_experiments.py',
        "find": '    classes = inspect.getmro(kind)[:-1]\n    if any(type(c) is not type for c in classes):\n',
        "replace": '    classes = inspect.getmro(kind)[:-1]\n    if False:\n',
        "test": 'tests/test_experiments.py::test_each_control_sentence_is_published_once_and_holds_in_the_tree',
    },
    {
        "name": 'the refusal check compares module state and the tree across all refusals only',
        "file": 'tests/test_experiments.py',
        "find": '                    if (state(reg, log, rr, net) != before\n                            or (_module_and_class_state(modules), _tree_files()) != around):\n',
        "replace": '                    if (state(reg, log, rr, net) != before):\n',
        "test": 'tests/test_experiments.py::test_the_no_state_predicates_fail_on_each_change_their_paragraph_names',
    },
    {
        "name": 'the resume check allows a ClusterRole in k8s',
        "file": 'scripts/check_infra_claims.py',
        "find": '        if kind in ("ClusterRole", "ClusterRoleBinding"):\n            return False\n',
        "replace": '        if False:\n            return False\n',
        "test": 'tests/test_experiments.py::test_the_resume_check_reads_a_repinned_rbac_file',
    },
    {
        "name": 'the resume check does not count update as a Workflow write',
        "file": 'scripts/check_infra_claims.py',
        "find": 'WORKFLOW_WRITES = {"create", "patch", "update", "*"}',
        "replace": 'WORKFLOW_WRITES = {"create", "patch", "*"}',
        "test": 'tests/test_experiments.py::test_the_resume_check_reads_a_repinned_rbac_file',
    },
    {
        "name": 'the resume check does not count the * resource as Workflows',
        "file": 'scripts/check_infra_claims.py',
        "find": '{"workflows", "*"} & _strings(rule, "resources")',
        "replace": '{"workflows"} & _strings(rule, "resources")',
        "test": 'tests/test_experiments.py::test_the_resume_check_reads_a_repinned_rbac_file',
    },
    {
        "name": 'the harness does not report a predicate blind to a file appearing',
        "file": 'scripts/check_infra_claims.py',
        "find": '                elif still:\n                    problems.append(\n                        "%s: still holds when %s is created',
        "replace": '                elif False:\n                    problems.append(\n                        "%s: still holds when %s is created',
        "test": 'tests/test_experiments.py::test_the_infrastructure_harness_reports_each_falsifier_it_cannot_trust',
    },
    {
        "name": 'the harness does not report a predicate blind to an edit',
        "file": 'scripts/check_infra_claims.py',
        "find": '            elif still:\n                problems.append(\n                    "%s: still holds after %r',
        "replace": '            elif False:\n                problems.append(\n                    "%s: still holds after %r',
        "test": 'tests/test_experiments.py::test_the_infrastructure_harness_reports_each_falsifier_it_cannot_trust',
    },
    {
        "name": 'the harness does not report a falsifier whose text is gone',
        "file": 'scripts/check_infra_claims.py',
        "find": '            if hits == 0:\n',
        "replace": '            if False:\n',
        "test": 'tests/test_experiments.py::test_the_infrastructure_harness_reports_each_falsifier_it_cannot_trust',
    },
    {
        "name": 'the harness does not report a falsifier whose text occurs twice',
        "file": 'scripts/check_infra_claims.py',
        "find": '            if hits > 1:\n',
        "replace": '            if False:\n',
        "test": 'tests/test_experiments.py::test_the_infrastructure_harness_reports_each_falsifier_it_cannot_trust',
    },
    {
        "name": 'the harness does not report an invariant with no falsifier',
        "file": 'scripts/check_infra_claims.py',
        "find": '        if not falsifiers:\n            problems.append(',
        "replace": '        if False:\n            problems.append(',
        "test": 'tests/test_experiments.py::test_the_infrastructure_harness_reports_each_falsifier_it_cannot_trust',
    },
    {
        "name": 'the harness does not report a creation falsifier whose file exists',
        "file": 'scripts/check_infra_claims.py',
        "find": '                if (ROOT / rel).exists():\n',
        "replace": '                if False:\n',
        "test": 'tests/test_experiments.py::test_the_infrastructure_harness_reports_each_falsifier_it_cannot_trust',
    },
    {
        "name": 'the infra checker exits 0 when only the harness reports',
        "file": 'scripts/check_infra_claims.py',
        "find": '    if problems or unfalsifiable:\n        sys.exit(1)',
        "replace": '    if problems:\n        sys.exit(1)',
        "test": 'tests/test_experiments.py::test_the_infrastructure_harness_reports_each_falsifier_it_cannot_trust',
    },
    {
        "name": 'a condition block may hold an argument the check does not read',
        "file": 'scripts/check_infra_claims.py',
        "find": ' or len(vals) != 1 or len(lines) != 2:',
        "replace": ' or len(vals) != 1:',
        "test": 'tests/test_experiments.py::test_the_infra_checker_reads_a_condition_in_any_order_and_an_output_by_its_value',
    },
    {
        "name": "a condition's values need not be literals",
        "file": 'scripts/check_infra_claims.py',
        "find": '        if not all(len(v) >= 2 and v[0] == v[-1] == \'"\' for v in items):\n',
        "replace": '        if False:\n',
        "test": 'tests/test_experiments.py::test_the_infra_checker_reads_a_condition_in_any_order_and_an_output_by_its_value',
    },
    {
        "name": 'a condition block may hold a nested block',
        "file": 'scripts/check_infra_claims.py',
        "find": '    if len(out) != len(re.findall(r"(?<!\\w)condition\\s*\\{", statement)):\n',
        "replace": '    if False:\n',
        "test": 'tests/test_experiments.py::test_the_infra_checker_reads_a_condition_in_any_order_and_an_output_by_its_value',
    },
    {
        "name": "an output's sensitive flag may be any expression",
        "file": 'scripts/check_infra_claims.py',
        "find": 'sensitive\\s*=\\s*(true|false))$',
        "replace": 'sensitive\\s*=\\s*\\S+)$',
        "test": 'tests/test_experiments.py::test_the_infra_checker_reads_a_condition_in_any_order_and_an_output_by_its_value',
    },
    {
        "name": 'an output may hold two values',
        "file": 'scripts/check_infra_claims.py',
        "find": '    if len(values) != 1 or any(\n',
        "replace": '    if not values or any(\n',
        "test": 'tests/test_experiments.py::test_the_infra_checker_reads_a_condition_in_any_order_and_an_output_by_its_value',
    },
    {
        "name": 'the block reader counts a brace inside a comment',
        "file": 'scripts/check_infra_claims.py',
        "find": '            elif c == "#" or body[i:i + 2] == "//":\n                nl = body.find("\\n", i)\n                i = len(body) if nl == -1 else nl\n                continue\n            elif body[i:i + 2] == "/*":\n                end = body.find("*/", i + 2)\n                i = len(body) if end == -1 else end + 2\n                continue\n            elif c == "{":\n                depth += 1\n',
        "replace": '            elif c == "{":\n                depth += 1\n',
        "test": 'tests/test_experiments.py::test_an_hcl_string_ends_where_terraform_ends_it',
    },
    {
        "name": 'a brace after a backslash in a string is left unmasked',
        "file": 'scripts/check_infra_claims.py',
        "find": '                for k in (i, i + 1):\n                    if k < n and text[k] in "{}":\n',
        "replace": '                for k in (i,):\n                    if k < n and text[k] in "{}":\n',
        "test": 'tests/test_experiments.py::test_an_hcl_string_ends_where_terraform_ends_it',
    },
    {
        "name": 'the workflow check keeps the last of two templates with one name',
        "file": 'scripts/check_infra_claims.py',
        "find": '        if t["name"] in named:\n            return False\n',
        "replace": '        if False:\n            return False\n',
        "test": 'tests/test_experiments.py::test_a_template_name_that_is_not_a_string_is_refused',
    },
    {
        "name": 'a # after a semicolon is not read as a comment',
        "file": 'scripts/check_infra_claims.py',
        "find": 'line[i - 1] in " \\t;&|()<>"',
        "replace": 'line[i - 1] in " \\t&|()<>"',
        "test": 'tests/test_experiments.py::test_the_infrastructure_checker_reads_a_continued_shell_line_as_bash_does',
    },
    {
        "name": 'a # after & or | is not read as a comment',
        "file": 'scripts/check_infra_claims.py',
        "find": 'line[i - 1] in " \\t;&|()<>"',
        "replace": 'line[i - 1] in " \\t;()<>"',
        "test": 'tests/test_experiments.py::test_the_infrastructure_checker_reads_a_continued_shell_line_as_bash_does',
    },
    {
        "name": 'a # after a parenthesis is not read as a comment',
        "file": 'scripts/check_infra_claims.py',
        "find": 'line[i - 1] in " \\t;&|()<>"',
        "replace": 'line[i - 1] in " \\t;&|<>"',
        "test": 'tests/test_experiments.py::test_the_infrastructure_checker_reads_a_continued_shell_line_as_bash_does',
    },
    {
        "name": 'a # after < or > is not read as a comment',
        "file": 'scripts/check_infra_claims.py',
        "find": 'line[i - 1] in " \\t;&|()<>"',
        "replace": 'line[i - 1] in " \\t;&|()"',
        "test": 'tests/test_experiments.py::test_the_infrastructure_checker_reads_a_continued_shell_line_as_bash_does',
    },
    {
        "name": 'a # after a tab is not read as a comment',
        "file": 'scripts/check_infra_claims.py',
        "find": 'line[i - 1] in " \\t;&|()<>"',
        "replace": 'line[i - 1] in " ;&|()<>"',
        "test": 'tests/test_experiments.py::test_the_infrastructure_checker_reads_a_continued_shell_line_as_bash_does',
    },
    {
        "name": 'a # after an escaped blank is read as a comment',
        "file": 'scripts/check_infra_claims.py',
        "find": '                i > 0 and i - 1 not in (escaped, closed) and line[i - 1]',
        "replace": '                i > 0 and i - 1 != closed and line[i - 1]',
        "test": 'tests/test_experiments.py::test_the_infrastructure_checker_reads_a_continued_shell_line_as_bash_does',
    },
    {
        "name": 'a # after a backslash is read as a comment',
        "file": 'scripts/check_infra_claims.py',
        "find": '        elif c == "\\\\":\n            escaped = i + 1\n            i += 2\n            continue\n',
        "replace": '        elif c == "\\\\" and False:\n            escaped = i + 1\n            i += 2\n            continue\n',
        "test": 'tests/test_experiments.py::test_the_infrastructure_checker_reads_a_continued_shell_line_as_bash_does',
    },
    {
        "name": 'the terraform check does not compare the docker invocation',
        "file": 'scripts/check_infra_claims.py',
        "find": '    if "\\n".join(_shell_code_lines(EXPECTED_TF_DOCKER_LINE)) not in body:\n        return False\n',
        "replace": '',
        "test": 'tests/test_experiments.py::test_the_infrastructure_checker_reads_a_continued_shell_line_as_bash_does',
    },
    {
        "name": 'the state reader reads a float by its repr',
        "file": 'tests/test_experiments.py',
        "find": '    if type(value) is float:\n        return ("float", struct.pack("<d", value).hex())\n',
        "replace": '',
        "test": 'tests/test_experiments.py::test_the_no_state_predicates_fail_on_each_change_their_paragraph_names',
    },
    {
        "name": 'the state reader reads a complex number by its repr',
        "file": 'tests/test_experiments.py',
        "find": '    if type(value) is complex:\n        return ("complex", struct.pack("<dd", value.real, value.imag).hex())\n',
        "replace": '',
        "test": 'tests/test_experiments.py::test_the_module_state_walk_sees_dunders_defaults_closures_and_nested_classes',
    },
    {
        "name": 'the refusal check compares the tree across all refusals only',
        "file": 'tests/test_experiments.py',
        "find": '                around = (_module_and_class_state(modules), _tree_files())\n',
        "replace": '                around = (_module_and_class_state(modules), None)\n',
        "test": 'tests/test_experiments.py::test_the_no_state_predicates_fail_on_each_change_their_paragraph_names',
    },
    {
        "name": "the state reader does not read a function's name",
        "file": 'tests/test_experiments.py',
        "find": '        return ("function", value.__name__, value.__qualname__, value.__module__, str(sig),',
        "replace": '        return ("function", value.__qualname__, value.__module__, str(sig),',
        "test": 'tests/test_experiments.py::test_the_module_state_walk_sees_dunders_defaults_closures_and_nested_classes',
    },
    {
        "name": "the state reader does not read a function's module",
        "file": 'tests/test_experiments.py',
        "find": '        return ("function", value.__name__, value.__qualname__, value.__module__, str(sig),',
        "replace": '        return ("function", value.__name__, value.__qualname__, str(sig),',
        "test": 'tests/test_experiments.py::test_the_module_state_walk_sees_dunders_defaults_closures_and_nested_classes',
    },
    {
        "name": "the state reader does not read a class's name",
        "file": 'tests/test_experiments.py',
        "find": '        return ("class", value.__name__, value.__qualname__, _held_by(_own_dictionary(vars(value)), seen))',
        "replace": '        return ("class", value.__qualname__, _held_by(_own_dictionary(vars(value)), seen))',
        "test": 'tests/test_experiments.py::test_the_module_state_walk_sees_dunders_defaults_closures_and_nested_classes',
    },
    {
        "name": 'a # after a continuation is never read as a comment',
        "file": 'scripts/check_infra_claims.py',
        "find": 'code = _code_before_comment(joined, True)',
        "replace": 'code = joined if held is not None else _code_before_comment(joined, True)',
        "test": 'tests/test_experiments.py::test_the_infrastructure_checker_reads_a_continued_shell_line_as_bash_does',
    },
    {
        "name": 'a continued line is read without the text it continues',
        "file": 'scripts/check_infra_claims.py',
        "find": 'code = _code_before_comment(joined, True)',
        "replace": 'code = (held or "") + _code_before_comment(raw, True)',
        "test": 'tests/test_experiments.py::test_the_infrastructure_checker_reads_a_continued_shell_line_as_bash_does',
    },
    {
        "name": 'the ) that closes a substitution ends the word',
        "file": 'scripts/check_infra_claims.py',
        "find": 'i - 1 not in (escaped, closed) and line[i - 1]',
        "replace": 'i - 1 != escaped and line[i - 1]',
        "test": 'tests/test_experiments.py::test_the_infrastructure_checker_reads_a_continued_shell_line_as_bash_does',
    },
    {
        "name": 'a process substitution is not read as a substitution',
        "file": 'scripts/check_infra_claims.py',
        "find": 'elif c in "<>" and line[i + 1:i + 2] == "(" and quote is None:',
        "replace": 'elif False:',
        "test": 'tests/test_experiments.py::test_the_infrastructure_checker_reads_a_continued_shell_line_as_bash_does',
    },
    {
        "name": 'a heredoc is read line by line as code',
        "file": 'scripts/check_infra_claims.py',
        "find": 'raise ValueError("a shell script holds a heredoc, which is not read here")',
        "replace": 'pass',
        "test": 'tests/test_experiments.py::test_the_infrastructure_checker_reads_a_continued_shell_line_as_bash_does',
    },
    {
        "name": 'a quote that spans lines is read line by line',
        "file": 'scripts/check_infra_claims.py',
        "find": '    if quote is not None:\n        raise ValueError("a shell script holds a quote that spans lines',
        "replace": '    if False:\n        raise ValueError("a shell script holds a quote that spans lines',
        "test": 'tests/test_experiments.py::test_the_infrastructure_checker_reads_a_continued_shell_line_as_bash_does',
    },
    {
        "name": 'an escaped blank before a continuation ends a word',
        "file": 'scripts/check_infra_claims.py',
        "find": '            held = joined[:-1]\n',
        "replace": '            held = joined[:-1].replace("\\\\ ", " ")\n',
        "test": 'tests/test_experiments.py::test_the_infrastructure_checker_reads_a_continued_shell_line_as_bash_does',
    },
    {
        "name": 'any held text before a continuation ends a word',
        "file": 'scripts/check_infra_claims.py',
        "find": '        joined = (held or "") + raw\n',
        "replace": '        joined = (held + " " if held else "") + raw\n',
        "test": 'tests/test_experiments.py::test_the_infrastructure_checker_reads_a_continued_shell_line_as_bash_does',
    },
    {
        "name": 'the command check reads a non-string element in args as text',
        "file": 'scripts/check_k8s_commands.py',
        "find": '_strings(node.get("args"))',
        "replace": 'node.get("args")',
        "test": 'tests/test_experiments.py::test_the_command_check_cannot_read_an_argument_that_is_not_a_string',
    },
    {
        "name": 'a refused rebuild keeps its scratch tree',
        "file": 'scripts/run_all.py',
        "find": '        if scratch.exists():\n',
        "replace": '        if scratch.exists() and not drifted:\n',
        "test": 'tests/test_experiments.py::test_the_rebuild_check_leaves_no_scratch_tree_behind',
    },
    {
        "name": 'the rebuild check does not report a result the tree does not ship',
        "file": 'scripts/run_all.py',
        "find": '                drifted.append("%s is not in results/ at all" % path.name)\n',
        "replace": '                pass\n',
        "test": 'tests/test_experiments.py::test_the_rebuild_check_leaves_no_scratch_tree_behind',
    },
    {
        "name": 'two rebuild processes may share a scratch directory',
        "file": 'scripts/run_all.py',
        "find": '            scratch.mkdir(parents=True)\n',
        "replace": '            scratch.mkdir(parents=True, exist_ok=True)\n',
        "test": 'tests/test_experiments.py::test_two_rebuild_checks_do_not_share_a_scratch_directory',
    },
    {
        "name": 'the deriver does not refuse an unmeasured latency row',
        "file": 'scripts/check_readme_numbers.py',
        "find": 'for sweep in ("latency_sweep", "partition_sweep", "loss_sweep", "promote_delay_sweep"):',
        "replace": 'for sweep in ("partition_sweep", "loss_sweep", "promote_delay_sweep"):',
        "test": 'tests/test_regions.py::test_the_deriver_refuses_an_m7_row_with_no_figures',
    },
    {
        "name": 'the deriver does not refuse an unmeasured partition or loss row',
        "file": 'scripts/check_readme_numbers.py',
        "find": 'for sweep in ("latency_sweep", "partition_sweep", "loss_sweep", "promote_delay_sweep"):',
        "replace": 'for sweep in ("latency_sweep", "promote_delay_sweep"):',
        "test": 'tests/test_regions.py::test_the_deriver_refuses_an_m7_row_with_no_figures',
    },
    {
        "name": 'the deriver names one sweep whatever row it refuses',
        "file": 'scripts/check_readme_numbers.py',
        "find": '"the row." % (sweep, r["unmeasured"]))',
        "replace": '"the row." % ("promote_delay_sweep", r["unmeasured"]))',
        "test": 'tests/test_regions.py::test_the_deriver_refuses_an_m7_row_with_no_figures',
    },
    {
        "name": 'the bandit reading publishes no line count',
        "file": 'scripts/capture_bandit.py',
        "find": '        "loc": (raw.get("metrics") or {}).get("_totals", {}).get("loc"),',
        "replace": '        "loc": 0,',
        "test": 'tests/test_experiments.py::test_the_published_bandit_reading_is_a_run_of_the_pinned_image',
    },
    {
        "name": 'the bandit reading names another tool',
        "file": 'scripts/capture_bandit.py',
        "find": '        "tool": "bandit",',
        "replace": '        "tool": "trivy",',
        "test": 'tests/test_experiments.py::test_the_published_bandit_reading_is_a_run_of_the_pinned_image',
    },
    {
        "name": 'the trivy reading names the last target a rule fails in',
        "file": 'scripts/capture_scan.py',
        "find": 'where.setdefault(rule, result.get("Target"))',
        "replace": 'where[rule] = result.get("Target")',
        "test": 'tests/test_experiments.py::test_the_published_trivy_reading_is_a_run_of_the_pinned_image',
    },
    {
        "name": 'the state reader reads a descriptor by its repr',
        "file": 'tests/test_experiments.py',
        "find": '    if type(value) in _DESCRIPTORS:\n        return ("descriptor", type(value).__name__, value.__name__, _held_by(value.__objclass__, seen))\n',
        "replace": '    if type(value) in _DESCRIPTORS:\n        return repr(value)\n',
        "test": 'tests/test_experiments.py::test_the_no_state_predicates_fail_on_each_change_their_paragraph_names',
    },
    {
        "name": 'the tree snapshot records a folder by its path only (refusal check)',
        "file": 'tests/test_experiments.py',
        "find": '                out[str(path)] = ("folder", path.lstat().st_mtime_ns)',
        "replace": '                out[str(path)] = ("folder",)',
        "test": 'tests/test_experiments.py::test_the_no_state_predicates_fail_on_each_change_their_paragraph_names',
    },
    {
        "name": 'the tree snapshot records a folder by its path only',
        "file": 'tests/test_experiments.py',
        "find": '                out[str(path)] = ("folder", path.lstat().st_mtime_ns)',
        "replace": '                out[str(path)] = ("folder", 0)',
        "test": 'tests/test_experiments.py::test_the_tree_snapshot_records_each_folder_and_each_file_s_size_hash_and_time',
    },
    {
        "name": 'the shell reader reads an ANSI-C quote as a plain one',
        "file": 'scripts/check_infra_claims.py',
        "find": '        elif c == "$" and line[i + 1:i + 2] == "\'" and quote is None:',
        "replace": '        elif False:',
        "test": 'tests/test_experiments.py::test_the_infrastructure_checker_reads_a_continued_shell_line_as_bash_does',
    },
    {
        "name": 'the shell reader takes a comment inside a substitution',
        "file": 'scripts/check_infra_claims.py',
        "find": '            if depth or tick:',
        "replace": '            if tick:',
        "test": 'tests/test_experiments.py::test_the_infrastructure_checker_reads_a_continued_shell_line_as_bash_does',
    },
    {
        "name": 'the shell reader takes a comment inside backticks',
        "file": 'scripts/check_infra_claims.py',
        "find": '            if depth or tick:',
        "replace": '            if depth:',
        "test": 'tests/test_experiments.py::test_the_infrastructure_checker_reads_a_continued_shell_line_as_bash_does',
    },
    {
        "name": 'the shell reader does not count a parameter expansion',
        "file": 'scripts/check_infra_claims.py',
        "find": '        elif c == "$" and line[i + 1:i + 2] in ("(", "{"):',
        "replace": '        elif c == "$" and line[i + 1:i + 2] in ("(",):',
        "test": 'tests/test_experiments.py::test_the_infrastructure_checker_reads_a_continued_shell_line_as_bash_does',
    },
    {
        "name": 'the shell reader does not count a paren inside a substitution',
        "file": 'scripts/check_infra_claims.py',
        "find": '        elif depth and c in "({":',
        "replace": '        elif depth and c in "{":',
        "test": 'tests/test_experiments.py::test_the_infrastructure_checker_reads_a_continued_shell_line_as_bash_does',
    },
    {
        "name": 'the shell reader never closes a substitution',
        "file": 'scripts/check_infra_claims.py',
        "find": '        elif depth and c in ")}":\n            depth -= 1',
        "replace": '        elif depth and c in ")}":\n            depth -= 0',
        "test": 'tests/test_experiments.py::test_the_infrastructure_checker_reads_a_continued_shell_line_as_bash_does',
    },
    {
        "name": 'the gate admits any version once one is approved',
        "file": 'registry/store.py',
        "find": '        if version not in self.approvals:',
        "replace": '        if not self.approvals:',
        "test": 'tests/test_registry.py::test_the_gate_refuses_a_model_that_has_no_approval_record',
    },
    {
        "name": 'the init seed is read modulo two',
        "file": 'trainer/model.py',
        "find": 'weights = init_weights(config["seed"])',
        "replace": 'weights = init_weights(config["seed"] % 2)',
        "test": 'tests/test_trainer.py::test_a_different_init_seed_gives_different_weights',
    },
    {
        "name": 'poll phases take two values',
        "file": 'fleet/robot.py',
        "find": 'self.phase = (robot_id * 37) % poll_every',
        "replace": 'self.phase = ((robot_id % 2) * 37) % poll_every',
        "test": 'tests/test_fleet_and_monitor.py::test_robots_do_not_poll_in_lockstep_so_convergence_is_a_distribution',
    },
    {
        "name": "frames are counted on the registry's pointer",
        "file": 'fleet/robot.py',
        "find": '            v = r.version',
        "replace": '            v = registry.desired',
        "test": 'tests/test_fleet_and_monitor.py::test_frames_are_attributed_to_the_version_that_processed_them',
    },
    {
        "name": 'convergence reads the last robot only',
        "file": 'fleet/robot.py',
        "find": 'return all(r.version == version for r in self.robots)',
        "replace": 'return self.robots[-1].version == version',
        "test": 'tests/test_fleet_and_monitor.py::test_a_fleet_converges_only_when_every_robot_has_the_new_version',
    },
    {
        "name": 'the baseline fit reads only its first minimum of windows',
        "file": 'monitor/detector.py',
        "find": 'rates = [w[self.field] for w in windows]',
        "replace": 'rates = [w[self.field] for w in windows[:self.min_baseline]]',
        "test": 'tests/test_fleet_and_monitor.py::test_the_monitor_fits_the_baseline_mean_and_its_sample_deviation',
    },
    {
        "name": 'the baseline fit reads person_rate whatever field is set',
        "file": 'monitor/detector.py',
        "find": 'rates = [w[self.field] for w in windows]',
        "replace": 'rates = [w["person_rate"] for w in windows]',
        "test": 'tests/test_fleet_and_monitor.py::test_the_monitor_fits_the_baseline_mean_and_its_sample_deviation',
    },
    {
        "name": 'the baseline minimum is fixed at eight',
        "file": 'monitor/detector.py',
        "find": 'self.min_baseline = min_baseline',
        "replace": 'self.min_baseline = 8',
        "test": 'tests/test_fleet_and_monitor.py::test_the_monitor_refuses_to_fit_on_too_few_baseline_windows',
    },
    {
        "name": 'the severity knob reseeds per fraction',
        "file": 'generator/scenes.py',
        "find": '    rng = random.Random(seed)\n    out = []\n    for feats, label in rows:\n        if label == PERSON and rng.random() < fraction:',
        "replace": '    rng = random.Random(seed + int(fraction * 100))\n    out = []\n    for feats, label in rows:\n        if label == PERSON and rng.random() < fraction:',
        "test": 'tests/test_generator.py::test_corruption_fraction_is_monotone_so_it_works_as_a_severity_knob',
    },
    {
        "name": "the state reader reads a float's top bytes only",
        "file": 'tests/test_experiments.py',
        "find": '        return ("float", struct.pack("<d", value).hex())',
        "replace": '        return ("float", struct.pack("<d", value).hex()[-4:])',
        "test": 'tests/test_experiments.py::test_the_module_state_walk_sees_dunders_defaults_closures_and_nested_classes',
    },
    {
        "name": 'the state reader reads any attribute dictionary type',
        "file": 'tests/test_experiments.py',
        "find": '    if type(found) is not dict and type(found) is not _CLASS_DICTIONARY:',
        "replace": '    if False:',
        "test": 'tests/test_experiments.py::test_the_module_state_walk_sees_dunders_defaults_closures_and_nested_classes',
    },
    {
        "name": "the state reader reads an instance's dictionary of any type",
        "file": 'tests/test_experiments.py',
        "find": '    attrs = _own_dictionary(found)',
        "replace": '    attrs = dict(found)',
        "test": 'tests/test_experiments.py::test_the_module_state_walk_sees_dunders_defaults_closures_and_nested_classes',
    },
    {
        "name": "the state reader reads a function's dictionary of any type",
        "file": 'tests/test_experiments.py',
        "find": '                _held_by({k: v for k, v in _own_dictionary(vars(value)).items()\n',
        "replace": '                _held_by({k: v for k, v in dict(vars(value)).items()\n',
        "test": 'tests/test_experiments.py::test_the_module_state_walk_sees_dunders_defaults_closures_and_nested_classes',
    },
    {
        "name": "the state reader reads a static method's dictionary of any type",
        "file": 'tests/test_experiments.py',
        "find": '                _held_by(_own_dictionary(vars(value)), seen))\n    if inspect.isfunction(value):',
        "replace": '                _held_by(dict(vars(value)), seen))\n    if inspect.isfunction(value):',
        "test": 'tests/test_experiments.py::test_the_module_state_walk_sees_dunders_defaults_closures_and_nested_classes',
    },
    {
        "name": "the function check does not compare a module's type",
        "file": 'tests/test_experiments.py',
        "find": '        if type(module) is not conftest.TYPE_AT_IMPORT[module.__name__]:\n',
        "replace": '        if False:\n',
        "test": 'tests/test_experiments.py::test_the_function_check_fails_on_a_function_replaced_added_or_removed_at_run_time',
    },
    {
        "name": "the import-time record leaves out the classes' own names",
        "file": 'tests/conftest.py',
        "find": '            _owners[_value.__qualname__] = _held_objects(vars(_value))\n',
        "replace": '            pass\n',
        "test": 'tests/test_experiments.py::test_each_control_sentence_is_published_once_and_holds_in_the_tree',
    },
    {
        "name": 'the import-time record keeps functions only',
        "file": 'tests/conftest.py',
        "find": '            if inspect.isfunction(v) or inspect.isclass(v) or inspect.ismodule(v)}\n',
        "replace": '            if inspect.isfunction(v)}\n',
        "test": 'tests/test_experiments.py::test_each_control_sentence_is_published_once_and_holds_in_the_tree',
    },
    {
        "name": 'the import closure skips a folder with no __init__.py',
        "file": 'tests/test_experiments.py',
        "find": '    own = {p.parent.name for p in root.glob("*/*.py")} | {p.stem for p in root.glob("*.py")}\n',
        "replace": '    own = {p.parent.name for p in root.glob("*/__init__.py")} | {p.stem for p in root.glob("*.py")}\n',
        "test": 'tests/test_experiments.py::test_the_import_pins_fail_on_a_pin_dropped_or_wrong_an_edited_module_or_a_new_import',
    },
    {
        "name": 'the sweep starts with a named test that does not collect',
        "file": 'scripts/mutation_suite.py',
        "find": '    if proc.returncode != 0:\n        problems.append("one or more named tests do not collect:\\n"\n',
        "replace": '    if False:\n        problems.append("one or more named tests do not collect:\\n"\n',
        "test": 'tests/test_experiments.py::test_the_sweep_refuses_a_target_that_is_not_unique_or_a_mutant_that_does_not_parse',
    },
    {
        "name": 'the sweep starts with a target found nowhere',
        "file": 'scripts/mutation_suite.py',
        "find": '        if n != 1:\n            problems.append("target text found %d times',
        "replace": '        if n > 1:\n            problems.append("target text found %d times',
        "test": 'tests/test_experiments.py::test_the_sweep_refuses_a_target_that_is_not_unique_or_a_mutant_that_does_not_parse',
    },
    {
        "name": 'the mutant parse check reads no Python',
        "file": 'scripts/mutation_suite.py',
        "find": '        if suffix == ".py":\n',
        "replace": '        if suffix == ".pyx":\n',
        "test": 'tests/test_experiments.py::test_the_sweep_refuses_a_target_that_is_not_unique_or_a_mutant_that_does_not_parse',
    },
    {
        "name": 'the mutant parse check reads no JSON',
        "file": 'scripts/mutation_suite.py',
        "find": '        elif suffix == ".json":\n            json.loads(text)\n',
        "replace": '',
        "test": 'tests/test_experiments.py::test_the_sweep_refuses_a_target_that_is_not_unique_or_a_mutant_that_does_not_parse',
    },
    {
        "name": 'the sweep starts on a missing file',
        "file": 'scripts/mutation_suite.py',
        "find": '        if not p.exists():\n            problems.append("missing file: " + m["file"])\n            continue\n',
        "replace": '',
        "test": 'tests/test_experiments.py::test_the_sweep_refuses_a_target_that_is_not_unique_or_a_mutant_that_does_not_parse',
    },
    {
        "name": 'the sweep passes a file that does not parse as it stands',
        "file": 'scripts/mutation_suite.py',
        "find": '            problems.append("the file does not parse as it stands (%s): %s"\n                            % (why, m["name"]))\n            continue\n',
        "replace": '            pass\n',
        "test": 'tests/test_experiments.py::test_the_sweep_refuses_a_target_that_is_not_unique_or_a_mutant_that_does_not_parse',
    },
    {
        "name": "the import closure ignores relative imports",
        "file": "tests/test_experiments.py",
        "find": "                prefix = package[:len(package) - node.level + 1] if node.level else []\n",
        "replace": "                prefix = []\n                if node.level:\n                    continue\n",
        "test": "tests/test_experiments.py::test_the_import_pins_fail_on_a_pin_dropped_or_wrong_an_edited_module_or_a_new_import",
    },
    {
        "name": "the import closure keeps a fixed list of top-level packages",
        "file": "tests/test_experiments.py",
        "find": '    own = {p.parent.name for p in root.glob("*/*.py")} | {p.stem for p in root.glob("*.py")}\n',
        "replace": '    own = {"experiments", "fleet", "generator", "monitor", "registry", "trainer"}\n',
        "test": "tests/test_experiments.py::test_the_import_pins_fail_on_a_pin_dropped_or_wrong_an_edited_module_or_a_new_import",
    },
    {
        "name": "the import closure drops the names a from-import imports",
        "file": "tests/test_experiments.py",
        "find": '                names = ([".".join(prefix)] if prefix else []) + [".".join(prefix + [a.name])\n',
        "replace": '                names = ([".".join(prefix)] if prefix else []) + [".".join(prefix)\n',
        "test": "tests/test_experiments.py::test_the_import_pins_fail_on_a_pin_dropped_or_wrong_an_edited_module_or_a_new_import",
    },
    {
        "name": 'the import closure leaves out the nine files themselves',
        "file": 'tests/test_experiments.py',
        "find": '    return seen\n\n\ndef _the_modules_the_nine_import_are_pinned',
        "replace": '    return seen - set(rels)\n\n\ndef _the_modules_the_nine_import_are_pinned',
        "test": 'tests/test_experiments.py::test_the_import_pins_fail_on_a_pin_dropped_or_wrong_an_edited_module_or_a_new_import',
    },
    {
        "name": "the import closure reads only the nine files' own imports",
        "file": 'tests/test_experiments.py',
        "find": '        seen.add(rel)\n        for node in ast.walk(ast.parse((root / rel).read_bytes())):\n',
        "replace": '        seen.add(rel)\n        for node in (ast.walk(ast.parse((root / rel).read_bytes())) if rel in rels else ()):\n',
        "test": 'tests/test_experiments.py::test_the_import_pins_fail_on_a_pin_dropped_or_wrong_an_edited_module_or_a_new_import',
    },
    {
        "name": 'the bandit capture takes a report with no results list',
        "file": 'scripts/capture_bandit.py',
        "find": '    if not isinstance(raw.get("results"), list):\n',
        "replace": '    if False:\n',
        "test": 'tests/test_experiments.py::test_the_bandit_capture_refuses_a_missing_or_truncated_run',
    },
    {
        "name": 'the bandit capture takes a report with no stamp',
        "file": 'scripts/capture_bandit.py',
        "find": '    if not reading["generated_at"]:\n',
        "replace": '    if False:\n',
        "test": 'tests/test_experiments.py::test_the_bandit_capture_refuses_a_missing_or_truncated_run',
    },
    {
        "name": "the rebuild check compares only the files' lengths",
        "file": "scripts/run_all.py",
        "find": "was.read_bytes() != path.read_bytes()",
        "replace": "len(was.read_bytes()) != len(path.read_bytes())",
        "test": "tests/test_experiments.py::test_the_rebuild_check_notices_a_result_that_moved",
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
        'name': 'the inline-policy check stops requiring the names to agree',
        'file': 'scripts/check_infra_claims.py',
        'find': '            if label != name or not _whole(\n                    block, "policy", "data.aws_iam_policy_document.%s.json" % name):\n',
        'replace': '            if not re.search(r"(?m)^[ \\t]*policy[ \\t]*=[ \\t]*data\\.aws_iam_policy_document\\.[a-z_]+\\.json[ \\t]*$", block):\n',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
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
        'name': 'CI gains a trivy step run by tag',
        'file': '.github/workflows/ci.yml',
        'find': '      - name: trivy, no critical, high or medium misconfiguration\n',
        'replace': '      - name: trivy by tag\n        run: docker run --rm aquasec/trivy:latest --version\n      - name: trivy, no critical, high or medium misconfiguration\n',
        'test': 'tests/test_experiments.py::test_ci_runs_the_trivy_image_the_scanner_script_pins',
    },
    {
        'name': 'the scanner script moves to a trivy CI does not run',
        'file': 'scripts/security_scan.sh',
        'find': 'TRIVY="aquasec/trivy@sha256:62b1e65e8869bc4b4c6aa4fa2b21595256c7c2f6018a9d9ad61caf87187c1969"',
        'replace': 'TRIVY="aquasec/trivy@sha256:0000000000000000000000000000000000000000000000000000000000000000"',
        'test': 'tests/test_experiments.py::test_ci_runs_the_trivy_image_the_scanner_script_pins',
    },
    {
        'name': 'the SHA rule reads uses only where the key is unquoted',
        'file': 'scripts/check_infra_claims.py',
        'find': '        uses += _workflow_uses(rel)\n',
        'replace': '        uses += re.findall(r"(?<!\\w)uses:\\s*(\\S+)", _text(rel))\n',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'a scanner image comment may name no version',
        'file': 'scripts/check_infra_claims.py',
        'find': '            if not _VERSION_COMMENT.search(m.group(1)):',
        'replace': '            if not re.search(r"#\\s*\\S", m.group(1)):',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'a date counts as a pin version',
        'file': 'scripts/check_infra_claims.py',
        'find': '(?:v(?!\\d{4})\\d+(?:\\.\\d+){0,3}|(?!\\d{4})\\d+(?:',
        'replace': '(?:v\\d+(?:\\.\\d+){0,3}|\\d+(?:',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the self-test calls a wrong copy beside the true sentence a weak anchor',
        'file': 'scripts/check_readme_numbers.py',
        'find': '            if other is None or other == str(value) or matches(text, anchor, other):',
        'replace': '            if True:',
        'test': 'tests/test_experiments.py::test_the_deriver_reports_a_readme_holding_its_wrong_value_as_a_wrong_figure',
    },
    {
        'name': 'any workflow template may carry the MLflow client label',
        'file': 'scripts/check_infra_claims.py',
        'find': '    if labeled != sorted(MLFLOW_CLIENT_TEMPLATES) or any(',
        'replace': '    if False and any(',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the trainer needs no PartiQL Deny',
        'file': 'scripts/check_infra_claims.py',
        'find': '    if not any(_denies_partiql_writes(st) for st in statements):\n        return False\n',
        'replace': '',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'a conditioned PartiQL Deny counts',
        'file': 'scripts/check_infra_claims.py',
        'find': '            and "condition" not in statement\n',
        'replace': '',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the trainer policy is read without its wiring',
        'file': 'scripts/check_infra_claims.py',
        'find': '    if not _identity_module_is_wired():\n        return False\n',
        'replace': '',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'a module output may name any resource',
        'file': 'scripts/check_infra_claims.py',
        'find': '            if [v for n, v in declared if n == name] != [want]:\n                return False\n',
        'replace': '            pass\n',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the trust document is read by its first condition',
        'file': 'scripts/check_infra_claims.py',
        'find': '    if " ".join(block.split()) != ASSUME_DOCUMENT:\n        return False\n',
        'replace': '    if "each.value" not in block:\n        return False\n',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the stack may declare a resource outside the inventory',
        'file': 'scripts/check_infra_claims.py',
        'find': '    if set(found) != STACK_RESOURCES:\n        return False\n',
        'replace': '',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'a role may carry an inline_policy block',
        'file': 'scripts/check_infra_claims.py',
        'find': '            if re.search(r"(?<!\\w)(?:inline_policy|managed_policy_arns)\\b",\n                         block):\n                return False\n',
        'replace': '            pass\n',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the flow-log policy may grant anything',
        'file': 'scripts/check_infra_claims.py',
        'find': '    return flow == [FLOW_POLICY]\n',
        'replace': '    return len(flow) == 1\n',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'a release or robot statement may name any resource',
        'file': 'scripts/check_infra_claims.py',
        'find': '        if not any(resources == exact and actions <= allowed\n                   for exact, allowed in shapes):\n            return False\n',
        'replace': '        pass\n',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the robot policy is read by its actions alone',
        'file': 'scripts/check_infra_claims.py',
        'find': "    return bool(allowed) and allowed <= READS and _statements_fit(\n        '%s \"robot\"' % DOC, ROBOT_SHAPES)\n",
        'replace': '    return bool(allowed) and allowed <= READS\n',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'CI runs a second trivy from another registry',
        'file': '.github/workflows/ci.yml',
        'find': '            config /src --quiet --skip-check-update --exit-code 1 --severity CRITICAL,HIGH,MEDIUM\n',
        'replace': '            config /src --quiet --skip-check-update --exit-code 1 --severity CRITICAL,HIGH,MEDIUM\n          docker run --rm ghcr.io/aquasecurity/trivy:0.75.0 --version\n',
        'test': 'tests/test_experiments.py::test_ci_runs_the_trivy_image_the_scanner_script_pins',
    },
    {
        'name': 'a bare integer counts as a pin version',
        'file': 'scripts/check_infra_claims.py',
        'find': '|(?!\\d{4})\\d+(?:\\.\\d+){1,3})(?![\\w.])")',
        'replace': '|(?!\\d{4})\\d+(?:\\.\\d+){0,3})(?![\\w.])")',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the self-test calls only a wrong copy beside the true sentence weak',
        'file': 'scripts/check_readme_numbers.py',
        'find': '            if other is None or other == str(value) or matches(text, anchor, other):',
        'replace': '            if matches(text, anchor, value):',
        'test': 'tests/test_experiments.py::test_the_deriver_reports_a_readme_holding_its_wrong_value_as_a_wrong_figure',
    },
    {
        'name': 'the figure check passes a README holding the wrong value',
        'file': 'scripts/check_readme_numbers.py',
        'find': '        if bad_value is not None and matches(text, anchor, bad_value):',
        'replace': '        if False:',
        'test': 'tests/test_experiments.py::test_the_deriver_reports_a_readme_holding_its_wrong_value_as_a_wrong_figure',
    },
    {
        'name': 'the monitor fits the median of its baseline',
        'file': 'monitor/detector.py',
        'find': 'statistics.fmean(rates), statistics.stdev(rates)',
        'replace': 'statistics.median(rates), statistics.stdev(rates)',
        'test': 'tests/test_fleet_and_monitor.py::test_the_monitor_fits_the_baseline_mean_and_its_sample_deviation',
    },
    {
        'name': 'the sweep scores a mutant that does not parse',
        'file': 'scripts/mutation_suite.py',
        'find': '        if why:\n            problems.append("the mutant does not parse',
        'replace': '        if False:\n            problems.append("the mutant does not parse',
        'test': 'tests/test_experiments.py::test_the_sweep_refuses_a_target_that_is_not_unique_or_a_mutant_that_does_not_parse',
    },
    {
        'name': 'the sweep accepts a target found twice',
        'file': 'scripts/mutation_suite.py',
        'find': '        if n != 1:\n',
        'replace': '        if n < 1:\n',
        'test': 'tests/test_experiments.py::test_the_sweep_refuses_a_target_that_is_not_unique_or_a_mutant_that_does_not_parse',
    },
    {
        'name': 'a pod identity association may bind an unannotated account',
        'file': 'scripts/check_infra_claims.py',
        'find': '        if re.search(r\'pod_identity_association(?![A-Za-z0-9_])\', tf):\n            return False\n',
        'replace': '',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the pod identity agent may be installed',
        'file': 'scripts/check_infra_claims.py',
        'find': '            if name.strip() != \'"vpc-cni"\':\n                return False\n',
        'replace': '            pass\n',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the access entry rule reads only quoted labels',
        'file': 'scripts/check_infra_claims.py',
        'find': 'r\'resource\\s+"?aws_eks_access_(?:entry|policy_association)(?![A-Za-z0-9_])\'',
        'replace': 'r\'resource\\s+"aws_eks_access_(?:entry|policy_association)"\'',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'an EKS access entry may map a principal into the approver group',
        'file': 'scripts/check_infra_claims.py',
        'find': '        if re.search(r\'resource\\s+"?aws_eks_access_(?:entry|policy_association)(?![A-Za-z0-9_])\', tf):\n            return False\n',
        'replace': '',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the cluster may turn access entries on',
        'file': 'scripts/check_infra_claims.py',
        'find': "        if re.search(r'(?<![A-Za-z0-9_])access_config\\s*\\{', tf):\n            return False\n",
        'replace': '',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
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
        "replace": '          command:\n            # start the robot loop\n            - "python3"\n            - "-m"\n            - "fleet.ghost_entrypoint"',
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
                "    out[\"decide_sweep\"] = sweep_decide()\n"
                "    return out",
        "replace": "    out[\"poll_interval_sweep\"] = sweep_poll_intervals()\n"
                   "    out[\"decide_sweep\"] = sweep_decide()\n"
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
        "find": "                if reaches_dict or is_dunder or reaches_builtins:",
        "replace": "                if (reaches_dict or is_dunder or reaches_builtins) and False:",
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
        # as a stub of the function would be, sends both scanners back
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
        # same edit; the sweep refuses to start until it is.
        "name": "the sample-run header dates a different day than its blocks",
        "file": "SAMPLE_RUN.md",
        # The date here is bandit's own stamp, which is UTC, and the two
        # clocks only sometimes agree. Any capture after 19:00 local (18:00
        # in standard time) is stamped tomorrow, so the test accepts either calendar date of the
        # same instant and does not match a string. The status file is named
        # by the local date, a different clock.
        "find": "Captured 2026-12-15 on Linux",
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
        "find": 'By test: B101 x1505, B311 x4, B404 x1, B603 x6, B607 x2.',
        "replace": "By test: B101 x855, B105 x1, B311 x4, B404 x1, B603 x5, B607 x2.",
        "test": "tests/test_experiments.py::test_the_sample_run_bandit_block_is_the_same_run_as_the_reading",
    },
    {
        # The same drift in the other direction, in the TOTAL rather than
        # the breakdown. A capture whose total moves while its enumeration
        # stands still is the same lie with the halves swapped, and the
        # self-consistency assertion has to catch both or it catches neither.
        "name": "the sample-run bandit total stops matching its own breakdown",
        "file": "SAMPLE_RUN.md",
        "find": 'Total issues by severity: low 1518, medium 0, high 0.',
        "replace": "Total issues by severity: low 1115, medium 0, high 0.",
        "test": "tests/test_experiments.py::test_the_sample_run_bandit_block_is_the_same_run_as_the_reading",
    },
    {
        # The brace counter stops skipping HEREDOCS, so a `}` in a description
        # closes a resource block early and hides what follows it.
        "name": "the block finder stops skipping heredoc bodies",
        "file": "scripts/check_infra_claims.py",
        "find": "            if body[i:i + 2] == \"<<\":\n                # Same reason as the blanker",
        "replace": "            if False:\n                # Same reason as the blanker",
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
        "find": 'holds 62 invariants',
        "replace": 'holds 61 invariants',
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
        'find': '"loc": 33727,',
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
        'find': '            ("m6_canary.json", m6_canary.full()),\n',
        'replace': '',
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
        'name': 'the pin-comment rule accepts a comment with no version in it',
        'file': 'scripts/check_infra_claims.py',
        'find': '            if not beside or not all(_VERSION_COMMENT.search(rest)\n',
        'replace': '            if not beside or not all(re.search(r"#\\s*\\S", rest)\n',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the workflow reader finds no uses value',
        'file': 'scripts/check_infra_claims.py',
        'find': '                if key == "uses":\n',
        'replace': '                if False:\n',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the resend after a stale acknowledgement waits for a retry tick',
        'file': 'registry/replicated.py',
        'find': '                    clock - self.last_sent[r] >= self.retry_every:\n',
        'replace': '                    clock - self.last_sent[r] >= self.retry_every and \\\n                    clock % self.retry_every == 7:\n',
        'test': 'tests/test_regions.py::test_a_stale_promote_undoes_a_rollback_only_on_an_arrival_order_replica',
    },
    {
        'name': 'M7 counts every stale application as a separate relapse',
        'file': 'experiments/m7_regions.py',
        'find': '            if not held:\n                count += 1\n                held = True\n',
        'replace': '            count += 1\n',
        'test': 'tests/test_regions.py::test_relapses_counts_the_frames_a_replica_held_the_bad_version_again',
    },
    {
        'name': 'M2 stops re-running the falling drifts at a dominating threshold',
        'file': 'experiments/m2_monitoring.py',
        'find': '    falling = tuple(d for d in DRIFTS if d < 0)\n',
        'replace': '    falling = ()\n',
        'test': 'tests/test_experiments.py::test_m2_records_the_falling_drifts_at_each_dominating_threshold',
    },
    {
        'name': "the deriver reads every fleet as catching at 0.30 whatever the rows say",
        'file': 'scripts/check_readme_numbers.py',
        'find': '                  if at_030 and all(r["alerts"] == r["trials"] for r in at_030)\n',
        'replace': '                  if True\n',
        'test': 'tests/test_experiments.py::test_the_deriver_says_all_twelve_only_when_every_fleet_caught_every_trial',
    },
    {
        'name': 'the decide sweep replays the policy constant',
        'file': 'experiments/m1_rollback.py',
        'find': '    for _ in range(decide_frames):\n',
        'replace': '    for _ in range(DECIDE_FRAMES):\n',
        'test': 'tests/test_experiments.py::test_the_decide_sweep_answers_to_the_constant_it_is_handed',
    },
    {
        'name': "the decide sweep's longest row drifts from the README",
        'file': 'results/m1_rollback.json',
        'find': '      "decide_frames": 70,\n      "fleet_frames_on_bad_model": 1080,',
        'replace': '      "decide_frames": 70,\n      "fleet_frames_on_bad_model": 1081,',
        'test': 'tests/test_experiments.py::test_the_deriver_reports_no_problem_against_the_shipped_tree',
    },
    {
        'name': 'the dominating threshold under drift drifts from the README',
        'file': 'results/m2_monitoring.json',
        'find': '        "person_drift": -0.5,\n        "null_alerts": 38,',
        'replace': '        "person_drift": -0.5,\n        "null_alerts": 39,',
        'test': 'tests/test_experiments.py::test_the_deriver_reports_no_problem_against_the_shipped_tree',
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
        'find': '    timeout-minutes: 300\n',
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
        'find': '        stated = _flat(promise).lower() in _flat(prose).lower()',
        'replace': '        stated = _flat(promise) in _flat(prose)',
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
        'find': '    return bool(keys) and all(_whole(k, "enable_key_rotation", "true") for k in keys)\n',
        'replace': '    return bool(keys) or all(_whole(k, "enable_key_rotation", "true") for k in keys)\n',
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
        'find': '"gitleaks": {"var": "GITLEAKS", "stamps": False, "shapes": (list,),',
        'replace': '"gitleaks": {"var": "GITLEAKS", "stamps": False, "shapes": (dict, list),',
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
    {
        'name': 'an ordered replica applies a message older than the one it holds',
        'file': 'registry/replicated.py',
        'find': '        if self.ordered and seq <= self.seq:',
        'replace': '        if False:',
        'test': 'tests/test_regions.py::test_an_ordered_replica_ignores_a_message_older_than_the_one_it_holds',
    },
    {
        'name': 'the monitor fits the population deviation of its baseline',
        'file': 'monitor/detector.py',
        'find': 'statistics.stdev(rates)',
        'replace': 'statistics.pstdev(rates)',
        'test': 'tests/test_fleet_and_monitor.py::test_the_monitor_fits_the_baseline_mean_and_its_sample_deviation',
    },
    {
        'name': 'an ordered replica re-applies a resend of the change it holds',
        'file': 'registry/replicated.py',
        'find': '        if self.ordered and seq <= self.seq:',
        'replace': '        if self.ordered and seq < self.seq:',
        'test': 'tests/test_regions.py::test_an_ordered_replica_does_not_reapply_a_resend_of_the_change_it_holds',
    },
    {
        'name': 'an ordered replica applies messages in arrival order',
        'file': 'registry/replicated.py',
        'find': '        if self.ordered and seq <= self.seq:',
        'replace': '        if self.ordered and False:',
        'test': 'tests/test_regions.py::test_a_stale_promote_undoes_a_rollback_only_on_an_arrival_order_replica',
    },
    {
        'name': 'the control plane never resends to a region that is behind',
        'file': 'registry/replicated.py',
        'find': '            if self.acked[r] != self.seq and \\',
        'replace': '            if False and \\',
        'test': 'tests/test_regions.py::test_a_lost_change_is_resent_until_the_region_acknowledges_it',
    },
    {
        'name': 'a replica stops acknowledging what it receives',
        'file': 'registry/replicated.py',
        'find': '            self.net.send(clock, dst, CONTROL, rep.seq)',
        'replace': '            pass',
        'test': 'tests/test_regions.py::test_a_region_that_acknowledged_is_not_sent_the_change_again',
    },
    {
        'name': "a robot reads the first region's replica wherever it is",
        'file': 'registry/replicated.py',
        'find': '        return self.regions[robot.id % len(self.regions)]',
        'replace': '        return self.regions[0]',
        'test': 'tests/test_regions.py::test_robots_read_their_own_region_s_replica',
    },
    {
        'name': 'a replicated promote writes the pointer around the gate',
        'file': 'registry/replicated.py',
        'find': '        self.reg.promote(clock, version)\n        self._publish(clock)',
        'replace': '        self.reg.desired = version\n        self._publish(clock)',
        'test': 'tests/test_regions.py::test_a_replicated_promote_still_goes_through_the_gate',
    },
    {
        'name': 'a link ignores its latency',
        'file': 'fleet/network.py',
        'find': '        due = clock + self.latency.get(region, 0)',
        'replace': '        due = clock',
        'test': 'tests/test_regions.py::test_a_message_arrives_after_its_link_latency_and_not_before',
    },
    {
        'name': 'a partition stops dropping a message sent while the link is down',
        'file': 'fleet/network.py',
        'find': '        if lost or self.down(region, clock):',
        'replace': '        if lost:',
        'test': 'tests/test_regions.py::test_a_partition_drops_messages_sent_or_due_while_the_link_is_down',
    },
    {
        'name': 'a partition stops dropping a message in flight when it falls due',
        'file': 'fleet/network.py',
        'find': '                if self.down(region, due):',
        'replace': '                if False:',
        'test': 'tests/test_regions.py::test_a_partition_drops_messages_sent_or_due_while_the_link_is_down',
    },
    {
        'name': 'a partition takes every region down',
        'file': 'fleet/network.py',
        'find': '        return any(r == region and start <= clock < end',
        'replace': '        return any(start <= clock < end',
        'test': 'tests/test_regions.py::test_a_partition_of_one_region_leaves_the_others_up',
    },
    {
        'name': 'a delay applies to every later message too',
        'file': 'fleet/network.py',
        'find': '                   if r == region and start <= clock < end)',
        'replace': '                   if r == region and start <= clock)',
        'test': 'tests/test_regions.py::test_a_delay_applies_only_to_messages_sent_during_it',
    },
    {
        'name': 'the network ignores the seed it was handed',
        'file': 'fleet/network.py',
        'find': '        self.rng = random.Random(seed)',
        'replace': '        self.rng = random.Random(0)',
        'test': 'tests/test_regions.py::test_the_same_seed_loses_the_same_messages_and_another_seed_does_not',
    },
    {
        'name': 'an open-ended relapse stops counting its frames',
        'file': 'experiments/m7_regions.py',
        'find': '    if since is not None:\n        frames += end_clock - since\n    return count, frames',
        'replace': '    return count, frames',
        'test': 'tests/test_regions.py::test_relapses_counts_the_frames_a_replica_held_the_bad_version_again',
    },
    {
        'name': 'the M1 comparison stops checking the total',
        'file': 'experiments/m7_regions.py',
        'find': '    keys = ("detect", "decide", "converge", "total")',
        'replace': '    keys = ("detect", "decide", "converge")',
        'test': 'tests/test_regions.py::test_matches_m1_refuses_a_run_that_differs_in_any_one_figure',
    },
    {
        'name': 'the M1 comparison stops checking for a relapse',
        'file': 'experiments/m7_regions.py',
        'find': '            == m1["fleet_frames_on_bad_model"]\n            and r["relapse_frames"] == 0)',
        'replace': '            == m1["fleet_frames_on_bad_model"])',
        'test': 'tests/test_regions.py::test_matches_m1_refuses_a_run_that_differs_in_any_one_figure',
    },
    {
        'name': 'M7 stops injecting the promote delay',
        'file': 'experiments/m7_regions.py',
        'find': '        net.delay(last, fleet.clock, fleet.clock + 1, promote_delay)',
        'replace': '        pass',
        'test': 'tests/test_regions.py::test_a_stale_promote_undoes_a_rollback_only_on_an_arrival_order_replica',
    },
    {
        'name': 'M7 stops injecting the partition',
        'file': 'experiments/m7_regions.py',
        'find': '        net.partition(last, rollback_clock, rollback_clock + partition)',
        'replace': '        pass',
        'test': 'tests/test_regions.py::test_a_partition_over_the_rollback_holds_its_region_until_it_ends',
    },
    {
        'name': "M7 polls the control plane instead of the region's replica",
        'file': 'experiments/m7_regions.py',
        'find': '    target = lambda robot, registry: rr.desired_for(robot)',
        'replace': '    target = lambda robot, registry: registry.desired',
        'test': 'tests/test_regions.py::test_a_partition_over_the_rollback_holds_its_region_until_it_ends',
    },
    {
        'name': 'M7 stops ticking the network',
        'file': 'experiments/m7_regions.py',
        'find': '        rr.step(fleet.clock)\n        fleet.tick(reg, load, target=target)',
        'replace': '        fleet.tick(reg, load, target=target)',
        'test': 'tests/test_regions.py::test_m7_without_faults_reproduces_m1_exactly',
    },
    {
        'name': 'run_all stops writing M7',
        'file': 'scripts/run_all.py',
        'find': '            ("m7_regions.json", m7_regions.full())]',
        'replace': '            ]',
        'test': 'tests/test_regions.py::test_m7_is_one_of_the_files_run_all_writes',
    },
    {
        'name': 'run_all main writes every file but the last',
        'file': 'scripts/run_all.py',
        'find': '    for name, payload in compute():\n        write(name, payload)\n\n\n#: Separates',
        'replace': '    for name, payload in compute()[:-1]:\n        write(name, payload)\n\n\n#: Separates',
        'test': 'tests/test_regions.py::test_m7_is_one_of_the_files_run_all_writes',
    },
    {
        'name': 'the deriver reads only the first row of each M7 sweep',
        'file': 'scripts/check_readme_numbers.py',
        'find': '        for r in m7[sweep]:\n            if r.get("unmeasured"):',
        'replace': '        for r in m7[sweep][:1]:\n            if r.get("unmeasured"):',
        'test': 'tests/test_regions.py::test_the_deriver_refuses_an_m7_row_with_no_figures',
    },
    {
        'name': 'the deriver skips the first row of each M7 sweep',
        'file': 'scripts/check_readme_numbers.py',
        'find': '        for r in m7[sweep]:\n            if r.get("unmeasured"):',
        'replace': '        for r in m7[sweep][1:]:\n            if r.get("unmeasured"):',
        'test': 'tests/test_regions.py::test_the_deriver_refuses_an_m7_row_with_no_figures',
    },
    {
        'name': 'a zero-latency message waits a frame',
        'file': 'fleet/network.py',
        'find': '        for due in sorted(d for d in self.queue if d <= clock):',
        'replace': '        for due in sorted(d for d in self.queue if d < clock):',
        'test': 'tests/test_regions.py::test_a_zero_latency_link_delivers_in_the_frame_it_was_sent',
    },
    {
        'name': 'an arrival-order replica refuses an older message',
        'file': 'registry/replicated.py',
        'find': '        if self.ordered and seq <= self.seq:',
        'replace': '        if seq <= self.seq:',
        'test': 'tests/test_regions.py::test_an_arrival_order_replica_applies_whatever_arrives_last',
    },
    {
        'name': "every region gets the slowest link's latency",
        'file': 'fleet/network.py',
        'find': '        due = clock + self.latency.get(region, 0)',
        'replace': '        due = clock + max(list(self.latency.values()) or [0])',
        'test': 'tests/test_regions.py::test_a_change_reaches_every_region_after_its_latency',
    },
    {
        'name': 'the control plane resends to a region only once',
        'file': 'registry/replicated.py',
        'find': '                    clock - self.last_sent[r] >= self.retry_every:',
        'replace': '                    self.last_sent[r] == 0 and clock >= self.retry_every:',
        'test': 'tests/test_regions.py::test_a_partitioned_region_catches_up_when_the_link_returns',
    },
    {
        'name': 'any acknowledgement counts as current',
        'file': 'registry/replicated.py',
        'find': '                self.acked[src] = payload',
        'replace': '                self.acked[src] = self.seq',
        'test': 'tests/test_regions.py::test_a_replica_that_went_back_is_sent_the_current_state_again',
    },
    {
        'name': 'the control plane stops resending, so heavy loss is never repaired',
        'file': 'registry/replicated.py',
        'find': '            if self.acked[r] != self.seq and \\',
        'replace': '            if False and \\',
        'test': 'tests/test_regions.py::test_a_lost_rollback_is_repaired_by_the_resend',
    },
    {
        'name': 'M7 counts every robot as having run the bad model',
        'file': 'experiments/m7_regions.py',
        'find': '        ran_bad.update(r.id for r in fleet.robots if r.version == "v2")',
        'replace': '        ran_bad.update(r.id for r in fleet.robots)',
        'test': 'tests/test_regions.py::test_a_promote_lost_to_a_whole_region_keeps_its_robots_off_the_bad_model',
    },
    {
        'name': 'M7 ignores the network seed it was handed',
        'file': 'experiments/m7_regions.py',
        'find': '    net = Network(net_seed, {r: latency for r in regions}, loss)',
        'replace': '    net = Network(NET_SEED, {r: latency for r in regions}, loss)',
        'test': 'tests/test_regions.py::test_m7_replays_exactly_from_its_seed',
    },
    {
        'name': 'M7 reports figures for a run that never converged',
        'file': 'experiments/m7_regions.py',
        'find': '    if not fleet.converged("v1"):\n        return {"unmeasured": NO_CONVERGE}\n',
        'replace': '',
        'test': 'tests/test_regions.py::test_an_unconverged_m7_run_reports_why_and_no_figures',
    },
    {
        'name': 'a block label may be written bare',
        'file': 'scripts/check_infra_claims.py',
        'find': '        if _UNQUOTED_LABEL.search(code):\n            return False\n',
        'replace': '',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'a provisioner may run inside a resource',
        'file': 'scripts/check_infra_claims.py',
        'find': '        if _PROVISIONER.search(code):\n            return False\n',
        'replace': '',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'a policy attachment may name any policy',
        'file': 'scripts/check_infra_claims.py',
        'find': '            if " ".join(block.split()) != ATTACHMENTS.get(name):\n                return False\n',
        'replace': '            pass\n',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the key may carry a policy of its own',
        'file': 'scripts/check_infra_claims.py',
        'find': '            if re.search(r"(?<!\\w)policy\\s*=", _without_hcl_comments(block)):\n                return False\n',
        'replace': '            pass\n',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the trust namespace may be anything',
        'file': 'scripts/check_infra_claims.py',
        'find': '    if bodies != [\'namespace = "%s"\' % NAMESPACE]:\n        return False\n',
        'replace': '',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the OIDC provider may name any issuer',
        'file': 'scripts/check_infra_claims.py',
        'find': '    if providers != [OIDC_PROVIDER]:\n        return False\n',
        'replace': '',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'a trainer registry Allow may carry any attribute condition',
        'file': 'scripts/check_infra_claims.py',
        'find': '        conditioned = _conditions(statement) == [(\n            "ForAllValues:StringNotEquals", "dynamodb:Attributes",\n            POINTER_ATTRIBUTES)]\n',
        'replace': '        conditioned = "dynamodb:Attributes" in statement\n',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the pointer Deny may carry a second condition',
        'file': 'scripts/check_infra_claims.py',
        'find': '    return (len(conds) == 1\n            and conds[0][:2]',
        'replace': '    return (len(conds) >= 1\n            and conds[0][:2]',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'a condition missing its test argument is read anyway',
        'file': 'scripts/check_infra_claims.py',
        'find': '        if set(args) != {"test", "variable"} or len(vals) != 1 or len(lines) != 2:\n',
        'replace': '        if len(vals) != 1 or len(lines) != 2:\n            args.setdefault("test", "")\n            args.setdefault("variable", "")\n',
        'test': 'tests/test_experiments.py::test_the_infra_checker_reads_a_condition_in_any_order_and_an_output_by_its_value',
    },
    {
        'name': 'an output description is read as part of its wiring',
        'file': 'scripts/check_infra_claims.py',
        'find': "            not re.match(r'(description\\s*=\\s*\"[^\"]*\"|sensitive\\s*=\\s*(true|false))$',\n",
        'replace': "            not re.match(r'(sensitive\\s*=\\s*(true|false))$',\n",
        'test': 'tests/test_experiments.py::test_the_infra_checker_reads_a_condition_in_any_order_and_an_output_by_its_value',
    },
    {
        'name': 'the tables key may be held through any service',
        'file': 'scripts/check_infra_claims.py',
        'find': '            and _resources_in(statement) == ["var.kms_key_arn"]\n            and _conditions(statement) == VIA_DYNAMODB)\n',
        'replace': '            and _resources_in(statement) == ["var.kms_key_arn"])\n',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the hop limit is read by its first token',
        'file': 'scripts/check_infra_claims.py',
        'find': '        if not re.search(r"(?m)(?<!\\w)http_put_response_hop_limit\\s*=\\s*1\\s*$",',
        'replace': '        if not re.search(r"(?m)(?<!\\w)http_put_response_hop_limit\\s*=\\s*1\\b",',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the token setting is read by its first token',
        'file': 'scripts/check_infra_claims.py',
        'find': '        if not re.search(r\'(?m)(?<!\\w)http_tokens\\s*=\\s*"required"\\s*$\',',
        'replace': '        if not re.search(r\'(?m)(?<!\\w)http_tokens\\s*=\\s*"required"\',',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'a second workflow file may sit beside ci.yml',
        'file': 'scripts/check_infra_claims.py',
        'find': '    if _workflow_files() != [".github/workflows/ci.yml"]:\n        return False\n',
        'replace': '',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'a five-digit date with a dot counts as a pin version',
        'file': 'scripts/check_infra_claims.py',
        'find': '|(?!\\d{4})\\d+(?:\\.\\d+){1,3})(?![\\w.])")',
        'replace': '|(?!\\d{4}(?!\\d))\\d+(?:\\.\\d+){1,3})(?![\\w.])")',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'a year after a v counts as a pin version',
        'file': 'scripts/check_infra_claims.py',
        'find': '    r"(?:v(?!\\d{4})\\d+(?:\\.\\d+){0,3}|',
        'replace': '    r"(?:v\\d+(?:\\.\\d+){0,3}|',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'CI runs an owner-less tagged trivy beside the pinned one',
        'file': '.github/workflows/ci.yml',
        'find': '            config /src --quiet --skip-check-update --exit-code 1 --severity CRITICAL,HIGH,MEDIUM\n',
        'replace': '            config /src --quiet --skip-check-update --exit-code 1 --severity CRITICAL,HIGH,MEDIUM\n          docker run --rm trivy:0.50.0 --version\n',
        'test': 'tests/test_experiments.py::test_ci_runs_the_trivy_image_the_scanner_script_pins',
    },
    {
        'name': 'the P6 verdict reads only the smallest fleet',
        'file': 'scripts/check_readme_numbers.py',
        'find': '    return small["rate"] < 1.0 and small["alerts"] < large["alerts"]\n',
        'replace': '    return small["rate"] < 1.0\n',
        'test': 'tests/test_experiments.py::test_the_p6_verdict_needs_the_smallest_fleet_to_catch_less_than_the_largest',
    },
    {
        'name': 'the oracle catch rate is taken on trust',
        'file': 'scripts/check_readme_numbers.py',
        'find': '    same("M2 oracle catch rate",\n',
        'replace': '    (lambda *a: None)("M2 oracle catch rate",\n',
        'test': 'tests/test_experiments.py::test_the_deriver_recomputes_each_summary_a_readme_figure_is_read_from',
    },
    {
        'name': 'the M6 medians are taken on trust',
        'file': 'scripts/check_readme_numbers.py',
        'find': '        same("M6 %s" % field,\n',
        'replace': '        (lambda *a: None)("M6 %s" % field,\n',
        'test': 'tests/test_experiments.py::test_the_deriver_recomputes_each_summary_a_readme_figure_is_read_from',
    },
    {
        'name': 'the M5 deletion counts are taken on trust',
        'file': 'scripts/check_readme_numbers.py',
        'find': '    same("M5 interior_deletion_detected",\n',
        'replace': '    (lambda *a: None)("M5 interior_deletion_detected",\n',
        'test': 'tests/test_experiments.py::test_the_deriver_recomputes_each_summary_a_readme_figure_is_read_from',
    },
    {
        'name': 'the dominating thresholds are taken on trust',
        'file': 'scripts/check_readme_numbers.py',
        'find': '    same("M2 thresholds_dominating_the_published_one",\n',
        'replace': '    (lambda *a: None)("M2 thresholds_dominating_the_published_one",\n',
        'test': 'tests/test_experiments.py::test_the_deriver_recomputes_each_summary_a_readme_figure_is_read_from',
    },
    {
        'name': 'a fleet with no baseline counts as a silent trial',
        'file': 'experiments/m2_monitoring.py',
        'find': '        raise ValueError("the baseline never formed, so this is not a trial")\n',
        'replace': '        return None\n',
        'test': 'tests/test_experiments.py::test_m2_a_fleet_whose_baseline_never_forms_is_not_a_trial',
    },
    {
        'name': 'CI runs an untagged trivy beside the pinned one',
        'file': '.github/workflows/ci.yml',
        'find': '            config /src --quiet --skip-check-update --exit-code 1 --severity CRITICAL,HIGH,MEDIUM\n',
        'replace': '            config /src --quiet --skip-check-update --exit-code 1 --severity CRITICAL,HIGH,MEDIUM\n          docker run --rm aquasec/trivy --version\n',
        'test': 'tests/test_experiments.py::test_ci_runs_the_trivy_image_the_scanner_script_pins',
    },
    {
        'name': 'the sweep block carries a line after its total',
        'file': 'SAMPLE_RUN.md',
        'find': ' caught\n```\n\n## M1, the rollback window',
        'replace': ' caught\nsweep rc=0\n```\n\n## M1, the rollback window',
        'test': 'tests/test_experiments.py::test_the_sample_run_sweep_block_itemizes_every_entry_it_counts',
    },
    {
        'name': 'the provisioner pattern reads a string that holds the word',
        'file': 'scripts/check_infra_claims.py',
        'find': '    r\'(?m)^[ \\t]*(?:provisioner|connection)\'\n    r\'(?:[ \\t]*"[^"\\n]*"|[ \\t]+[^\\s"={]+)?\\s*\\{\')\n',
        'replace': "    r'(?m)(?<![\\w.])(?:provisioner|connection)\\b(?![ \\t]*=)[^\\n{=]*\\{')\n",
        'test': 'tests/test_experiments.py::test_the_infra_checker_reads_a_condition_in_any_order_and_an_output_by_its_value',
    },
    {
        'name': 'the locals reader counts a brace inside a heredoc',
        'file': 'scripts/check_infra_claims.py',
        'find': '                    i = _resume_at(skip, i, "locals reader")\n                    continue\n',
        'replace': '                    pass\n',
        'test': 'tests/test_experiments.py::test_the_infra_checker_reads_a_condition_in_any_order_and_an_output_by_its_value',
    },
    {
        'name': 'the M4 mismatch row count is taken on trust',
        'file': 'scripts/check_readme_numbers.py',
        'find': '    same("M4 manifest_mismatch_rows counts the corrupted rows",\n',
        'replace': '    (lambda *a: None)("M4 manifest_mismatch_rows counts the corrupted rows",\n',
        'test': 'tests/test_experiments.py::test_the_deriver_recomputes_each_summary_a_readme_figure_is_read_from',
    },
    {
        'name': 'the M6 cell count is taken on trust',
        'file': 'scripts/check_readme_numbers.py',
        'find': '    same("M6 cells is the number of rows", len(m6["rows"]),\n',
        'replace': '    (lambda *a: None)("M6 cells is the number of rows", len(m6["rows"]),\n',
        'test': 'tests/test_experiments.py::test_the_deriver_recomputes_each_summary_a_readme_figure_is_read_from',
    },
    {
        'name': 'the environment walk accepts the name spelled as a string',
        'file': 'tests/test_experiments.py',
        'find': '        if isinstance(node, ast.Constant) and (\n                node.value in _ENVIRONMENT_READERS\n',
        'replace': '        if False and isinstance(node, ast.Constant) and (\n                node.value in _ENVIRONMENT_READERS\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_each_spelling_of_the_read',
    },
    {
        'name': 'the environment walk accepts vars() of the os module',
        'file': 'tests/test_experiments.py',
        'find': '        if (isinstance(node, ast.Call) and _is_named(node.func, "vars")\n',
        'replace': '        if (False and isinstance(node, ast.Call) and _is_named(node.func, "vars")\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_each_spelling_of_the_read',
    },
    {
        'name': "the environment walk accepts the os module's __dict__",
        'file': 'tests/test_experiments.py',
        'find': '        if (isinstance(node, ast.Attribute) and node.attr == "__dict__"\n',
        'replace': '        if (False and isinstance(node, ast.Attribute) and node.attr == "__dict__"\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_each_spelling_of_the_read',
    },
    {
        'name': 'sys.modules is not read as a route to the os module',
        'file': 'tests/test_experiments.py',
        'find': '                and node.value.attr == "modules"))\n',
        'replace': '                and node.value.attr == "modules" and False))\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_each_spelling_of_the_read',
    },
    {
        'name': 'the environment walk does not read variable expansion',
        'file': 'tests/test_experiments.py',
        'find': '    n for n in dir(os.path) if "vars" in n} | {\n',
        'replace': '    n for n in dir(os.path) if False} | {\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_each_spelling_of_the_read',
    },
    {
        'name': 'an errored or timed-out test scores as caught',
        'file': 'scripts/mutation_suite.py',
        'find': '        caught = (proc is not None and proc.returncode == 1\n                  and re.search(r"\\d+ failed", proc.stdout) is not None)\n',
        'replace': '        caught = proc is None or proc.returncode != 0\n',
        'test': 'tests/test_experiments.py::test_the_sweep_scores_only_a_failed_test_as_caught',
    },
    {
        'name': "an entry's bytecode is not purged after its run",
        'file': 'scripts/mutation_suite.py',
        'find': '        restore_target(p, original)\n        purge_bytecode()\n        for left in set(ROOT.glob(".results_rebuild*")) - scratch_before:\n',
        'replace': '        restore_target(p, original)\n        for left in set(ROOT.glob(".results_rebuild*")) - scratch_before:\n',
        'test': 'tests/test_experiments.py::test_the_sweep_scores_only_a_failed_test_as_caught',
    },
    {
        'name': 'the sweep leaves the scratch tree an entry made',
        'file': 'scripts/mutation_suite.py',
        'find': '            shutil.rmtree(left, ignore_errors=True)\n    if sha(p) != before:\n',
        'replace': '            pass\n    if sha(p) != before:\n',
        'test': 'tests/test_experiments.py::test_the_sweep_scores_only_a_failed_test_as_caught',
    },
    {
        'name': 'the sweep starts after a failed repair',
        'file': 'scripts/mutation_suite.py',
        'find': '    if not repaired:\n        print("REFUSING TO START.")\n',
        'replace': '    if False:\n        print("REFUSING TO START.")\n',
        'test': 'tests/test_experiments.py::test_the_sweep_refuses_to_start_unless_ready_and_fails_on_a_miss',
    },
    {
        'name': 'the sweep starts on a dirty tree',
        'file': 'scripts/mutation_suite.py',
        'find': '    if not clean:\n        print("REFUSING TO START. The tree is dirty',
        'replace': '    if False:\n        print("REFUSING TO START. The tree is dirty',
        'test': 'tests/test_experiments.py::test_the_sweep_refuses_to_start_unless_ready_and_fails_on_a_miss',
    },
    {
        'name': 'the sweep starts on a red suite',
        'file': 'scripts/mutation_suite.py',
        'find': '    if not green:\n        print("REFUSING TO START. The suite is red',
        'replace': '    if False:\n        print("REFUSING TO START. The suite is red',
        'test': 'tests/test_experiments.py::test_the_sweep_refuses_to_start_unless_ready_and_fails_on_a_miss',
    },
    {
        'name': 'the sweep starts with a test that fails alone',
        'file': 'scripts/mutation_suite.py',
        'find': '    if alone:\n        print("REFUSING TO START. These tests',
        'replace': '    if False:\n        print("REFUSING TO START. These tests',
        'test': 'tests/test_experiments.py::test_the_sweep_refuses_to_start_unless_ready_and_fails_on_a_miss',
    },
    {
        'name': 'a sweep with a miss exits 0',
        'file': 'scripts/mutation_suite.py',
        'find': '    if missed:\n        sys.exit(1)\n',
        'replace': '    if missed:\n        pass\n',
        'test': 'tests/test_experiments.py::test_the_sweep_refuses_to_start_unless_ready_and_fails_on_a_miss',
    },
    {
        'name': 'gitleaks reads only the history',
        'file': 'scripts/security_scan.sh',
        'find': '  detect --no-git --source=/src --no-banner --redact --ignore-gitleaks-allow\n',
        'replace': '  detect --source=/src --no-banner --redact --ignore-gitleaks-allow\n',
        'test': 'tests/test_experiments.py::test_the_security_scan_reads_the_tree_and_lets_nothing_exempt_a_finding',
    },
    {
        'name': 'the history pass honors an inline gitleaks:allow',
        'file': 'scripts/security_scan.sh',
        'find': '  detect --source=/src --no-banner --redact --ignore-gitleaks-allow\nMASKS=()',
        'replace': '  detect --source=/src --no-banner --redact\nMASKS=()',
        'test': 'tests/test_experiments.py::test_the_security_scan_reads_the_tree_and_lets_nothing_exempt_a_finding',
    },
    {
        'name': 'the tree pass honors an inline gitleaks:allow',
        'file': 'scripts/security_scan.sh',
        'find': '  detect --no-git --source=/src --no-banner --redact --ignore-gitleaks-allow\n',
        'replace': '  detect --no-git --source=/src --no-banner --redact\n',
        'test': 'tests/test_experiments.py::test_the_security_scan_reads_the_tree_and_lets_nothing_exempt_a_finding',
    },
    {
        'name': 'the scan starts beside a file that exempts findings',
        'file': 'scripts/security_scan.sh',
        'find': '    echo "REFUSING TO SCAN: $f would exempt gitleaks findings" >&2\n    exit 1\n',
        'replace': '    :\n',
        'test': 'tests/test_experiments.py::test_the_security_scan_reads_the_tree_and_lets_nothing_exempt_a_finding',
    },
    {
        'name': 'the scan misses an exemption file that is a dangling symbolic link',
        'file': 'scripts/security_scan.sh',
        'find': '  if [ -e "$HERE/$f" -o -L "$HERE/$f" ]; then\n',
        'replace': '  if [ -e "$HERE/$f" ]; then\n',
        'test': 'tests/test_experiments.py::test_the_security_scan_reads_the_tree_and_lets_nothing_exempt_a_finding',
    },
    {
        'name': 'the stack reader skips a directory whose name ends in .terraform',
        'file': 'scripts/check_infra_claims.py',
        'find': '            and ".terraform" not in rel.split("/")]\n',
        'replace': '            and ".terraform/" not in rel]\n',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'a statement holding the text of a Deny is read as a Deny',
        'file': 'scripts/check_infra_claims.py',
        'find': '    found = list(_EFFECT_ARG.finditer(statement))\n    if not found:\n',
        'replace': '    if re.search(r\'(?<!\\w)effect\\s*=\\s*"Deny"\', statement):\n        return "Deny"\n    found = list(_EFFECT_ARG.finditer(statement))\n    if not found:\n',
        'test': 'tests/test_experiments.py::test_a_statement_effect_is_read_only_from_its_own_literal_argument',
    },
    {
        'name': "an effect inside a nested block is read as the statement's",
        'file': 'scripts/check_infra_claims.py',
        'find': '    if before.count("{") - before.count("}") != 1:\n',
        'replace': '    if False:\n',
        'test': 'tests/test_experiments.py::test_a_statement_effect_is_read_only_from_its_own_literal_argument',
    },
    {
        'name': 'the lifecycle rule is read by the presence of its parts',
        'file': 'scripts/check_infra_claims.py',
        'find': '    return found == [("terraform/modules/storage/main.tf", "artifacts",\n                      LIFECYCLE)]\n',
        'replace': '    return bool(found) and "noncurrent_version_expiration" in found[0][2] and \'status = "Enabled"\' in found[0][2]\n',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'a module source through a linked directory is read',
        'file': 'scripts/check_infra_claims.py',
        'find': '                if step.is_symlink():\n                    return False\n',
        'replace': '                if False:\n                    return False\n',
        'test': 'tests/test_experiments.py::test_a_module_behind_a_linked_directory_is_refused',
    },
    {
        'name': 'a module directory with no .tf of its own is accepted',
        'file': 'scripts/check_infra_claims.py',
        'find': '            if not any(posixpath.dirname(t) == where for t in _terraform_tf()):\n                return False\n',
        'replace': '            pass\n',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the provisioner pattern needs a space before a quoted label',
        'file': 'scripts/check_infra_claims.py',
        'find': '    r\'(?:[ \\t]*"[^"\\n]*"|[ \\t]+[^\\s"={]+)?\\s*\\{\')\n',
        'replace': '    r\'(?:[ \\t]+(?:"[^"\\n]*"|[^\\s"={]+))?[ \\t]*\\{\')\n',
        'test': 'tests/test_experiments.py::test_the_infra_checker_reads_a_condition_in_any_order_and_an_output_by_its_value',
    },
    {
        'name': 'the environment walk lets the os module be handed to a call',
        'file': 'tests/test_experiments.py',
        'find': '            if not names_only and any(_reaches_os(v, os_names) for v in values):\n',
        'replace': '            if False:\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_each_spelling_of_the_read',
    },
    {
        'name': 'the environment walk lets a dunder of the os module through',
        'file': 'tests/test_experiments.py',
        'find': '        if (isinstance(node, ast.Attribute) and node.attr.startswith("__")\n',
        'replace': '        if (False and isinstance(node, ast.Attribute) and node.attr.startswith("__")\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_each_spelling_of_the_read',
    },
    {
        'name': 'the environment walk knows only the os module',
        'file': 'tests/test_experiments.py',
        'find': '_OS_MODULES = ("os", "posix", "nt")\n',
        'replace': '_OS_MODULES = ("os",)\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_each_spelling_of_the_read',
    },
    {
        'name': 'the gitleaks capture takes the history report alone',
        'file': 'scripts/capture_scan.py',
        'find': '                 "reports": 2},\n',
        'replace': '                 "reports": 1},\n',
        'test': 'tests/test_experiments.py::test_the_scan_capture_refuses_rather_than_writing_a_reading_it_cannot_trust',
    },
    {
        'name': 'the gitleaks reading folds both passes into one count',
        'file': 'scripts/capture_scan.py',
        'find': '        "passes": {"history": len(history), "working_tree": len(tree)},\n',
        'replace': '        "passes": {"history": len(history) + len(tree), "working_tree": 0},\n',
        'test': 'tests/test_experiments.py::test_the_published_gitleaks_reading_publishes_no_date_it_cannot_check',
    },
    {
        'name': 'the published gitleaks recipe honors an inline allow on the tree pass',
        'file': 'SECURITY.md',
        'find': '  detect --no-git --source=/src --no-banner --redact --ignore-gitleaks-allow \\\n',
        'replace': '  detect --no-git --source=/src --no-banner --redact \\\n',
        'test': 'tests/test_experiments.py::test_the_published_gitleaks_reading_publishes_no_date_it_cannot_check',
    },
    {
        'name': 'the scan starts beside a file gitleaks exempts by name',
        'file': 'scripts/security_scan.sh',
        'find': '  printf \'%s\\n\' "$exempt" | sed \'s/^/  /\' >&2\n  exit 1\n',
        'replace': '  printf \'%s\\n\' "$exempt" | sed \'s/^/  /\' >&2\n',
        'test': 'tests/test_experiments.py::test_the_security_scan_reads_the_tree_and_lets_nothing_exempt_a_finding',
    },
    {
        'name': 'the exempt-name check reads the tree and not the history',
        'file': 'scripts/security_scan.sh',
        'find': '  commits="$(git -C "$HERE" rev-list --all)"\n  for c in $commits; do\n',
        'replace': '  commits=""\n  for c in $commits; do\n',
        'test': 'tests/test_experiments.py::test_the_security_scan_reads_the_tree_and_lets_nothing_exempt_a_finding',
    },
    {
        'name': 'the scan starts when the exempt-name check could not run',
        'file': 'scripts/security_scan.sh',
        'find': '  if [ "$rc" -ne 1 ]; then\n',
        'replace': '  if [ "$rc" -gt 999 ]; then\n',
        'test': 'tests/test_experiments.py::test_the_security_scan_reads_the_tree_and_lets_nothing_exempt_a_finding',
    },
    {
        'name': 'M2 trials per cell is taken on trust',
        'file': 'scripts/check_readme_numbers.py',
        'find': '    same("M2 trials_per_cell is every row\'s trials",\n',
        'replace': '    (lambda *a: None)("M2 trials_per_cell is every row\'s trials",\n',
        'test': 'tests/test_experiments.py::test_the_deriver_recomputes_each_summary_a_readme_figure_is_read_from',
    },
    {
        'name': 'the sweep scores a non-1 exit with a failure as caught',
        'file': 'scripts/mutation_suite.py',
        'find': '        caught = (proc is not None and proc.returncode == 1\n',
        'replace': '        caught = (proc is not None and proc.returncode != 0\n',
        'test': 'tests/test_experiments.py::test_the_sweep_scores_only_a_failed_test_as_caught',
    },
    {
        'name': 'the environment walk lets getattr take a computed name',
        'file': 'tests/test_experiments.py',
        'find': '                flag(call, "calls getattr with a name computed at runtime")\n',
        'replace': '                pass\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_lookups_by_a_computed_name_in_each_spelling_it_shows',
    },
    {
        'name': 'the environment walk lets getattr be passed as a value',
        'file': 'tests/test_experiments.py',
        'find': '                flag(node, "uses %s as a value" % node.id)\n',
        'replace': '                pass\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_each_spelling_of_the_read',
    },
    {
        'name': 'the environment walk lets globals, vars and eval be called',
        'file': 'tests/test_experiments.py',
        'find': '                flag(call, "calls %s, a lookup by a name it cannot read" % node.id)\n',
        'replace': '                pass\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_each_spelling_of_the_read',
    },
    {
        'name': 'the environment walk lets getattr fetch a lookup helper by its literal name',
        'file': 'tests/test_experiments.py',
        'find': '                    flag(call, "calls getattr for %r, a lookup by name" % (value,))\n',
        'replace': '                    pass\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_each_spelling_of_the_read',
    },
    {
        'name': 'the environment walk lets the module table and reflection helpers through',
        'file': 'tests/test_experiments.py',
        'find': '                flag(parent if isinstance(parent, ast.Call) else node,\n                     "reads .%s, a lookup by a name it cannot read" % node.attr)\n',
        'replace': '                pass\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_lookups_by_a_computed_name_in_each_spelling_it_shows',
    },
    {
        'name': 'the environment walk lets builtins.eval through',
        'file': 'tests/test_experiments.py',
        'find': '                flag(node, "reads builtins.%s" % node.attr)\n',
        'replace': '                pass\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_each_spelling_of_the_read',
    },
    {
        'name': 'the environment walk lets any dunder through',
        'file': 'tests/test_experiments.py',
        'find': '                flag(node, "reads the dunder %s, a namespace by another door" % node.attr)\n',
        'replace': '                pass\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_each_spelling_of_the_read',
    },
    {
        'name': 'the environment walk accepts a star import',
        'file': 'tests/test_experiments.py',
        'find': '                flag(node, "imports * from %s" % node.module)\n',
        'replace': '                pass\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_each_spelling_of_the_read',
    },
    {
        'name': 'the environment walk accepts an import of a name resolver from a module',
        'file': 'tests/test_experiments.py',
        'find': '                    or any("%s.%s" % (module, a.name) in _LOOKUP_MODULES for a in node.names)):\n                flag(node, "imports %s" % module)\n',
        'replace': '                    or any("%s.%s" % (module, a.name) in _LOOKUP_MODULES for a in node.names)):\n                pass\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_each_spelling_of_the_read',
    },
    {
        'name': 'the environment walk accepts an import of ctypes or pickle',
        'file': 'tests/test_experiments.py',
        'find': '                if alias.name.split(".")[0] in _LOOKUP_MODULES or alias.name in _LOOKUP_MODULES:\n                    flag(node, "imports %s" % alias.name)\n',
        'replace': '                if alias.name.split(".")[0] in _LOOKUP_MODULES or alias.name in _LOOKUP_MODULES:\n                    pass\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_each_spelling_of_the_read',
    },
    {
        'name': 'the environment walk accepts format fields from a computed string',
        'file': 'tests/test_experiments.py',
        'find': '            flag(call, "formats fields named by a string it cannot read")\n',
        'replace': '            pass\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_each_spelling_of_the_read',
    },
    {
        'name': "the environment walk accepts a class pattern's attribute names",
        'file': 'tests/test_experiments.py',
        'find': '            flag(node, "matches attributes by name in a class pattern")\n',
        'replace': '            pass\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_each_spelling_of_the_read',
    },
    {
        'name': 'the environment walk lets the os module be bound as a value',
        'file': 'tests/test_experiments.py',
        'find': '                offenders.append("%s uses the os module as a value" % rel)\n',
        'replace': '                pass\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_each_spelling_of_the_read',
    },
    {
        'name': 'the environment walk accepts an accessor in a dotted name',
        'file': 'tests/test_experiments.py',
        'find': '                or (isinstance(node.value, str)\n                    and re.fullmatch(',
        'replace': '                or (False and isinstance(node.value, str)\n                    and re.fullmatch(',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_each_spelling_of_the_read',
    },
    {
        'name': 'an allowed lookup that matches nothing in the tree is kept',
        'file': 'tests/test_experiments.py',
        'find': '    ("experiments/m5_governance.py", "_GateWatch.__exit__", "self.reg.__dict__"): 1,\n',
        'replace': '    ("experiments/m5_governance.py", "_GateWatch.__exit__", "self.reg.__dict__"): 1,\n    ("scripts/gone.py", "f", "vars(x)"): 1,\n',
        'test': 'tests/test_experiments.py::test_nothing_in_the_repository_reads_the_environment',
    },
    {
        'name': 'a heredoc in a policy document is read as policy',
        'file': 'scripts/check_infra_claims.py',
        'find': '    if re.search(r"<<-?[ \\t]*[\\"\']?[A-Za-z_]", chunk):\n',
        'replace': '    if False:\n',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'a heredoc in a policy document is read as policy (unit)',
        'file': 'scripts/check_infra_claims.py',
        'find': '    if re.search(r"<<-?[ \\t]*[\\"\']?[A-Za-z_]", chunk):\n',
        'replace': '    if False:\n',
        'test': 'tests/test_experiments.py::test_a_statement_effect_is_read_only_from_its_own_literal_argument',
    },
    {
        'name': 'a module source is resolved from terraform/ and not from its caller',
        'file': 'scripts/check_infra_claims.py',
        'find': '            base = (ROOT / rel).parent\n',
        'replace': '            base = ROOT / "terraform"\n',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'a nested module source is resolved from terraform/ (on disk)',
        'file': 'scripts/check_infra_claims.py',
        'find': '            base = (ROOT / rel).parent\n',
        'replace': '            base = ROOT / "terraform"\n',
        'test': 'tests/test_experiments.py::test_a_module_behind_a_linked_directory_is_refused',
    },
    {
        'name': "the exempt-name check reads git's quoted listing",
        'file': 'scripts/security_scan.sh',
        'find': '    git -C "$HERE" ls-tree -r -z --name-only "$c" | sed -z \'s|^|/src/|\' >> "$names"\n',
        'replace': '    git -C "$HERE" ls-tree -r --name-only "$c" | sed \'s|^|/src/|\' | tr \'\\n\' \'\\0\' >> "$names"\n',
        'test': 'tests/test_experiments.py::test_the_security_scan_reads_the_tree_and_lets_nothing_exempt_a_finding',
    },
    {
        'name': 'a history git cannot list lets the scan start',
        'file': 'scripts/security_scan.sh',
        'find': '  commits="$(git -C "$HERE" rev-list --all)"\n',
        'replace': '  commits="$(git -C "$HERE" rev-list --all || true)"\n',
        'test': 'tests/test_experiments.py::test_the_security_scan_reads_the_tree_and_lets_nothing_exempt_a_finding',
    },
    {
        'name': 'the published tree recipe mounts only scripts/',
        'file': 'SECURITY.md',
        'find': 'docker run --rm -v "$PWD:/src:ro" "${MASKS[@]}" -v /tmp/out:/out "$GITLEAKS" \\\n',
        'replace': 'docker run --rm -v "$PWD/scripts:/src:ro" "${MASKS[@]}" -v /tmp/out:/out "$GITLEAKS" \\\n',
        'test': 'tests/test_experiments.py::test_the_published_gitleaks_reading_publishes_no_date_it_cannot_check',
    },
    {
        'name': 'the capture recipe masks fewer directories than the script',
        'file': 'scripts/capture_scan.py',
        'find': '    MASKS=(); for d in .venv .git terraform/.terraform; do\n',
        'replace': '    MASKS=(); for d in .venv; do\n',
        'test': 'tests/test_experiments.py::test_the_published_gitleaks_reading_publishes_no_date_it_cannot_check',
    },
    {
        'name': 'the control plane resends to a region it holds an acknowledgement from',
        'file': 'registry/replicated.py',
        'find': '            if self.acked[r] != self.seq and \\\n',
        'replace': '            if True and \\\n',
        'test': 'tests/test_regions.py::test_the_control_plane_stops_resending_once_it_holds_the_acknowledgement',
    },
    {
        'name': "a replica acknowledges the message's sequence, not its own",
        'file': 'registry/replicated.py',
        'find': '            rep.receive(clock, *payload)\n            self.net.send(clock, dst, CONTROL, rep.seq)\n',
        'replace': '            rep.receive(clock, *payload)\n            self.net.send(clock, dst, CONTROL, payload[0])\n',
        'test': 'tests/test_regions.py::test_an_ordered_replica_acknowledges_the_sequence_it_holds',
    },
    {
        'name': 'a replicated rollback writes the pointer around the registry',
        'file': 'registry/replicated.py',
        'find': '        self.reg.rollback(clock, version, reason)\n',
        'replace': '        self.reg.desired = version\n',
        'test': 'tests/test_regions.py::test_a_replicated_rollback_goes_through_the_registry_and_its_audit_log',
    },
    {
        'name': 'a replicated rollback goes through the unsanctioned direct write',
        'file': 'registry/replicated.py',
        'find': '        self.reg.rollback(clock, version, reason)\n',
        'replace': '        self.reg.direct_write(clock, version)\n',
        'test': 'tests/test_regions.py::test_a_replicated_rollback_goes_through_the_registry_and_its_audit_log',
    },
    {
        'name': 'the loss draw is skipped on a link that is down',
        'file': 'fleet/network.py',
        'find': '        lost = self.rng.random() < self.loss\n        if lost or self.down(region, clock):\n',
        'replace': '        lost = (not self.down(region, clock)) and self.rng.random() < self.loss\n        if lost or self.down(region, clock):\n',
        'test': 'tests/test_regions.py::test_the_loss_draw_on_one_link_does_not_depend_on_another_being_down',
    },
    {
        'name': 'an M7 run reports itself converged whatever the fleet did',
        'file': 'experiments/m7_regions.py',
        'find': '        "converged_at_end": fleet.converged("v1"),\n',
        'replace': '        "converged_at_end": True,\n',
        'test': 'tests/test_regions.py::test_a_run_that_ends_inside_a_relapse_is_not_reported_converged',
    },
    {
        'name': 'an M7 run with no alert reports a missed convergence',
        'file': 'experiments/m7_regions.py',
        'find': '    if alert_clock is None:\n        return {"unmeasured": NO_ALERT}\n',
        'replace': '    if alert_clock is None:\n        return {"unmeasured": NO_CONVERGE}\n',
        'test': 'tests/test_regions.py::test_an_m7_run_with_no_alert_reports_why_and_no_figures',
    },
    {
        'name': 'the three-region verdict is read from the one-region run',
        'file': 'experiments/m7_regions.py',
        'find': '                          "three_regions": matches_m1(three, m1)},\n',
        'replace': '                          "three_regions": matches_m1(one, m1)},\n',
        'test': 'tests/test_regions.py::test_each_published_m1_verdict_comes_from_the_run_it_names',
    },
    {
        'name': 'an inline trivy suppression is not looked for',
        'file': 'scripts/check_infra_claims.py',
        'find': '_TRIVY_SKIP = re.compile(r"(?i)(?:trivy|tfsec)\\s*:\\s*ignore")\n',
        'replace': '_TRIVY_SKIP = re.compile(r"(?!x)x")\n',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'a trivy ignore list or config in the tree is not looked for',
        'file': 'scripts/check_infra_claims.py',
        'find': '    for pattern in _TRIVY_SETTINGS:\n',
        'replace': '    for pattern in ():\n',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the public-access block is not read',
        'file': 'scripts/check_infra_claims.py',
        'find': '    for flag in ("block_public_acls", "block_public_policy", "ignore_public_acls",\n                 "restrict_public_buckets"):\n',
        'replace': '    for flag in ():\n',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'point-in-time recovery and tag immutability are not read',
        'file': 'scripts/check_infra_claims.py',
        'find': '    tables = _hcl_blocks(body, "resource", "aws_dynamodb_table")\n',
        'replace': '    return True\n    tables = _hcl_blocks(body, "resource", "aws_dynamodb_table")\n',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the environment walk knows builtins only by its own name',
        'file': 'tests/test_experiments.py',
        'find': '        if isinstance(node, ast.Import) for alias in node.names\n        if alias.name == "builtins"}\n',
        'replace': '        if isinstance(node, ast.Import) for alias in node.names\n        if alias.name == "builtins" and not alias.asname}\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_each_spelling_of_the_read',
    },
    {
        'name': 'the environment walk lets the builtins module be bound as a value',
        'file': 'tests/test_experiments.py',
        'find': '            flag(node, "uses the builtins module as a value")\n',
        'replace': '            pass\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_each_spelling_of_the_read',
    },
    {
        'name': 'the environment walk imports a module it does not list',
        'file': 'tests/test_experiments.py',
        'find': '                    found.append("%s: the module %s is not on the import list"\n                                 % (rel, alias.name))\n',
        'replace': '                    pass\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_module_or_attribute_it_does_not_list',
    },
    {
        'name': 'the environment walk imports from a module it does not list',
        'file': 'tests/test_experiments.py',
        'find': '                found.append("%s: from %s, a module not on the import list"\n                             % (rel, module))\n',
        'replace': '                pass\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_module_or_attribute_it_does_not_list',
    },
    {
        'name': 'the environment walk imports a name a listed module does not list',
        'file': 'tests/test_experiments.py',
        'find': '                    found.append("%s: %s from %s is not on the import list"\n                                 % (rel, alias.name, module))\n',
        'replace': '                    pass\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_module_or_attribute_it_does_not_list',
    },
    {
        'name': 'the environment walk reads an attribute a listed module does not list',
        'file': 'tests/test_experiments.py',
        'find': '            return ["%s: %s.%s is not on the import list" % (rel, module, up.attr)]\n',
        'replace': '            return []\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_module_or_attribute_it_does_not_list',
    },
    {
        'name': 'the environment walk lets a listed module be used as a value',
        'file': 'tests/test_experiments.py',
        'find': '        return ["%s uses the module %s as a value" % (rel, module)]\n',
        'replace': '        return []\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_module_or_attribute_it_does_not_list',
    },
    {
        'name': 'the environment walk takes a standard module out of one of its own',
        'file': 'tests/test_experiments.py',
        'find': '                        found.append("%s imports the module %s out of %s"\n                                     % (rel, alias.name, module or "."))\n',
        'replace': '                        pass\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_module_or_attribute_it_does_not_list',
    },
    {
        'name': 'the environment walk lets getattr read any literal name on a listed module',
        'file': 'tests/test_experiments.py',
        'find': '    return (_trusted(call.func, "getattr") and literal\n            and call.args[1].value in _IMPORTS_ALLOWED[module])\n',
        'replace': '    return _trusted(call.func, "getattr") and literal\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_module_or_attribute_it_does_not_list',
    },
    {
        'name': 'an allowed lookup is taken in any function of its file',
        'file': 'tests/test_experiments.py',
        'find': '        if key in _LOOKUPS_ALLOWED:\n            if used is not None:\n',
        'replace': '        if key in _LOOKUPS_ALLOWED or any(k[0] == rel and k[2] == key[2]\n                                          for k in _LOOKUPS_ALLOWED):\n            if used is not None:\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_lookups_by_a_computed_name_in_each_spelling_it_shows',
    },
    {
        'name': 'an allowed lookup copied within its function is taken',
        'file': 'tests/test_experiments.py',
        'find': '    assert "admit" not in vars(reg)\n    with m5._GateWatch(reg):\n',
        'replace': '    assert "admit" not in vars(reg)\n    assert "admit" not in vars(reg)\n    with m5._GateWatch(reg):\n',
        'test': 'tests/test_experiments.py::test_nothing_in_the_repository_reads_the_environment',
    },
    {
        'name': 'the environment walk does not bind os taken from another module',
        'file': 'tests/test_experiments.py',
        'find': '            elif isinstance(node, ast.ImportFrom):\n                for alias in node.names:\n                    if alias.name in _OS_MODULES:\n                        names.add(alias.asname or alias.name)\n',
        'replace': '',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_each_spelling_of_the_read',
    },
    {
        'name': 'the environment walk refuses a chained exception',
        'file': 'tests/test_experiments.py',
        'find': '                           "__cause__", "__context__", "__type_params__"})\n',
        'replace': '                           "__context__", "__type_params__"})\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_each_spelling_of_the_read',
    },
    {
        'name': "the environment walk refuses the parent's constructor",
        'file': 'tests/test_experiments.py',
        'find': '                    and not (node.attr in _SUPER_DUNDERS and isinstance(node.value, ast.Call)\n',
        'replace': '                    and not (False and isinstance(node.value, ast.Call)\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_each_spelling_of_the_read',
    },
    {
        'name': 'a brace in a string before an effect counts as nesting',
        'file': 'scripts/check_infra_claims.py',
        'find': '    before = _string_braces_masked(statement)[:found[0].start()]\n',
        'replace': '    before = statement[:found[0].start()]\n',
        'test': 'tests/test_experiments.py::test_a_statement_effect_is_read_only_from_its_own_literal_argument',
    },
    {
        'name': 'a brace in a string ends a statement',
        'file': 'scripts/check_infra_claims.py',
        'find': '    for m in re.finditer(r"(?<!\\w)statement\\s*\\{", masked):\n        end = _closing_brace(masked, m.end() - 1)\n',
        'replace': '    for m in re.finditer(r"(?<!\\w)statement\\s*\\{", masked):\n        end = _closing_brace(chunk, m.end() - 1)\n',
        'test': 'tests/test_experiments.py::test_a_statement_effect_is_read_only_from_its_own_literal_argument',
    },
    {
        'name': 'statements are read past the end of their document',
        'file': 'scripts/check_infra_claims.py',
        'find': '        chunk, masked = chunk[:end + 1], masked[:end + 1]\n',
        'replace': '        pass\n',
        'test': 'tests/test_experiments.py::test_a_statement_effect_is_read_only_from_its_own_literal_argument',
    },
    {
        'name': 'a brace in a string ends a nested block',
        'file': 'scripts/check_infra_claims.py',
        'find': '    masked = _string_braces_masked(body)\n    # The forms `NAME {` and `NAME = {` are the same block. HCL writes a\n',
        'replace': '    masked = body\n    # The forms `NAME {` and `NAME = {` are the same block. HCL writes a\n',
        'test': 'tests/test_experiments.py::test_a_statement_effect_is_read_only_from_its_own_literal_argument',
    },
    {
        'name': 'the public-access block may be on any bucket',
        'file': 'scripts/check_infra_claims.py',
        'find': '            r"(?m)^\\s*bucket\\s*=\\s*aws_s3_bucket\\.artifacts\\.id\\s*$", blocks[0][1]):\n',
        'replace': '            r"(?m)^\\s*bucket\\s*=", blocks[0][1]):\n',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the published tree recipe masks scripts/ after its loop',
        'file': 'SECURITY.md',
        'find': '  [ -d "$d" ] && MASKS+=(--tmpfs "/src/$d:ro"); done\n',
        'replace': '  [ -d "$d" ] && MASKS+=(--tmpfs "/src/$d:ro"); done\nMASKS+=(--tmpfs "/src/scripts:ro")\n',
        'test': 'tests/test_experiments.py::test_the_published_gitleaks_reading_publishes_no_date_it_cannot_check',
    },
    {
        'name': "the namespace's Pod Security version may be any",
        'file': 'scripts/check_infra_claims.py',
        'find': '           not in (None, "latest") for label in ("enforce", "audit", "warn")):\n',
        'replace': '           not in (None, "latest") for label in ()):\n',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'an unmeasured M7 row publishes zero relapses',
        'file': 'experiments/m7_regions.py',
        'find': '                    "relapse_frames": None, "replica_relapses": None,\n',
        'replace': '                    "relapse_frames": 0, "replica_relapses": 0,\n',
        'test': 'tests/test_regions.py::test_an_unconverged_m7_run_reports_why_and_no_figures',
    },
    {
        'name': 'the relapse count skips the frames that align the run to a window',
        'file': 'experiments/m7_regions.py',
        'find': '    while fleet.clock % WINDOW:\n        tick()\n        relapse_frames += sum(1 for r in fleet.robots if r.version == "v2")\n',
        'replace': '    while fleet.clock % WINDOW:\n        tick()\n        pass\n',
        'test': 'tests/test_regions.py::test_the_relapse_count_is_every_frame_a_robot_ran_the_bad_model_after_converging',
    },
    {
        'name': 'the relapse count reads robots and not frames',
        'file': 'experiments/m7_regions.py',
        'find': '    for _ in range(horizon):\n        tick()\n        relapse_frames += sum(1 for r in fleet.robots if r.version == "v2")\n',
        'replace': '    for _ in range(horizon):\n        tick()\n        relapse_frames += any(r.version == "v2" for r in fleet.robots)\n',
        'test': 'tests/test_regions.py::test_the_relapse_count_is_every_frame_a_robot_ran_the_bad_model_after_converging',
    },
    {
        'name': 'an M7 run with no baseline reports a missing alert',
        'file': 'experiments/m7_regions.py',
        'find': '        return {"unmeasured": NO_BASELINE}\n',
        'replace': '        return {"unmeasured": NO_ALERT}\n',
        'test': 'tests/test_regions.py::test_an_m7_run_with_no_baseline_reports_that_reason',
    },
    {
        'name': 'the deriver reads an M7 row with no figures',
        'file': 'scripts/check_readme_numbers.py',
        'find': '            if r.get("unmeasured"):\n                raise SystemExit(\n                    "check_readme_numbers.py: an M7 %s row reports no figures (%s). "\n',
        'replace': '            if False:\n                raise SystemExit(\n                    "check_readme_numbers.py: an M7 %s row reports no figures (%s). "\n',
        'test': 'tests/test_regions.py::test_the_deriver_refuses_an_m7_row_with_no_figures',
    },
    {
        'name': 'run_all rewrites results/ for an argument it does not know',
        'file': 'scripts/run_all.py',
        'find': '    elif not args:\n        main()\n',
        'replace': '    else:\n        main()\n    if False:\n        pass\n',
        'test': 'tests/test_regions.py::test_run_all_refuses_an_argument_it_does_not_know',
    },
    {
        'name': 'an escaped interpolation in a string is read as one',
        'file': 'scripts/check_infra_claims.py',
        'find': '            elif text.startswith("$${", i) or text.startswith("%%{", i):\n',
        'replace': '            elif False:\n',
        'test': 'tests/test_experiments.py::test_a_statement_effect_is_read_only_from_its_own_literal_argument',
    },
    {
        'name': 'an escaped directive in a string is read as one',
        'file': 'scripts/check_infra_claims.py',
        'find': '            elif text.startswith("$${", i) or text.startswith("%%{", i):\n',
        'replace': '            elif text.startswith("$${", i):\n',
        'test': 'tests/test_experiments.py::test_a_statement_effect_is_read_only_from_its_own_literal_argument',
    },
    {
        'name': 'a template directive in a string is read as text',
        'file': 'scripts/check_infra_claims.py',
        'find': '            elif text.startswith("${", i) or text.startswith("%{", i):\n',
        'replace': '            elif text.startswith("${", i):\n',
        'test': 'tests/test_experiments.py::test_a_statement_effect_is_read_only_from_its_own_literal_argument',
    },
    {
        'name': 'the environment walk lets a standard module be read off one of its own',
        'file': 'tests/test_experiments.py',
        'find': '                    found.append("%s: %s is a standard module reached through %s"\n                                 % (rel, up.attr, ast.unparse(at)))\n',
        'replace': '                    pass\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_module_or_attribute_it_does_not_list',
    },
    {
        'name': 'the environment walk forgets an own package bound by a plain import',
        'file': 'tests/test_experiments.py',
        'find': '                    own[name] = max(own.get(name, 0),\n                                    0 if alias.asname else alias.name.count("."))\n',
        'replace': '                    pass\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_module_or_attribute_it_does_not_list',
    },
    {
        'name': 'the environment walk forgets an own module bound by a from-import',
        'file': 'tests/test_experiments.py',
        'find': '                    own.setdefault(alias.asname or alias.name, 0)\n',
        'replace': '                    pass\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_module_or_attribute_it_does_not_list',
    },
    {
        'name': "an M7 row's Converge reads the whole window",
        'file': 'experiments/m7_regions.py',
        'find': '"converge": w["converge"],',
        'replace': '"converge": w["total"],',
        'test': 'tests/test_regions.py::test_a_row_reports_each_figure_of_the_run_it_was_given',
    },
    {
        'name': "an M7 row's robots column reads frames",
        'file': 'experiments/m7_regions.py',
        'find': '"robots_that_ran_bad_model": r["robots_that_ran_bad_model"],',
        'replace': '"robots_that_ran_bad_model": r["relapse_frames"],',
        'test': 'tests/test_regions.py::test_a_row_reports_each_figure_of_the_run_it_was_given',
    },
    {
        'name': "an M7 row takes the largest region's relapses",
        'file': 'experiments/m7_regions.py',
        'find': '"replica_relapses": sum(r["replica_relapses"].values()),',
        'replace': '"replica_relapses": max(r["replica_relapses"].values()),',
        'test': 'tests/test_regions.py::test_a_row_adds_the_relapses_of_every_region',
    },
    {
        'name': 'the M7 loss sweep runs on zero-latency links',
        'file': 'experiments/m7_regions.py',
        'find': 'row(run(latency=SWEEP_LATENCY, loss=p), loss=p)',
        'replace': 'row(run(latency=0, loss=p), loss=p)',
        'test': 'tests/test_regions.py::test_each_sweep_runs_on_the_knobs_its_rows_and_inputs_name',
    },
    {
        'name': 'the M7 arrival-order rows run ordered replicas',
        'file': 'experiments/m7_regions.py',
        'find': 'row(run(latency=l, promote_delay=d, ordered=o),',
        'replace': 'row(run(latency=l, promote_delay=d),',
        'test': 'tests/test_regions.py::test_each_sweep_runs_on_the_knobs_its_rows_and_inputs_name',
    },
    {
        'name': 'an M7 run resends at an interval the inputs do not publish',
        'file': 'experiments/m7_regions.py',
        'find': 'retry_every=RETRY_EVERY, horizon=HORIZON):',
        'replace': 'retry_every=31, horizon=HORIZON):',
        'test': 'tests/test_regions.py::test_each_sweep_runs_on_the_knobs_its_rows_and_inputs_name',
    },
    {
        'name': 'M7 compares itself with an unmeasured M1',
        'file': 'experiments/m7_regions.py',
        'find': 'if r.get("unmeasured") or m1.get("unmeasured"):',
        'replace': 'if r.get("unmeasured"):',
        'test': 'tests/test_regions.py::test_the_comparison_with_m1_is_no_when_m1_was_not_measured',
    },
    {
        'name': 'an M7 run ignores its fleet seed',
        'file': 'experiments/m7_regions.py',
        'find': 'Fleet(n_robots, seed=fleet_seed, poll_every=poll_every)',
        'replace': 'Fleet(n_robots, seed=900, poll_every=poll_every)',
        'test': 'tests/test_regions.py::test_another_fleet_seed_changes_what_happened',
    },
    {
        'name': 'an acknowledgement is never lost',
        'file': 'fleet/network.py',
        'find': 'lost = self.rng.random() < self.loss\n',
        'replace': 'lost = self.rng.random() < self.loss and src == CONTROL\n',
        'test': 'tests/test_regions.py::test_a_message_from_a_region_meets_the_loss_draw_too',
    },
    {
        'name': 'a resend does not restart the resend interval',
        'file': 'registry/replicated.py',
        'find': '                    clock - self.last_sent[r] >= self.retry_every:\n                self._send(clock, r)',
        'replace': '                    clock - self.last_sent[r] >= self.retry_every:\n                self.net.send(clock, CONTROL, r, (self.seq, self.reg.desired))',
        'test': 'tests/test_regions.py::test_a_region_that_stays_behind_is_resent_to_once_an_interval',
    },
    {
        'name': 'messages due in one frame arrive in reverse send order',
        'file': 'fleet/network.py',
        'find': 'for dst, src, payload in self.queue.pop(due):',
        'replace': 'for dst, src, payload in reversed(self.queue.pop(due)):',
        'test': 'tests/test_regions.py::test_messages_are_delivered_by_due_frame_and_in_send_order_within_one',
    },
    {
        'name': 'messages are taken from due frames in no order',
        'file': 'fleet/network.py',
        'find': 'for due in sorted(d for d in self.queue if d <= clock):',
        'replace': 'for due in [d for d in self.queue if d <= clock]:',
        'test': 'tests/test_regions.py::test_messages_are_delivered_by_due_frame_and_in_send_order_within_one',
    },
    {
        'name': 'the label gate reads claim rows from README.md too',
        'file': 'scripts/mutation_suite.py',
        'find': '    for line in claims.splitlines():\n        if not line.startswith("|") or "test_" not in line:\n',
        'replace': '    for line in readme.splitlines():\n        if not line.startswith("|") or "test_" not in line:\n',
        'test': 'tests/test_experiments.py::test_the_label_gate_reads_claim_rows_from_claims_md_alone',
    },
    {
        'name': 'the label gate keys a test by its name alone',
        'file': 'scripts/mutation_suite.py',
        'find': 'covered = {key(pathlib.PurePosixPath(m["test"].split("::")[0]).name,\n                   m["test"].split("::")[-1]) for m in MUTATIONS}',
        'replace': 'covered = {key(None, m["test"].split("::")[-1]) for m in MUTATIONS}',
        'test': 'tests/test_experiments.py::test_the_label_gate_tells_two_tests_of_one_name_apart',
    },
    {
        'name': "the root module's toggles are read by their first word",
        'file': 'scripts/check_infra_claims.py',
        'find': '    if not (_whole(calls.get("identity", ""), "create_overpermissive_role",\n',
        'replace': '    if False and (_whole(calls.get("identity", ""), "create_overpermissive_role",\n',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': "the endpoint's public flag may be any expression of the variable",
        'file': 'scripts/check_infra_claims.py',
        'find': '            and _whole(eks[0][1], "endpoint_public_access", "length(var.public_access_cidrs) > 0")\n',
        'replace': '            and True\n',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the endpoint may turn private access off',
        'file': 'scripts/check_infra_claims.py',
        'find': '            and _whole(eks[0][1], "endpoint_private_access", "true"))\n',
        'replace': '            and True)\n',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the cluster may be handed any key',
        'file': 'scripts/check_infra_claims.py',
        'find': '            and _whole(calls.get("cluster", ""), "kms_key_arn", "module.storage.kms_key_arn"))\n',
        'replace': '            and True)\n',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'a subnet flag is refused only when it is the bare word true',
        'file': 'scripts/check_infra_claims.py',
        'find': '        if any(v != "false" for v in values):\n',
        'replace': '        if any(v == "true" for v in values):\n',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the control-plane log types may leave out audit and api',
        'file': 'scripts/check_infra_claims.py',
        'find': '    return {\'"api"\', \'"audit"\'} <= {t.strip() for t in m.group(1).split(",")}\n',
        'replace': '    return len([t for t in m.group(1).split(",") if t.strip()]) > 0\n',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the flow log may record rejected traffic only',
        'file': 'scripts/check_infra_claims.py',
        'find': '            and _whole(logs[0][1], "traffic_type", \'"ALL"\')\n',
        'replace': '            and True\n',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'a manifest below k8s/ goes unread',
        'file': 'scripts/check_infra_claims.py',
        'find': '    return _manifests_sit_where_the_checks_read() and _every_read_container_is_hardened()\n',
        'replace': '    return _every_read_container_is_hardened()\n',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the label gate exempts a labeled row in README.md',
        'file': 'scripts/mutation_suite.py',
        'find': '        1 for line in claims.splitlines()\n',
        'replace': '        1 for line in readme.splitlines()\n',
        'test': 'tests/test_experiments.py::test_the_label_gate_reads_claim_rows_from_claims_md_alone',
    },
    {
        'name': "CI's trivy gate fetches the checks of the day",
        'file': '.github/workflows/ci.yml',
        'find': 'config /src --quiet --skip-check-update --exit-code 1 --severity CRITICAL,HIGH,MEDIUM',
        'replace': 'config /src --quiet --exit-code 1 --severity CRITICAL,HIGH,MEDIUM',
        'test': 'tests/test_experiments.py::test_each_published_trivy_run_applies_the_checks_built_into_the_pinned_image',
    },
    {
        'name': "the scan script's trivy run fetches the checks of the day",
        'file': 'scripts/security_scan.sh',
        'find': '"$TRIVY" config /src --quiet --skip-check-update\ndocker run',
        'replace': '"$TRIVY" config /src --quiet\ndocker run',
        'test': 'tests/test_experiments.py::test_each_published_trivy_run_applies_the_checks_built_into_the_pinned_image',
    },
    {
        'name': 'the published trivy recipe fetches the checks of the day',
        'file': 'SECURITY.md',
        'find': '  config /src --quiet --skip-check-update --format json --output /out/trivy.json',
        'replace': '  config /src --quiet --format json --output /out/trivy.json',
        'test': 'tests/test_experiments.py::test_each_published_trivy_run_applies_the_checks_built_into_the_pinned_image',
    },
    {
        'name': "the capture's trivy recipe fetches the checks of the day",
        'file': 'scripts/capture_scan.py',
        'find': '      config /src -q --skip-check-update --format json --output /out/trivy.json',
        'replace': '      config /src -q --format json --output /out/trivy.json',
        'test': 'tests/test_experiments.py::test_each_published_trivy_run_applies_the_checks_built_into_the_pinned_image',
    },
    {
        'name': "a lock entry's recorded constraint goes unread",
        'file': 'scripts/check_infra_claims.py',
        'find': '        if recorded != [want.group(1)]:\n',
        'replace': '        if False:\n',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'a lock entry with no recorded constraint passes',
        'file': 'scripts/check_infra_claims.py',
        'find': '        if recorded != [want.group(1)]:\n',
        'replace': '        if recorded and recorded != [want.group(1)]:\n',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the string scanner reads the escape $${ as an interpolation',
        'file': 'scripts/check_infra_claims.py',
        'find': '            elif text.startswith("$${", j) or text.startswith("%%{", j):\n                j += 3\n',
        'replace': '            elif False:\n                j += 3\n',
        'test': 'tests/test_experiments.py::test_an_hcl_string_ends_where_terraform_ends_it',
    },
    {
        'name': 'the string scanner does not know a template directive',
        'file': 'scripts/check_infra_claims.py',
        'find': '            elif text.startswith("${", j) or text.startswith("%{", j):\n                stack.append(0)\n',
        'replace': '            elif text.startswith("${", j):\n                stack.append(0)\n',
        'test': 'tests/test_experiments.py::test_an_hcl_string_ends_where_terraform_ends_it',
    },
    {
        'name': 'the comment blanker ends a string at its first inner quote',
        'file': 'scripts/check_infra_claims.py',
        'find': '            j = _string_end(text, i, spans)\n',
        'replace': '            j = (text.find(\'"\', i + 1) + 1) or n\n',
        'test': 'tests/test_experiments.py::test_an_hcl_string_ends_where_terraform_ends_it',
    },
    {
        'name': 'the block reader ends a string at its first inner quote',
        'file': 'scripts/check_infra_claims.py',
        'find': '            if c == \'"\':\n                i = _string_end(body, i)\n                continue\n            elif c == "#"',
        'replace': '            if c == \'"\':\n                i = (body.find(\'"\', i + 1) + 1) or len(body)\n                continue\n            elif c == "#"',
        'test': 'tests/test_experiments.py::test_an_hcl_string_ends_where_terraform_ends_it',
    },
    {
        'name': 'the locals reader ends a string at its first inner quote',
        'file': 'scripts/check_infra_claims.py',
        'find': '            if body[i] == \'"\':\n                i = _string_end(body, i)\n                continue\n',
        'replace': '            if body[i] == \'"\':\n                i = (body.find(\'"\', i + 1) + 1) or len(body)\n                continue\n',
        'test': 'tests/test_experiments.py::test_an_hcl_string_ends_where_terraform_ends_it',
    },
    {
        'name': 'a resources list followed by an operator is read as the list',
        'file': 'scripts/check_infra_claims.py',
        'find': '    if m is None or len(assigned) != 1:\n        raise ValueError("unreadable resources expression")\n',
        'replace': '    if m is None and False:\n        raise ValueError("unreadable resources expression")\n    m = m or re.search(r"(?<!\\w)resources\\s*=\\s*\\[([^\\]]*)\\]", statement)\n',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'an actions list followed by an operator is read as the list',
        'file': 'scripts/check_infra_claims.py',
        'find': '            if chunk[end + 1:len(chunk) if eol == -1 else eol].strip():\n',
        'replace': '            if False:\n',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': "a role's inline policy is read by its prefix",
        'file': 'scripts/check_infra_claims.py',
        'find': '            if label != name or not _whole(\n                    block, "policy", "data.aws_iam_policy_document.%s.json" % name):\n',
        'replace': '            if label != name or ("data.aws_iam_policy_document.%s.json" % name) not in block:\n',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': "a role's trust document is read by its prefix",
        'file': 'scripts/check_infra_claims.py',
        'find': '            key = re.fullmatch(r\'data\\.aws_iam_policy_document\\.assume\\["([^"]+)"\\]\\.json\',\n                               ref.group(1).strip())\n',
        'replace': '            key = re.search(r\'assume\\[\\s*"([^"]+)"\\s*\\]\', ref.group(1))\n',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'bucket versioning is read by its prefix',
        'file': 'scripts/check_infra_claims.py',
        'find': '            and _whole(chunk, "status", \'"Enabled"\'))\n',
        'replace': '            and \'status = "Enabled"\' in chunk)\n',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': "the bucket's encryption algorithm is read by its prefix",
        'file': 'scripts/check_infra_claims.py',
        'find': '            and _whole(chunk, "sse_algorithm", \'"aws:kms"\'))\n',
        'replace': '            and \'"aws:kms"\' in chunk)\n',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'a table replica goes unread',
        'file': 'scripts/check_infra_claims.py',
        'find': '            if _inner_blocks(block, "replica"):\n                return False\n',
        'replace': '            if False:\n                return False\n',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the plain-HTTP Deny may carry a second condition',
        'file': 'scripts/check_infra_claims.py',
        'find': '            if _conditions(st) != [("Bool", "aws:SecureTransport",\n                                    frozenset({"false"}))]:\n',
        'replace': '            if ("Bool", "aws:SecureTransport", frozenset({"false"})) not in _conditions(st):\n',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the image repository may use any key',
        'file': 'scripts/check_infra_claims.py',
        'find': '            and _whole(enc[0], "kms_key", "aws_kms_key.this.arn"))\n',
        'replace': '            )\n',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'an argument may branch anywhere in the stack',
        'file': 'scripts/check_infra_claims.py',
        'find': '    return seen == _BRANCHES_ALLOWED\n',
        'replace': '    return True\n',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the walk lets a class body import',
        'file': 'tests/test_experiments.py',
        'find': '            if isinstance(up, ast.ClassDef):\n                found.append("%s imports inside the class body of %s" % (rel, up.name))\n',
        'replace': '            if False:\n                found.append("%s imports inside the class body of %s" % (rel, up.name))\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_modules_reached_off_other_objects_and_strings_evaluated_by_name',
    },
    {
        'name': 'a module reached off an untracked object goes unread',
        'file': 'tests/test_experiments.py',
        'find': '        if (isinstance(node, ast.Attribute) and node.attr in _MODULE_HOPS\n                and isinstance(node.ctx, ast.Load)):\n',
        'replace': '        if (False and isinstance(node, ast.Attribute) and node.attr in _MODULE_HOPS\n                and isinstance(node.ctx, ast.Load)):\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_modules_reached_off_other_objects_and_strings_evaluated_by_name',
    },
    {
        'name': 'a module reached off an untracked object is not held to its entry',
        'file': 'tests/test_experiments.py',
        'find': '            if node.attr in _IMPORTS_ALLOWED:\n                found += _module_chain(node.attr, node, parents, rel)\n',
        'replace': '            if node.attr in _IMPORTS_ALLOWED:\n                pass\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_modules_reached_off_other_objects_and_strings_evaluated_by_name',
    },
    {
        'name': 'a method named like a trusted builtin is trusted',
        'file': 'tests/test_experiments.py',
        'find': '    return ((isinstance(func, ast.Name) and func.id == wanted)\n            or (wanted in ("setattr", "delattr") and isinstance(func, ast.Attribute)\n',
        'replace': '    return ((isinstance(func, (ast.Name, ast.Attribute)) and getattr(func, "id", getattr(func, "attr", None)) == wanted)\n            or (wanted in ("setattr", "delattr") and isinstance(func, ast.Attribute)\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_modules_reached_off_other_objects_and_strings_evaluated_by_name',
    },
    {
        'name': 'a file may rebind a name the walk trusts',
        'file': 'tests/test_experiments.py',
        'find': '        if bound_name in _NAMING_CALLS:\n',
        'replace': '        if bound_name in ():\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_modules_reached_off_other_objects_and_strings_evaluated_by_name',
    },
    {
        'name': 'the walk lets pytest evaluate a condition string',
        'file': 'tests/test_experiments.py',
        'find': '            flag(node, "hands pytest a condition string, which it evaluates")\n',
        'replace': '            pass\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_modules_reached_off_other_objects_and_strings_evaluated_by_name',
    },
    {
        'name': 'the walk lets string annotations be evaluated',
        'file': 'tests/test_experiments.py',
        'find': '        if ((isinstance(node, ast.keyword) and node.arg == "eval_str")\n',
        'replace': '        if ((isinstance(node, ast.keyword) and node.arg == "eval_str" and False)\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_modules_reached_off_other_objects_and_strings_evaluated_by_name',
    },
    {
        'name': 'the walk lets a code object be rebuilt',
        'file': 'tests/test_experiments.py',
        'find': '        if isinstance(node, ast.keyword) and (node.arg or "").startswith("co_"):\n',
        'replace': '        if False:\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_modules_reached_off_other_objects_and_strings_evaluated_by_name',
    },
    {
        'name': 'the walk lets pytest plugins be named',
        'file': 'tests/test_experiments.py',
        'find': '        if isinstance(node, ast.Name) and node.id == "pytest_plugins":\n',
        'replace': '        if False:\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_modules_reached_off_other_objects_and_strings_evaluated_by_name',
    },
    {
        'name': 'the walk lets monkeypatch import a target by string',
        'file': 'tests/test_experiments.py',
        'find': '            flag(node, "names its target by a string, which is imported by name")\n',
        'replace': '            pass\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_modules_reached_off_other_objects_and_strings_evaluated_by_name',
    },
    {
        'name': 'the walk lets .format be taken as a value',
        'file': 'tests/test_experiments.py',
        'find': '        elif isinstance(node, ast.Attribute) and node.attr == "format" and call is None:\n',
        'replace': '        elif False:\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_modules_reached_off_other_objects_and_strings_evaluated_by_name',
    },
    {
        'name': 'the walk lets a dunder be assigned',
        'file': 'tests/test_experiments.py',
        'find': '            if (node.attr.startswith("__") and node.attr.endswith("__")\n                    and not isinstance(node.ctx, ast.Load)):\n',
        'replace': '            if (False and node.attr.startswith("__")\n                    and not isinstance(node.ctx, ast.Load)):\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_modules_reached_off_other_objects_and_strings_evaluated_by_name',
    },
    {
        'name': 'the walk lets a positional class pattern match',
        'file': 'tests/test_experiments.py',
        'find': '        if isinstance(node, ast.MatchClass) and (node.kwd_attrs or node.patterns):\n',
        'replace': '        if isinstance(node, ast.MatchClass) and node.kwd_attrs:\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_modules_reached_off_other_objects_and_strings_evaluated_by_name',
    },
    {
        'name': 'the walk lets frames and code objects be read',
        'file': 'tests/test_experiments.py',
        'find': '                           "gi_code", "gi_frame", "cr_code", "cr_frame", "ag_code",\n',
        'replace': '                           "cr_code", "cr_frame", "ag_code",\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_modules_reached_off_other_objects_and_strings_evaluated_by_name',
    },
    {
        'name': 'the walk lets a module handle be read',
        'file': 'tests/test_experiments.py',
        'find': '                           "co_names", "co_code", "raw", "parser", "pluginmanager",\n',
        'replace': '                           "co_names", "co_code", "raw", "pluginmanager",\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_modules_reached_off_other_objects_and_strings_evaluated_by_name',
    },
    {
        'name': "the walk misses the fixture's environment writers",
        'file': 'tests/test_experiments.py',
        'find': '    n for n in dir(pytest.MonkeyPatch) if n.endswith("env")} | {\n',
        'replace': '    n for n in dir(pytest.MonkeyPatch) if n.endswith("envX")} | {\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_modules_reached_off_other_objects_and_strings_evaluated_by_name',
    },
    {
        'name': 'the environment walk skips a .venv or .git at any depth',
        'file': 'tests/test_experiments.py',
        'find': '        if top in {".venv", ".git"} or top.startswith(".results_rebuild"):\n',
        'replace': '        if {".venv", ".git"} & set(path.relative_to(root).parts) or top.startswith(".results_rebuild"):\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_skips_only_the_top_level_venv_and_git',
    },
    {
        'name': 'the environment walk walks the rebuild scratch folders',
        'file': 'tests/test_experiments.py',
        'find': '        if top in {".venv", ".git"} or top.startswith(".results_rebuild"):\n',
        'replace': '        if top in {".venv", ".git"}:\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_skips_only_the_top_level_venv_and_git',
    },
    {
        'name': 'a published recipe runs trivy from another registry without the flag',
        'file': 'SECURITY.md',
        'find': 'python3 scripts/capture_scan.py trivy /tmp/out/trivy.json\n',
        'replace': 'python3 scripts/capture_scan.py trivy /tmp/out/trivy.json\ndocker run --rm -v "$PWD:/src:ro" ghcr.io/aquasecurity/trivy:0.74.0 config /src --quiet\n',
        'test': 'tests/test_experiments.py::test_each_published_trivy_run_applies_the_checks_built_into_the_pinned_image',
    },
    {
        'name': 'a Markdown code block runs the trivy binary without the flag',
        'file': 'CLAIMS.md',
        'find': '# Claims backed by tests\n\nEvery row here is a claim this repository makes and the test that\n',
        'replace': '# Claims backed by tests\n\n```\ntrivy config . --quiet\n```\n\nEvery row here is a claim this repository makes and the test that\n',
        'test': 'tests/test_experiments.py::test_each_published_trivy_run_applies_the_checks_built_into_the_pinned_image',
    },
    {
        'name': 'a CI step runs the trivy binary without the flag',
        'file': '.github/workflows/ci.yml',
        'find': '      - name: trivy, no critical, high or medium misconfiguration\n',
        'replace': '      - run: trivy config . --quiet\n      - name: trivy, no critical, high or medium misconfiguration\n',
        'test': 'tests/test_experiments.py::test_each_published_trivy_run_applies_the_checks_built_into_the_pinned_image',
    },
    {
        'name': "an interpolation's comment is scanned as code by the string reader",
        'file': 'scripts/check_infra_claims.py',
        'find': '            end = _code_comment_end(text, j)\n            if end is not None:\n                if comments is not None:\n                    comments.append((j, end))\n                j = end\n                continue\n',
        'replace': '',
        'test': 'tests/test_experiments.py::test_an_hcl_string_ends_where_terraform_ends_it',
    },
    {
        'name': "an interpolation's comment is scanned as code by the brace masker",
        'file': 'scripts/check_infra_claims.py',
        'find': '            end = _code_comment_end(text, i)\n            if end is not None:\n                for k in range(i, end):\n                    if text[k] in \'{}"\':\n                        out[k] = "_"\n                i = end\n                continue\n',
        'replace': '',
        'test': 'tests/test_experiments.py::test_an_hcl_string_ends_where_terraform_ends_it',
    },
    {
        'name': 'a heredoc tag is cut at a hyphen',
        'file': 'scripts/check_infra_claims.py',
        'find': '_HEREDOC_OPEN = re.compile(r"<<-?([A-Za-z_][A-Za-z0-9_-]*)")',
        'replace': '_HEREDOC_OPEN = re.compile(r"<<-?([A-Za-z_][A-Za-z0-9_]*)")',
        'test': 'tests/test_experiments.py::test_an_hcl_string_ends_where_terraform_ends_it',
    },
    {
        'name': 'the plain-HTTP Deny may name any principal',
        'file': 'scripts/check_infra_claims.py',
        'find': '            if (len(who) == 1 and _whole(who[0], "type", \'"*"\')\n',
        'replace': '            if (True or len(who) == 1 and _whole(who[0], "type", \'"*"\')\n',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the artifacts bucket may carry inline settings',
        'file': 'scripts/check_infra_claims.py',
        'find': '    return sorted(names) == ["bucket", "force_destroy"]\n',
        'replace': '    return {"bucket", "force_destroy"} <= set(names)\n',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the branching backstop does not see a for-expression',
        'file': 'scripts/check_infra_claims.py',
        'find': '                        r"|(?<![\\w.])for\\s+\\w+(?:\\s*,\\s*\\w+)?\\s+in\\b|%\\{")',
        'replace': '                        r"|%\\{")',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the branching backstop does not see a template directive',
        'file': 'scripts/check_infra_claims.py',
        'find': '                        r"|(?<![\\w.])for\\s+\\w+(?:\\s*,\\s*\\w+)?\\s+in\\b|%\\{")',
        'replace': '                        r"|(?<![\\w.])for\\s+\\w+(?:\\s*,\\s*\\w+)?\\s+in\\b")',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the hop rule forgets os',
        'file': 'tests/test_experiments.py',
        'find': '_MODULE_HOPS = frozenset({"os", "_os",',
        'replace': '_MODULE_HOPS = frozenset({"_os",',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': "the walk lets a frame's caller be read",
        'file': 'tests/test_experiments.py',
        'find': '"ag_frame", "f_code", "f_back", "tb_frame"',
        'replace': '"ag_frame", "f_code", "tb_frame"',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'the walk lets the plugin manager be read',
        'file': 'tests/test_experiments.py',
        'find': '"raw", "parser", "pluginmanager",\n',
        'replace': '"raw", "parser",\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'the walk trusts a name rebound by an except clause or a match capture',
        'file': 'tests/test_experiments.py',
        'find': '                      else node.name if isinstance(node, (ast.ExceptHandler, ast.MatchAs,\n                                                          ast.MatchStar))\n',
        'replace': '',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': "the walk trusts a name rebound by a mapping pattern's rest",
        'file': 'tests/test_experiments.py',
        'find': '                      else node.rest if isinstance(node, ast.MatchMapping)\n',
        'replace': '',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'the walk trusts a builtin replaced by setattr',
        'file': 'tests/test_experiments.py',
        'find': '                      else node.args[1].value\n                      if (isinstance(node, ast.Call) and len(node.args) >= 2\n                          and isinstance(node.args[1], ast.Constant)\n                          and (_trusted(node.func, "setattr") or _trusted(node.func, "delattr")))\n',
        'replace': '',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'the walk trusts any object named monkeypatch',
        'file': 'tests/test_experiments.py',
        'find': '        if bound_name == "monkeypatch" and not isinstance(node, ast.arg):\n',
        'replace': '        if False:\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'the walk trusts a rebound hasattr',
        'file': 'tests/test_experiments.py',
        'find': '_NAMING_CALLS = frozenset({"dir", "hasattr", "getattr",',
        'replace': '_NAMING_CALLS = frozenset({"dir", "getattr",',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'the walk trusts setattr on any receiver',
        'file': 'tests/test_experiments.py',
        'find': '                and func.value.id == "monkeypatch"))\n',
        'replace': '                and True))\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'the walk lets an xfail condition string through',
        'file': 'tests/test_experiments.py',
        'find': '        if (callee & {"skipif", "xfail"}\n                and not (isinstance(node.func, ast.Attribute) and node.func.attr == "xfail"\n                         and isinstance(node.func.value, ast.Name)\n                         and node.func.value.id == "pytest")\n                and any(_value_strings(arg)\n',
        'replace': '        if (callee & {"skipif"}\n                and not (isinstance(node.func, ast.Attribute) and node.func.attr == "xfail"\n                         and isinstance(node.func.value, ast.Name)\n                         and node.func.value.id == "pytest")\n                and any(_value_strings(arg)\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'the walk lets a condition keyword string through',
        'file': 'tests/test_experiments.py',
        'find': 'if k.arg in ("condition", None)])):\n',
        'replace': 'if False])):\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'the walk lets a dotted setitem target through',
        'file': 'tests/test_experiments.py',
        'find': 'node.func.attr in ("setattr", "delattr", "setitem", "delitem")',
        'replace': 'node.func.attr in ("setattr", "delattr")',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'the walk lets a built-up string target through',
        'file': 'tests/test_experiments.py',
        'find': '                and ((node.args and _value_strings(node.args[0]))\n',
        'replace': '                and ((node.args and isinstance(node.args[0], ast.Constant))\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'the walk excuses a dunder call on any receiver',
        'file': 'tests/test_experiments.py',
        'find': '                    and not (node.attr in _SUPER_DUNDERS and isinstance(node.value, ast.Call)\n                             and _is_named(node.value.func, "super"))):\n',
        'replace': '                    and not (node.attr in _SUPER_DUNDERS)):\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': "the walk misses the fixture's environment deleter",
        'file': 'tests/test_experiments.py',
        'find': '    n for n in dir(pytest.MonkeyPatch) if n.endswith("env")} | {\n',
        'replace': '    n for n in dir(pytest.MonkeyPatch) if n == "setenv"} | {\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'the walk takes getattr for a module by a literal name',
        'file': 'tests/test_experiments.py',
        'find': '                elif value in _MODULE_HOPS:\n                    flag(call, "calls getattr for the module %r" % (value,))\n',
        'replace': '',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'the walk takes getattr for an attribute that takes a string',
        'file': 'tests/test_experiments.py',
        'find': '                elif value in _STRING_TAKERS:\n                    flag(call, "calls getattr for %r, which takes a string" % (value,))\n',
        'replace': '',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_string_pytest_evaluates_or_imports_in_each_spelling_it_shows',
    },
    {
        'name': 'the walk reads only the last name of a skipif callee',
        'file': 'tests/test_experiments.py',
        'find': '        callee = _callee_names(node.func) if isinstance(node, ast.Call) else set()\n',
        'replace': '        callee = ({node.func.attr} if isinstance(node, ast.Call)\n                  and isinstance(node.func, ast.Attribute) else set())\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_string_pytest_evaluates_or_imports_in_each_spelling_it_shows',
    },
    {
        'name': 'a condition string nested in an expression passes the walk',
        'file': 'tests/test_experiments.py',
        'find': '                and any(_value_strings(arg)\n',
        'replace': '                and any(isinstance(arg, ast.Constant) and isinstance(arg.value, str)\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_string_pytest_evaluates_or_imports_in_each_spelling_it_shows',
    },
    {
        'name': 'the walk refuses a comparison against a string in a skipif',
        'file': 'tests/test_experiments.py',
        'find': '    if isinstance(node, (ast.Compare, ast.Lambda)):\n        return []\n',
        'replace': '    if isinstance(node, (ast.Lambda)):\n        return []\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_string_pytest_evaluates_or_imports_in_each_spelling_it_shows',
    },
    {
        'name': 'a condition passed by ** passes the walk',
        'file': 'tests/test_experiments.py',
        'find': 'if k.arg in ("condition", None)])):\n',
        'replace': 'if k.arg == "condition"])):\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_string_pytest_evaluates_or_imports_in_each_spelling_it_shows',
    },
    {
        'name': "pytest's imperative xfail is read as a condition",
        'file': 'tests/test_experiments.py',
        'find': '        if (callee & {"skipif", "xfail"}\n                and not (isinstance(node.func, ast.Attribute) and node.func.attr == "xfail"\n                         and isinstance(node.func.value, ast.Name)\n                         and node.func.value.id == "pytest")\n                and any(_value_strings(arg)\n',
        'replace': '        if (callee & {"skipif", "xfail"}\n                and any(_value_strings(arg)\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_string_pytest_evaluates_or_imports_in_each_spelling_it_shows',
    },
    {
        'name': 'a warning filter may name its category by module',
        'file': 'tests/test_experiments.py',
        'find': '        if "filterwarnings" in callee and any(\n                isinstance(v, ast.Constant) and isinstance(v.value, str)\n',
        'replace': '        if False and any(\n                isinstance(v, ast.Constant) and isinstance(v.value, str)\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_string_pytest_evaluates_or_imports_in_each_spelling_it_shows',
    },
    {
        'name': 'an ini warning filter added by name passes the walk',
        'file': 'tests/test_experiments.py',
        'find': '                isinstance(v, ast.Constant) and v.value == "filterwarnings"\n',
        'replace': '                isinstance(v, ast.Constant) and v.value == "filterwarnings-"\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_string_pytest_evaluates_or_imports_in_each_spelling_it_shows',
    },
    {
        'name': 'a monkeypatch target by keyword passes the walk',
        'file': 'tests/test_experiments.py',
        'find': '                     or any(k.arg in ("target", "name", None) for k in node.keywords))):\n',
        'replace': '                     or False)):\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'a coding cookie may make another program than the text',
        'file': 'scripts/capability_scan.py',
        'find': '    if not same:\n',
        'replace': '    if False:\n',
        'test': 'tests/test_experiments.py::test_a_file_whose_coding_cookie_makes_another_program_is_refused',
    },
    {
        'name': 'the capability scan reads a file without the cookie check',
        'file': 'scripts/capability_scan.py',
        'find': '            source = read_as_python_does(path)\n',
        'replace': '            source = path.read_text()\n',
        'test': 'tests/test_experiments.py::test_a_file_whose_coding_cookie_makes_another_program_is_refused',
    },
    {
        'name': 'the walk reads a file without the cookie check',
        'file': 'tests/test_experiments.py',
        'find': '            source = _capability_scan.read_as_python_does(path)\n',
        'replace': '            source = path.read_text()\n',
        'test': 'tests/test_experiments.py::test_a_file_whose_coding_cookie_makes_another_program_is_refused',
    },
    {
        'name': 'the dependency test reads a file without the cookie check',
        'file': 'tests/test_experiments.py',
        'find': '        for node in ast.walk(ast.parse(_capability_scan.read_as_python_does(path))):\n',
        'replace': '        for node in ast.walk(ast.parse(path.read_text())):\n',
        'test': 'tests/test_experiments.py::test_a_file_whose_coding_cookie_makes_another_program_is_refused',
    },
    {
        'name': 'the import list may name an attribute the tree does not use',
        'file': 'tests/test_experiments.py',
        'find': '    "os": frozenset({"utime"}),\n',
        'replace': '    "os": frozenset({"popen", "utime"}),\n',
        'test': 'tests/test_experiments.py::test_the_import_list_names_only_what_the_tree_uses',
    },
    {
        'name': 'the walk skips every top-level dot folder',
        'file': 'tests/test_experiments.py',
        'find': '        if top in {".venv", ".git"} or top.startswith(".results_rebuild"):\n',
        'replace': '        if top.startswith("."):\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_skips_only_the_top_level_venv_and_git',
    },
    {
        'name': 'the walk lets exec through',
        'file': 'tests/test_experiments.py',
        'find': '_LOOKUP_CALLS = frozenset({"getattr", "vars", "globals", "locals", "eval", "exec",\n',
        'replace': '_LOOKUP_CALLS = frozenset({"getattr", "vars", "globals", "locals", "eval",\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'a namespace dunder joins the dunders the walk lets through',
        'file': 'tests/test_experiments.py',
        'find': '                           "__cause__", "__context__", "__type_params__"})\n',
        'replace': '                           "__cause__", "__context__", "__type_params__", "__getattribute__"})\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'the walk lets the fixture replace a trusted builtin',
        'file': 'tests/test_experiments.py',
        'find': '                          and (_trusted(node.func, "setattr") or _trusted(node.func, "delattr")))\n',
        'replace': '                          and isinstance(node.func, ast.Name)\n                          and node.func.id in ("setattr", "delattr"))\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'the walk lets delattr remove a trusted builtin',
        'file': 'tests/test_experiments.py',
        'find': '                          and (_trusted(node.func, "setattr") or _trusted(node.func, "delattr")))\n',
        'replace': '                          and (_trusted(node.func, "setattr")))\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'a comment inside an interpolation is copied through as live text',
        'file': 'scripts/check_infra_claims.py',
        'find': '                piece.append("".join("\\n" if ch == "\\n" else " " for ch in text[lo:hi]))\n',
        'replace': '                piece.append(text[lo:hi])\n',
        'test': 'tests/test_experiments.py::test_an_hcl_string_ends_where_terraform_ends_it',
    },
    {
        'name': 'a heredoc body holding code is read as literal',
        'file': 'scripts/check_infra_claims.py',
        'find': '        if _opens_a_template(body):\n',
        'replace': '        if False:\n',
        'test': 'tests/test_experiments.py::test_an_hcl_string_ends_where_terraform_ends_it',
    },
    {
        'name': 'a heredoc tag that is not ASCII is read as text',
        'file': 'scripts/check_infra_claims.py',
        'find': '        if re.match(r"<<-?[^\\s\\x00-\\x7f]", text[i:i + 4]):\n',
        'replace': '        if False:\n',
        'test': 'tests/test_experiments.py::test_an_hcl_string_ends_where_terraform_ends_it',
    },
    {
        'name': 'a heredoc tag followed by another character is cut short',
        'file': 'scripts/check_infra_claims.py',
        'find': '    if m.end() < len(text) and not text[m.end()].isspace():\n',
        'replace': '    if False:\n',
        'test': 'tests/test_experiments.py::test_an_hcl_string_ends_where_terraform_ends_it',
    },
    {
        'name': "a heredoc marker is found by Python's white space",
        'file': 'scripts/check_infra_claims.py',
        'find': '        if body.strip(_HCL_SPACE) == tag:\n',
        'replace': '        if body.strip() == tag:\n',
        'test': 'tests/test_experiments.py::test_an_hcl_string_ends_where_terraform_ends_it',
    },
    {
        'name': 'the default reader cuts a heredoc tag at a hyphen',
        'file': 'scripts/check_infra_claims.py',
        'find': '_HEREDOC = re.compile(r"<<-?([A-Za-z_][\\w-]*)\\s*$")\n',
        'replace': '_HEREDOC = re.compile(r"<<-?(\\w+)\\s*$")\n',
        'test': 'tests/test_experiments.py::test_an_hcl_string_ends_where_terraform_ends_it',
    },
    {
        'name': 'the branching backstop reads one line at a time',
        'file': 'scripts/check_infra_claims.py',
        'find': '            if _BRANCHING.search(line) or k in split_for:\n',
        'replace': '            if _BRANCHING.search(line):\n',
        'test': 'tests/test_experiments.py::test_the_branching_backstop_reads_a_for_expression_split_across_lines',
    },
    {
        'name': 'a published recipe starts trivy after an environment assignment',
        'file': 'SECURITY.md',
        'find': 'python3 scripts/capture_scan.py trivy /tmp/out/trivy.json\n',
        'replace': 'python3 scripts/capture_scan.py trivy /tmp/out/trivy.json\nTRIVY_QUIET=1 trivy config /src\n',
        'test': 'tests/test_experiments.py::test_each_published_trivy_run_applies_the_checks_built_into_the_pinned_image',
    },
    {
        'name': 'a published recipe starts trivy inside a command substitution',
        'file': 'SECURITY.md',
        'find': 'python3 scripts/capture_scan.py trivy /tmp/out/trivy.json\n',
        'replace': 'python3 scripts/capture_scan.py trivy /tmp/out/trivy.json\nout=$(trivy config /src)\n',
        'test': 'tests/test_experiments.py::test_each_published_trivy_run_applies_the_checks_built_into_the_pinned_image',
    },
    {
        'name': 'a published recipe starts trivy by an absolute path',
        'file': 'SECURITY.md',
        'find': 'python3 scripts/capture_scan.py trivy /tmp/out/trivy.json\n',
        'replace': 'python3 scripts/capture_scan.py trivy /tmp/out/trivy.json\n/usr/local/bin/trivy config /src\n',
        'test': 'tests/test_experiments.py::test_each_published_trivy_run_applies_the_checks_built_into_the_pinned_image',
    },
    {
        'name': 'a published recipe runs trivy from a variable of another name',
        'file': 'SECURITY.md',
        'find': 'python3 scripts/capture_scan.py trivy /tmp/out/trivy.json\n',
        'replace': 'python3 scripts/capture_scan.py trivy /tmp/out/trivy.json\ndocker run --rm "$TRIVY_IMAGE" config /src\n',
        'test': 'tests/test_experiments.py::test_each_published_trivy_run_applies_the_checks_built_into_the_pinned_image',
    },
    {
        'name': 'a published recipe uses the trivy action',
        'file': 'SECURITY.md',
        'find': 'python3 scripts/capture_scan.py trivy /tmp/out/trivy.json\n',
        'replace': 'python3 scripts/capture_scan.py trivy /tmp/out/trivy.json\nuses: aquasecurity/trivy-action@0.1\n',
        'test': 'tests/test_experiments.py::test_each_published_trivy_run_applies_the_checks_built_into_the_pinned_image',
    },
    {
        'name': 'a region holds another count than the README says',
        'file': 'results/m7_regions.json',
        'find': '    "robots_per_region": [\n      3,\n      3,\n      2\n    ],\n',
        'replace': '    "robots_per_region": [\n      3,\n      2,\n      3\n    ],\n',
        'test': 'tests/test_experiments.py::test_the_deriver_reports_no_problem_against_the_shipped_tree',
    },
    {
        'name': "the walk reads only the attributes of a mark's callee",
        'file': 'tests/test_experiments.py',
        'find': '            for n in ast.walk(func) if isinstance(n, (ast.Attribute, ast.Name))}\n',
        'replace': '            for n in [func] if isinstance(n, (ast.Attribute, ast.Name))}\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_marks_and_fixture_methods_in_each_spelling_it_shows',
    },
    {
        'name': "pytest's imperative xfail is any callee ending in xfail",
        'file': 'tests/test_experiments.py',
        'find': '        if (callee & {"skipif", "xfail"}\n                and not (isinstance(node.func, ast.Attribute) and node.func.attr == "xfail"\n                         and isinstance(node.func.value, ast.Name)\n                         and node.func.value.id == "pytest")\n                and any(_value_strings(arg)\n',
        'replace': '        if (callee & {"skipif", "xfail"}\n                and not (isinstance(node.func, ast.Attribute) and node.func.attr == "xfail"\n                         and isinstance(node.func.value, ast.Name)\n                         or True)\n                and any(_value_strings(arg)\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_marks_and_fixture_methods_in_each_spelling_it_shows',
    },
    {
        'name': 'a mark or fixture method may be taken as a value',
        'file': 'tests/test_experiments.py',
        'find': '            flag(node, "takes .%s as a value, which is called out of sight" % node.attr)\n',
        'replace': '            pass\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_marks_and_fixture_methods_in_each_spelling_it_shows',
    },
    {
        'name': 'eval_str may be passed by **',
        'file': 'tests/test_experiments.py',
        'find': '                or (isinstance(node, ast.Constant) and node.value == "eval_str"\n',
        'replace': '                or (False\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_marks_and_fixture_methods_in_each_spelling_it_shows',
    },
    {
        'name': 'the walk refuses a comparison with the text eval_str',
        'file': 'tests/test_experiments.py',
        'find': '                    and not isinstance(parent, ast.Compare))\n                or (isinstance(node, ast.Call) and "signature" in callee\n',
        'replace': '                    )\n                or (isinstance(node, ast.Call) and "signature" in callee\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_marks_and_fixture_methods_in_each_spelling_it_shows',
    },
    {
        'name': 'a fixture may be registered under a trusted name',
        'file': 'tests/test_experiments.py',
        'find': '            flag(node, "registers a fixture under monkeypatch, or parametrizes it, a name "\n                       "the walk trusts")\n',
        'replace': '            pass\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_marks_and_fixture_methods_in_each_spelling_it_shows',
    },
    {
        'name': "a hop module may be read off one of the repository's own modules",
        'file': 'tests/test_experiments.py',
        'find': '                if (up.attr in _MODULE_HOPS or up.attr in _IMPORTS_ALLOWED\n',
        'replace': '                if (False or up.attr in _IMPORTS_ALLOWED\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_marks_and_fixture_methods_in_each_spelling_it_shows',
    },
    {
        'name': "a standard module may be read off one of the repository's own modules",
        'file': 'tests/test_experiments.py',
        'find': '                        or (depth <= own[node.id] and up.attr in sys.stdlib_module_names)):\n',
        'replace': '                        or (depth <= own[node.id] and False)):\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_marks_and_fixture_methods_in_each_spelling_it_shows',
    },
    {
        'name': 'an ini warning filter by keyword passes the walk',
        'file': 'tests/test_experiments.py',
        'find': '                for a in list(node.args) + [k.value for k in node.keywords]\n                for v in ast.walk(a))):\n            flag(node, "adds a warning filter by name, whose module pytest imports")\n',
        'replace': '                for a in list(node.args)\n                for v in ast.walk(a))):\n            flag(node, "adds a warning filter by name, whose module pytest imports")\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_marks_and_fixture_methods_in_each_spelling_it_shows',
    },
    {
        'name': 'the import list counts a relative import as a use',
        'file': 'tests/test_experiments.py',
        'find': '        elif (isinstance(node, ast.ImportFrom) and not node.level\n',
        'replace': '        elif (isinstance(node, ast.ImportFrom)\n',
        'test': 'tests/test_experiments.py::test_the_import_list_names_only_what_the_tree_uses',
    },
    {
        'name': 'a UTF-8 file opening with a byte-order mark is refused',
        'file': 'scripts/capability_scan.py',
        'find': 'raw.decode("utf-8-sig")',
        'replace': 'raw.decode("utf-8")',
        'test': 'tests/test_experiments.py::test_a_file_whose_coding_cookie_makes_another_program_is_refused',
    },
    {
        'name': 'a file that is not UTF-8 is refused without its name',
        'file': 'scripts/capability_scan.py',
        'find': '        raise ValueError("%s is not UTF-8 text (%s)" % (path.name, exc.reason)) from None\n',
        'replace': '        raise\n',
        'test': 'tests/test_experiments.py::test_a_file_whose_coding_cookie_makes_another_program_is_refused',
    },
    {
        'name': 'a percent before an interpolation is read as an escape',
        'file': 'scripts/check_infra_claims.py',
        'find': '        if line.startswith(("$${", "%%{"), k):\n',
        'replace': '        if line.startswith(("$${", "%%{", "%${"), k):\n',
        'test': 'tests/test_experiments.py::test_an_hcl_string_ends_where_terraform_ends_it',
    },
    {
        'name': 'the branching backstop reads lines by another splitter',
        'file': 'scripts/check_infra_claims.py',
        'find': '        lines = text.split("\\n")\n',
        'replace': '        lines = text.splitlines()\n',
        'test': 'tests/test_experiments.py::test_the_branching_backstop_reads_a_for_expression_split_across_lines',
    },
    {
        'name': 'the trust predicate reads a commented assume_role_policy',
        'file': 'scripts/check_infra_claims.py',
        'find': '                _tf(rel), "resource", "aws_iam_role"):\n',
        'replace': '                _text(rel), "resource", "aws_iam_role"):\n',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the inline-policy loop reads raw text',
        'file': 'scripts/check_infra_claims.py',
        'find': '        body = _tf(rel)\n        for label, block in _hcl_blocks(\n                body, "resource", "aws_iam_role_policy"):\n',
        'replace': '        body = _text(rel)\n        for label, block in _hcl_blocks(\n                body, "resource", "aws_iam_role_policy"):\n',
        'test': 'tests/test_experiments.py::test_every_hcl_block_reader_is_handed_comment_blanked_text',
    },
    {
        'name': 'the attachment loop reads raw text',
        'file': 'scripts/check_infra_claims.py',
        'find': '        body = _tf(rel)\n        for _label, block in _hcl_blocks(\n                body, "resource", "aws_iam_role_policy_attachment"):\n',
        'replace': '        body = _text(rel)\n        for _label, block in _hcl_blocks(\n                body, "resource", "aws_iam_role_policy_attachment"):\n',
        'test': 'tests/test_experiments.py::test_every_hcl_block_reader_is_handed_comment_blanked_text',
    },
    {
        'name': 'a published recipe keeps the flag only in a comment',
        'file': 'SECURITY.md',
        'find': '  config /src --quiet --skip-check-update --format json --output /out/trivy.json\n',
        'replace': '  config /src --quiet --format json --output /out/trivy.json # --skip-check-update\n',
        'test': 'tests/test_experiments.py::test_each_published_trivy_run_applies_the_checks_built_into_the_pinned_image',
    },
    {
        'name': 'the scan script starts trivy in backticks',
        'file': 'scripts/security_scan.sh',
        'find': 'set -euo pipefail\n',
        'replace': 'set -euo pipefail\nout=`trivy config .`\n',
        'test': 'tests/test_experiments.py::test_each_published_trivy_run_applies_the_checks_built_into_the_pinned_image',
    },
    {
        'name': "a published recipe puts a flag before trivy's subcommand",
        'file': 'SECURITY.md',
        'find': 'python3 scripts/capture_scan.py trivy /tmp/out/trivy.json\n',
        'replace': 'python3 scripts/capture_scan.py trivy /tmp/out/trivy.json\ntrivy --quiet conf /src\n',
        'test': 'tests/test_experiments.py::test_each_published_trivy_run_applies_the_checks_built_into_the_pinned_image',
    },
    {
        'name': 'a published recipe holds the scanner image in another name',
        'file': 'SECURITY.md',
        'find': 'python3 scripts/capture_scan.py trivy /tmp/out/trivy.json\n',
        'replace': 'python3 scripts/capture_scan.py trivy /tmp/out/trivy.json\nS=aquasec/trivy:0.69.1\ndocker run "$S" config /src\n',
        'test': 'tests/test_experiments.py::test_each_published_trivy_run_applies_the_checks_built_into_the_pinned_image',
    },
    {
        'name': 'a tilde-fenced block runs trivy without the flag',
        'file': 'SECURITY.md',
        'find': 'deployment and no users to notify.\n',
        'replace': 'deployment and no users to notify.\n\n~~~\ntrivy config .\n~~~\n',
        'test': 'tests/test_experiments.py::test_each_published_trivy_run_applies_the_checks_built_into_the_pinned_image',
    },
    {
        'name': 'the region rule is copied rather than read',
        'file': 'results/m7_regions.json',
        'find': '    "region_of_robot": [\n      0,\n      1,\n',
        'replace': '    "region_of_robot": [\n      1,\n      0,\n',
        'test': 'tests/test_experiments.py::test_the_deriver_reports_no_problem_against_the_shipped_tree',
    },
    {
        'name': "a published recipe passes a valued flag before trivy's subcommand",
        'file': 'SECURITY.md',
        'find': '  config /src --quiet --skip-check-update --format json --output /out/trivy.json\n',
        'replace': '  --cache-dir /tmp/c config /src --quiet --format json --output /out/trivy.json\n',
        'test': 'tests/test_experiments.py::test_each_published_trivy_run_applies_the_checks_built_into_the_pinned_image',
    },
    {
        'name': 'the scan script keeps the flag only in a later command',
        'file': 'scripts/security_scan.sh',
        'find': 'docker run --rm -v "$HERE:/src:ro" "$TRIVY" config /src --quiet --skip-check-update\n',
        'replace': 'docker run --rm -v "$HERE:/src:ro" "$TRIVY" config /src --quiet; echo --skip-check-update\n',
        'test': 'tests/test_experiments.py::test_each_published_trivy_run_applies_the_checks_built_into_the_pinned_image',
    },
    {
        'name': 'the inline policy loop reads raw text through an or',
        'file': 'scripts/check_infra_claims.py',
        'find': '    for rel in _terraform_tf():\n        body = _tf(rel)\n        for label, block in _hcl_blocks(\n                body, "resource", "aws_iam_role_policy"):\n',
        'replace': '    for rel in _terraform_tf():\n        body = _text(rel) or ""\n        for label, block in _hcl_blocks(\n                body, "resource", "aws_iam_role_policy"):\n',
        'test': 'tests/test_experiments.py::test_every_hcl_block_reader_is_handed_comment_blanked_text',
    },
    {
        'name': 'the inline policy loop reads the file off the disk',
        'file': 'scripts/check_infra_claims.py',
        'find': '    for rel in _terraform_tf():\n        body = _tf(rel)\n        for label, block in _hcl_blocks(\n                body, "resource", "aws_iam_role_policy"):\n',
        'replace': '    for rel in _terraform_tf():\n        body = (ROOT / rel).read_text()\n        for label, block in _hcl_blocks(\n                body, "resource", "aws_iam_role_policy"):\n',
        'test': 'tests/test_experiments.py::test_no_hcl_block_reader_is_handed_text_that_still_holds_a_comment',
    },
    {
        'name': 'the inline policy loop reads raw text',
        'file': 'scripts/check_infra_claims.py',
        'find': '    for rel in _terraform_tf():\n        body = _tf(rel)\n        for label, block in _hcl_blocks(\n                body, "resource", "aws_iam_role_policy"):\n',
        'replace': '    for rel in _terraform_tf():\n        body = _text(rel)\n        for label, block in _hcl_blocks(\n                body, "resource", "aws_iam_role_policy"):\n',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': 'the default reader splits lines as Python does',
        'file': 'scripts/check_infra_claims.py',
        'find': '    for line in _variable(name).split("\\n"):\n',
        'replace': '    for line in _variable(name).splitlines():\n',
        'test': 'tests/test_experiments.py::test_the_infrastructure_checker_splits_lines_where_terraform_and_bash_do',
    },
    {
        'name': 'the script reader splits lines as Python does',
        'file': 'scripts/check_infra_claims.py',
        'find': '        body = "\\n".join(_shell_code_lines(_text(rel)))\n        if _SHELL_INDIRECTION.search(body):\n',
        'replace': '        body = "\\n".join(_shell_code_lines("\\n".join(_text(rel).splitlines())))\n        if _SHELL_INDIRECTION.search(body):\n',
        'test': 'tests/test_experiments.py::test_the_infrastructure_checker_splits_lines_where_terraform_and_bash_do',
    },
    {
        'name': 'a heredoc escape consumes one character',
        'file': 'scripts/check_infra_claims.py',
        'find': '            k += 3\n',
        'replace': '            k += 1\n',
        'test': 'tests/test_experiments.py::test_a_heredoc_escape_is_read_left_to_right_as_hcl_reads_it',
    },
    
    {
        'name': 'with_args may be taken as a value',
        'file': 'tests/test_experiments.py',
        'find': '_STRING_TAKING_METHODS = frozenset({"skipif", "xfail", "filterwarnings", "with_args",\n',
        'replace': '_STRING_TAKING_METHODS = frozenset({"skipif", "xfail", "filterwarnings",\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows',
    },
    {
        'name': 'addinivalue_line may be taken as a value',
        'file': 'tests/test_experiments.py',
        'find': '                                    "addinivalue_line", "setattr", "delattr", "setitem",\n',
        'replace': '                                    "setattr", "delattr", "setitem",\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows',
    },
    {
        'name': 'the name pytest may be bound to anything',
        'file': 'tests/test_experiments.py',
        'find': '        if bound_name == "pytest" and not (isinstance(node, ast.alias)\n',
        'replace': '        if False and not (isinstance(node, ast.alias)\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows',
    },
    {
        'name': 'a hop module may be imported out of an own module',
        'file': 'tests/test_experiments.py',
        'find': '                            or alias.name in _MODULE_HOPS):\n',
        'replace': '                            ):\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows',
    },
    {
        'name': 'a function called by a bare name hands its strings on unread',
        'file': 'tests/test_experiments.py',
        'find': '        if isinstance(node.func, ast.Name):\n            if node.func.id in _NON_STRING_CALLS:\n',
        'replace': '        if False:\n            if node.func.id in _NON_STRING_CALLS:\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows',
    },
    {
        'name': "a called lambda's body is not read",
        'file': 'tests/test_experiments.py',
        'find': '            return _value_strings(node.func.body) + [\n',
        'replace': '            return [] + [\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows',
    },
    {
        'name': 'a str method on a literal is not read',
        'file': 'tests/test_experiments.py',
        'find': '            return receiver + [v for a in handed for v in _value_strings(a)] if receiver else []\n',
        'replace': '            return []\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows',
    },
    {
        'name': 'a bytes literal is not read as a string',
        'file': 'tests/test_experiments.py',
        'find': '        return [node] if isinstance(node.value, (str, bytes)) else []\n',
        'replace': '        return [node] if isinstance(node.value, str) else []\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows',
    },
    {
        'name': 'keywords unpacked into inspect.signature pass the walk',
        'file': 'tests/test_experiments.py',
        'find': '                or (isinstance(node, ast.Call) and "signature" in callee\n                    and any(k.arg is None for k in node.keywords))):\n',
        'replace': '                ):\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows',
    },
    {
        'name': 'the search path built from PATH is not an accessor',
        'file': 'tests/test_experiments.py',
        'find': '    n for n in dir(os) if n.endswith("exec_path")} | {\n',
        'replace': '    n for n in dir(os) if n.endswith("exec_pathX")} | {\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows',
    },
    {
        'name': "pathlib's reader of HOME is not an accessor",
        'file': 'tests/test_experiments.py',
        'find': '    n for n in dir(pathlib.Path) if n.endswith(("user", "ome"))}\n',
        'replace': '    n for n in dir(pathlib.Path) if n.endswith(("user",))}\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows',
    },
    {
        'name': 'a trusted name may be rebound as an attribute',
        'file': 'tests/test_experiments.py',
        'find': '                      else node.attr if isinstance(node, ast.Attribute)\n                      and not isinstance(node.ctx, ast.Load)\n',
        'replace': '',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows',
    },
    {
        'name': "an alias of pytest's fixture is not followed",
        'file': 'tests/test_experiments.py',
        'find': '    fixture_names = {"fixture"} | {\n',
        'replace': '    fixture_names = {"fixture"} or {\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows',
    },
    {
        'name': 'pytest.fixture may be taken as a value',
        'file': 'tests/test_experiments.py',
        'find': '                and isinstance(node.ctx, ast.Load) and call is None\n                and not any(node is d for d in getattr(parent, "decorator_list", ()))\n',
        'replace': '                and False and call is None\n                and not any(node is d for d in getattr(parent, "decorator_list", ()))\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows',
    },
    {
        'name': 'a parametrized monkeypatch passes the walk',
        'file': 'tests/test_experiments.py',
        'find': '        if (isinstance(node, ast.Call) and callee & (fixture_names | {"parametrize"})\n',
        'replace': '        if (isinstance(node, ast.Call) and callee & fixture_names\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows',
    },
    {
        'name': "a subscript's key is read as its value",
        'file': 'tests/test_experiments.py',
        'find': '    if isinstance(node, ast.Subscript):\n        return _value_strings(node.value)\n',
        'replace': '',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows',
    },
    {
        'name': 'any attribute off an own module spelled like a standard module is refused',
        'file': 'tests/test_experiments.py',
        'find': '                        or (depth <= own[node.id] and up.attr in sys.stdlib_module_names)):\n',
        'replace': '                        or (True and up.attr in sys.stdlib_module_names)):\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows',
    },
    {
        'name': 'a getattr literal off a listed module is no use of it',
        'file': 'tests/test_experiments.py',
        'find': '        if (isinstance(node, ast.Call) and _is_named(node.func, "getattr")\n                and len(node.args) >= 2 and isinstance(node.args[0], ast.Name)\n',
        'replace': '        if (False and _is_named(node.func, "getattr")\n                and len(node.args) >= 2 and isinstance(node.args[0], ast.Name)\n',
        'test': 'tests/test_experiments.py::test_the_import_list_names_only_what_the_tree_uses',
    },
    {
        'name': 'a file the cookie reader cannot compare is refused without its name',
        'file': 'scripts/capability_scan.py',
        'find': '        raise ValueError("%s cannot be compared with its UTF-8 text (%s: %s)"\n                         % (path.name, type(exc).__name__, exc)) from None\n',
        'replace': '        raise\n',
        'test': 'tests/test_experiments.py::test_a_file_whose_coding_cookie_makes_another_program_is_refused',
    },
    {
        'name': 'the trivy reader keeps quotes and backslashes inside the word',
        'file': 'tests/test_experiments.py',
        'find': '    return re.search(r"(?i)trivy", re.sub(r"[\\\\\'\\"]", "", line)) is not None\n',
        'replace': '    return re.search(r"(?i)trivy", line) is not None\n',
        'test': 'tests/test_experiments.py::test_each_published_trivy_run_applies_the_checks_built_into_the_pinned_image',
    },
    {
        'name': 'the trivy reader joins a continuation with a space',
        'file': 'tests/test_experiments.py',
        'find': '        for line in text.replace("\\\\\\n", "").split("\\n"):\n            if not _names_trivy(line):\n',
        'replace': '        for line in text.replace("\\\\\\n", " ").split("\\n"):\n            if not _names_trivy(line):\n',
        'test': 'tests/test_experiments.py::test_each_published_trivy_run_applies_the_checks_built_into_the_pinned_image',
    },
    {
        'name': "SECURITY.md's recipe blocks are not held whole",
        'file': 'tests/test_experiments.py',
        'find': '    if "SECURITY.md" in texts and tuple(\n',
        'replace': '    if False and tuple(\n',
        'test': 'tests/test_experiments.py::test_each_published_trivy_run_applies_the_checks_built_into_the_pinned_image',
    },
    {
        'name': "the trivy reader reads a Markdown file's three-character fences only",
        'file': 'tests/test_experiments.py',
        'find': '    file\'s prose and every kind of code block are read alike."""\n    return text\n',
        'replace': '    file\'s prose and every kind of code block are read alike."""\n    return "\\n".join(m[2] for m in re.findall(r"(?ms)^([ \\t]*)(```|~~~)[^\\n]*\\n(.*?)^[ \\t]*\\2", text))\n',
        'test': 'tests/test_experiments.py::test_each_published_trivy_run_applies_the_checks_built_into_the_pinned_image',
    },
    {
        'name': 'a heredoc tag is trimmed as Python trims it',
        'file': 'scripts/check_infra_claims.py',
        'find': '            if line.strip(_HCL_SPACE) == pending:\n',
        'replace': '            if line.strip() == pending:\n',
        'test': 'tests/test_experiments.py::test_the_infrastructure_checker_splits_lines_where_terraform_and_bash_do',
    },
    {
        'name': 'a pinned script line is a comment after any white space',
        'file': 'scripts/check_infra_claims.py',
        'find': '        body = "\\n".join(_shell_code_lines(_text(rel)))\n        if _SHELL_INDIRECTION.search(body):\n',
        'replace': '        body = "\\n".join(l for l in _text(rel).split("\\n") if not l.lstrip().startswith("#"))\n        if _SHELL_INDIRECTION.search(body):\n',
        'test': 'tests/test_experiments.py::test_the_infrastructure_checker_splits_lines_where_terraform_and_bash_do',
    },
    {
        'name': 'a terraform-check line is a comment after any white space',
        'file': 'scripts/check_infra_claims.py',
        'find': '    raw = _text("scripts/tf_check.sh")\n    body = "\\n".join(_shell_code_lines(raw))\n',
        'replace': '    raw = _text("scripts/tf_check.sh")\n    body = "\\n".join(l for l in raw.split("\\n") if not l.lstrip().startswith("#"))\n',
        'test': 'tests/test_experiments.py::test_the_infrastructure_checker_splits_lines_where_terraform_and_bash_do',
    },
    {
        'name': 'a scan-script line is a comment after any white space',
        'file': 'scripts/check_infra_claims.py',
        'find': '    body = "\\n".join(_shell_code_lines(raw))\n    # Without this',
        'replace': '    body = "\\n".join(l for l in raw.split("\\n") if not l.lstrip().startswith("#"))\n    # Without this',
        'test': 'tests/test_experiments.py::test_the_infrastructure_checker_splits_lines_where_terraform_and_bash_do',
    },
    {
        'name': 'an ignore-file line is a comment after leading spaces',
        'file': 'scripts/check_infra_claims.py',
        'find': '             if l.strip() and not l.startswith("#")]\n',
        'replace': '             if l.strip() and not l.lstrip().startswith("#")]\n',
        'test': 'tests/test_experiments.py::test_the_infrastructure_checker_splits_lines_where_terraform_and_bash_do',
    },
    {
        'name': 'a claim row naming no test is let stand',
        'file': 'tests/test_experiments.py',
        'find': '            bad.append(line)\n    if claims.count(head)',
        'replace': '            pass\n    if claims.count(head)',
        'test': 'tests/test_experiments.py::test_the_readmes_claim_counts_are_the_rows_claims_md_has',
    },
    {
        'name': 'a standard module past a dotted own import is not refused',
        'file': 'tests/test_experiments.py',
        'find': '                        or (depth <= own[node.id] and up.attr in sys.stdlib_module_names)):\n',
        'replace': '                        or (depth == 0 and up.attr in sys.stdlib_module_names)):\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows',
    },
    {
        'name': 'a listed module deep off an own module is not refused',
        'file': 'tests/test_experiments.py',
        'find': '                if (up.attr in _MODULE_HOPS or up.attr in _IMPORTS_ALLOWED\n',
        'replace': '                if (up.attr in _MODULE_HOPS\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows',
    },
    {
        'name': "a top-level file of a skipped folder's name is skipped",
        'file': 'tests/test_experiments.py',
        'find': '        top = parts[0] if len(parts) > 1 else ""\n',
        'replace': '        top = parts[0]\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_skips_only_the_top_level_venv_and_git',
    },
    {
        'name': 'a warning filter built from parts passes',
        'file': 'tests/test_experiments.py',
        'find': '            flag(node, "builds a warning filter out of anything but one string literal")\n',
        'replace': '            pass\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows',
    },
    {
        'name': 'a fixture or parametrized name built from parts passes',
        'file': 'tests/test_experiments.py',
        'find': '                    flag(node, "names a fixture or a parametrized argument by anything but "\n                               "string literals")\n                    break\n',
        'replace': '                    break\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows',
    },
    {
        'name': 'a mark made where it is not applied passes',
        'file': 'tests/test_experiments.py',
        'find': '                and not _a_mark_applied_where_it_is_made(node, parents)):\n',
        'replace': '                and False):\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows',
    },
    {
        'name': 'a mark held in any name counts as applied',
        'file': 'tests/test_experiments.py',
        'find': '        return all(isinstance(t, ast.Name) and t.id == "pytestmark" for t in up.targets)\n',
        'replace': '        return True\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows',
    },
    {
        'name': 'hasattr with a computed name passes',
        'file': 'tests/test_experiments.py',
        'find': '            flag(call, "calls hasattr with a name computed at runtime")\n',
        'replace': '            pass\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows',
    },
    {
        'name': "the tree's own hasattr lookup is not listed",
        'file': 'tests/test_experiments.py',
        'find': '    ("scripts/capability_scan.py", "capability_offenders", "hasattr(builtins, node.id)"): 1,\n',
        'replace': '',
        'test': 'tests/test_experiments.py::test_nothing_in_the_repository_reads_the_environment',
    },
    {
        'name': 'a file too deep to compare is refused without its name',
        'file': 'scripts/capability_scan.py',
        'find': '    except (ValueError, SyntaxError, RecursionError, MemoryError) as exc:\n',
        'replace': '    except (ValueError, SyntaxError, MemoryError) as exc:\n',
        'test': 'tests/test_experiments.py::test_a_file_whose_coding_cookie_makes_another_program_is_refused',
    },
    {
        'name': 'a shell comment line is one after any white space',
        'file': 'scripts/check_infra_claims.py',
        'find': '        if held is None and raw.lstrip(" \\t").startswith("#"):\n',
        'replace': '        if held is None and raw.lstrip().startswith("#"):\n',
        'test': 'tests/test_experiments.py::test_the_infrastructure_checker_splits_lines_where_terraform_and_bash_do',
    },
    {
        'name': 'a continued shell line is not joined to the next',
        'file': 'scripts/check_infra_claims.py',
        'find': '        if (len(joined) - len(joined.rstrip("\\\\"))) % 2:\n',
        'replace': '        if False:\n',
        'test': 'tests/test_experiments.py::test_the_infrastructure_checker_reads_a_continued_shell_line_as_bash_does',
    },
    {
        'name': 'a line after a continuation is a comment when it starts with #',
        'file': 'scripts/check_infra_claims.py',
        'find': '        if held is None and raw.lstrip(" \\t").startswith("#"):\n            continue\n',
        'replace': '        if raw.lstrip(" \\t").startswith("#"):\n            continue\n',
        'test': 'tests/test_experiments.py::test_the_infrastructure_checker_reads_a_continued_shell_line_as_bash_does',
    },
    {
        'name': "a comment's backslash continues the comment",
        'file': 'scripts/check_infra_claims.py',
        'find': '        if held is None and raw.lstrip(" \\t").startswith("#"):\n            continue\n',
        'replace': '        if held is None and raw.lstrip(" \\t").startswith("#") and not raw.endswith("\\\\"):\n            continue\n',
        'test': 'tests/test_experiments.py::test_the_infrastructure_checker_reads_a_continued_shell_line_as_bash_does',
    },
    {
        'name': 'an even run of backslashes continues a shell line',
        'file': 'scripts/check_infra_claims.py',
        'find': '        if (len(joined) - len(joined.rstrip("\\\\"))) % 2:\n',
        'replace': '        if len(joined) - len(joined.rstrip("\\\\")):\n',
        'test': 'tests/test_experiments.py::test_the_infrastructure_checker_reads_a_continued_shell_line_as_bash_does',
    },
    {
        'name': 'the terraform check matches its docker line unjoined',
        'file': 'scripts/check_infra_claims.py',
        'find': '    if "\\n".join(_shell_code_lines(EXPECTED_TF_DOCKER_LINE)) not in body:\n',
        'replace': '    if EXPECTED_TF_DOCKER_LINE not in body:\n',
        'test': 'tests/test_experiments.py::test_the_infrastructure_checker_reads_a_continued_shell_line_as_bash_does',
    },
    {
        'name': "capture_scan.py's docstring is not held whole",
        'file': 'tests/test_experiments.py',
        'find': '    if doc is not None and hashlib.sha256(doc.encode("utf-8")).hexdigest() != _CAPTURE_SCAN_DOC_SHA256:\n',
        'replace': '    if False:\n',
        'test': 'tests/test_experiments.py::test_each_published_trivy_run_applies_the_checks_built_into_the_pinned_image',
    },
    {
        'name': 'a .bash script is not read for trivy runs',
        'file': 'tests/test_experiments.py',
        'find': '    for pattern in ("*.sh", "*.bash", "*.zsh", "*.ksh", "*.yml", "*.yaml", "*.md", "Makefile*",\n',
        'replace': '    for pattern in ("*.sh", "*.zsh", "*.ksh", "*.yml", "*.yaml", "*.md", "Makefile*",\n',
        'test': 'tests/test_experiments.py::test_each_published_trivy_run_applies_the_checks_built_into_the_pinned_image',
    },
    {
        'name': 'an extensionless script is not read for trivy runs',
        'file': 'tests/test_experiments.py',
        'find': '            if fh.read(2) != b"#!":\n',
        'replace': '            if True:\n',
        'test': 'tests/test_experiments.py::test_each_published_trivy_run_applies_the_checks_built_into_the_pinned_image',
    },
    {
        'name': 'a pipe-less line inside a claim table is let stand',
        'file': 'tests/test_experiments.py',
        'find': '        elif "|" not in line and in_table:\n            bad.append(line)\n',
        'replace': '        elif "|" not in line and in_table:\n            pass\n',
        'test': 'tests/test_experiments.py::test_the_readmes_claim_counts_are_the_rows_claims_md_has',
    },
    {
        'name': 'a claim table ends at its separator',
        'file': 'tests/test_experiments.py',
        'find': '        if line == rule:\n            in_table = True\n',
        'replace': '        if line == rule:\n            in_table = False\n',
        'test': 'tests/test_experiments.py::test_the_readmes_claim_counts_are_the_rows_claims_md_has',
    },
    {
        'name': "the README's suite time is not tied to the recorded run",
        'file': 'tests/test_experiments.py',
        'find': '    if abs(readme_minutes - recorded_minutes) <= max(2.0, 0.4 * recorded_minutes):\n',
        'replace': '    if True:\n',
        'test': 'tests/test_experiments.py::test_the_ci_test_job_timeout_covers_the_work_the_readme_says_it_runs',
    },
    {
        'name': 'a file Python cannot parse is let out unnamed',
        'file': 'scripts/capability_scan.py',
        'find': '    except (ValueError, SyntaxError, RecursionError, MemoryError) as exc:\n',
        'replace': '    except (ValueError, RecursionError, MemoryError) as exc:\n',
        'test': 'tests/test_experiments.py::test_a_file_whose_coding_cookie_makes_another_program_is_refused',
    },
    {
        'name': 'a parser overflow is let out unnamed',
        'file': 'scripts/capability_scan.py',
        'find': '    except (ValueError, SyntaxError, RecursionError, MemoryError) as exc:\n',
        'replace': '    except (ValueError, SyntaxError, RecursionError) as exc:\n',
        'test': 'tests/test_experiments.py::test_a_file_whose_coding_cookie_makes_another_program_is_refused',
    },
    {
        'name': 'parametrize may be taken as a value',
        'file': 'tests/test_experiments.py',
        'find': '                                    "delitem", "parametrize", "usefixtures", "signature"})\n',
        'replace': '                                    "delitem", "usefixtures", "signature"})\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_marks_and_fixture_methods_in_each_spelling_it_shows',
    },
    {
        'name': 'usefixtures may be taken as a value',
        'file': 'tests/test_experiments.py',
        'find': '                                    "delitem", "parametrize", "usefixtures", "signature"})\n',
        'replace': '                                    "delitem", "parametrize", "signature"})\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_marks_and_fixture_methods_in_each_spelling_it_shows',
    },
    {
        'name': 'getattr may fetch parametrize',
        'file': 'tests/test_experiments.py',
        'find': '\n                            "delitem", "parametrize", "usefixtures"})\n',
        'replace': '\n                            "delitem", "usefixtures"})\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_marks_and_fixture_methods_in_each_spelling_it_shows',
    },
    {
        'name': 'a pytestmark assigned in a function counts as applied',
        'file': 'tests/test_experiments.py',
        'find': '    if isinstance(up, ast.Assign) and isinstance(parents.get(up), (ast.Module, ast.ClassDef)):\n',
        'replace': '    if isinstance(up, ast.Assign):\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_marks_and_fixture_methods_in_each_spelling_it_shows',
    },
    {
        'name': 'pytestmark may be read back as a name',
        'file': 'tests/test_experiments.py',
        'find': '        if ((isinstance(node, ast.Name) and node.id == "pytestmark"\n             and not isinstance(node.ctx, ast.Store))\n',
        'replace': '        if (False\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_marks_and_fixture_methods_in_each_spelling_it_shows',
    },
    {
        'name': 'pytestmark may be read off a class',
        'file': 'tests/test_experiments.py',
        'find': '                or (isinstance(node, ast.Attribute) and node.attr == "pytestmark")\n',
        'replace': '                or False\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_marks_and_fixture_methods_in_each_spelling_it_shows',
    },
    {
        'name': 'pytestmark may be imported',
        'file': 'tests/test_experiments.py',
        'find': '                    and any("pytestmark" in (a.asname, a.name.split(".")[-1]) for a in node.names))):\n',
        'replace': '                    and False)):\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_marks_and_fixture_methods_in_each_spelling_it_shows',
    },
    {
        'name': 'hasattr may be taken as a value',
        'file': 'tests/test_experiments.py',
        'find': '            flag(node, "uses hasattr as a value")\n',
        'replace': '            pass\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_marks_and_fixture_methods_in_each_spelling_it_shows',
    },
    {
        'name': "hasattr's name may be any constant",
        'file': 'tests/test_experiments.py',
        'find': '                         and isinstance(call.args[1].value, str))):\n',
        'replace': '                         )):\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_marks_and_fixture_methods_in_each_spelling_it_shows',
    },
    {
        'name': "the walk's file set is not compared with an independent walk",
        'file': 'tests/test_experiments.py',
        'find': '    return sorted(str(p.relative_to(root)) for p in expected ^ set(walked))\n',
        'replace': '    return []\n',
        'test': 'tests/test_experiments.py::test_nothing_in_the_repository_reads_the_environment',
    },
    {
        'name': 'getattr may fetch usefixtures',
        'file': 'tests/test_experiments.py',
        'find': '\n                            "delitem", "parametrize", "usefixtures"})\n',
        'replace': '\n                            "delitem", "parametrize"})\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_marks_and_fixture_methods_in_each_spelling_it_shows',
    },
    {
        'name': 'the deriver counts claim rows split as Python splits lines',
        'file': 'scripts/check_readme_numbers.py',
        'find': '        for l in t.split("\\n"):\n            if l.startswith("| ---"):\n',
        'replace': '        for l in t.splitlines():\n            if l.startswith("| ---"):\n',
        'test': 'tests/test_experiments.py::test_the_readmes_claim_counts_are_the_rows_claims_md_has',
    },
    {
        'name': 'the README suite figure may be a quarter off at most',
        'file': 'tests/test_experiments.py',
        'find': '    if abs(readme_minutes - recorded_minutes) <= max(2.0, 0.4 * recorded_minutes):\n',
        'replace': '    if abs(readme_minutes - recorded_minutes) <= max(2.0, 0.25 * recorded_minutes):\n',
        'test': 'tests/test_experiments.py::test_the_ci_test_job_timeout_covers_the_work_the_readme_says_it_runs',
    },
    {
        'name': 'the README suite figure may be a minute off at most',
        'file': 'tests/test_experiments.py',
        'find': '    if abs(readme_minutes - recorded_minutes) <= max(2.0, 0.4 * recorded_minutes):\n',
        'replace': '    if abs(readme_minutes - recorded_minutes) <= max(1.0, 0.4 * recorded_minutes):\n',
        'test': 'tests/test_experiments.py::test_the_ci_test_job_timeout_covers_the_work_the_readme_says_it_runs',
    },
    {
        'name': 'the README suite figure may be half off',
        'file': 'tests/test_experiments.py',
        'find': '    if abs(readme_minutes - recorded_minutes) <= max(2.0, 0.4 * recorded_minutes):\n',
        'replace': '    if abs(readme_minutes - recorded_minutes) <= max(2.0, 0.5 * recorded_minutes):\n',
        'test': 'tests/test_experiments.py::test_the_ci_test_job_timeout_covers_the_work_the_readme_says_it_runs',
    },
    {
        'name': 'a trailing comment does not end a shell line',
        'file': 'scripts/check_infra_claims.py',
        'find': '        if code != joined:\n            out.append(',
        'replace': '        if False:\n            out.append(',
        'test': 'tests/test_experiments.py::test_the_infrastructure_checker_reads_a_continued_shell_line_as_bash_does',
    },
    {
        'name': 'a hash inside single quotes begins a comment',
        'file': 'scripts/check_infra_claims.py',
        'find': '        if quote == "\'":\n            quote = None if c == "\'" else quote\n',
        'replace': '        if False:\n            pass\n',
        'test': 'tests/test_experiments.py::test_the_infrastructure_checker_reads_a_continued_shell_line_as_bash_does',
    },
    {
        'name': 'a hash inside double quotes begins a comment',
        'file': 'scripts/check_infra_claims.py',
        'find': '        elif quote == \'"\':\n            quote = None if c == \'"\' else quote\n',
        'replace': '        elif False:\n            pass\n',
        'test': 'tests/test_experiments.py::test_the_infrastructure_checker_reads_a_continued_shell_line_as_bash_does',
    },
    {
        'name': 'a hash inside a word begins a comment',
        'file': 'scripts/check_infra_claims.py',
        'find': '        elif c == "#" and ((i == 0 and start) or (\n                i > 0 and i - 1 not in (escaped, closed) and line[i - 1] in " \\t;&|()<>")):\n',
        'replace': '        elif c == "#":\n',
        'test': 'tests/test_experiments.py::test_the_infrastructure_checker_reads_a_continued_shell_line_as_bash_does',
    },
    {
        'name': 'the pin check loses the version comment',
        'file': 'scripts/check_infra_claims.py',
        'find': '        for line in _shell_code_lines(_text(rel), keep_trailing_comments=True):\n',
        'replace': '        for line in _shell_code_lines(_text(rel)):\n',
        'test': 'tests/test_experiments.py::test_the_infrastructure_checker_reads_a_continued_shell_line_as_bash_does',
    },
    {
        'name': 'errexit is refused only at the start of a line',
        'file': 'scripts/check_infra_claims.py',
        'find': '    r"(?:^|[;&|(]|\\b(?:then|do|else)\\b)\\s*(?:set\\s+\\+[a-z]|set\\s+\\+o\\b|shopt\\s+-u\\s+-o\\b)", re.M)\n',
        'replace': '    r"(?:^)\\s*(?:set\\s+\\+[a-z]|set\\s+\\+o\\b|shopt\\s+-u\\s+-o\\b)", re.M)\n',
        'test': 'tests/test_experiments.py::test_the_infrastructure_checker_reads_a_continued_shell_line_as_bash_does',
    },
    {
        'name': 'shopt can turn errexit off unnoticed',
        'file': 'scripts/check_infra_claims.py',
        'find': '    r"(?:^|[;&|(]|\\b(?:then|do|else)\\b)\\s*(?:set\\s+\\+[a-z]|set\\s+\\+o\\b|shopt\\s+-u\\s+-o\\b)", re.M)\n',
        'replace': '    r"(?:^|[;&|(]|\\b(?:then|do|else)\\b)\\s*(?:set\\s+\\+[a-z]|set\\s+\\+o\\b)", re.M)\n',
        'test': 'tests/test_experiments.py::test_the_infrastructure_checker_reads_a_continued_shell_line_as_bash_does',
    },
    {
        'name': 'the deriver counts a row outside any table',
        'file': 'scripts/check_readme_numbers.py',
        'find': '            elif in_table and l.startswith("|") and "test_" in l:\n',
        'replace': '            elif l.startswith("|") and "test_" in l:\n',
        'test': 'tests/test_experiments.py::test_the_readmes_claim_counts_are_the_rows_claims_md_has',
    },
    {
        'name': 'a claim row outside a table is let stand',
        'file': 'tests/test_experiments.py',
        'find': '        elif line != head and "|" in line and not in_table:\n            bad.append(line)\n',
        'replace': '        elif line != head and "|" in line and not in_table:\n            pass\n',
        'test': 'tests/test_experiments.py::test_the_readmes_claim_counts_are_the_rows_claims_md_has',
    },
    
    {
        'name': 'a __dict__ string subscript off a non-module passes',
        'file': 'scripts/capability_scan.py',
        'find': '                if reaches_dict or is_dunder or reaches_builtins:\n',
        'replace': '                if is_dunder or reaches_builtins:\n',
        'test': 'tests/test_experiments.py::test_the_capability_scan_catches_the_forms_that_defeated_its_ancestors',
    },
    {
        'name': 'the scan allows sys.modules',
        'file': 'scripts/capability_scan.py',
        'find': '    "sys": {"argv", "exit"},\n',
        'replace': '    "sys": {"argv", "exit", "modules"},\n',
        'test': 'tests/test_experiments.py::test_the_capability_scan_catches_the_forms_that_defeated_its_ancestors',
    },
    {
        'name': 'a from-import of an attribute the list does not name passes',
        'file': 'scripts/capability_scan.py',
        'find': '                    if alias.name not in _ALLOWED_MODULE_ATTRIBUTES[base]:\n',
        'replace': '                    if alias.name not in _ALLOWED_MODULE_ATTRIBUTES[base] | {"modules"}:\n',
        'test': 'tests/test_experiments.py::test_the_capability_scan_catches_the_forms_that_defeated_its_ancestors',
    },
    {
        'name': 'a parent chain from __file__ has no budget',
        'file': 'scripts/capability_scan.py',
        'find': '                    budget = len(pathlib.PurePosixPath(where).parts)\n',
        'replace': '                    budget = 99\n',
        'test': 'tests/test_experiments.py::test_the_capability_scan_catches_the_forms_that_defeated_its_ancestors',
    },
    {
        'name': "the scan's attribute list may name one the path does not use",
        'file': 'scripts/capability_scan.py',
        'find': '    "json": {"dumps"},\n',
        'replace': '    "json": {"dumps", "loads"},\n',
        'test': 'tests/test_experiments.py::test_the_capability_scans_lists_name_only_what_the_reproduction_path_uses',
    },
    {
        'name': 'yaml is not a hop module',
        'file': 'tests/test_experiments.py',
        'find': '                          "genericpath", "inspect", "pathlib", "signal", "yaml"})\n',
        'replace': '                          "genericpath", "inspect", "pathlib", "signal"})\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_marks_and_fixture_methods_in_each_spelling_it_shows',
    },
    {
        'name': 'signature may be taken as a value',
        'file': 'tests/test_experiments.py',
        'find': '                                    "delitem", "parametrize", "usefixtures", "signature"})\n',
        'replace': '                                    "delitem", "parametrize", "usefixtures"})\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_marks_and_fixture_methods_in_each_spelling_it_shows',
    },
    {
        'name': 'getattr may fetch pytestmark',
        'file': 'tests/test_experiments.py',
        'find': '_READ_WHERE_WRITTEN = frozenset({"pytestmark", "fixture", "signature"})\n',
        'replace': '_READ_WHERE_WRITTEN = frozenset({"fixture", "signature"})\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_marks_and_fixture_methods_in_each_spelling_it_shows',
    },
    {
        'name': 'getattr may fetch fixture',
        'file': 'tests/test_experiments.py',
        'find': '_READ_WHERE_WRITTEN = frozenset({"pytestmark", "fixture", "signature"})\n',
        'replace': '_READ_WHERE_WRITTEN = frozenset({"pytestmark", "signature"})\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_marks_and_fixture_methods_in_each_spelling_it_shows',
    },
    {
        'name': 'getattr may fetch signature',
        'file': 'tests/test_experiments.py',
        'find': '_READ_WHERE_WRITTEN = frozenset({"pytestmark", "fixture", "signature"})\n',
        'replace': '_READ_WHERE_WRITTEN = frozenset({"pytestmark", "fixture"})\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_marks_and_fixture_methods_in_each_spelling_it_shows',
    },
    {
        'name': 'a parametrize mark may be made where it is not applied',
        'file': 'tests/test_experiments.py',
        'find': '        if (callee & {"skipif", "xfail", "parametrize", "usefixtures", "filterwarnings"}\n',
        'replace': '        if (callee & {"skipif", "xfail", "usefixtures", "filterwarnings"}\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_marks_and_fixture_methods_in_each_spelling_it_shows',
    },
    {
        'name': 'a usefixtures mark may be made where it is not applied',
        'file': 'tests/test_experiments.py',
        'find': '        if (callee & {"skipif", "xfail", "parametrize", "usefixtures", "filterwarnings"}\n',
        'replace': '        if (callee & {"skipif", "xfail", "parametrize", "filterwarnings"}\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_marks_and_fixture_methods_in_each_spelling_it_shows',
    },
    {
        'name': 'a filterwarnings mark may be made where it is not applied',
        'file': 'tests/test_experiments.py',
        'find': '        if (callee & {"skipif", "xfail", "parametrize", "usefixtures", "filterwarnings"}\n',
        'replace': '        if (callee & {"skipif", "xfail", "parametrize", "usefixtures"}\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_marks_and_fixture_methods_in_each_spelling_it_shows',
    },
    {
        'name': 'pytestmark may be named in a string',
        'file': 'tests/test_experiments.py',
        'find': '            flag(node, "names pytestmark in a string")\n',
        'replace': '            pass\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_marks_and_fixture_methods_in_each_spelling_it_shows',
    },
    {
        'name': 'signature may be imported under another name',
        'file': 'tests/test_experiments.py',
        'find': '            flag(node, "imports inspect.signature under another name")\n',
        'replace': '            pass\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_marks_and_fixture_methods_in_each_spelling_it_shows',
    },
    {
        'name': 'signature may be a bare value',
        'file': 'tests/test_experiments.py',
        'find': '            flag(node, "uses signature as a value")\n',
        'replace': '            pass\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_marks_and_fixture_methods_in_each_spelling_it_shows',
    },
    {
        'name': "a called lambda's defaults are not read",
        'file': 'tests/test_experiments.py',
        'find': '                v for d in list(a.defaults) + [d for d in a.kw_defaults if d] for v in _value_strings(d)] + [\n',
        'replace': '                v for d in [] for v in _value_strings(d)] + [\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_marks_and_fixture_methods_in_each_spelling_it_shows',
    },
    {
        'name': 'a str method called off the type is not read',
        'file': 'tests/test_experiments.py',
        'find': '                and node.func.value.id in ("str", "bytes")):\n',
        'replace': '                and node.func.value.id in ()):\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_marks_and_fixture_methods_in_each_spelling_it_shows',
    },
    {
        'name': 'the walk loop may read fewer files than it compared',
        'file': 'tests/test_experiments.py',
        'find': '    for path in walked:\n        read.append(path)\n',
        'replace': '    for path in [p for p in walked if p.parts[-2] != "generator"]:\n        read.append(path)\n',
        'test': 'tests/test_experiments.py::test_nothing_in_the_repository_reads_the_environment',
    },
    {
        'name': "an allowed lookup's count is not a count",
        'file': 'tests/test_experiments.py',
        'find': '                used[key] = used.get(key, 0) + 1\n',
        'replace': '                used[key] = _LOOKUPS_ALLOWED[key]\n',
        'test': 'tests/test_experiments.py::test_nothing_in_the_repository_reads_the_environment',
    },
    {
        'name': 'the import counter takes any listed module off another object',
        'file': 'tests/test_experiments.py',
        'find': '        elif chain[-1] in _IMPORTS_ALLOWED and chain[-1] in _MODULE_HOPS:\n',
        'replace': '        elif chain[-1] in _IMPORTS_ALLOWED:\n',
        'test': 'tests/test_experiments.py::test_the_import_list_names_only_what_the_tree_uses',
    },
    {
        'name': 'the import counter counts every attribute down a chain',
        'file': 'tests/test_experiments.py',
        'find': '            seen.add((module, attr))\n            break\n    return seen\n',
        'replace': '            seen.add((module, attr))\n    return seen\n',
        'test': 'tests/test_experiments.py::test_the_import_list_names_only_what_the_tree_uses',
    },
    {
        'name': "getattr for a lookup builtin's name is not refused",
        'file': 'tests/test_experiments.py',
        'find': '                if (value in _LOOKUP_ATTRS or value in _LOOKUP_CALLS\n',
        'replace': '                if (value in _LOOKUP_ATTRS\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': "getattr for a dunder's name is not refused",
        'file': 'tests/test_experiments.py',
        'find': '                        or (isinstance(value, str) and value.startswith("__")\n                            and value not in _DUNDERS_READ)):\n',
        'replace': '                        or False):\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'the bare name __builtins__ is not refused',
        'file': 'tests/test_experiments.py',
        'find': '        if isinstance(node, ast.Name) and (node.id in _LOOKUP_CALLS\n                                           or node.id == "__builtins__"):\n',
        'replace': '        if isinstance(node, ast.Name) and (node.id in _LOOKUP_CALLS):\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'a submodule imported by from is not held to its own entry',
        'file': 'tests/test_experiments.py',
        'find': '                    bound[alias.asname or alias.name] = dotted\n                elif alias.name not in _IMPORTS_ALLOWED[module]:\n',
        'replace': '                    pass\n                elif alias.name not in _IMPORTS_ALLOWED[module]:\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': "a listed module handed past a call's first place is taken",
        'file': 'tests/test_experiments.py',
        'find': '    if not (isinstance(call, ast.Call) and call.args and call.args[0] is arg):\n',
        'replace': '    if not (isinstance(call, ast.Call) and call.args):\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'setattr on a listed module takes a computed name',
        'file': 'tests/test_experiments.py',
        'find': '    if _trusted(call.func, "setattr") or _trusted(call.func, "delattr"):\n        return literal\n',
        'replace': '    if _trusted(call.func, "setattr") or _trusted(call.func, "delattr"):\n        return True\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': "a subscript's container is not read for a condition string",
        'file': 'tests/test_experiments.py',
        'find': '    if isinstance(node, ast.Subscript):\n        return _value_strings(node.value)\n',
        'replace': '    if isinstance(node, ast.Subscript):\n        return []\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': "a conditional's branches are not read for a condition string",
        'file': 'tests/test_experiments.py',
        'find': '        return _value_strings(node.body) + _value_strings(node.orelse)\n',
        'replace': '        return []\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'a walrus value is not read for a condition string',
        'file': 'tests/test_experiments.py',
        'find': '    if isinstance(node, ast.NamedExpr):\n        return _value_strings(node.value)\n',
        'replace': '    if isinstance(node, ast.NamedExpr):\n        return []\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'a boolean operation is not read for a condition string',
        'file': 'tests/test_experiments.py',
        'find': '    if isinstance(node, (ast.Compare, ast.Lambda)):\n        return []\n',
        'replace': '    if isinstance(node, (ast.Compare, ast.Lambda, ast.BoolOp)):\n        return []\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'a list is not read for a condition string',
        'file': 'tests/test_experiments.py',
        'find': '    if isinstance(node, (ast.Compare, ast.Lambda)):\n        return []\n',
        'replace': '    if isinstance(node, (ast.Compare, ast.Lambda, ast.List)):\n        return []\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'a tuple is not read for a condition string',
        'file': 'tests/test_experiments.py',
        'find': '    if isinstance(node, (ast.Compare, ast.Lambda)):\n        return []\n',
        'replace': '    if isinstance(node, (ast.Compare, ast.Lambda, ast.Tuple)):\n        return []\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'a binary operator is not read for a condition string',
        'file': 'tests/test_experiments.py',
        'find': '    if isinstance(node, (ast.Compare, ast.Lambda)):\n        return []\n',
        'replace': '    if isinstance(node, (ast.Compare, ast.Lambda, ast.BinOp)):\n        return []\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'a formatted value is not read for a condition string',
        'file': 'tests/test_experiments.py',
        'find': '    if isinstance(node, (ast.Compare, ast.Lambda)):\n        return []\n',
        'replace': '    if isinstance(node, (ast.Compare, ast.Lambda, ast.FormattedValue)):\n        return []\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'a f-string is not read for a condition string',
        'file': 'tests/test_experiments.py',
        'find': '    if isinstance(node, (ast.Compare, ast.Lambda)):\n        return []\n',
        'replace': '    if isinstance(node, (ast.Compare, ast.Lambda, ast.JoinedStr)):\n        return []\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows',
    },
    {
        'name': 'a starred argument is not read for a condition string',
        'file': 'tests/test_experiments.py',
        'find': '    if isinstance(node, (ast.Compare, ast.Lambda)):\n        return []\n',
        'replace': '    if isinstance(node, (ast.Compare, ast.Lambda, ast.Starred)):\n        return []\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_string_pytest_evaluates_or_imports_in_each_spelling_it_shows',
    },
    {
        'name': 'monkeypatch inside a tuple of parametrized names is not seen',
        'file': 'tests/test_experiments.py',
        'find': '                        for a in list(node.args) + [k.value for k in node.keywords]\n                        for v in ast.walk(a))):\n            flag(node, "registers a fixture under monkeypatch',
        'replace': '                        for a in list(node.args) + [k.value for k in node.keywords]\n                        for v in [a])):\n            flag(node, "registers a fixture under monkeypatch',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'monkeypatch in a comma-joined parametrize string is not seen',
        'file': 'tests/test_experiments.py',
        'find': '"monkeypatch" in re.split(r"[\\s,]+", v.value)',
        'replace': '"monkeypatch" == v.value',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'parametrize names handed by ** are not read',
        'file': 'tests/test_experiments.py',
        'find': 'if k.arg in ("argnames", None)])',
        'replace': 'if k.arg in ("argnames",)])',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'the bare imported fixture name is taken as a value',
        'file': 'tests/test_experiments.py',
        'find': '                and (isinstance(node, ast.Name) or _is_named(node.value, "pytest"))):\n',
        'replace': '                and (_is_named(getattr(node, "value", None), "pytest"))):\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'pytestmark read off a dotted receiver is not refused',
        'file': 'tests/test_experiments.py',
        'find': '(isinstance(node, ast.Attribute) and node.attr == "pytestmark")',
        'replace': '(isinstance(node, ast.Attribute) and node.attr == "pytestmark" and isinstance(node.value, ast.Name))',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'a mark assigned to pytestmark and another name counts as applied',
        'file': 'tests/test_experiments.py',
        'find': '        return all(isinstance(t, ast.Name) and t.id == "pytestmark" for t in up.targets)\n',
        'replace': '        return any(isinstance(t, ast.Name) and t.id == "pytestmark" for t in up.targets)\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'an xfail made off an alias of pytest.mark is exempt',
        'file': 'tests/test_experiments.py',
        'find': '        if (callee & {"skipif", "xfail", "parametrize", "usefixtures", "filterwarnings"}\n                and not (isinstance(node.func, ast.Attribute) and node.func.attr == "xfail"\n                         and isinstance(node.func.value, ast.Name)\n                         and node.func.value.id == "pytest")\n',
        'replace': '        if (callee & {"skipif", "xfail", "parametrize", "usefixtures", "filterwarnings"}\n                and not (isinstance(node.func, ast.Attribute) and node.func.attr == "xfail"\n                         and isinstance(node.func.value, ast.Name))\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'signature reached through a container is not checked for **',
        'file': 'tests/test_experiments.py',
        'find': '                or (isinstance(node, ast.Call) and "signature" in callee\n',
        'replace': '                or (isinstance(node, ast.Call) and _is_named(node.func, "signature")\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'a dotted own import keeps the depth of the first import',
        'file': 'tests/test_experiments.py',
        'find': '                    own[name] = max(own.get(name, 0),\n                                    0 if alias.asname else alias.name.count("."))\n',
        'replace': '                    own.setdefault(name, 0 if alias.asname else alias.name.count("."))\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'an own module imported under an alias is not tracked by the alias',
        'file': 'tests/test_experiments.py',
        'find': '                    name = alias.asname or alias.name.split(".")[0]\n',
        'replace': '                    name = alias.name.split(".")[0]\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'a trusted name imported without an alias is not a rebinding',
        'file': 'tests/test_experiments.py',
        'find': '                      else (node.asname or node.name) if isinstance(node, ast.alias)\n',
        'replace': '                      else (node.asname) if isinstance(node, ast.alias)\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': '__match_args__ is dropped from the lookup attributes',
        'file': 'tests/test_experiments.py',
        'find': '"_setattr", "__match_args__"})',
        'replace': '"_setattr"})',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'super().__exit__ is allowed again',
        'file': 'tests/test_experiments.py',
        'find': '_SUPER_DUNDERS = frozenset({"__init__", "__enter__"})',
        'replace': '_SUPER_DUNDERS = frozenset({"__init__", "__enter__", "__exit__"})',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'the lookup modules lose ctypes',
        'file': 'tests/test_experiments.py',
        'find': '_LOOKUP_MODULES = frozenset({"ctypes", "gc", "pickle", "_pickle", "marshal", "shelve",\n                             "copyreg", "unittest.mock", "mock"})',
        'replace': '_LOOKUP_MODULES = frozenset({"ctypes", "gc", "pickle", "_pickle", "marshal", "shelve",\n                             "copyreg", "unittest.mock", "mock"} - {\'ctypes\'})',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'the lookup modules lose gc',
        'file': 'tests/test_experiments.py',
        'find': '_LOOKUP_MODULES = frozenset({"ctypes", "gc", "pickle", "_pickle", "marshal", "shelve",\n                             "copyreg", "unittest.mock", "mock"})',
        'replace': '_LOOKUP_MODULES = frozenset({"ctypes", "gc", "pickle", "_pickle", "marshal", "shelve",\n                             "copyreg", "unittest.mock", "mock"} - {\'gc\'})',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'the lookup modules lose pickle',
        'file': 'tests/test_experiments.py',
        'find': '_LOOKUP_MODULES = frozenset({"ctypes", "gc", "pickle", "_pickle", "marshal", "shelve",\n                             "copyreg", "unittest.mock", "mock"})',
        'replace': '_LOOKUP_MODULES = frozenset({"ctypes", "gc", "pickle", "_pickle", "marshal", "shelve",\n                             "copyreg", "unittest.mock", "mock"} - {\'pickle\'})',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'the lookup modules lose _pickle',
        'file': 'tests/test_experiments.py',
        'find': '_LOOKUP_MODULES = frozenset({"ctypes", "gc", "pickle", "_pickle", "marshal", "shelve",\n                             "copyreg", "unittest.mock", "mock"})',
        'replace': '_LOOKUP_MODULES = frozenset({"ctypes", "gc", "pickle", "_pickle", "marshal", "shelve",\n                             "copyreg", "unittest.mock", "mock"} - {\'_pickle\'})',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'the lookup modules lose marshal',
        'file': 'tests/test_experiments.py',
        'find': '_LOOKUP_MODULES = frozenset({"ctypes", "gc", "pickle", "_pickle", "marshal", "shelve",\n                             "copyreg", "unittest.mock", "mock"})',
        'replace': '_LOOKUP_MODULES = frozenset({"ctypes", "gc", "pickle", "_pickle", "marshal", "shelve",\n                             "copyreg", "unittest.mock", "mock"} - {\'marshal\'})',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'the lookup modules lose shelve',
        'file': 'tests/test_experiments.py',
        'find': '_LOOKUP_MODULES = frozenset({"ctypes", "gc", "pickle", "_pickle", "marshal", "shelve",\n                             "copyreg", "unittest.mock", "mock"})',
        'replace': '_LOOKUP_MODULES = frozenset({"ctypes", "gc", "pickle", "_pickle", "marshal", "shelve",\n                             "copyreg", "unittest.mock", "mock"} - {\'shelve\'})',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'the lookup modules lose copyreg',
        'file': 'tests/test_experiments.py',
        'find': '_LOOKUP_MODULES = frozenset({"ctypes", "gc", "pickle", "_pickle", "marshal", "shelve",\n                             "copyreg", "unittest.mock", "mock"})',
        'replace': '_LOOKUP_MODULES = frozenset({"ctypes", "gc", "pickle", "_pickle", "marshal", "shelve",\n                             "copyreg", "unittest.mock", "mock"} - {\'copyreg\'})',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'the lookup modules lose unittest.mock',
        'file': 'tests/test_experiments.py',
        'find': '_LOOKUP_MODULES = frozenset({"ctypes", "gc", "pickle", "_pickle", "marshal", "shelve",\n                             "copyreg", "unittest.mock", "mock"})',
        'replace': '_LOOKUP_MODULES = frozenset({"ctypes", "gc", "pickle", "_pickle", "marshal", "shelve",\n                             "copyreg", "unittest.mock", "mock"} - {\'unittest.mock\'})',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'the lookup modules lose mock',
        'file': 'tests/test_experiments.py',
        'find': '_LOOKUP_MODULES = frozenset({"ctypes", "gc", "pickle", "_pickle", "marshal", "shelve",\n                             "copyreg", "unittest.mock", "mock"})',
        'replace': '_LOOKUP_MODULES = frozenset({"ctypes", "gc", "pickle", "_pickle", "marshal", "shelve",\n                             "copyreg", "unittest.mock", "mock"} - {\'mock\'})',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'an xfail mark made away from where it applies is not refused',
        'file': 'tests/test_experiments.py',
        'find': '        if (callee & {"skipif", "xfail", "parametrize", "usefixtures", "filterwarnings"}\n',
        'replace': '        if (callee & {"skipif", "parametrize", "usefixtures", "filterwarnings"}\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows',
    },
    {
        'name': 'the callee is not read inside a list',
        'file': 'tests/test_experiments.py',
        'find': '            for n in ast.walk(func) if isinstance(n, (ast.Attribute, ast.Name))}\n',
        'replace': "            for n in ast.walk(func) if isinstance(n, (ast.Attribute, ast.Name))\n            and not any(type(c).__name__ == 'List' and n in list(ast.walk(c)) for c in ast.walk(func))}\n",
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows',
    },
    {
        'name': 'the callee is not read inside a tuple',
        'file': 'tests/test_experiments.py',
        'find': '            for n in ast.walk(func) if isinstance(n, (ast.Attribute, ast.Name))}\n',
        'replace': "            for n in ast.walk(func) if isinstance(n, (ast.Attribute, ast.Name))\n            and not any(type(c).__name__ == 'Tuple' and n in list(ast.walk(c)) for c in ast.walk(func))}\n",
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows',
    },
    {
        'name': 'the callee is not read inside a boolean operation',
        'file': 'tests/test_experiments.py',
        'find': '            for n in ast.walk(func) if isinstance(n, (ast.Attribute, ast.Name))}\n',
        'replace': "            for n in ast.walk(func) if isinstance(n, (ast.Attribute, ast.Name))\n            and not any(type(c).__name__ == 'BoolOp' and n in list(ast.walk(c)) for c in ast.walk(func))}\n",
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows',
    },
    {
        'name': 'the callee is not read inside a conditional',
        'file': 'tests/test_experiments.py',
        'find': '            for n in ast.walk(func) if isinstance(n, (ast.Attribute, ast.Name))}\n',
        'replace': "            for n in ast.walk(func) if isinstance(n, (ast.Attribute, ast.Name))\n            and not any(type(c).__name__ == 'IfExp' and n in list(ast.walk(c)) for c in ast.walk(func))}\n",
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows',
    },
    {
        'name': 'the callee is not read inside a lambda',
        'file': 'tests/test_experiments.py',
        'find': '            for n in ast.walk(func) if isinstance(n, (ast.Attribute, ast.Name))}\n',
        'replace': "            for n in ast.walk(func) if isinstance(n, (ast.Attribute, ast.Name))\n            and not any(type(c).__name__ == 'Lambda' and n in list(ast.walk(c)) for c in ast.walk(func))}\n",
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows',
    },
    {
        'name': 'the callee is not read inside a walrus',
        'file': 'tests/test_experiments.py',
        'find': '            for n in ast.walk(func) if isinstance(n, (ast.Attribute, ast.Name))}\n',
        'replace': "            for n in ast.walk(func) if isinstance(n, (ast.Attribute, ast.Name))\n            and not any(type(c).__name__ == 'NamedExpr' and n in list(ast.walk(c)) for c in ast.walk(func))}\n",
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows',
    },
    {
        'name': 'a function called by a bare name returning no string is read',
        'file': 'tests/test_experiments.py',
        'find': '            if node.func.id in _NON_STRING_CALLS:\n                return []\n',
        'replace': '            if False:\n                return []\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows',
    },
    {
        'name': 'a monkeypatch-trusting function may be called with anything',
        'file': 'tests/test_experiments.py',
        'find': '        if referenced in monkeypatch_slots:\n',
        'replace': '        if False:\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows',
    },
    {
        'name': "a method's monkeypatch slot counts self",
        'file': 'tests/test_experiments.py',
        'find': '                    slot -= 1\n',
        'replace': '                    slot -= 0\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows',
    },
    {
        'name': 'monkeypatch handed by keyword is not accepted',
        'file': 'tests/test_experiments.py',
        'find': '                    any(isinstance(k.value, ast.Name) and k.value.id == "monkeypatch"\n                        for k in call.keywords if k.arg == "monkeypatch")\n',
        'replace': '                    False\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows',
    },
    {
        'name': 'a monkeypatch-trusting function taken as a value is not refused',
        'file': 'tests/test_experiments.py',
        'find': '                flag(node, "uses %s, which trusts its monkeypatch parameter, as a value"\n',
        'replace': '                (node, "uses %s, which trusts its monkeypatch parameter, as a value"\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows',
    },
    {
        'name': 'an annotated pytestmark is not read as applied',
        'file': 'tests/test_experiments.py',
        'find': '    if (isinstance(up, ast.AnnAssign) and up.value is held\n',
        'replace': '    if (False\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows',
    },
    {
        'name': 'a standard module listed for import may be read off an own module',
        'file': 'tests/test_experiments.py',
        'find': '                if (up.attr in _MODULE_HOPS or up.attr in _IMPORTS_ALLOWED\n',
        'replace': '                if (up.attr in _MODULE_HOPS\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_marks_and_fixture_methods_in_each_spelling_it_shows',
    },
    {
        'name': 'a hop name imported out of an own module is not refused by the marks test',
        'file': 'tests/test_experiments.py',
        'find': '                            or alias.name in _MODULE_HOPS):\n',
        'replace': '                            ):\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_marks_and_fixture_methods_in_each_spelling_it_shows',
    },
    {
        'name': 'a keyword target alone is not read as a string target',
        'file': 'tests/test_experiments.py',
        'find': 'any(k.arg in ("target", "name", None) for k in node.keywords)',
        'replace': 'any(k.arg in ("name", None) for k in node.keywords)',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_string_pytest_evaluates_or_imports_in_each_spelling_it_shows',
    },
    {
        'name': 'a compiled module beside the packages is not listed',
        'file': 'tests/test_experiments.py',
        'find': '                  if f.endswith((".pyc", ".pyo", ".so", ".pyd"))\n',
        'replace': '                  if f.endswith((".pyo", ".so", ".pyd"))\n',
        'test': 'tests/test_experiments.py::test_nothing_in_the_repository_reads_the_environment',
    },
    {
        'name': 'the walk skips a top-level .tox folder',
        'file': 'tests/test_experiments.py',
        'find': 'if top in {".venv", ".git"} or top.startswith(".results_rebuild"):\n            continue\n        walked',
        'replace': 'if top in {".venv", ".git", ".tox"} or top.startswith(".results_rebuild"):\n            continue\n        walked',
        'test': 'tests/test_experiments.py::test_the_environment_walk_skips_only_the_top_level_venv_and_git',
    },
    {
        'name': 'a module declared unimplemented that now exists passes the command check',
        'file': 'scripts/check_k8s_commands.py',
        'find': '            if resolves(module) and module in UNIMPLEMENTED:\n',
        'replace': '            if False:\n',
        'test': 'tests/test_experiments.py::test_the_command_check_fails_on_a_declaration_stale_in_either_direction',
    },
    {
        'name': 'a declared module no manifest names passes the command check',
        'file': 'scripts/check_k8s_commands.py',
        'find': '    for module in sorted(UNIMPLEMENTED - found):\n',
        'replace': '    for module in []:\n',
        'test': 'tests/test_experiments.py::test_the_command_check_fails_on_a_declaration_stale_in_either_direction',
    },
    {
        'name': "the command check's sentence counts resolving names by set difference",
        'file': 'scripts/check_k8s_commands.py',
        'find': '    resolved = {module for module in found if resolves(module)}\n',
        'replace': "    resolved = found - UNIMPLEMENTED - {'registry.store'}\n",
        'test': 'tests/test_experiments.py::test_the_command_check_fails_on_a_declaration_stale_in_either_direction',
    },
    {
        'name': "a package's __main__.py does not resolve",
        'file': 'scripts/check_k8s_commands.py',
        'find': '    return base.with_suffix(".py").exists() or (base / "__main__.py").exists()\n',
        'replace': '    return base.with_suffix(".py").exists()\n',
        'test': 'tests/test_experiments.py::test_the_command_check_fails_on_a_declaration_stale_in_either_direction',
    },
    {
        'name': "the command check's closing counts are swapped",
        'file': 'scripts/check_k8s_commands.py',
        'find': '          % (len(resolved), len(found), len(found & UNIMPLEMENTED)))\n',
        'replace': '          % (len(found & UNIMPLEMENTED), len(found), len(resolved)))\n',
        'test': 'tests/test_experiments.py::test_the_k8s_command_check_reports_no_problem_against_the_shipped_tree',
    },
    {
        'name': "the interpreter's -b flag is not read past",
        'file': 'scripts/check_k8s_commands.py',
        'find': 'FLAG_LETTERS = set("bBdEiIOPqRsSuvx")\n',
        'replace': 'FLAG_LETTERS = set("BdEiIOPqRsSuvx")\n',
        'test': 'tests/test_experiments.py::test_a_module_is_read_only_where_python_reads_it',
    },
    {
        'name': "the interpreter's -B flag is not read past",
        'file': 'scripts/check_k8s_commands.py',
        'find': 'FLAG_LETTERS = set("bBdEiIOPqRsSuvx")\n',
        'replace': 'FLAG_LETTERS = set("bdEiIOPqRsSuvx")\n',
        'test': 'tests/test_experiments.py::test_a_module_is_read_only_where_python_reads_it',
    },
    {
        'name': "the interpreter's -d flag is not read past",
        'file': 'scripts/check_k8s_commands.py',
        'find': 'FLAG_LETTERS = set("bBdEiIOPqRsSuvx")\n',
        'replace': 'FLAG_LETTERS = set("bBEiIOPqRsSuvx")\n',
        'test': 'tests/test_experiments.py::test_a_module_is_read_only_where_python_reads_it',
    },
    {
        'name': "the interpreter's -E flag is not read past",
        'file': 'scripts/check_k8s_commands.py',
        'find': 'FLAG_LETTERS = set("bBdEiIOPqRsSuvx")\n',
        'replace': 'FLAG_LETTERS = set("bBdiIOPqRsSuvx")\n',
        'test': 'tests/test_experiments.py::test_a_module_is_read_only_where_python_reads_it',
    },
    {
        'name': "the interpreter's -i flag is not read past",
        'file': 'scripts/check_k8s_commands.py',
        'find': 'FLAG_LETTERS = set("bBdEiIOPqRsSuvx")\n',
        'replace': 'FLAG_LETTERS = set("bBdEIOPqRsSuvx")\n',
        'test': 'tests/test_experiments.py::test_a_module_is_read_only_where_python_reads_it',
    },
    {
        'name': "the interpreter's -I flag is not read past",
        'file': 'scripts/check_k8s_commands.py',
        'find': 'FLAG_LETTERS = set("bBdEiIOPqRsSuvx")\n',
        'replace': 'FLAG_LETTERS = set("bBdEiOPqRsSuvx")\n',
        'test': 'tests/test_experiments.py::test_a_module_is_read_only_where_python_reads_it',
    },
    {
        'name': "the interpreter's -O flag is not read past",
        'file': 'scripts/check_k8s_commands.py',
        'find': 'FLAG_LETTERS = set("bBdEiIOPqRsSuvx")\n',
        'replace': 'FLAG_LETTERS = set("bBdEiIPqRsSuvx")\n',
        'test': 'tests/test_experiments.py::test_a_module_is_read_only_where_python_reads_it',
    },
    {
        'name': "the interpreter's -P flag is not read past",
        'file': 'scripts/check_k8s_commands.py',
        'find': 'FLAG_LETTERS = set("bBdEiIOPqRsSuvx")\n',
        'replace': 'FLAG_LETTERS = set("bBdEiIOqRsSuvx")\n',
        'test': 'tests/test_experiments.py::test_a_module_is_read_only_where_python_reads_it',
    },
    {
        'name': "the interpreter's -q flag is not read past",
        'file': 'scripts/check_k8s_commands.py',
        'find': 'FLAG_LETTERS = set("bBdEiIOPqRsSuvx")\n',
        'replace': 'FLAG_LETTERS = set("bBdEiIOPRsSuvx")\n',
        'test': 'tests/test_experiments.py::test_a_module_is_read_only_where_python_reads_it',
    },
    {
        'name': "the interpreter's -R flag is not read past",
        'file': 'scripts/check_k8s_commands.py',
        'find': 'FLAG_LETTERS = set("bBdEiIOPqRsSuvx")\n',
        'replace': 'FLAG_LETTERS = set("bBdEiIOPqsSuvx")\n',
        'test': 'tests/test_experiments.py::test_a_module_is_read_only_where_python_reads_it',
    },
    {
        'name': "the interpreter's -s flag is not read past",
        'file': 'scripts/check_k8s_commands.py',
        'find': 'FLAG_LETTERS = set("bBdEiIOPqRsSuvx")\n',
        'replace': 'FLAG_LETTERS = set("bBdEiIOPqRSuvx")\n',
        'test': 'tests/test_experiments.py::test_a_module_is_read_only_where_python_reads_it',
    },
    {
        'name': "the interpreter's -S flag is not read past",
        'file': 'scripts/check_k8s_commands.py',
        'find': 'FLAG_LETTERS = set("bBdEiIOPqRsSuvx")\n',
        'replace': 'FLAG_LETTERS = set("bBdEiIOPqRsuvx")\n',
        'test': 'tests/test_experiments.py::test_a_module_is_read_only_where_python_reads_it',
    },
    {
        'name': "the interpreter's -u flag is not read past",
        'file': 'scripts/check_k8s_commands.py',
        'find': 'FLAG_LETTERS = set("bBdEiIOPqRsSuvx")\n',
        'replace': 'FLAG_LETTERS = set("bBdEiIOPqRsSvx")\n',
        'test': 'tests/test_experiments.py::test_a_module_is_read_only_where_python_reads_it',
    },
    {
        'name': "the interpreter's -v flag is not read past",
        'file': 'scripts/check_k8s_commands.py',
        'find': 'FLAG_LETTERS = set("bBdEiIOPqRsSuvx")\n',
        'replace': 'FLAG_LETTERS = set("bBdEiIOPqRsSux")\n',
        'test': 'tests/test_experiments.py::test_a_module_is_read_only_where_python_reads_it',
    },
    {
        'name': "the interpreter's -x flag is not read past",
        'file': 'scripts/check_k8s_commands.py',
        'find': 'FLAG_LETTERS = set("bBdEiIOPqRsSuvx")\n',
        'replace': 'FLAG_LETTERS = set("bBdEiIOPqRsSuv")\n',
        'test': 'tests/test_experiments.py::test_a_module_is_read_only_where_python_reads_it',
    },
    {
        'name': 'python is not an interpreter the command check knows',
        'file': 'scripts/check_k8s_commands.py',
        'find': 'INTERPRETERS = {"python", "python3"}\n',
        'replace': 'INTERPRETERS = {"python3"}\n',
        'test': 'tests/test_experiments.py::test_a_module_is_read_only_where_python_reads_it',
    },
    {
        'name': '--check-hash-based-pycs always is not read past',
        'file': 'scripts/check_k8s_commands.py',
        'find': 'LONG_VALUES = {"--check-hash-based-pycs": {"default", "always", "never"}}\n',
        'replace': 'LONG_VALUES = {"--check-hash-based-pycs": {"default", "never"}}\n',
        'test': 'tests/test_experiments.py::test_a_module_is_read_only_where_python_reads_it',
    },
    {
        'name': '--check-hash-based-pycs never is not read past',
        'file': 'scripts/check_k8s_commands.py',
        'find': 'LONG_VALUES = {"--check-hash-based-pycs": {"default", "always", "never"}}\n',
        'replace': 'LONG_VALUES = {"--check-hash-based-pycs": {"default", "always"}}\n',
        'test': 'tests/test_experiments.py::test_a_module_is_read_only_where_python_reads_it',
    },
    {
        'name': 'a command written as one string is read character by character',
        'file': 'scripts/check_k8s_commands.py',
        'find': '    if not isinstance(value, list):\n',
        'replace': '    if False:\n',
        'test': 'tests/test_experiments.py::test_the_command_check_cannot_read_an_argument_that_is_not_a_string',
    },
    {
        'name': "a resource template's manifest is read as nothing",
        'file': 'scripts/check_k8s_commands.py',
        'find': 'EMBEDDED_OBJECTS = ("manifest", "manifestFrom")\n',
        'replace': 'EMBEDDED_OBJECTS = ("manifestFrom",)\n',
        'test': 'tests/test_experiments.py::test_a_pod_rewrite_is_refused_by_the_command_check',
    },
    {
        'name': "a resource template's manifestFrom is read as nothing",
        'file': 'scripts/check_k8s_commands.py',
        'find': 'EMBEDDED_OBJECTS = ("manifest", "manifestFrom")\n',
        'replace': 'EMBEDDED_OBJECTS = ("manifest",)\n',
        'test': 'tests/test_experiments.py::test_a_pod_rewrite_is_refused_by_the_command_check',
    },
    {
        'name': "the poll sweep's ratio is not frames over fleet size times poll",
        'file': 'experiments/m1_rollback.py',
        'find': '                frames / (n_robots * poll), 3),\n',
        'replace': '                frames / (n_robots * poll * 1.01), 3),\n',
        'test': 'tests/test_experiments.py::test_m1_the_poll_sweep_holds_the_model_at_the_counts_the_readme_gives_on_each_seed',
    },
    {
        'name': 'sixteen robots at severity 0.40 publish a different cost',
        'file': 'results/m1_rollback.json',
        'find': '      "n_robots": 16,\n      "detect": 75,\n      "converge": 115,\n      "ratio": 0.652,\n      "detect_dominates": false,\n      "fleet_frames_on_bad_model": 1920,\n',
        'replace': '      "n_robots": 16,\n      "detect": 75,\n      "converge": 115,\n      "ratio": 0.652,\n      "detect_dominates": false,\n      "fleet_frames_on_bad_model": 1200,\n',
        'test': 'tests/test_experiments.py::test_m6_compares_with_no_staging_under_m1s_protocol_seed_by_seed',
    },
    {
        'name': 'the build cache ignores the config',
        'file': 'experiments/common.py',
        'find': '    key = (corrupt_fraction, tuple(sorted(cfg.items())))\n',
        'replace': '    key = (corrupt_fraction,)\n',
        'test': 'tests/test_experiments.py::test_the_build_cache_is_keyed_on_the_config_and_a_part_filled_window_restarts_the_fit',
    },
    {
        'name': "a part-filled window does not restart the monitor's fit",
        'file': 'experiments/common.py',
        'find': '            else:\n                collected.clear()\n',
        'replace': '            else:\n                pass\n',
        'test': 'tests/test_experiments.py::test_the_build_cache_is_keyed_on_the_config_and_a_part_filled_window_restarts_the_fit',
    },
    {
        'name': 'the keys of a dict handed to a bare-name call are not read',
        'file': 'tests/test_experiments.py',
        'find': '            keys = [k for a in handed if isinstance(a, ast.Dict) for k in a.keys if k is not None]\n',
        'replace': '            keys = []\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows',
    },
    {
        'name': "a called lambda's arguments are not read",
        'file': 'tests/test_experiments.py',
        'find': '                v for h in handed for v in _value_strings(h)]\n',
        'replace': '                v for h in [] for v in _value_strings(h)]\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows',
    },
    {
        'name': "a mark made in pytestmark's annotation counts as applied",
        'file': 'tests/test_experiments.py',
        'find': '    if (isinstance(up, ast.AnnAssign) and up.value is held\n',
        'replace': '    if (isinstance(up, ast.AnnAssign)\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows',
    },
    {
        'name': 'an annotated mark counts as applied under any name',
        'file': 'tests/test_experiments.py',
        'find': '        return isinstance(up.target, ast.Name) and up.target.id == "pytestmark"\n',
        'replace': '        return True\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows',
    },
    {
        'name': 'an annotated pytestmark counts as applied inside a function',
        'file': 'tests/test_experiments.py',
        'find': '            and isinstance(parents.get(up), (ast.Module, ast.ClassDef))):\n        return isinstance(up.target, ast.Name)',
        'replace': '            ):\n        return isinstance(up.target, ast.Name)',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows',
    },
    {
        'name': "a staticmethod's monkeypatch slot counts a self it does not have",
        'file': 'tests/test_experiments.py',
        'find': '                        and not any(_is_named(d, "staticmethod") for d in node.decorator_list)):\n',
        'replace': '                        ):\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows',
    },
    {
        'name': 'a class whose __init__ trusts monkeypatch may be called with anything',
        'file': 'tests/test_experiments.py',
        'find': '                if isinstance(owner, ast.ClassDef) and node.name in ("__init__", "__new__"):\n',
        'replace': '                if False:\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows',
    },
    {
        'name': 'a monkeypatch parameter with a default is not refused',
        'file': 'tests/test_experiments.py',
        'find': '            if any(a.arg == "monkeypatch" for a in defaulted):\n',
        'replace': '            if False:\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows',
    },
    {
        'name': 'a keyword-only monkeypatch default is not seen',
        'file': 'tests/test_experiments.py',
        'find': '            defaulted += [a for a, d in zip(node.kwonlyargs, node.kw_defaults) if d is not None]\n',
        'replace': '',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows',
    },
    {
        'name': "a lambda's monkeypatch parameter is not refused",
        'file': 'tests/test_experiments.py',
        'find': '            if (isinstance(parent, ast.Lambda) and any(\n',
        'replace': '            if (False and any(\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows',
    },
    {
        'name': 'a trusted builtin of the condition rule may be rebound',
        'file': 'tests/test_experiments.py',
        'find': '        elif (bound_name in _NON_STRING_CALLS\n',
        'replace': '        elif (False\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'an attribute named like a trusted builtin counts as rebinding it',
        'file': 'tests/test_experiments.py',
        'find': '                and not (isinstance(node, ast.Attribute)\n                         and not (isinstance(node.value, ast.Name)\n                                  and node.value.id in builtin_names))\n',
        'replace': '',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows',
    },
    {
        'name': 'a trusted builtin rebound on the builtins module is not refused',
        'file': 'tests/test_experiments.py',
        'find': '                                  and node.value.id in builtin_names))\n',
        'replace': '                                  and False))\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'a cache entry in __pycache__ is listed as a module',
        'file': 'tests/test_experiments.py',
        'find': '                  and not (cache and f.endswith((".pyc", ".pyo")) and f.count(".") > 1)]\n',
        'replace': '                  ]\n',
        'test': 'tests/test_experiments.py::test_nothing_in_the_repository_reads_the_environment',
    },
    {
        'name': 'a non-identifier file in __pycache__ is listed as a module',
        'file': 'tests/test_experiments.py',
        'find': '                  and not (cache and f.endswith((".pyc", ".pyo"))\n                           and not f.split(".")[0].isidentifier())\n',
        'replace': '',
        'test': 'tests/test_experiments.py::test_nothing_in_the_repository_reads_the_environment',
    },
    {
        'name': 'no folder is read as __pycache__',
        'file': 'tests/test_experiments.py',
        'find': '        cache = folder.name == "__pycache__"\n',
        'replace': '        cache = False\n',
        'test': 'tests/test_experiments.py::test_nothing_in_the_repository_reads_the_environment',
    },
    {
        'name': 'the repository itself is not examined for sourceless modules',
        'file': 'tests/test_experiments.py',
        'find': '    for tree, expected in ((root, []), (tmp_path, [\n',
        'replace': '    for tree, expected in ((tmp_path, [\n',
        'test': 'tests/test_experiments.py::test_nothing_in_the_repository_reads_the_environment',
    },
    {
        'name': 'yaml is not a hop module for the member test',
        'file': 'tests/test_experiments.py',
        'find': '"genericpath", "inspect", "pathlib", "signal", "yaml"})',
        'replace': '"genericpath", "inspect", "pathlib", "signal"})',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'len is not trusted by the condition rule',
        'file': 'tests/test_experiments.py',
        'find': '_NON_STRING_CALLS = frozenset({"len", "bool", "int", "float", "isinstance", "issubclass",\n                               "callable", "hasattr", "any", "all", "hash", "id"})\n',
        'replace': '_NON_STRING_CALLS = frozenset({"len", "bool", "int", "float", "isinstance", "issubclass",\n                               "callable", "hasattr", "any", "all", "hash", "id"}) - {\'len\'}\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'bool is not trusted by the condition rule',
        'file': 'tests/test_experiments.py',
        'find': '_NON_STRING_CALLS = frozenset({"len", "bool", "int", "float", "isinstance", "issubclass",\n                               "callable", "hasattr", "any", "all", "hash", "id"})\n',
        'replace': '_NON_STRING_CALLS = frozenset({"len", "bool", "int", "float", "isinstance", "issubclass",\n                               "callable", "hasattr", "any", "all", "hash", "id"}) - {\'bool\'}\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'int is not trusted by the condition rule',
        'file': 'tests/test_experiments.py',
        'find': '_NON_STRING_CALLS = frozenset({"len", "bool", "int", "float", "isinstance", "issubclass",\n                               "callable", "hasattr", "any", "all", "hash", "id"})\n',
        'replace': '_NON_STRING_CALLS = frozenset({"len", "bool", "int", "float", "isinstance", "issubclass",\n                               "callable", "hasattr", "any", "all", "hash", "id"}) - {\'int\'}\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'float is not trusted by the condition rule',
        'file': 'tests/test_experiments.py',
        'find': '_NON_STRING_CALLS = frozenset({"len", "bool", "int", "float", "isinstance", "issubclass",\n                               "callable", "hasattr", "any", "all", "hash", "id"})\n',
        'replace': '_NON_STRING_CALLS = frozenset({"len", "bool", "int", "float", "isinstance", "issubclass",\n                               "callable", "hasattr", "any", "all", "hash", "id"}) - {\'float\'}\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'isinstance is not trusted by the condition rule',
        'file': 'tests/test_experiments.py',
        'find': '_NON_STRING_CALLS = frozenset({"len", "bool", "int", "float", "isinstance", "issubclass",\n                               "callable", "hasattr", "any", "all", "hash", "id"})\n',
        'replace': '_NON_STRING_CALLS = frozenset({"len", "bool", "int", "float", "isinstance", "issubclass",\n                               "callable", "hasattr", "any", "all", "hash", "id"}) - {\'isinstance\'}\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'issubclass is not trusted by the condition rule',
        'file': 'tests/test_experiments.py',
        'find': '_NON_STRING_CALLS = frozenset({"len", "bool", "int", "float", "isinstance", "issubclass",\n                               "callable", "hasattr", "any", "all", "hash", "id"})\n',
        'replace': '_NON_STRING_CALLS = frozenset({"len", "bool", "int", "float", "isinstance", "issubclass",\n                               "callable", "hasattr", "any", "all", "hash", "id"}) - {\'issubclass\'}\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'callable is not trusted by the condition rule',
        'file': 'tests/test_experiments.py',
        'find': '_NON_STRING_CALLS = frozenset({"len", "bool", "int", "float", "isinstance", "issubclass",\n                               "callable", "hasattr", "any", "all", "hash", "id"})\n',
        'replace': '_NON_STRING_CALLS = frozenset({"len", "bool", "int", "float", "isinstance", "issubclass",\n                               "callable", "hasattr", "any", "all", "hash", "id"}) - {\'callable\'}\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'hasattr is not trusted by the condition rule',
        'file': 'tests/test_experiments.py',
        'find': '_NON_STRING_CALLS = frozenset({"len", "bool", "int", "float", "isinstance", "issubclass",\n                               "callable", "hasattr", "any", "all", "hash", "id"})\n',
        'replace': '_NON_STRING_CALLS = frozenset({"len", "bool", "int", "float", "isinstance", "issubclass",\n                               "callable", "hasattr", "any", "all", "hash", "id"}) - {\'hasattr\'}\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows',
    },
    {
        'name': 'any is not trusted by the condition rule',
        'file': 'tests/test_experiments.py',
        'find': '_NON_STRING_CALLS = frozenset({"len", "bool", "int", "float", "isinstance", "issubclass",\n                               "callable", "hasattr", "any", "all", "hash", "id"})\n',
        'replace': '_NON_STRING_CALLS = frozenset({"len", "bool", "int", "float", "isinstance", "issubclass",\n                               "callable", "hasattr", "any", "all", "hash", "id"}) - {\'any\'}\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'all is not trusted by the condition rule',
        'file': 'tests/test_experiments.py',
        'find': '_NON_STRING_CALLS = frozenset({"len", "bool", "int", "float", "isinstance", "issubclass",\n                               "callable", "hasattr", "any", "all", "hash", "id"})\n',
        'replace': '_NON_STRING_CALLS = frozenset({"len", "bool", "int", "float", "isinstance", "issubclass",\n                               "callable", "hasattr", "any", "all", "hash", "id"}) - {\'all\'}\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'hash is not trusted by the condition rule',
        'file': 'tests/test_experiments.py',
        'find': '_NON_STRING_CALLS = frozenset({"len", "bool", "int", "float", "isinstance", "issubclass",\n                               "callable", "hasattr", "any", "all", "hash", "id"})\n',
        'replace': '_NON_STRING_CALLS = frozenset({"len", "bool", "int", "float", "isinstance", "issubclass",\n                               "callable", "hasattr", "any", "all", "hash", "id"}) - {\'hash\'}\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'id is not trusted by the condition rule',
        'file': 'tests/test_experiments.py',
        'find': '_NON_STRING_CALLS = frozenset({"len", "bool", "int", "float", "isinstance", "issubclass",\n                               "callable", "hasattr", "any", "all", "hash", "id"})\n',
        'replace': '_NON_STRING_CALLS = frozenset({"len", "bool", "int", "float", "isinstance", "issubclass",\n                               "callable", "hasattr", "any", "all", "hash", "id"}) - {\'id\'}\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_every_member_of_each_rule',
    },
    {
        'name': 'an anchored check of a resealed tail raises on its missing seq',
        'file': 'registry/audit.py',
        'find': '            return False, (self.entries[-1].get("seq", len(self.entries) - 1)\n',
        'replace': '            return False, (self.entries[-1]["seq"]\n',
        'test': 'tests/test_registry.py::test_an_anchored_verify_reports_a_resealed_last_entry_without_its_sequence_number',
    },
    {
        'name': 'an audit entry that is not a mapping raises',
        'file': 'registry/audit.py',
        'find': '            if not isinstance(e, dict):\n                return False, i\n',
        'replace': '',
        'test': 'tests/test_registry.py::test_an_anchored_verify_reports_a_resealed_last_entry_without_its_sequence_number',
    },
    {
        'name': 'a link with nothing there reads as a mismatch',
        'file': 'registry/lineage.py',
        'find': '                     "matches": None if got is None else rec.get(link) == got})\n',
        'replace': '                     "matches": rec.get(link) == got})\n',
        'test': 'tests/test_registry.py::test_reconstruct_check_reads_a_link_with_nothing_there_as_not_examined',
    },
    {
        'name': "an empty log's anchor is not GENESIS",
        'file': 'registry/audit.py',
        'find': 'GENESIS = "0" * 64\n',
        'replace': 'GENESIS = "1" * 64\n',
        'test': 'tests/test_registry.py::test_the_audit_log_and_the_registry_record_what_their_docstrings_say',
    },
    {
        'name': 'promote does not record the pointer it moved from',
        'file': 'registry/store.py',
        'find': '        self.audit.append(clock, "release-pipeline", "promote",\n                          {"version": version, "from": prev})\n',
        'replace': '        self.audit.append(clock, "release-pipeline", "promote",\n                          {"version": version})\n',
        'test': 'tests/test_registry.py::test_the_audit_log_and_the_registry_record_what_their_docstrings_say',
    },
    {
        'name': 'rollback does not record the pointer it moved from',
        'file': 'registry/store.py',
        'find': '                          {"version": version, "from": prev,\n                           "reason": reason, "gate": "bypassed-by-design"})\n',
        'replace': '                          {"version": version,\n                           "reason": reason, "gate": "bypassed-by-design"})\n',
        'test': 'tests/test_registry.py::test_the_audit_log_and_the_registry_record_what_their_docstrings_say',
    },
    {
        'name': 'register does not record the lineage hash',
        'file': 'registry/store.py',
        'find': '                           "lineage_sha": lineage_rec.get("lineage_sha")})\n',
        'replace': '                           })\n',
        'test': 'tests/test_registry.py::test_the_audit_log_and_the_registry_record_what_their_docstrings_say',
    },
    {
        'name': 'approve takes an unknown version',
        'file': 'registry/store.py',
        'find': '        if version not in self.models:\n            raise GateRefusal("approve: unknown version %s" % version)\n',
        'replace': '',
        'test': 'tests/test_registry.py::test_the_audit_log_and_the_registry_record_what_their_docstrings_say',
    },
    {
        'name': 'approve records a fixed actor',
        'file': 'registry/store.py',
        'find': '        self.audit.append(clock, approver, "approve", {"version": version})\n',
        'replace': '        self.audit.append(clock, APPROVER, "approve", {"version": version})\n',
        'test': 'tests/test_registry.py::test_the_audit_log_and_the_registry_record_what_their_docstrings_say',
    },
    {
        'name': 'a direct write is recorded under a named actor',
        'file': 'registry/store.py',
        'find': '        self.audit.append(clock, "unknown", "direct_write",\n',
        'replace': '        self.audit.append(clock, "release-pipeline", "direct_write",\n',
        'test': 'tests/test_registry.py::test_the_audit_log_and_the_registry_record_what_their_docstrings_say',
    },
    {
        'name': 'a promotion is recorded under another actor',
        'file': 'registry/store.py',
        'find': '        self.audit.append(clock, "release-pipeline", "promote",\n',
        'replace': '        self.audit.append(clock, "pipeline", "promote",\n',
        'test': 'tests/test_registry.py::test_the_audit_log_and_the_registry_record_what_their_docstrings_say',
    },
    {
        'name': 'a lineage record drops its parent',
        'file': 'registry/lineage.py',
        'find': '        "parent": parent,\n',
        'replace': '        "parent": None,\n',
        'test': 'tests/test_registry.py::test_the_audit_log_and_the_registry_record_what_their_docstrings_say',
    },
    {
        'name': 'an AWS SDK is on the import list',
        'file': 'tests/test_experiments.py',
        'find': '    "builtins": frozenset(),\n',
        'replace': '    "builtins": frozenset(),\n    "boto3": frozenset(),\n',
        'test': 'tests/test_experiments.py::test_security_md_names_the_audit_trail_m5_measures_and_no_code_writes_dynamodb',
    },
    {'name': 'an extension module in __pycache__ is read as a cache entry',
     'file': 'tests/test_experiments.py',
     'find': '                  and not (cache and f.endswith((".pyc", ".pyo")) and f.count(".") > '
             '1)]\n',
     'replace': '                  and not (cache and f.count(".") > 1)]\n',
     'test': 'tests/test_experiments.py::test_nothing_in_the_repository_reads_the_environment'},
    {'name': 'the compiled-module listing walks the rebuild folders',
     'file': 'tests/test_experiments.py',
     'find': '    found = []\n'
             '    for folder, dirs, files in _path_walk(root):\n'
             '        if folder == root:\n'
             '            dirs[:] = [d for d in dirs if d not in {".venv", ".git"}\n'
             '                       and not d.startswith(".results_rebuild")]\n',
     'replace': '    found = []\n'
                '    for folder, dirs, files in _path_walk(root):\n'
                '        if folder == root:\n'
                '            dirs[:] = [d for d in dirs if d not in {".venv", ".git"}]\n',
     'test': 'tests/test_experiments.py::test_nothing_in_the_repository_reads_the_environment'},
    {'name': 'abs is trusted to return no string',
     'file': 'tests/test_experiments.py',
     'find': '"callable", "hasattr", "any", "all", "hash", "id"})\n',
     'replace': '"callable", "hasattr", "any", "all", "hash", "id", "abs"})\n',
     'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows'},
    {'name': 'round is trusted to return no string',
     'file': 'tests/test_experiments.py',
     'find': '"callable", "hasattr", "any", "all", "hash", "id"})\n',
     'replace': '"callable", "hasattr", "any", "all", "hash", "id", "round"})\n',
     'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows'},
    {'name': 'sorted is trusted to return no string',
     'file': 'tests/test_experiments.py',
     'find': '"callable", "hasattr", "any", "all", "hash", "id"})\n',
     'replace': '"callable", "hasattr", "any", "all", "hash", "id", "sorted"})\n',
     'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows'},
    {'name': 'type is trusted to return no string',
     'file': 'tests/test_experiments.py',
     'find': '"callable", "hasattr", "any", "all", "hash", "id"})\n',
     'replace': '"callable", "hasattr", "any", "all", "hash", "id", "type"})\n',
     'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows'},
    {'name': 'a setattr call on any object rebinds a trusted builtin',
     'file': 'tests/test_experiments.py',
     'find': '                and not (isinstance(node, ast.Call)\n                         and not (isinstance(node.args[0], ast.Name)\n                                  and node.args[0].id in builtin_names)\n                         and not (isinstance(node.args[0], ast.Attribute)\n                                  and node.args[0].attr == "builtins"))):\n',
     'replace': '):\n',
     'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows'},
    {'name': 'a setattr call never rebinds a trusted builtin',
     'file': 'tests/test_experiments.py',
     'find': '                and not (isinstance(node, ast.Call)\n                         and not (isinstance(node.args[0], ast.Name)\n                                  and node.args[0].id in builtin_names)\n                         and not (isinstance(node.args[0], ast.Attribute)\n                                  and node.args[0].attr == "builtins"))):\n',
     'replace': '                and not isinstance(node, ast.Call)):\n',
     'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows'},
    {'name': 'the trusted-builtin rule reads only parameters and attributes',
     'file': 'tests/test_experiments.py',
     'find': '        elif (bound_name in _NON_STRING_CALLS\n'
             '                and not (isinstance(node, ast.Attribute)\n',
     'replace': '        elif (bound_name in _NON_STRING_CALLS\n'
                '                and isinstance(node, (ast.arg, ast.Attribute))\n'
                '                and not (isinstance(node, ast.Attribute)\n',
     'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows'},
    {'name': "a class's __new__ is not read for a monkeypatch parameter",
     'file': 'tests/test_experiments.py',
     'find': 'node.name in ("__init__", "__new__"):\n',
     'replace': 'node.name in ("__init__",):\n',
     'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows'},
    {'name': 'a positional-only monkeypatch default is let through',
     'file': 'tests/test_experiments.py',
     'find': '            positional = node.posonlyargs + node.args\n',
     'replace': '            positional = node.args\n',
     'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows'},
    {'name': 'a keyword-only monkeypatch lambda parameter is let through',
     'file': 'tests/test_experiments.py',
     'find': '                    a.arg == "monkeypatch" for a in positional + node.kwonlyargs)):\n',
     'replace': '                    a.arg == "monkeypatch" for a in positional)):\n',
     'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows'},
    {'name': 'a container takes a seccomp profile from any enclosing mapping',
     'file': 'scripts/check_infra_claims.py',
     'find': '                holders = list(up[-1:]) + [p for p in reversed(up[:-1]) if "templates" '
             'in p][:1]\n',
     'replace': '                holders = list(reversed(up))\n',
     'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail'},
    {'name': 'a hostPort is not refused',
     'file': 'scripts/check_infra_claims.py',
     'find': '            if "hostPort" in m:\n                return False\n',
     'replace': '',
     'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail'},
    {'name': 'a runAsUser of 0 is not refused',
     'file': 'scripts/check_infra_claims.py',
     'find': '            if keys[-1:] == ("securityContext",) and m.get("runAsUser") == 0:\n',
     'replace': '            if keys[-1:] == ("securityContext",) and False:\n',
     'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail'},
    {'name': "training adds an unseeded change below the hash's rounding",
     'file': 'trainer/model.py',
     'find': '                weights[c][j] -= lr * g\n    return weights\n',
     'replace': '                weights[c][j] -= lr * g\n'
                '    weights[0][0] += __import__("random").SystemRandom().random() * 1e-14\n'
                '    return weights\n',
     'test': 'tests/test_trainer.py::test_training_twice_on_the_same_rows_gives_bit_identical_weights'},
    {'name': "an M4 rebuild differs from the original below the hash's rounding",
     'file': 'trainer/model.py',
     'find': '                weights[c][j] -= lr * g\n    return weights\n',
     'replace': '                weights[c][j] -= lr * g\n'
                '    weights[0][0] += __import__("random").SystemRandom().random() * 1e-14\n'
                '    return weights\n',
     'test': 'tests/test_experiments.py::test_m4_each_bit_identical_rebuild_has_raw_floats_equal_to_the_original'},
    {'name': 'the monitor fits on four windows short of its minimum',
     'file': 'monitor/detector.py',
     'find': '        if len(rates) < self.min_baseline:\n',
     'replace': '        if len(rates) < self.min_baseline - 4:\n',
     'test': 'tests/test_fleet_and_monitor.py::test_the_monitor_refuses_to_fit_on_too_few_baseline_windows'},
    {'name': 'the monitor refuses exactly its minimum of windows',
     'file': 'monitor/detector.py',
     'find': '        if len(rates) < self.min_baseline:\n',
     'replace': '        if len(rates) <= self.min_baseline:\n',
     'test': 'tests/test_fleet_and_monitor.py::test_the_monitor_refuses_to_fit_on_too_few_baseline_windows'},
    {'name': "an episode's drift never reaches t = 1.0",
     'file': 'generator/scenes.py',
     'find': '    span = max(1, n_frames - 1)\n',
     'replace': '    span = max(1, n_frames)\n',
     'test': 'tests/test_experiments.py::test_the_drifted_mix_is_still_a_distribution'},
    {'name': 'abstention fires at the threshold itself',
     'file': 'trainer/model.py',
     'find': '    if conf < abstain_below:\n',
     'replace': '    if conf <= abstain_below:\n',
     'test': 'tests/test_trainer.py::test_confidence_below_the_abstain_threshold_returns_abstain'},
    {'name': 'a mix short by a real share is given to the last class',
     'file': 'generator/scenes.py',
     'find': 'MIX_ROUNDING = 1e-9\n',
     'replace': 'MIX_ROUNDING = 0.05\n',
     'test': 'tests/test_experiments.py::test_a_draw_past_a_mix_short_only_by_rounding_falls_in_the_last_class'},
    {'name': 'the L2 term is applied to the bias',
     'file': 'trainer/model.py',
     'find': '(l2 * weights[c][j] if j else 0.0)',
     'replace': '(l2 * weights[c][j])',
     'test': 'tests/test_trainer.py::test_the_l2_term_moves_every_weight_but_the_bias'},
    {'name': 'the L2 setting is ignored',
     'file': 'trainer/model.py',
     'find': '    l2 = config.get("l2", 0.0)\n',
     'replace': '    l2 = 0.0\n',
     'test': 'tests/test_trainer.py::test_the_l2_term_moves_every_weight_but_the_bias'},
    {'name': 'the rollback call spends a frame',
     'file': 'experiments/m1_rollback.py',
     'find': '    reg.rollback(fleet.clock, "v1", "person detection rate below baseline")\n',
     'replace': '    reg.rollback(fleet.clock, "v1", "person detection rate below baseline")\n'
                '    fleet.tick(reg, load)\n',
     'test': 'tests/test_experiments.py::test_each_control_sentence_is_published_once_and_holds_in_the_tree'},
    {'name': 'the record hash is keyed',
     'file': 'registry/lineage.py',
     'find': '    return hashlib.sha256(\n',
     'replace': "    return hashlib.sha256(b'k' +\n",
     'test': 'tests/test_experiments.py::test_each_control_sentence_is_published_once_and_holds_in_the_tree'},
    {'name': 'a refused promotion is written to the audit log',
     'file': 'registry/store.py',
     'find': '    def promote(self, clock, version):\n        self.admit(version)\n',
     'replace': '    def promote(self, clock, version):\n'
                '        try:\n'
                '            self.admit(version)\n'
                '        except GateRefusal:\n'
                "            self.audit.append(clock, 'release-pipeline', 'refused', {'version': "
                'version})\n'
                '            raise\n',
     'test': 'tests/test_experiments.py::test_each_control_sentence_is_published_once_and_holds_in_the_tree'},
    {'name': 'init may rewrite the lock',
     'file': 'scripts/tf_check.sh',
     'find': '-input=false -lockfile=readonly',
     'replace': '-input=false -lockfile=auto',
     'test': 'tests/test_experiments.py::test_each_control_sentence_is_published_once_and_holds_in_the_tree'},
    {'name': 'the token Secret names another account',
     'file': 'k8s/serviceaccounts.yaml',
     'find': 'kubernetes.io/service-account.name: trainer',
     'replace': 'kubernetes.io/service-account.name: release',
     'test': 'tests/test_experiments.py::test_each_control_sentence_is_published_once_and_holds_in_the_tree'},
    {'name': 'the bandit digest is labeled another version',
     'file': 'scripts/security_scan.sh',
     'find': '  # bandit 1.9.4',
     'replace': '  # bandit 1.9.5',
     'test': 'tests/test_experiments.py::test_each_control_sentence_is_published_once_and_holds_in_the_tree'},
    {'name': 'the clean trivy reading names another finding',
     'file': 'security/trivy_reading.json',
     'find': '"AWS-0089": 1',
     'replace': '"AWS-0090": 1',
     'test': 'tests/test_experiments.py::test_each_control_sentence_is_published_once_and_holds_in_the_tree'},
    {'name': 'md5 joins the measured hashes',
     'file': 'tests/test_experiments.py',
     'find': '_ALLOWED_HASHES = {"sha256"}\n',
     'replace': '_ALLOWED_HASHES = {"sha256", "md5"}\n',
     'test': 'tests/test_experiments.py::test_each_control_sentence_is_published_once_and_holds_in_the_tree'},
    {'name': 'the scan starts beside a name gitleaks exempts',
     'file': 'scripts/security_scan.sh',
     'find': '  echo "REFUSING TO SCAN: gitleaks\' default config exempts these by name:" >&2\n',
     'replace': '  echo "gitleaks\' default config exempts these by name:" >&2\n',
     'test': 'tests/test_experiments.py::test_each_control_sentence_is_published_once_and_holds_in_the_tree'},
    {'name': 'a unary operator is not read for a condition string',
     'file': 'tests/test_experiments.py',
     'find': '    if isinstance(node, (ast.Compare, ast.Lambda)):\n        return []\n',
     'replace': '    if isinstance(node, (ast.Compare, ast.Lambda, ast.UnaryOp)):\n        return []\n',
     'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows'},
    {'name': 'a setattr handed builtins as an attribute is not a rebinding',
     'file': 'tests/test_experiments.py',
     'find': '                                  and node.args[0].id in builtin_names)\n'
             '                         and not (isinstance(node.args[0], ast.Attribute)\n'
             '                                  and node.args[0].attr == "builtins"))):\n',
     'replace': '                                  and node.args[0].id in builtin_names))):\n',
     'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows'},
    {'name': "a conditional's test is read for a condition string",
     'file': 'tests/test_experiments.py',
     'find': '        return _value_strings(node.body) + _value_strings(node.orelse)\n',
     'replace': '        return (_value_strings(node.test) + _value_strings(node.body)\n'
                '                + _value_strings(node.orelse))\n',
     'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows'},
    {'name': "a method's arguments are read whatever its receiver",
     'file': 'tests/test_experiments.py',
     'find': '            return receiver + [v for a in handed for v in _value_strings(a)] if receiver '
             'else []\n',
     'replace': '            return receiver + [v for a in handed for v in _value_strings(a)]\n',
     'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows'},
    {'name': 'a .pyd in __pycache__ is not listed as a module',
     'file': 'tests/test_experiments.py',
     'find': '                  if f.endswith((".pyc", ".pyo", ".so", ".pyd"))\n',
     'replace': '                  if f.endswith((".pyc", ".pyo", ".so", ".pyd"))\n'
                '                  and not (cache and f.endswith(".pyd"))\n',
     'test': 'tests/test_experiments.py::test_nothing_in_the_repository_reads_the_environment'},
    {'name': 'a mutation-suite git run is handed a shell',
     'file': 'scripts/mutation_suite.py',
     'find': '                             "--show-prefix"], capture_output=True, text=True,\n',
     'replace': '                             "--show-prefix"], capture_output=True, text=True, '
                'shell=True,\n',
     'test': 'tests/test_experiments.py::test_each_control_sentence_is_published_once_and_holds_in_the_tree'},
    {'name': 'a mutation-suite git run is handed a joined command string',
     'file': 'scripts/mutation_suite.py',
     'find': '    r = subprocess.run(["git", "-c", "core.quotePath=false", "-C", str(ROOT),\n'
             '                        "status", "--porcelain"],\n',
     'replace': '    r = subprocess.run(" ".join(["git", "-c", "core.quotePath=false", "-C", '
                'str(ROOT),\n'
                '                        "status", "--porcelain"]),\n',
     'test': 'tests/test_experiments.py::test_each_control_sentence_is_published_once_and_holds_in_the_tree'},
    {'name': 'a promotion refused for edited weights is written to the audit log',
     'file': 'registry/store.py',
     'find': '            raise GateRefusal(\n'
             '                "approval is for different weights under this version")\n',
     'replace': '            self.audit.append(0, "gate", "refuse", {"version": version})\n'
                '            raise GateRefusal(\n'
                '                "approval is for different weights under this version")\n',
     'test': 'tests/test_experiments.py::test_each_control_sentence_is_published_once_and_holds_in_the_tree'},
    {'name': 'a promotion refused for a tampered record is written to the audit log',
     'file': 'registry/store.py',
     'find': '            raise GateRefusal("lineage: " + why)\n',
     'replace': '            self.audit.append(0, "gate", "refuse", {"version": version})\n'
                '            raise GateRefusal("lineage: " + why)\n',
     'test': 'tests/test_experiments.py::test_each_control_sentence_is_published_once_and_holds_in_the_tree'},
    {'name': 'runAsUser 0 is refused on a container only',
     'file': 'scripts/check_infra_claims.py',
     'find': '            if keys[-1:] == ("securityContext",) and m.get("runAsUser") == 0:\n',
     'replace': '            if keys[-1:] == ("securityContext",) and "containers" in keys \\\n'
                '                    and m.get("runAsUser") == 0:\n',
     'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail'},
    {'name': 'the L2 term pushes weights away from zero',
     'file': 'trainer/model.py',
     'find': '                g = grads[c][j] / n + (l2 * weights[c][j] if j else 0.0)\n',
     'replace': '                g = grads[c][j] / n - (l2 * weights[c][j] if j else 0.0)\n',
     'test': 'tests/test_trainer.py::test_the_l2_term_moves_every_weight_but_the_bias'},
    {'name': 'rollback reads the stored weights',
     'file': 'registry/store.py',
     'find': '        prev = self.desired\n'
             '        self.desired = version\n'
             '        self.audit.append(clock, "incident-responder", "rollback",\n',
     'replace': '        self.models[version]["weights"]\n'
                '        prev = self.desired\n'
                '        self.desired = version\n'
                '        self.audit.append(clock, "incident-responder", "rollback",\n',
     'test': 'tests/test_experiments.py::test_each_control_sentence_is_published_once_and_holds_in_the_tree'},
    {'name': 'rollback keeps a clock of its own',
     'file': 'registry/store.py',
     'find': '        prev = self.desired\n'
             '        self.desired = version\n'
             '        self.audit.append(clock, "incident-responder", "rollback",\n',
     'replace': '        self.clock = clock + 5\n'
                '        prev = self.desired\n'
                '        self.desired = version\n'
                '        self.audit.append(clock, "incident-responder", "rollback",\n',
     'test': 'tests/test_experiments.py::test_each_control_sentence_is_published_once_and_holds_in_the_tree'},
    {'name': 'a refused promotion is kept on the registry',
     'file': 'registry/store.py',
     'find': '            raise GateRefusal("no approval record")\n',
     'replace': '            self.refused = [version]\n'
                '            raise GateRefusal("no approval record")\n',
     'test': 'tests/test_experiments.py::test_each_control_sentence_is_published_once_and_holds_in_the_tree'},
    {'name': 'the half-quieter null-deploy count is not two thirds',
     'file': 'results/m2_monitoring.json',
     'find': '      "null_alerts": 32,\n',
     'replace': '      "null_alerts": 31,\n',
     'test': 'tests/test_experiments.py::test_each_control_sentence_is_published_once_and_holds_in_the_tree'},
    {'name': 'the operand of not is read for a condition string',
     'file': 'tests/test_experiments.py',
     'find': '    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):\n'
             '        return []\n',
     'replace': '',
     'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows'},
    {'name': "a conditional's else branch is not read for a condition string",
     'file': 'tests/test_experiments.py',
     'find': '        return _value_strings(node.body) + _value_strings(node.orelse)\n',
     'replace': '        return _value_strings(node.body)\n',
     'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows'},
    {'name': 'a set is not read for a condition string',
     'file': 'tests/test_experiments.py',
     'find': '    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):\n'
             '        return []\n',
     'replace': '    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):\n'
                '        return []\n'
                '    if isinstance(node, ast.Set):\n'
                '        return []\n',
     'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows'},
    {'name': 'rollback reads the approved-weights table',
     'file': 'registry/store.py',
     'find': '        prev = self.desired\n'
             '        self.desired = version\n'
             '        self.audit.append(clock, "incident-responder", "rollback",\n',
     'replace': '        str(self.approved_weights)\n'
                '        prev = self.desired\n'
                '        self.desired = version\n'
                '        self.audit.append(clock, "incident-responder", "rollback",\n',
     'test': 'tests/test_experiments.py::test_each_control_sentence_is_published_once_and_holds_in_the_tree'},
    {'name': 'the replicated rollback sends a later clock than it is handed',
     'file': 'registry/replicated.py',
     'find': '        self.reg.rollback(clock, version, reason)\n        self._publish(clock)\n',
     'replace': '        self.reg.rollback(clock, version, reason)\n'
                '        self._publish(clock + 10)\n',
     'test': 'tests/test_experiments.py::test_each_control_sentence_is_published_once_and_holds_in_the_tree'},
    {'name': 'rollback advances a module-level clock',
     'file': 'registry/store.py',
     'find': '        prev = self.desired\n'
             '        self.desired = version\n'
             '        self.audit.append(clock, "incident-responder", "rollback",\n',
     'replace': '        global _CLOCK\n'
                '        _CLOCK = clock + 5\n'
                '        prev = self.desired\n'
                '        self.desired = version\n'
                '        self.audit.append(clock, "incident-responder", "rollback",\n',
     'test': 'tests/test_experiments.py::test_each_control_sentence_is_published_once_and_holds_in_the_tree'},
    {'name': 'the audit log keeps a clock of its own',
     'file': 'registry/audit.py',
     'find': '        e["this"] = _hash(e)\n',
     'replace': '        e["this"] = _hash(e)\n        self.now = clock + 1\n',
     'test': 'tests/test_experiments.py::test_each_control_sentence_is_published_once_and_holds_in_the_tree'},
    {'name': 'the canary clock advances after its rollback',
     'file': 'experiments/m6_canary.py',
     'find': '        reg.rollback(fleet.clock, "v1", "canary person rate below baseline")\n',
     'replace': '        reg.rollback(fleet.clock, "v1", "canary person rate below baseline")\n'
                '        fleet.clock += 7\n',
     'test': 'tests/test_experiments.py::test_each_control_sentence_is_published_once_and_holds_in_the_tree'},
    {'name': 'the regions experiment ticks between its rollback and the wait',
     'file': 'experiments/m7_regions.py',
     'find': '    rr.rollback(fleet.clock, "v1", "person detection rate below baseline")\n',
     'replace': '    rr.rollback(fleet.clock, "v1", "person detection rate below baseline")\n'
                '    tick()\n',
     'test': 'tests/test_experiments.py::test_each_control_sentence_is_published_once_and_holds_in_the_tree'},
    {'name': 'config_sha is keyed',
     'file': 'registry/lineage.py',
     'find': '        "config_sha": sha_of(config),\n',
     'replace': '        "config_sha": sha_of([config, "key"]),\n',
     'test': 'tests/test_experiments.py::test_each_control_sentence_is_published_once_and_holds_in_the_tree'},
    {'name': 'sha_of salts a list',
     'file': 'registry/lineage.py',
     'find': 'def sha_of(obj):\n    return hashlib.sha256(\n',
     'replace': 'def sha_of(obj):\n'
                '    obj = ["salt", obj] if isinstance(obj, list) else obj\n'
                '    return hashlib.sha256(\n',
     'test': 'tests/test_experiments.py::test_each_control_sentence_is_published_once_and_holds_in_the_tree'},
    {'name': 'a lineage refusal is kept in module state',
     'file': 'registry/store.py',
     'find': '            raise GateRefusal("lineage: " + why)\n',
     'replace': '            lineage.REFUSED = getattr(lineage, "REFUSED", []) + [version]\n'
                '            raise GateRefusal("lineage: " + why)\n',
     'test': 'tests/test_experiments.py::test_each_control_sentence_is_published_once_and_holds_in_the_tree'},
    {'name': 'a refusal is printed',
     'file': 'registry/store.py',
     'find': '            raise GateRefusal("no approval record")\n',
     'replace': '            print("refused", version)\n'
                '            raise GateRefusal("no approval record")\n',
     'test': 'tests/test_experiments.py::test_each_control_sentence_is_published_once_and_holds_in_the_tree'},
    {'name': 'a refusal is kept on the refusal class',
     'file': 'registry/store.py',
     'find': '            raise GateRefusal("unknown version")\n',
     'replace': '            GateRefusal.refused = getattr(GateRefusal, "refused", []) + [version]\n'
                '            raise GateRefusal("unknown version")\n',
     'test': 'tests/test_experiments.py::test_each_control_sentence_is_published_once_and_holds_in_the_tree'},
    {'name': 'the replicated promotion publishes before the gate',
     'file': 'registry/replicated.py',
     'find': '        self.reg.promote(clock, version)\n        self._publish(clock)\n',
     'replace': '        self._publish(clock)\n        self.reg.promote(clock, version)\n',
     'test': 'tests/test_experiments.py::test_each_control_sentence_is_published_once_and_holds_in_the_tree'},
    {'name': "CI's init may rewrite the lock",
     'file': '.github/workflows/ci.yml',
     'find': 'init -backend=false -input=false -lockfile=readonly',
     'replace': 'init -backend=false -input=false',
     'test': 'tests/test_experiments.py::test_each_control_sentence_is_published_once_and_holds_in_the_tree'},
    {'name': 'the token Secret carries a static token',
     'file': 'k8s/serviceaccounts.yaml',
     'find': 'type: kubernetes.io/service-account-token\n',
     'replace': 'type: kubernetes.io/service-account-token\ndata:\n  token: c3RhdGlj\n',
     'test': 'tests/test_experiments.py::test_each_control_sentence_is_published_once_and_holds_in_the_tree'},
    {'name': 'a second token Secret is declared in another manifest',
     'file': 'k8s/namespace.yaml',
     'find': '    pod-security.kubernetes.io/warn: restricted\n',
     'replace': '    pod-security.kubernetes.io/warn: restricted\n'
                '---\n'
                'apiVersion: v1\n'
                'kind: Secret\n'
                'metadata:\n'
                '  name: robot-token\n'
                '  namespace: fleetrb\n'
                '  annotations:\n'
                '    kubernetes.io/service-account.name: robot\n'
                'type: kubernetes.io/service-account-token\n',
     'test': 'tests/test_experiments.py::test_each_control_sentence_is_published_once_and_holds_in_the_tree'},
    {'name': 'the bandit run uses another image',
     'file': 'scripts/security_scan.sh',
     'find': 'docker run --rm -v "$HERE:/src:ro" "$BANDIT" \\\n',
     'replace': 'docker run --rm -v "$HERE:/src:ro" "ghcr.io/pycqa/bandit/bandit:latest" \\\n',
     'test': 'tests/test_experiments.py::test_each_control_sentence_is_published_once_and_holds_in_the_tree'},
    {'name': 'the suite run splices in arguments from the command line',
     'file': 'scripts/mutation_suite.py',
     'find': '        [python_bin(), "-m", "pytest", "tests/", "-q"],\n',
     'replace': '        [python_bin(), "-m", "pytest", "tests/", "-q", *sys.argv[2:]],\n',
     'test': 'tests/test_experiments.py::test_each_control_sentence_is_published_once_and_holds_in_the_tree'},
    {'name': 'the suite run is handed a shell executable',
     'file': 'scripts/mutation_suite.py',
     'find': '        cwd=ROOT, capture_output=True, text=True, timeout=SUITE_TIMEOUT_S,\n',
     'replace': '        executable="/bin/sh", cwd=ROOT, capture_output=True, text=True, '
                'timeout=SUITE_TIMEOUT_S,\n',
     'test': 'tests/test_experiments.py::test_each_control_sentence_is_published_once_and_holds_in_the_tree'},
    {'name': 'another script imports subprocess',
     'file': 'scripts/check_readme_numbers.py',
     'find': 'import json\nimport pathlib\n',
     'replace': 'import json\nimport pathlib\nimport subprocess\n',
     'test': 'tests/test_experiments.py::test_each_control_sentence_is_published_once_and_holds_in_the_tree'},
    {'name': 'the clean trivy reading puts AWS-0017 in another module',
     'file': 'security/trivy_reading.json',
     'find': '"AWS-0017": "terraform/modules/network/main.tf"',
     'replace': '"AWS-0017": "terraform/modules/cluster/main.tf"',
     'test': 'tests/test_experiments.py::test_each_control_sentence_is_published_once_and_holds_in_the_tree'},
    {'name': "an exempt name pattern is dropped from the scan's refusal",
     'file': 'scripts/security_scan.sh',
     'find': "  '\\.gem$'\n",
     'replace': '',
     'test': 'tests/test_experiments.py::test_each_control_sentence_is_published_once_and_holds_in_the_tree'},
    {'name': 'the scan can exit before its refusal',
     'file': 'scripts/security_scan.sh',
     'find': 'set -euo pipefail\n',
     'replace': 'set -euo pipefail\ntrue || exit 0\n',
     'test': 'tests/test_experiments.py::test_each_control_sentence_is_published_once_and_holds_in_the_tree'},
    {'name': 'a module uses md5',
     'file': 'registry/store.py',
     'find': 'from registry import lineage\n',
     'replace': 'from registry import lineage\nimport hashlib\n_H = hashlib.md5\n',
     'test': 'tests/test_experiments.py::test_each_control_sentence_is_published_once_and_holds_in_the_tree'},
    {'name': 'a test imports subprocess',
     'file': 'tests/test_regions.py',
     'find': 'import inspect\n',
     'replace': 'import inspect\nimport subprocess\n',
     'test': 'tests/test_experiments.py::test_each_control_sentence_is_published_once_and_holds_in_the_tree'},
    {'name': 'a raw scanner report is kept in the trivy reading',
     'file': 'security/trivy_reading.json',
     'find': '"total": 2,',
     'replace': '"total": 2, "raw": {"SchemaVersion": 2},',
     'test': 'tests/test_experiments.py::test_each_control_sentence_is_published_once_and_holds_in_the_tree'},
    {'name': 'the half-quieter rate disagrees with its counts',
     'file': 'results/m2_monitoring.json',
     'find': '"false_alarm_rate": 0.6667',
     'replace': '"false_alarm_rate": 0.6',
     'test': 'tests/test_experiments.py::test_each_control_sentence_is_published_once_and_holds_in_the_tree'},
    {'name': 'the audit chain hash is keyed',
     'file': 'registry/audit.py',
     'find': '        json.dumps(body, separators=(",", ":"), sort_keys=True).encode()\n',
     'replace': '        (json.dumps(body, separators=(",", ":"), sort_keys=True) + "k").encode()\n',
     'test': 'tests/test_experiments.py::test_each_control_sentence_is_published_once_and_holds_in_the_tree'},
    {'name': 'the L2 step is doubled',
     'file': 'trainer/model.py',
     'find': '(l2 * weights[c][j] if j else 0.0)',
     'replace': '(2 * l2 * weights[c][j] if j else 0.0)',
     'test': 'tests/test_trainer.py::test_the_l2_term_moves_every_weight_but_the_bias'},
    {'name': 'the walk passes a symlinked folder by',
     'file': 'tests/test_experiments.py',
     'find': '        if path.is_symlink() and path.is_dir():\n            raise AssertionError("a symlinked folder is not walked: %s" % path.relative_to(root))\n',
     'replace': '',
     'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_symlinked_folder_it_would_not_read'},
    {'name': 'the symlink check also reads the skipped top-level folders',
     'file': 'tests/test_experiments.py',
     'find': '    todo = [p for p in root.iterdir()\n            if not (p.name in {".venv", ".git"} or p.name.startswith(".results_rebuild"))]\n',
     'replace': '    todo = list(root.iterdir())\n',
     'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_symlinked_folder_it_would_not_read'},
    {'name': 'the symlink check reads only the top level',
     'file': 'tests/test_experiments.py',
     'find': '            todo.extend(path.iterdir())\n',
     'replace': '            pass\n',
     'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_symlinked_folder_it_would_not_read'},
    {'name': 'os.system is not a process starter',
     'file': 'tests/test_experiments.py',
     'find': '_PROCESS_STARTERS = frozenset({"system", ',
     'replace': '_PROCESS_STARTERS = frozenset({',
     'test': 'tests/test_experiments.py::test_the_process_start_scan_finds_each_os_function_and_module_that_starts_a_process'},
    {'name': 'os.posix_spawnp is not a process starter',
     'file': 'tests/test_experiments.py',
     'find': '"posix_spawn", "posix_spawnp"})',
     'replace': '"posix_spawn"})',
     'test': 'tests/test_experiments.py::test_the_process_start_scan_finds_each_os_function_and_module_that_starts_a_process'},
    {'name': 'the process-start scan misses pexpect',
     'file': 'tests/test_experiments.py',
     'find': '"pexpect", "sh", "plumbum")]\n',
     'replace': '"sh", "plumbum")]\n',
     'test': 'tests/test_experiments.py::test_the_process_start_scan_finds_each_os_function_and_module_that_starts_a_process'},
    {'name': 'the process-start scan reads no os function',
     'file': 'tests/test_experiments.py',
     'find': '            found.append(node.attr)\n',
     'replace': '            pass\n',
     'test': 'tests/test_experiments.py::test_the_process_start_scan_finds_each_os_function_and_module_that_starts_a_process'},
    {'name': 'a test names os.system',
     'file': 'tests/test_regions.py',
     'find': 'import inspect\n',
     'replace': 'import inspect\nimport os\nos.system\n',
     'test': 'tests/test_experiments.py::test_each_control_sentence_is_published_once_and_holds_in_the_tree'},
    {'name': 'a test names os.posix_spawnp',
     'file': 'tests/test_regions.py',
     'find': 'import inspect\n',
     'replace': 'import inspect\nimport os\nos.posix_spawnp\n',
     'test': 'tests/test_experiments.py::test_each_control_sentence_is_published_once_and_holds_in_the_tree'},
    {'name': 'the wrapped first-table row count is stale',
     'file': 'CLAIMS.md',
     'find': 'constant. Twenty-two rows in the first\ntable name',
     'replace': 'constant. Nineteen rows in the first\ntable name',
     'test': 'tests/test_experiments.py::test_the_readmes_claim_counts_are_the_rows_claims_md_has'},
    {'name': 'an acknowledgement of an older state is kept back',
     'file': 'registry/replicated.py',
     'find': '                self.acked[src] = payload\n',
     'replace': '                self.acked[src] = max(self.acked[src], payload)\n',
     'test': 'tests/test_regions.py::test_the_control_plane_stops_resending_once_it_holds_the_acknowledgement'},
    {'name': 'the independent walk ignores pruning',
     'file': 'tests/test_experiments.py',
     'find': '        todo.extend(folder / d for d in reversed(dirs))\n',
     'replace': '        todo.extend(e for e in entries if e.is_dir() and not e.is_symlink())\n',
     'test': 'tests/test_experiments.py::test_nothing_in_the_repository_reads_the_environment'},
    {'name': 'the symlink check skips a skipped name at every depth',
     'file': 'tests/test_experiments.py',
     'find': '        if path.is_symlink() and path.is_dir():\n            raise AssertionError(',
     'replace': '        if path.name in {".venv", ".git"} or path.name.startswith(".results_rebuild"):\n            continue\n        if path.is_symlink() and path.is_dir():\n            raise AssertionError(',
     'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_a_symlinked_folder_it_would_not_read'},
    {'name': 'a pinned launch is accepted whatever it holds',
     'file': 'tests/test_experiments.py',
     'find': '              if _SUBPROCESS_READS_ALLOWED.get(k) != v]\n',
     'replace': '              if k not in _SUBPROCESS_READS_ALLOWED]\n',
     'test': 'tests/test_experiments.py::test_the_test_launch_scan_refuses_every_launch_but_the_pinned_ones'},
    {'name': 'the launch scan reads each test file as empty',
     'file': 'tests/test_experiments.py',
     'find': '            found += ["%s: %s" % (rel, n) for n in _process_launches(path.read_bytes())]\n',
     'replace': '            found += ["%s: %s" % (rel, n) for n in _process_launches(b"")]\n',
     'test': 'tests/test_experiments.py::test_the_test_launch_scan_refuses_every_launch_but_the_pinned_ones'},
    {'name': 'the launch scan does not count subprocess reads',
     'file': 'tests/test_experiments.py',
     'find': '            reads.update(_subprocess_reads(path.read_bytes(), rel))\n',
     'replace': '            pass\n',
     'test': 'tests/test_experiments.py::test_the_test_launch_scan_refuses_every_launch_but_the_pinned_ones'},
    {'name': 'an os starter imported by name is not read',
     'file': 'tests/test_experiments.py',
     'find': '            found += [a.name for a in node.names if a.name in _PROCESS_STARTERS]\n',
     'replace': '            pass\n',
     'test': 'tests/test_experiments.py::test_the_test_launch_scan_refuses_every_launch_but_the_pinned_ones'},
    {'name': "a pinned launch's hash reads only the function's name",
     'file': 'tests/test_experiments.py',
     'find': '                count, hashlib.sha256(ast.unparse(top).encode()).hexdigest())',
     'replace': '                count, hashlib.sha256(getattr(top, "name", "").encode()).hexdigest())',
     'test': 'tests/test_experiments.py::test_the_test_launch_scan_refuses_every_launch_but_the_pinned_ones'},
    {'name': 'a test launches through the sweep module',
     'file': 'tests/test_regions.py',
     'find': 'import inspect\n',
     'replace': 'import inspect\n\n\ndef _x(mod):\n    mod.subprocess.run(["trivy"])\n',
     'test': 'tests/test_experiments.py::test_each_control_sentence_is_published_once_and_holds_in_the_tree'},
    {'name': 'state walk skips dunder names',
     'file': 'tests/test_experiments.py',
     'find': '            if name != "__builtins__" and not inspect.ismodule(value):',
     'replace': '            if not name.startswith("__") and not inspect.ismodule(value):',
     'test': 'tests/test_experiments.py::test_the_module_state_walk_sees_dunders_defaults_closures_and_nested_classes'},
    {'name': 'state walk reads no signature defaults',
     'file': 'tests/test_experiments.py',
     'find': '        return ("function", value.__name__, value.__qualname__, value.__module__, str(sig),\n                [_held_by(p.default, seen) for p in sig.parameters.values()\n                 if p.default is not p.empty],',
     'replace': '        return ("function", value.__qualname__, "",\n                [],',
     'test': 'tests/test_experiments.py::test_the_module_state_walk_sees_dunders_defaults_closures_and_nested_classes'},
    {'name': 'state walk reads no closures',
     'file': 'tests/test_experiments.py',
     'find': '                _held_by(dict(inspect.getclosurevars(value).nonlocals), seen))',
     'replace': '                None)',
     'test': 'tests/test_experiments.py::test_the_module_state_walk_sees_dunders_defaults_closures_and_nested_classes'},
    {'name': "state walk reads no class's dictionary",
     'file': 'tests/test_experiments.py',
     'find': '        return ("class", value.__name__, value.__qualname__, _held_by(_own_dictionary(vars(value)), seen))',
     'replace': '        return ("class", value.__name__, value.__qualname__)',
     'test': 'tests/test_experiments.py::test_the_module_state_walk_sees_dunders_defaults_closures_and_nested_classes'},
    {'name': 'state walk reads no object attributes',
     'file': 'tests/test_experiments.py',
     'find': '    return ("instance", [_held_by(c, seen) for c in classes], _held_by(attrs, seen))',
     'replace': '    return ("instance", [_held_by(c, seen) for c in classes])',
     'test': 'tests/test_experiments.py::test_the_module_state_walk_sees_dunders_defaults_closures_and_nested_classes'},
    {'name': 'state walk reads static and class methods by repr',
     'file': 'tests/test_experiments.py',
     'find': '    if kind in (staticmethod, classmethod):\n        return (kind.__name__, _held_by(inspect.unwrap(value), seen),',
     'replace': '    if kind in (staticmethod, classmethod):\n        return (kind.__name__, repr(value),',
     'test': 'tests/test_experiments.py::test_the_module_state_walk_sees_dunders_defaults_closures_and_nested_classes'},
    {'name': 'rollback predicate ignores what registering keeps',
     'file': 'tests/test_experiments.py',
     'find': '        if state != unregistered or log_held != log_unregistered:',
     'replace': '        if False:',
     'test': 'tests/test_experiments.py::test_the_rollback_predicate_refuses_a_registry_that_keeps_weights_outside_its_tables'},
    {'name': 'rollback predicate ignores the log at register',
     'file': 'tests/test_experiments.py',
     'find': '        if state != unregistered or log_held != log_unregistered:',
     'replace': '        if state != unregistered:',
     'test': 'tests/test_experiments.py::test_the_rollback_predicate_refuses_a_registry_that_keeps_weights_outside_its_tables'},
    {'name': 'report scan reads no finding lines',
     'file': 'tests/test_experiments.py',
     'find': '            held = (tuple(data.count(n) for n in needles), finding.findall(data))',
     'replace': '            held = (tuple(data.count(n) for n in needles), pinned.get(rel, ((), []))[1])',
     'test': 'tests/test_experiments.py::test_the_file_predicates_refuse_each_second_spelling'},
    {'name': 'report scan exempts reader files whole',
     'file': 'tests/test_experiments.py',
     'find': '            if held != pinned.get(rel, ((0,) * len(needles), [])):',
     'replace': '            if rel not in pinned and held != ((0,) * len(needles), []):',
     'test': 'tests/test_experiments.py::test_the_file_predicates_refuse_each_second_spelling'},
    {'name': 'report scan has no table heading',
     'file': 'tests/test_experiments.py',
     'find': '        + [("Report" + " Summary").encode()]',
     'replace': '        + []',
     'test': 'tests/test_experiments.py::test_the_file_predicates_refuse_each_second_spelling'},
    {'name': 'record predicate checks no child or resealed record',
     'file': 'tests/test_experiments.py',
     'find': '            and lineage.self_check(edited) == lineage.self_check(child) == (True, "ok")\n            and all(lineage.self_check(r) == (True, "ok") for r in resealed)\n            and all(lineage.sha_of(v) == _plain_sha256(v) for v in shapes))',
     'replace': '            and lineage.self_check(edited) == (True, "ok"))',
     'test': 'tests/test_experiments.py::test_the_hash_predicates_refuse_a_key_on_one_action_or_on_a_child_record'},
    {'name': 'init predicate reads only an unquoted init',
     'file': 'tests/test_experiments.py',
     'find': '             if "init" in [w.strip("\'\\"") for w in words] and words[0] != "echo"',
     'replace': '             if "init" in words and words[0] != "echo"',
     'test': 'tests/test_experiments.py::test_the_file_predicates_refuse_each_second_spelling'},
    {'name': 'bandit run read only at a command start',
     'file': 'tests/test_experiments.py',
     'find': '                                       for i in range(len(w)))\n            and any("BANDIT"',
     'replace': '                                       for i in range(1))\n            and any("BANDIT"',
     'test': 'tests/test_experiments.py::test_the_file_predicates_refuse_each_second_spelling'},
    {'name': 'bandit run read only as docker run',
     'file': 'tests/test_experiments.py',
     'find': '                                       or w[i:i + 3] == ["docker", "container", "run"]\n',
     'replace': '                                       or False\n',
     'test': 'tests/test_experiments.py::test_the_file_predicates_refuse_each_second_spelling'},
    {'name': 'BANDIT bound by another command passes',
     'file': 'tests/test_experiments.py',
     'find': ' == 1 and bare == []',
     'replace': ' == 1',
     'test': 'tests/test_experiments.py::test_the_file_predicates_refuse_each_second_spelling'},
    {'name': 'image assignment may carry a command',
     'file': 'tests/test_experiments.py',
     'find': "            and all(len(w) == 1 and re.fullmatch(r'(TRIVY|GITLEAKS|BANDIT)=",
     'replace': "            and all(len(w) >= 1 and re.match(r'(TRIVY|GITLEAKS|BANDIT)=",
     'test': 'tests/test_experiments.py::test_the_file_predicates_refuse_each_second_spelling'},
    {'name': 'HERE line may carry a command',
     'file': 'tests/test_experiments.py',
     'find': '" ".join(before[1]) == \'HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"\'',
     'replace': '" ".join(before[1]).startswith(\'HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"\')',
     'test': 'tests/test_experiments.py::test_the_file_predicates_refuse_each_second_spelling'},
    {'name': 'secret scan expands only a List',
     'file': 'tests/test_experiments.py',
     'find': '            items = doc["items"] if isinstance(doc, dict) and isinstance(doc.get("items"), list) '
             '\\',
     'replace': '            items = doc["items"] if isinstance(doc, dict) and doc.get("kind") == "List" \\',
     'test': 'tests/test_experiments.py::test_the_file_predicates_refuse_each_second_spelling'},
    {'name': 'suite python not pinned',
     'file': 'tests/test_experiments.py',
     'find': '    return (python_bin == [("", ["venv',
     'replace': '    return (python_bin == python_bin and [("", ["venv',
     'test': 'tests/test_experiments.py::test_the_file_predicates_refuse_each_second_spelling'},
    {'name': 'six-runs walk skips rebuild folders',
     'file': 'tests/test_experiments.py',
     'find': '            if path.name in (".venv", ".git", "__pycache__") or rel == "terraform/.terraform":\n                continue\n            if path.is_dir() and not path.is_symlink():\n                todo.append(path)\n            elif path.suffix == ".py":',
     'replace': '            if path.name in (".venv", ".git", "__pycache__") or rel == "terraform/.terraform" or path.name.startswith(".results_rebuild"):\n                continue\n            if path.is_dir() and not path.is_symlink():\n                todo.append(path)\n            elif path.suffix == ".py":',
     'test': 'tests/test_experiments.py::test_the_file_predicates_refuse_each_second_spelling'},
    {'name': 'hashlib handed on passes',
     'file': 'tests/test_experiments.py',
     'find': '                offenders.append("%s hands hashlib on" % rel)',
     'replace': '                pass',
     'test': 'tests/test_experiments.py::test_the_file_predicates_refuse_each_second_spelling'},
    {'name': 'hmac import passes',
     'file': 'tests/test_experiments.py',
     'find': '        offenders += ["%s imports hmac" % rel for name, base in bound.items() if base == "hmac"]',
     'replace': '        pass',
     'test': 'tests/test_experiments.py::test_the_file_predicates_refuse_each_second_spelling'},
    {'name': 'getclosurevars may be read past its nonlocals',
     'file': 'tests/test_experiments.py',
     'find': '            flag(node, "reads getclosurevars for more than its nonlocals")\n',
     'replace': '            pass\n',
     'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_marks_and_fixture_methods_in_each_spelling_it_shows'},
    {'name': 'getclosurevars may be a value',
     'file': 'tests/test_experiments.py',
     'find': '            flag(node, "uses getclosurevars as a value")\n',
     'replace': '            pass\n',
     'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_marks_and_fixture_methods_in_each_spelling_it_shows'},
    {'name': 'getclosurevars may be imported under another name',
     'file': 'tests/test_experiments.py',
     'find': '            flag(node, "imports inspect.getclosurevars under another name")\n',
     'replace': '            pass\n',
     'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_marks_and_fixture_methods_in_each_spelling_it_shows'},
    {'name': 'the state walk reads a module handed to it',
     'file': 'tests/test_experiments.py',
     'find': '        raise TypeError("a module\'s namespace is not read")\n',
     'replace': '        pass\n',
     'test': 'tests/test_experiments.py::test_the_module_state_walk_sees_dunders_defaults_closures_and_nested_classes'},
    {'name': 'the monitor stops alerting after the firing window',
     'file': 'monitor/detector.py',
     'find': 'return self._run >= self.consecutive',
     'replace': 'return self._run == self.consecutive',
     'test': 'tests/test_fleet_and_monitor.py::test_the_monitor_needs_consecutive_windows_so_one_dip_is_not_an_alert'},
    {'name': 'state walk reads no property',
     'file': 'tests/test_experiments.py',
     'find': '        return ("property", [_held_by(f, seen) for f in (value.fget, value.fset, value.fdel)])',
     'replace': '        return ("property", [])',
     'test': 'tests/test_experiments.py::test_the_module_state_walk_sees_dunders_defaults_closures_and_nested_classes'},
    {'name': 'state walk reads a class only when it names its own module',
     'file': 'tests/test_experiments.py',
     'find': '    if isinstance(value, type):\n        if type(value) is not type:',
     'replace': '    if isinstance(value, type) and value.__module__ == "json":\n        return ("class", value.__qualname__)\n    if isinstance(value, type):\n        if type(value) is not type:',
     'test': 'tests/test_experiments.py::test_the_module_state_walk_sees_dunders_defaults_closures_and_nested_classes'},
    {'name': 'state walk reads a closure one deep',
     'file': 'tests/test_experiments.py',
     'find': '                _held_by(dict(inspect.getclosurevars(value).nonlocals), seen))',
     'replace': '                repr(sorted(inspect.getclosurevars(value).nonlocals.items())))',
     'test': 'tests/test_experiments.py::test_the_module_state_walk_sees_dunders_defaults_closures_and_nested_classes'},
    {'name': 'state walk reads what it cannot read as unchanged',
     'file': 'tests/test_experiments.py',
     'find': '        raise TypeError("a %s keeps what it holds outside an attribute dictionary, which is "\n                        "not read here" % kind.__name__) from None',
     'replace': '        return ("unread", kind.__name__)',
     'test': 'tests/test_experiments.py::test_the_module_state_walk_sees_dunders_defaults_closures_and_nested_classes'},
    {'name': 'state walk reads a slotted instance by its dictionary',
     'file': 'tests/test_experiments.py',
     'find': '        raise TypeError("a %s keeps a slot, which is not read here" % kind.__name__)',
     'replace': '        pass',
     'test': 'tests/test_experiments.py::test_the_module_state_walk_sees_dunders_defaults_closures_and_nested_classes'},
    {'name': 'audit predicate drives no rollback through the registry',
     'file': 'tests/test_experiments.py',
     'find': '    rr.promote(6, "v2")\n    reg.rollback(7, "v1", "drift")\n    rr.rollback(8, "v2", "again")\n',
     'replace': '    rr.promote(6, "v2")\n    log.append(7, "incident-responder", "rollback", {})\n    log.append(8, "incident-responder", "rollback", {})\n',
     'test': 'tests/test_experiments.py::test_the_hash_predicates_refuse_a_key_on_one_action_or_on_a_child_record'},
    {'name': 'record predicate reseals no edited link',
     'file': 'tests/test_experiments.py',
     'find': '    for changes in [{"metrics": dict(rec["metrics"], edited=1)}] + [\n            {link: "edited-" + link} for link in lineage.LINKS if link != "config_sha"]:',
     'replace': '    for changes in [{"metrics": dict(rec["metrics"], edited=1)}]:',
     'test': 'tests/test_experiments.py::test_the_hash_predicates_refuse_a_key_on_one_action_or_on_a_child_record'},
    {'name': 'report scan reads no SARIF key',
     'file': 'tests/test_experiments.py',
     'find': '("rule" + "Id", "$" + "schema")',
     'replace': '("rule" + "Idx", "$" + "schemax")',
     'test': 'tests/test_experiments.py::test_the_file_predicates_refuse_each_second_spelling'},
    {'name': 'report scan skips every .terraform',
     'file': 'tests/test_experiments.py',
     'find': '                    or path.name.startswith(".results_rebuild") or rel == "terraform/.terraform":',
     'replace': '                    or path.name.startswith(".results_rebuild") or path.name == ".terraform":',
     'test': 'tests/test_experiments.py::test_the_file_predicates_refuse_each_second_spelling'},
    {'name': 'six-runs walk skips every .terraform',
     'file': 'tests/test_experiments.py',
     'find': '            if path.name in (".venv", ".git", "__pycache__") or rel == "terraform/.terraform":',
     'replace': '            if path.name in (".venv", ".git", "__pycache__", ".terraform"):',
     'test': 'tests/test_experiments.py::test_the_file_predicates_refuse_each_second_spelling'},
    {'name': 'six-runs walk lets an alias, getattr or a string through',
     'file': 'tests/test_experiments.py',
     'find': '    loose = [n.lineno for n in ast.walk(tree)\n             if (isinstance(n, ast.Name) and n.id == "subprocess" and not direct(n))\n             or (isinstance(n, ast.Constant) and n.value == "subprocess")]',
     'replace': '    loose = []',
     'test': 'tests/test_experiments.py::test_the_file_predicates_refuse_each_second_spelling'},
    {'name': "six-runs walk lets a script read another module's subprocess",
     'file': 'tests/test_experiments.py',
     'find': '            and handed == [] and loose == []',
     'replace': '            and loose == []',
     'test': 'tests/test_experiments.py::test_the_file_predicates_refuse_each_second_spelling'},
    {'name': 'python_bin pinned with its docstring',
     'file': 'tests/test_experiments.py',
     'find': '            body = n.body[1:] if n.body and isinstance(n.body[0], ast.Expr) \\\n                and isinstance(n.body[0].value, ast.Constant) else n.body',
     'replace': '            body = n.body',
     'test': 'tests/test_experiments.py::test_the_file_predicates_refuse_each_second_spelling'},
    {'name': 'the launch scan reads only tests/',
     'file': 'tests/test_experiments.py',
     'find': '            if path.suffix != ".py" or not (rel.startswith("tests/")\n                                            or path.name in _LOADED_BESIDE_TESTS):',
     'replace': '            if path.suffix != ".py" or not rel.startswith("tests/"):',
     'test': 'tests/test_experiments.py::test_the_test_launch_scan_refuses_every_launch_but_the_pinned_ones'},
    {'name': 'the no-state checks read one registry module fewer',
     'file': 'tests/test_experiments.py',
     'find': '    return (store, audit, lineage, replicated, network)\n',
     'replace': '    return (store, audit, lineage, replicated)\n',
     'test': 'tests/test_experiments.py::test_each_control_sentence_is_published_once_and_holds_in_the_tree'},
    {'name': 'the refusal check lets the error stream through',
     'file': 'tests/test_experiments.py',
     'find': '    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):\n',
     'replace': '    with contextlib.redirect_stdout(out):\n',
     'test': 'tests/test_experiments.py::test_each_control_sentence_is_published_once_and_holds_in_the_tree'},
    {'name': 'the rollback check leaves the tables in place',
     'file': 'tests/test_experiments.py',
     'find': '            setattr(reg, name, _Poisoned())\n',
     'replace': '            setattr(reg, name, getattr(reg, name))\n',
     'test': 'tests/test_experiments.py::test_each_control_sentence_is_published_once_and_holds_in_the_tree'},
    {'name': 'no acknowledgement is lost, so a lossy relapse is repaired',
     'file': 'fleet/network.py',
     'find': '        lost = self.rng.random() < self.loss\n',
     'replace': '        lost = self.rng.random() < self.loss and dst != CONTROL\n',
     'test': 'tests/test_regions.py::test_on_a_lossy_link_an_arrival_order_relapse_can_last_to_the_end_of_the_run'},
    {'name': 'the sweep accepts two entries of one name',
     'file': 'scripts/mutation_suite.py',
     'find': '            problems.append("two entries share the name: " + m["name"])\n',
     'replace': '            pass\n',
     'test': 'tests/test_experiments.py::test_the_sweep_refuses_two_entries_that_share_a_name'},
    {'name': 'the refusal check reads the log without its entries',
     'file': 'tests/test_experiments.py',
     'find': '                _held_by(dict(vars(log))), _replicas_state(rr), rr.seq, dict(rr.last_sent),',
     'replace': '                _held_by({k: v for k, v in vars(log).items() if k != "entries"}), _replicas_state(rr), rr.seq, dict(rr.last_sent),',
     'test': 'tests/test_experiments.py::test_the_no_state_predicates_fail_on_a_log_entry_a_registry_value_or_a_replica_written'},
    {'name': 'the refusal check reads registry attribute names only',
     'file': 'tests/test_experiments.py',
     'find': '        return (_held_by({k: v for k, v in vars(reg).items() if k != "audit"}),',
     'replace': '        return (sorted(vars(reg)),',
     'test': 'tests/test_experiments.py::test_the_no_state_predicates_fail_on_a_log_entry_a_registry_value_or_a_replica_written'},
    {'name': 'the replicated-registry state reads no replica',
     'file': 'tests/test_experiments.py',
     'find': '+ repr(_held_by([dict(vars(r)) for r in rr.replicas.values()]))',
     'replace': '+ repr(_held_by([dict(vars(r)) for r in list(rr.replicas.values())[:0]]))',
     'test': 'tests/test_experiments.py::test_the_no_state_predicates_fail_on_a_log_entry_a_registry_value_or_a_replica_written'},
    {'name': 'the scope check takes any rollback pin set',
     'file': 'tests/test_experiments.py',
     'find': '            and set(_ROLLBACK_PATH_SHA256) == {"registry/store.py", "registry/audit.py",\n                                               "registry/replicated.py", "fleet/network.py"}\n',
     'replace': '',
     'test': 'tests/test_experiments.py::test_the_no_state_predicates_fail_on_a_log_entry_a_registry_value_or_a_replica_written'},
    {'name': 'the M7 check takes any M7 pin set',
     'file': 'tests/test_experiments.py',
     'find': '            and set(_M7_PATH_SHA256) == {"experiments/m7_regions.py", "experiments/m1_rollback.py",\n                                         "experiments/common.py", "fleet/robot.py"}\n',
     'replace': '',
     'test': 'tests/test_experiments.py::test_the_no_state_predicates_fail_on_a_log_entry_a_registry_value_or_a_replica_written'},
    {'name': 'the M7 check reads no M7 pin',
     'file': 'tests/test_experiments.py',
     'find': '            and all(hashlib.sha256(ast.unparse(ast.parse((root / rel).read_bytes())).encode())\n                    .hexdigest() == sha for rel, sha in _M7_PATH_SHA256.items()))',
     'replace': ')',
     'test': 'tests/test_experiments.py::test_the_no_state_predicates_fail_on_a_log_entry_a_registry_value_or_a_replica_written'},
    {'name': 'the stand-in records no attribute lookup',
     'file': 'tests/test_experiments.py',
     'find': '    __getattribute__ = __getattr__ = __setattr__ = __delattr__ = _refuse_use\n',
     'replace': '    __setattr__ = __delattr__ = _refuse_use\n',
     'test': 'tests/test_experiments.py::test_the_no_state_predicates_fail_on_each_use_table_and_change_their_paragraph_lists'},
    {'name': 'the stand-in records no item read',
     'file': 'tests/test_experiments.py',
     'find': '    __getitem__ = __setitem__ = __delitem__ = __iter__',
     'replace': '    __iter__',
     'test': 'tests/test_experiments.py::test_the_no_state_predicates_fail_on_each_use_table_and_change_their_paragraph_lists'},
    {'name': 'the stand-in records no iteration',
     'file': 'tests/test_experiments.py',
     'find': '__delitem__ = __iter__ = __len__',
     'replace': '__delitem__ = __len__',
     'test': 'tests/test_experiments.py::test_the_no_state_predicates_fail_on_each_use_table_and_change_their_paragraph_lists'},
    {'name': 'the stand-in records no comparison',
     'file': 'tests/test_experiments.py',
     'find': '    __bool__ = __eq__ = __ne__ = __lt__ = __le__ = __gt__ = __ge__ = __hash__ = _refuse_use\n',
     'replace': '    __bool__ = __hash__ = _refuse_use\n',
     'test': 'tests/test_experiments.py::test_the_no_state_predicates_fail_on_each_use_table_and_change_their_paragraph_lists'},
    {'name': 'the stand-in records no hash',
     'file': 'tests/test_experiments.py',
     'find': '__gt__ = __ge__ = __hash__ = _refuse_use\n',
     'replace': '__gt__ = __ge__ = _refuse_use\n',
     'test': 'tests/test_experiments.py::test_the_no_state_predicates_fail_on_each_use_table_and_change_their_paragraph_lists'},
    {'name': 'the stand-in records no string form',
     'file': 'tests/test_experiments.py',
     'find': '    __str__ = __repr__ = __format__ = ',
     'replace': '    __format__ = ',
     'test': 'tests/test_experiments.py::test_the_no_state_predicates_fail_on_each_use_table_and_change_their_paragraph_lists'},
    {'name': 'the rollback check swaps only the models table',
     'file': 'tests/test_experiments.py',
     'find': '        for name in [k for k in vars(reg) if k not in ("desired", "audit")]:\n            setattr(reg, name, _Poisoned())\n',
     'replace': '        for name in ["models"]:\n            setattr(reg, name, _Poisoned())\n',
     'test': 'tests/test_experiments.py::test_the_no_state_predicates_fail_on_each_use_table_and_change_their_paragraph_lists'},
    {'name': 'the rollback check lets a table be replaced',
     'file': 'tests/test_experiments.py',
     'find': '                vars(reg)[k] is not held[k] for k in held if k != "desired"):',
     'replace': '                k not in held for k in held if k != "desired"):',
     'test': 'tests/test_experiments.py::test_the_no_state_predicates_fail_on_each_use_table_and_change_their_paragraph_lists'},
    {'name': 'the rollback check reads no sends',
     'file': 'tests/test_experiments.py',
     'find': '        if net.sent != sent or rr.seq != seq + bool(sent)',
     'replace': '        if rr.seq != seq + bool(sent)',
     'test': 'tests/test_experiments.py::test_the_no_state_predicates_fail_on_each_use_table_and_change_their_paragraph_lists'},
    {'name': 'the tree snapshot reads no modification time',
     'file': 'tests/test_experiments.py',
     'find': '                out[str(path)] = ("file", stat.st_size, hashlib.sha256(body).hexdigest(),\n                                  stat.st_mtime_ns)',
     'replace': '                out[str(path)] = ("file", stat.st_size, hashlib.sha256(body).hexdigest())',
     'test': 'tests/test_experiments.py::test_the_no_state_predicates_fail_on_each_use_table_and_change_their_paragraph_lists'},
    {'name': 'the tree snapshot reads only sizes',
     'file': 'tests/test_experiments.py',
     'find': '                out[str(path)] = ("file", stat.st_size, hashlib.sha256(body).hexdigest(),\n                                  stat.st_mtime_ns)',
     'replace': '                out[str(path)] = ("file", stat.st_size)',
     'test': 'tests/test_experiments.py::test_the_no_state_predicates_fail_on_each_use_table_and_change_their_paragraph_lists'},
    {'name': 'the rollback check reads no last return',
     'file': 'tests/test_experiments.py',
     'find': ' or returned[-1] is not (None if through_regions else True):',
     'replace': ':',
     'test': 'tests/test_experiments.py::test_the_no_state_predicates_fail_on_each_use_table_and_change_their_paragraph_lists'},
    {'name': 'the rollback check lets the pointer stay',
     'file': 'tests/test_experiments.py',
     'find': ' or reg.desired != "v1" or any(',
     'replace': ' or any(',
     'test': 'tests/test_experiments.py::test_the_no_state_predicates_fail_on_each_use_table_and_change_their_paragraph_lists'},
    {'name': 'the rollback check takes any registry class',
     'file': 'tests/test_experiments.py',
     'find': '        if type(reg) is not store.Registry or type(log) is not audit.AuditLog:\n            return False\n        unregistered',
     'replace': '        unregistered',
     'test': 'tests/test_experiments.py::test_the_no_state_predicates_fail_on_each_use_table_and_change_their_paragraph_lists'},
    {'name': 'the refusal check takes any registry class',
     'file': 'tests/test_experiments.py',
     'find': '                if type(reg) is not store.Registry or type(log) is not audit.AuditLog:\n                    return False\n                version = setup(reg)',
     'replace': '                version = setup(reg)',
     'test': 'tests/test_experiments.py::test_the_no_state_predicates_fail_on_each_use_table_and_change_their_paragraph_lists'},
    {'name': 'the M7 check makes no run',
     'file': 'tests/test_experiments.py',
     'find': '            and _m7_writes_at_run_time() == [("promote", False, False), ("promote", True, True),\n                                             ("rollback", True, True),\n                                             ("read at the replica", True)]\n',
     'replace': '',
     'test': 'tests/test_experiments.py::test_m7_s_writes_at_run_time_are_only_through_the_replicated_registry'},
    {'name': 'the M7 run records no direct write',
     'file': 'tests/test_experiments.py',
     'find': '        setattr(store.Registry, "direct_write", recording("direct_write", direct_write))\n',
     'replace': '        setattr(store.Registry, "direct_write", direct_write)\n',
     'test': 'tests/test_experiments.py::test_m7_s_writes_at_run_time_are_only_through_the_replicated_registry'},
    {'name': 'the M7 run ignores where a write came from',
     'file': 'tests/test_experiments.py',
     'find': '            seen.append((name, state["built"], state["inside"] > 0))',
     'replace': '            seen.append((name, state["built"], state["built"]))',
     'test': 'tests/test_experiments.py::test_m7_s_writes_at_run_time_are_only_through_the_replicated_registry'},
    {'name': 'the refusal check reads the replicated registry as a truth value',
     'file': 'tests/test_experiments.py',
     'find': '_held_by(dict(vars(log))), _replicas_state(rr), rr.seq, dict(rr.last_sent),',
     'replace': '_held_by(dict(vars(log))), bool(_replicas_state(rr)), rr.seq, dict(rr.last_sent),',
     'test': 'tests/test_experiments.py::test_the_no_state_predicates_fail_on_each_counter_identity_clock_file_and_module_they_compare'},
    {'name': 'the refusal check reads no sequence',
     'file': 'tests/test_experiments.py',
     'find': '_held_by(dict(vars(log))), _replicas_state(rr), rr.seq, dict(rr.last_sent),',
     'replace': '_held_by(dict(vars(log))), _replicas_state(rr), dict(rr.last_sent),',
     'test': 'tests/test_experiments.py::test_the_no_state_predicates_fail_on_each_counter_identity_clock_file_and_module_they_compare'},
    {'name': 'the refusal check reads no last sends',
     'file': 'tests/test_experiments.py',
     'find': '_held_by(dict(vars(log))), _replicas_state(rr), rr.seq, dict(rr.last_sent),',
     'replace': '_held_by(dict(vars(log))), _replicas_state(rr), rr.seq,',
     'test': 'tests/test_experiments.py::test_the_no_state_predicates_fail_on_each_counter_identity_clock_file_and_module_they_compare'},
    {'name': 'the refusal check lets the registry be swapped',
     'file': 'tests/test_experiments.py',
     'find': '                rr.reg is reg, rr.net is net, vars(reg)',
     'replace': '                rr.net is net, vars(reg)',
     'test': 'tests/test_experiments.py::test_the_no_state_predicates_fail_on_each_counter_identity_clock_file_and_module_they_compare'},
    {'name': 'the refusal check lets the network be swapped',
     'file': 'tests/test_experiments.py',
     'find': '                rr.reg is reg, rr.net is net, vars(reg).get',
     'replace': '                rr.reg is reg, vars(reg).get',
     'test': 'tests/test_experiments.py::test_the_no_state_predicates_fail_on_each_counter_identity_clock_file_and_module_they_compare'},
    {'name': 'the tree snapshot skips a results folder',
     'file': 'tests/test_experiments.py',
     'find': '            if path.name in (".venv", ".git", "__pycache__", ".pytest_cache") \\\n                    or path.name.startswith(".results_rebuild") \\\n                    or path.relative_to(root)',
     'replace': '            if path.name in (".venv", ".git", "__pycache__", ".pytest_cache", "results") \\\n                    or path.name.startswith(".results_rebuild") \\\n                    or path.relative_to(root)',
     'test': 'tests/test_experiments.py::test_the_no_state_predicates_fail_on_each_counter_identity_clock_file_and_module_they_compare'},
    {'name': 'the rollback check lets the registry be swapped',
     'file': 'tests/test_experiments.py',
     'find': '        if _POISON_USES or rr.reg is not reg or rr.net is not net or _held_by(',
     'replace': '        if _POISON_USES or rr.net is not net or _held_by(',
     'test': 'tests/test_experiments.py::test_the_no_state_predicates_fail_on_each_counter_identity_clock_file_and_module_they_compare'},
    {'name': 'the rollback check reads no last sends',
     'file': 'tests/test_experiments.py',
     'find': '                or rr.last_sent != {r: 17 if sent else 0 for r in ("a", "b")}:',
     'replace': '                :',
     'test': 'tests/test_experiments.py::test_the_no_state_predicates_fail_on_each_counter_identity_clock_file_and_module_they_compare'},
    {'name': 'the rollback check counts the entries and reads no clock',
     'file': 'tests/test_experiments.py',
     'find': '        if [e["clock"] for e in log.entries] != [11, 12, 13, 14, 15, 16, 17] \\\n',
     'replace': '        if len(log.entries) != 7 \\\n',
     'test': 'tests/test_experiments.py::test_the_no_state_predicates_fail_on_each_counter_identity_clock_file_and_module_they_compare'},
    {'name': 'the rollback check reads no action',
     'file': 'tests/test_experiments.py',
     'find': '                or log.entries[-1]["action"] != "rollback" \\\n',
     'replace': '',
     'test': 'tests/test_experiments.py::test_the_no_state_predicates_fail_on_each_counter_identity_clock_file_and_module_they_compare'},
    {'name': 'the rollback check reads no return value',
     'file': 'tests/test_experiments.py',
     'find': '                or any(r is not True and r is not None for r in returned) or returned[-1] is not (None if through_regions else True):',
     'replace': '                or False:',
     'test': 'tests/test_experiments.py::test_the_no_state_predicates_fail_on_each_counter_identity_clock_file_and_module_they_compare'},
    {'name': 'the state walk reads only the first registry module',
     'file': 'tests/test_experiments.py',
     'find': '    for mod in modules:\n',
     'replace': '    for mod in modules[:1]:\n',
     'test': 'tests/test_experiments.py::test_the_no_state_predicates_fail_on_each_counter_identity_clock_file_and_module_they_compare'},
    {'name': 'the write scan reads only attribute names',
     'file': 'tests/test_experiments.py',
     'find': '            or (isinstance(n, ast.Name) and n.id in ("direct_write", "silent_write", "getattr",\n',
     'replace': '            or (isinstance(n, ast.Name) and n.id in ("direct_write", "silent_write",\n',
     'test': 'tests/test_experiments.py::test_the_write_scan_finds_each_way_of_naming_a_write_around_the_replicated_registry'},
    {'name': 'the write scan reads no strings',
     'file': 'tests/test_experiments.py',
     'find': '                and ("direct_write" in n.value or "silent_write" in n.value))]',
     'replace': '                and False)]',
     'test': 'tests/test_experiments.py::test_the_write_scan_finds_each_way_of_naming_a_write_around_the_replicated_registry'},
    {'name': 'the M7 check does not run the write scan',
     'file': 'tests/test_experiments.py',
     'find': '            and pending == "v2" and len(built_at) == 1 and not stores and not named',
     'replace': '            and pending == "v2" and len(built_at) == 1 and not stores',
     'test': 'tests/test_experiments.py::test_the_write_scan_finds_each_way_of_naming_a_write_around_the_replicated_registry'},
    {'name': 'an os starter imported by name is not found',
     'file': 'tests/test_experiments.py',
     'find': '            found += [a.name for a in node.names if a.name in _PROCESS_STARTERS]\n',
     'replace': '            found += []\n',
     'test': 'tests/test_experiments.py::test_the_process_start_scan_finds_each_os_function_and_module_that_starts_a_process'},
    {'name': 'the rollback check ignores a use the code caught',
     'file': 'tests/test_experiments.py',
     'find': '        if _POISON_USES or rr.reg is not reg',
     'replace': '        if rr.reg is not reg',
     'test': 'tests/test_experiments.py::test_the_no_state_predicates_fail_on_each_change_their_paragraph_names'},
    {'name': 'the rollback check swaps the tables after the replicated registry is built',
     'file': 'tests/test_experiments.py',
     'find': '        for name in [k for k in vars(reg) if k not in ("desired", "audit")]:\n            setattr(reg, name, _Poisoned())\n        net = _SentLog()\n        rr = replicated.ReplicatedRegistry(reg, net, ["a", "b"])\n',
     'replace': '        net = _SentLog()\n        rr = replicated.ReplicatedRegistry(reg, net, ["a", "b"])\n        for name in [k for k in vars(reg) if k not in ("desired", "audit")]:\n            setattr(reg, name, _Poisoned())\n',
     'test': 'tests/test_experiments.py::test_the_no_state_predicates_fail_on_each_change_their_paragraph_names'},
    {'name': 'the rollback check reads no network attribute',
     'file': 'tests/test_experiments.py',
     'find': ' or rr.net is not net or _held_by(\n                {k: v for k, v in vars(net).items() if k != "sent"}) != net_held:',
     'replace': ' or rr.net is not net:',
     'test': 'tests/test_experiments.py::test_the_no_state_predicates_fail_on_each_change_their_paragraph_names'},
    {'name': 'the rollback check lets the network be replaced',
     'file': 'tests/test_experiments.py',
     'find': ' or rr.net is not net or _held_by(\n',
     'replace': ' or _held_by(\n',
     'test': 'tests/test_experiments.py::test_the_no_state_predicates_fail_on_each_change_their_paragraph_names'},
    {'name': 'the rollback check lets the registry attribute set change',
     'file': 'tests/test_experiments.py',
     'find': '        if set(vars(reg)) != set(held) or reg.desired != "v1" or any(',
     'replace': '        if reg.desired != "v1" or any(',
     'test': 'tests/test_experiments.py::test_the_no_state_predicates_fail_on_each_change_their_paragraph_names'},
    {'name': 'the rollback check reads no log attribute',
     'file': 'tests/test_experiments.py',
     'find': '        if _held_by({k: v for k, v in vars(log).items() if k != "entries"}) != log_held \\\n                or _module_and_class_state(modules) != state:',
     'replace': '        if _module_and_class_state(modules) != state:',
     'test': 'tests/test_experiments.py::test_the_no_state_predicates_fail_on_each_change_their_paragraph_names'},
    {'name': 'the rollback check reads no module state after the call',
     'file': 'tests/test_experiments.py',
     'find': '        if _held_by({k: v for k, v in vars(log).items() if k != "entries"}) != log_held \\\n                or _module_and_class_state(modules) != state:',
     'replace': '        if _held_by({k: v for k, v in vars(log).items() if k != "entries"}) != log_held:',
     'test': 'tests/test_experiments.py::test_the_no_state_predicates_fail_on_each_change_their_paragraph_names'},
    {'name': 'the rollback check reads no replicated-registry attribute',
     'file': 'tests/test_experiments.py',
     'find': ' or _replicas_state(rr) != rr_held \\\n',
     'replace': ' \\\n',
     'test': 'tests/test_experiments.py::test_the_no_state_predicates_fail_on_each_change_their_paragraph_names'},
    {'name': 'the rollback check lets the sequence move twice',
     'file': 'tests/test_experiments.py',
     'find': 'rr.seq != seq + bool(sent)',
     'replace': 'rr.seq < seq + bool(sent)',
     'test': 'tests/test_experiments.py::test_the_no_state_predicates_fail_on_each_change_their_paragraph_names'},
    {'name': 'the rollback path is not pinned',
     'file': 'tests/test_experiments.py',
     'find': '    return sites == 4 and _rollback_path_is_pinned()\n',
     'replace': '    return sites == 4\n',
     'test': 'tests/test_experiments.py::test_the_no_state_predicates_fail_on_each_change_their_paragraph_names'},
    {'name': 'the refusal check reads no stderr',
     'file': 'tests/test_experiments.py',
     'find': 'and out.getvalue() == err.getvalue() == ""',
     'replace': 'and out.getvalue() == ""',
     'test': 'tests/test_experiments.py::test_the_no_state_predicates_fail_on_each_change_their_paragraph_names'},
    {'name': 'the refusal check reads no stdout',
     'file': 'tests/test_experiments.py',
     'find': 'and out.getvalue() == err.getvalue() == ""',
     'replace': 'and err.getvalue() == ""',
     'test': 'tests/test_experiments.py::test_the_no_state_predicates_fail_on_each_change_their_paragraph_names'},
    {'name': 'the refusal check reads no network attribute',
     'file': 'tests/test_experiments.py',
     'find': '                list(net.sent), _held_by({k: v for k, v in vars(net).items() if k != "sent"}),\n                rr.reg is reg, rr.net is net, vars(reg)',
     'replace': '                list(net.sent), vars(reg)',
     'test': 'tests/test_experiments.py::test_the_no_state_predicates_fail_on_each_change_their_paragraph_names'},
    {'name': 'the state walk reads a stand-in as nothing',
     'file': 'tests/test_experiments.py',
     'find': '    if type(value) is _Poisoned:\n        raise TypeError("a stand-in for a registry table is held here, which is not read here")\n',
     'replace': '    if type(value) is _Poisoned:\n        return ("stand-in",)\n',
     'test': 'tests/test_experiments.py::test_the_no_state_predicates_fail_on_each_change_their_paragraph_names'},
    {'name': 'the tree snapshot reads no file content',
     'file': 'tests/test_experiments.py',
     'find': '                out[str(path)] = ("file", stat.st_size, hashlib.sha256(body).hexdigest(),',
     'replace': '                out[str(path)] = ("file", stat.st_size, "",',
     'test': 'tests/test_experiments.py::test_the_tree_snapshot_records_each_folder_and_each_file_s_size_hash_and_time'},
    {'name': 'the tree snapshot records no folder',
     'file': 'tests/test_experiments.py',
     'find': '                out[str(path)] = ("folder", path.lstat().st_mtime_ns)\n',
     'replace': '                pass\n',
     'test': 'tests/test_experiments.py::test_the_tree_snapshot_records_each_folder_and_each_file_s_size_hash_and_time'},
    {'name': 'a direct write is published to the regions',
     'file': 'registry/replicated.py',
     'find': '        for r in self.regions:\n            if self.acked[r] != self.seq and \\\n',
     'replace': '        if any(self.replicas[r].desired != self.reg.desired for r in self.regions) \\\n                and clock - max(self.last_sent.values()) >= self.retry_every:\n            self._publish(clock)\n        for r in self.regions:\n            if self.acked[r] != self.seq and \\\n',
     'test': 'tests/test_experiments.py::test_each_control_sentence_is_published_once_and_holds_in_the_tree'},
    {
        'name': 'M7 holds the partition for twice its length',
        'file': 'experiments/m7_regions.py',
        'find': 'net.partition(last, rollback_clock, rollback_clock + partition)',
        'replace': 'net.partition(last, rollback_clock, rollback_clock + 2 * partition)',
        'test': 'tests/test_regions.py::test_a_partition_over_the_rollback_holds_its_region_until_it_ends',
    },
    {
        'name': 'an M7 row reports no dropped messages',
        'file': 'experiments/m7_regions.py',
        'find': '"messages_dropped": r["messages_dropped"],',
        'replace': '"messages_dropped": 0,',
        'test': 'tests/test_regions.py::test_a_row_reports_each_figure_of_the_run_it_was_given',
    },
    {
        'name': 'the dataset manifest hashes only the first feature',
        'file': 'generator/scenes.py',
        'find': 'h.update(json.dumps([feats, label], separators=(",", ":")).encode())',
        'replace': 'h.update(json.dumps([feats[:1], label], separators=(",", ":")).encode())',
        'test': 'tests/test_audit_findings.py::test_the_dataset_manifest_covers_the_feature_values_not_only_the_labels',
    },
    {
        'name': 'the severity knob clamps at 0.85',
        'file': 'generator/scenes.py',
        'find': 'if label == PERSON and rng.random() < fraction:',
        'replace': 'if label == PERSON and rng.random() < min(fraction, 0.85):',
        'test': 'tests/test_audit_findings.py::test_the_severity_knob_is_strictly_monotone_across_the_whole_range',
    },
    {
        'name': 'an acknowledgement crosses its link with no latency',
        'file': 'fleet/network.py',
        'find': '        due = clock + self.latency.get(region, 0)\n',
        'replace': '        due = clock + (self.latency.get(region, 0) if src == CONTROL else 0)\n',
        'test': 'tests/test_regions.py::test_a_message_arrives_after_its_link_latency_and_not_before',
    },
    {
        'name': 'delivery reads the partition of the destination only',
        'file': 'fleet/network.py',
        'find': '                region = dst if src == CONTROL else src\n                if self.down(region, due):',
        'replace': '                region = dst\n                if self.down(region, due):',
        'test': 'tests/test_regions.py::test_a_partition_drops_messages_sent_or_due_while_the_link_is_down',
    },
    {
        'name': 'sending reads the partition of the destination only',
        'file': 'fleet/network.py',
        'find': '        region = dst if src == CONTROL else src\n        self.sent += 1',
        'replace': '        region = dst\n        self.sent += 1',
        'test': 'tests/test_regions.py::test_a_partition_drops_messages_sent_or_due_while_the_link_is_down',
    },
    {
        'name': 'a delay applies to every region',
        'file': 'fleet/network.py',
        'find': '                   if r == region and start <= clock < end)',
        'replace': '                   if start <= clock < end)',
        'test': 'tests/test_regions.py::test_a_delay_applies_only_to_messages_sent_during_it',
    },
    {
        'name': 'an arrival-order replica ignores an equal sequence',
        'file': 'registry/replicated.py',
        'find': '        if self.ordered and seq <= self.seq:',
        'replace': '        if seq == self.seq or (self.ordered and seq <= self.seq):',
        'test': 'tests/test_regions.py::test_an_arrival_order_replica_applies_whatever_arrives_last',
    },
    {
        'name': "the control plane stops resending on the first region's acknowledgement only",
        'file': 'registry/replicated.py',
        'find': '            if self.acked[r] != self.seq and \\\n                    clock',
        'replace': '            if (self.acked[r] != self.seq or r != self.regions[0]) and \\\n                    clock',
        'test': 'tests/test_regions.py::test_the_control_plane_resends_to_each_region_on_its_own_acknowledgement',
    },
    {
        'name': "every region's resend waits on the first region's clock",
        'file': 'registry/replicated.py',
        'find': '                    clock - self.last_sent[r] >= self.retry_every:',
        'replace': '                    clock - self.last_sent[self.regions[0]] >= self.retry_every:',
        'test': 'tests/test_regions.py::test_the_control_plane_resends_to_each_region_on_its_own_acknowledgement',
    },
    {
        'name': "a replica's acknowledgement reaches the control plane in the frame it is sent",
        'file': 'registry/replicated.py',
        'find': '            self.net.send(clock, dst, CONTROL, rep.seq)\n',
        'replace': '            self.acked[dst] = rep.seq\n',
        'test': 'tests/test_regions.py::test_an_acknowledgement_sent_while_a_frame_is_delivered_arrives_the_next_frame',
    },
    {
        'name': 'a quote or case pattern inside a substitution leaves the line read',
        'file': 'scripts/check_infra_claims.py',
        'find': '            unread = True\n',
        'replace': '            pass\n',
        'test': 'tests/test_experiments.py::test_the_infrastructure_checker_reads_a_continued_shell_line_as_bash_does',
    },
    {
        'name': 'the nodes may run a pinned launch-template version',
        'file': 'scripts/check_infra_claims.py',
        'find': '        if not re.search(r"(?m)(?<!\\w)version\\s*=\\s*aws_launch_template\\.%s\\.latest_version\\s*$"\n',
        'replace': '        if False and re.search(r"(?m)(?<!\\w)version\\s*=\\s*aws_launch_template\\.%s\\.latest_version\\s*$"\n',
        'test': 'tests/test_experiments.py::test_every_infrastructure_invariant_is_shown_to_fail',
    },
    {
        'name': "the state reader does not read a function's annotations",
        'file': 'tests/test_experiments.py',
        'find': '                _held_by(inspect.get_annotations(value), seen),\n',
        'replace': '',
        'test': 'tests/test_experiments.py::test_the_module_state_walk_sees_dunders_defaults_closures_and_nested_classes',
    },
    {
        'name': "the state reader does not read a function's type parameters",
        'file': 'tests/test_experiments.py',
        'find': '                _held_by(getattr(value, "__type_params__", ()), seen),\n',
        'replace': '',
        'test': 'tests/test_experiments.py::test_the_module_state_walk_sees_dunders_defaults_closures_and_nested_classes',
    },
    {
        'name': 'get_annotations may evaluate its strings',
        'file': 'tests/test_experiments.py',
        'find': '                and (call is None or call.keywords or len(call.args) != 1)):\n',
        'replace': '                and (call is None or len(call.args) != 1)):\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_marks_and_fixture_methods_in_each_spelling_it_shows',
    },
    {
        'name': 'get_annotations may take more than one argument',
        'file': 'tests/test_experiments.py',
        'find': '                and (call is None or call.keywords or len(call.args) != 1)):\n',
        'replace': '                and (call is None or call.keywords)):\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_marks_and_fixture_methods_in_each_spelling_it_shows',
    },
    {
        'name': 'get_annotations may be held as a value',
        'file': 'tests/test_experiments.py',
        'find': '                and (call is None or call.keywords or len(call.args) != 1)):\n',
        'replace': '                and call is not None and (call.keywords or len(call.args) != 1)):\n',
        'test': 'tests/test_experiments.py::test_the_environment_walk_refuses_marks_and_fixture_methods_in_each_spelling_it_shows',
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
                             "--show-prefix"], capture_output=True, text=True,
                            timeout=GIT_TIMEOUT_S)
    where = prefix.stdout.strip() if prefix.returncode == 0 else ""
    r = subprocess.run(["git", "-c", "core.quotePath=false", "-C", str(ROOT),
                        "status", "--porcelain"],
                       capture_output=True, text=True, timeout=GIT_TIMEOUT_S)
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
    by_file = defined_tests()

    def key(path, func):
        """(file, function); a bare name resolves to the one file defining it."""
        if path is None:
            homes = sorted(f for f, names in by_file.items() if func in names)
            path = homes[0] if len(homes) == 1 else None
        return (path, func)
    covered = {key(pathlib.PurePosixPath(m["test"].split("::")[0]).name,
                   m["test"].split("::")[-1]) for m in MUTATIONS}
    defined = {n for names in by_file.values() for n in names}
    named = set()
    problems = []
    for line in claims.splitlines():
        if not line.startswith("|") or "test_" not in line:
            continue
        paths = re.findall(r"tests/(test_[a-z0-9_]+\.py)::test_[a-z0-9_]+", line)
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
        name = key(paths[0] if paths else None, found[0])
        if name[0] is None and found[0] in defined:
            problems.append("a claim names a test defined in more than one "
                            "file and does not say which: " + found[0])
        if name in named:
            problems.append("two claim rows name the same test, so one of "
                            "them is backed by nothing: " + found[0])
        named.add(name)
        if name[1] not in defined:
            problems.append("a claim names a test the suite does not define: "
                            + found[0])
        labeled = bool(LABEL.search(line))
        if "mutation-checked" in line and not labeled:
            problems.append("the label is worded so the gate cannot read it: "
                            + found[0])
        if labeled and name not in covered:
            problems.append("README calls it mutation-checked and no entry "
                            "patches for it: " + found[0])
        if not labeled and name in covered:
            problems.append("an entry patches for it and the README does not "
                            "say so: " + found[0])
    for name in sorted(covered - named):
        problems.append("no README row names the test this entry runs: %s in %s" % (name[1], name[0]))
    # The label carries weight wherever it appears, so it may not appear
    # anywhere a claim row is not.
    stray = len(LABEL.findall(readme)) - sum(
        1 for line in claims.splitlines()
        if line.startswith("|") and LABEL.search(line))
    if stray:
        problems.append("%d use(s) of the label outside a claim row, where "
                        "nothing checks them" % stray)
    return problems


def parse_problem(path, text):
    """Why `text` does not parse as the kind of file `path` is, or None.

    A mutant that no longer parses fails its test for that reason and not
    for the change the entry names, so it is refused before it is scored.
    Python, YAML and JSON are read; other kinds are not judged.
    """
    suffix = pathlib.PurePath(path).suffix
    try:
        if suffix == ".py":
            compile(text, str(path), "exec")
        elif suffix in (".yaml", ".yml"):
            import yaml
            list(yaml.safe_load_all(text))
        elif suffix == ".json":
            json.loads(text)
    except Exception as e:  # each parser raises its own error type
        return "%s: %s" % (type(e).__name__, str(e).splitlines()[0][:120])
    return None


def refuse_unless_ready():
    """Both halves of every entry, checked before anything is patched: the
    file exists, the target occurs exactly once, and the file and its mutant
    both parse (a file whose parser cannot run is refused, not passed);
    and no two entries share a name, since a result line names its entry."""
    problems = readme_label_problems()
    seen = set()
    for m in MUTATIONS:
        if m["name"] in seen:
            problems.append("two entries share the name: " + m["name"])
        seen.add(m["name"])
    for m in MUTATIONS:
        p = ROOT / m["file"]
        if not p.exists():
            problems.append("missing file: " + m["file"])
            continue
        text = p.read_text()
        n = text.count(m["find"])
        if n != 1:
            problems.append("target text found %d times, not once: %s in %s"
                            % (n, m["name"], m["file"]))
            continue
        why = parse_problem(p, text)
        if why:
            problems.append("the file does not parse as it stands (%s): %s"
                            % (why, m["name"]))
            continue
        why = parse_problem(p, text.replace(m["find"], m["replace"], 1))
        if why:
            problems.append("the mutant does not parse (%s): %s"
                            % (why, m["name"]))
    proc = subprocess.run(
        [python_bin(), "-m", "pytest", "--collect-only", "-q"]
        + [m["test"] for m in MUTATIONS],
        cwd=ROOT, capture_output=True, text=True, timeout=TEST_TIMEOUT_S,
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


# A mutant that makes its test hang is not a mutant it caught. Every child
# this script starts is bounded; a check that times out before the sweep
# starts stops it with the timeout's own traceback.
TEST_TIMEOUT_S = 900
SUITE_TIMEOUT_S = 3600
GIT_TIMEOUT_S = 60


def run_one(m):
    p = ROOT / m["file"]
    original = p.read_text()
    before = sha(p)
    # A mutant that disables a cleanup leaves its scratch tree behind; what
    # appeared while this entry ran is removed once its file is back. The
    # sweep owns the checkout it runs in: a `run_all.py --check` started in
    # the same checkout meanwhile would lose its scratch tree here, so the
    # sweep recipe runs on a copy of its own.
    scratch_before = set(ROOT.glob(".results_rebuild*"))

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
        try:
            proc = subprocess.run(
                [python_bin(), "-m", "pytest", m["test"], "-q", "--tb=no"],
                cwd=ROOT, capture_output=True, text=True, timeout=TEST_TIMEOUT_S,
                env={"PYTHONPATH": str(ROOT), "PATH": "/usr/bin:/bin",
                     "PYTHONDONTWRITEBYTECODE": "1"})
        except subprocess.TimeoutExpired:
            print("      (not scored: the test ran past %d s)" % TEST_TIMEOUT_S)
            proc = None
        # A catch is a test that FAILED, which is pytest's word for an
        # assertion that did not hold or an exception raised inside the test
        # body. It is not an ERROR, which is what pytest reports when a
        # fixture blew up before the test ran: nothing was asserted, and a
        # sweep that scored those would be reporting on runs that never
        # reached the claim. Nor is it a usage error, an empty collection or
        # an interrupted run, all of which also exit non-zero.
        caught = (proc is not None and proc.returncode == 1
                  and re.search(r"\d+ failed", proc.stdout) is not None)
        if proc is not None and proc.returncode != 0 and not caught:
            print("      (not scored: %s)"
                  % (proc.stdout.strip().splitlines() or ["no output"])[-1])
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)
        restore_target(p, original)
        purge_bytecode()
        for left in set(ROOT.glob(".results_rebuild*")) - scratch_before:
            shutil.rmtree(left, ignore_errors=True)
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
            cwd=ROOT, capture_output=True, text=True, timeout=TEST_TIMEOUT_S,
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
    else here would notice: tree_is_clean() asks whether a tracked file is
    edited, not whether the tests in it pass, and --collect-only says a test
    exists rather than that it passes.
    """
    proc = subprocess.run(
        [python_bin(), "-m", "pytest", "tests/", "-q"],
        cwd=ROOT, capture_output=True, text=True, timeout=SUITE_TIMEOUT_S,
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
