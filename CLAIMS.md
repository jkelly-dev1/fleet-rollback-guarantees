# Claims backed by tests

Every row here is a claim this repository makes and the test that
holds it. A row whose test also has a sweep entry says so in a
parenthetical, and that entry breaks the code the claim is about and
requires the named test to go red. THE MARKER IS NOT WRITTEN OUT IN
THIS PARAGRAPH: `scripts/mutation_suite.py` refuses any use of it
outside a claim row, because a label in prose is a claim with nothing
behind it.

THE THREE TABLES SPLIT BY SUBJECT AND NOT BY FILE. The first two are mostly
the library the experiments call; the third is the measurement layer itself,
and the two are different surfaces, because the library can be correct while
the code that measures it publishes a constant. Eighteen rows in the first
table name a test in `tests/test_experiments.py`, which is where the
measurement layer's tests live. The table a row sits in says what the CLAIM is
about, not which file proves it.

`scripts/mutation_suite.py` refuses to start unless every row and
every entry agree: a labeled row with no entry, an entry no row
names, a row naming two tests or a test that does not exist all stop
the sweep before it patches anything.

## Claims backed by tests

| Claim | Test |
| --- | --- |
| The same seed reproduces the same dataset bytes | `tests/test_generator.py::test_the_same_seed_produces_the_same_bytes_so_a_clone_reproduces_them` (mutation-checked: seed the episode's generator from the clock instead and the test fails) |
| Corruption is aimed at one class and leaves the others alone | `tests/test_generator.py::test_corruption_relabels_only_people_and_never_invents_them` (mutation-checked: widen it to every class and the test fails) |
| The severity knob is monotone | `tests/test_generator.py::test_corruption_fraction_is_monotone_so_it_works_as_a_severity_knob` |
| Training twice on the same rows gives identical weights | `tests/test_trainer.py::test_training_twice_on_the_same_rows_gives_bit_identical_weights` (mutation-checked: perturb one weight by an unseeded amount and the test fails) |
| The task is hard enough that a perfect score is unavailable | `tests/test_trainer.py::test_the_task_is_hard_enough_that_a_perfect_score_is_not_available` (mutation-checked: move the person class far enough from the others to be trivially separable and the test fails) |
| People are the minority class, which is what makes the asymmetry | `tests/test_generator.py::test_people_are_the_minority_class_which_is_what_makes_the_asymmetry` (mutation-checked: swap the person and pallet shares in the class mix and the test fails) |
| Corruption costs person recall far more than accuracy | `tests/test_trainer.py::test_label_corruption_costs_person_recall_far_more_than_accuracy` |
| A light regression moves recall about eight times further than accuracy (and at the shipped seeds accuracy improves slightly; that direction is a property of the draw, the ratio is not) | `tests/test_trainer.py::test_a_light_corruption_moves_person_recall_while_accuracy_improves` |
| Abstention fires below the confidence threshold | `tests/test_trainer.py::test_confidence_below_the_abstain_threshold_returns_abstain` (mutation-checked: stop consulting the threshold and the test fails) |
| Abstentions are aggregated, and never counted as correct | `tests/test_trainer.py::test_evaluate_aggregates_abstentions_and_never_scores_one_as_correct` (mutation-checked: collide the ABSTAIN sentinel with the person class, stop counting abstentions, report the rate as a count, or tally per-class recall over answered rows only, and the test fails) |
| The confidence a prediction reports is the max softmax | `tests/test_trainer.py::test_predict_reports_the_max_softmax_and_not_some_other_number` (mutation-checked: return a constant instead and the test fails) |
| Both HCL scanners refuse an index that does not advance | `tests/test_experiments.py::test_the_hcl_scanners_refuse_a_non_advancing_index_at_the_loop` (mutation-checked: let the resume guard accept any value, or stop routing the brace counter through it, and the test fails) |
| The published trivy reading is a run of the pinned image | `tests/test_experiments.py::test_the_published_trivy_reading_is_a_run_of_the_pinned_image` (mutation-checked: count passing checks as findings, accept a moving tag as a digest, or grow a finding above LOW, and the test fails) |
| The published bandit reading names the pinned image and reduces that image's own output | `tests/test_experiments.py::test_the_published_bandit_reading_is_a_run_of_the_pinned_image` (mutation-checked: publish a stamp the tool never wrote and the test fails) |
| The published lines-of-code figure is the size of this tree | `tests/test_experiments.py::test_the_published_loc_is_the_size_of_the_tree_it_claims_to_be` (mutation-checked: move the published loc off the tree's own count and the test fails) |
| SECURITY.md publishes the number of invariants that exist | `tests/test_experiments.py::test_security_md_publishes_the_number_of_invariants_that_exist` (mutation-checked: drift the published count off the checker's and the test fails) |
| The gitleaks reading publishes no date its tool never wrote | `tests/test_experiments.py::test_the_published_gitleaks_reading_publishes_no_date_it_cannot_check` (mutation-checked: construct a date, or stop counting findings, and the test fails) |
| SAMPLE_RUN.md's bandit block is the run the reading records | `tests/test_experiments.py::test_the_sample_run_bandit_block_is_the_same_run_as_the_reading` (mutation-checked: drift the breakdown or the total apart and the test fails) |
| SAMPLE_RUN.md's sweep block itemizes every entry it counts | `tests/test_experiments.py::test_the_sample_run_sweep_block_itemizes_every_entry_it_counts` (mutation-checked: drop a line from the itemized list and the test fails) |
| An interior audit entry cannot gain a field the chain does not cover | `tests/test_audit_findings.py::test_an_interior_entry_cannot_gain_a_field_the_chain_does_not_cover` (mutation-checked: hash a fixed list of fields instead of every field and the test fails) |
| SAMPLE_RUN.md's header dates the capture its blocks came from | `tests/test_experiments.py::test_the_sample_run_header_dates_the_capture_it_describes` (mutation-checked: move the header date off the bandit run's stamp and the test fails) |
| The scan capture refuses a report it cannot trust rather than writing one | `tests/test_experiments.py::test_the_scan_capture_refuses_rather_than_writing_a_reading_it_cannot_trust` (mutation-checked: accept a report with no timestamp and the test fails) |
| The confidence reported when abstaining is the real one | `tests/test_trainer.py::test_predict_reports_the_real_confidence_even_when_it_abstains` (mutation-checked: return a constant on the abstain branch and the test fails) |
| The gate refuses a model with no approval record | `tests/test_registry.py::test_the_gate_refuses_a_model_that_has_no_approval_record` (mutation-checked) |
| The gate refuses an incomplete lineage record | `tests/test_registry.py::test_the_gate_refuses_a_model_whose_lineage_is_missing_a_link` (mutation-checked) |
| An approval that cannot be bound to an artifact is refused, so `None` never means both "unapproved" and "approved without a hash" | `tests/test_registry.py::test_an_approval_that_cannot_be_bound_to_an_artifact_is_refused` (mutation-checked: record the approval anyway and the test fails) |
| An approval admits only the weights it was approved with, so a rebind that reuses the approved record is refused | `tests/test_registry.py::test_an_approval_does_not_admit_different_weights_under_the_approved_record` (mutation-checked: stop binding the weights and the test fails) |
| A rewritten suffix verifies clean, and only the published head catches it | `tests/test_audit_findings.py::test_a_rewritten_suffix_verifies_clean_and_only_the_anchor_catches_it` (mutation-checked: stop comparing the published head and the test fails) |
| A different seed produces a different dataset, so the seed is read and not decoration | `tests/test_generator.py::test_a_different_seed_produces_a_different_dataset` (mutation-checked: freeze the episode's generator on one seed and the test fails, while the SAME-seed test passes) |
| Corrupting labels changes the dataset manifest, which is what lets lineage see it | `tests/test_generator.py::test_corrupting_labels_changes_the_manifest_so_lineage_can_see_it` (mutation-checked: hash the features without the label and the test fails) |
| The heredoc guard refuses a bool where an index belongs | `tests/test_experiments.py::test_the_heredoc_guard_refuses_a_bool_at_the_start_of_the_text` (mutation-checked: use isinstance, for which True is an int, and the test fails) |
| The bandit capture refuses a moving tag offered as a digest | `tests/test_experiments.py::test_the_bandit_capture_refuses_a_moving_tag_and_a_failed_run` (mutation-checked: accept any image reference and the test fails) |
| A figure must be anchored exactly once, not at least once | `tests/test_experiments.py::test_the_deriver_requires_a_figure_exactly_once_and_not_at_least_once` (mutation-checked: weaken the rule to >= 1 and the test fails) |
| Bit-identical is measured to the number of decimal places the README publishes | `tests/test_trainer.py::test_bit_identical_is_measured_to_the_precision_the_readme_states` (mutation-checked: round to a different number of places and the test fails) |
| The init seed decides the weights, so a different seed gives different ones | `tests/test_trainer.py::test_a_different_init_seed_gives_different_weights` (mutation-checked: ignore the configured seed and the test fails) |
| A grid cell nothing could measure says which of the three reasons it was, and only the watched-and-quiet one is reported as no alert | `tests/test_experiments.py::test_a_cell_that_could_not_be_measured_says_which_reason_it_was` (mutation-checked: publish `alerted: False` for every reason, or drop an unmeasurable row from the fleet-size sweep, and the test fails) |
| The blank cells of the severity grid are re-measured at three fleet seeds rather than asserted in prose | `tests/test_experiments.py::test_the_blank_cell_seeds_are_measured_and_not_asserted` (mutation-checked: measure two seeds instead of three and the test fails) |
| The multiplier word a claim is carried in is a lookup that refuses rather than returning nothing | `tests/test_experiments.py::test_the_multiplier_word_refuses_a_number_it_has_no_spelling_for` (mutation-checked: return None for a number it has no word for and the test fails) |
| Two figures may not guard the same words, so no sentence is left checked by nothing | `tests/test_experiments.py::test_two_figures_may_not_guard_the_same_words` (mutation-checked: report no overlaps and the test fails) |
| A bandit capture with no run behind it is a message and not a traceback | `tests/test_experiments.py::test_the_bandit_capture_refuses_a_missing_or_truncated_run` (mutation-checked: drop the refusal and the test fails) |
| Editing a stored record is caught by its own hash | `tests/test_registry.py::test_editing_a_stored_lineage_record_is_caught_by_its_own_hash` (mutation-checked) |
| Recomputing that hash defeats the check | `tests/test_registry.py::test_but_recomputing_the_hash_after_editing_defeats_the_self_check` |
| A deleted audit entry is caught at the entry after it | `tests/test_registry.py::test_deleting_an_audit_entry_is_detected_at_the_entry_that_followed_it` (mutation-checked: stop checking the previous hash and the test fails) |
| An edited audit payload breaks the chain | `tests/test_registry.py::test_editing_an_audit_payload_breaks_the_chain_without_deleting_anything` (mutation-checked: leave the payload out of the hashed body and the test fails) |
| Rollback skips the gate and records that it did | `tests/test_registry.py::test_rollback_skips_the_gate_and_records_that_it_did` (mutation-checked: drop the bypassed-by-design marker from the audit entry and the test fails) |
| The gate refuses a version that was never registered | `tests/test_registry.py::test_the_gate_refuses_a_version_that_was_never_registered` (mutation-checked: admit an unknown version instead of refusing it and the test fails) |
| An approved and complete model promotes and becomes desired | `tests/test_registry.py::test_an_approved_and_complete_model_promotes_and_becomes_desired` (mutation-checked: record the promotion without making it and the test fails) |
| Robots do not poll in lockstep | `tests/test_fleet_and_monitor.py::test_robots_do_not_poll_in_lockstep_so_convergence_is_a_distribution` (mutation-checked) |
| Frames are attributed to the version that processed them | `tests/test_fleet_and_monitor.py::test_frames_are_attributed_to_the_version_that_processed_them` (mutation-checked: book every frame to one constant version and the test fails) |
| A fleet converges only when every robot has the version | `tests/test_fleet_and_monitor.py::test_a_fleet_converges_only_when_every_robot_has_the_new_version` (mutation-checked: let any one robot count as convergence and the test fails) |
| One dip is not an alert | `tests/test_fleet_and_monitor.py::test_the_monitor_needs_consecutive_windows_so_one_dip_is_not_an_alert` (mutation-checked) |
| A recovering window resets the streak | `tests/test_fleet_and_monitor.py::test_a_recovering_window_resets_the_run_so_alerts_need_a_real_streak` (mutation-checked: stop resetting the run on a recovering window and the test fails) |
| A telemetry window is emitted every WINDOW frames and not sooner | `tests/test_fleet_and_monitor.py::test_a_telemetry_window_is_emitted_every_window_frames_and_not_sooner` (mutation-checked: move the emit one frame off the boundary and the test fails) |
| The monitor refuses to fit on too few baseline windows | `tests/test_fleet_and_monitor.py::test_the_monitor_refuses_to_fit_on_too_few_baseline_windows` (mutation-checked: delete the minimum-baseline guard and the test fails) |
| The audit log reports an entry missing a chain field instead of raising | `tests/test_registry.py::test_verify_reports_an_entry_missing_a_chain_field` (mutation-checked: index the fields directly again and the test fails) |
| Evaluating on no rows is refused by name | `tests/test_trainer.py::test_evaluate_refuses_an_empty_set_by_name` (mutation-checked: drop the guard and the test fails) |
| An unfitted monitor says it must be fitted | `tests/test_fleet_and_monitor.py::test_an_unfitted_monitor_says_it_must_be_fitted` (mutation-checked: drop the guard and the test fails) |

## Claims that needed a state where they had content

`tests/test_audit_findings.py` groups the tests that pin a claim against the
state in which that claim has content. The rule they share is that a test
exercising only the state where two quantities agree cannot tell them apart.
Frame attribution is the clearest case: a fleet whose desired version never
changes has the running version equal to the desired version on every tick, so
a test run in that state says nothing about which of the two the code reads.
The claim has content only mid-rollout, which is also the only state the
reported cost of a rollback is computed from.

| Claim | Test |
| --- | --- |
| Frames are booked to the running version, not the desired one | `test_frames_are_attributed_mid_rollout_when_running_and_desired_differ` (mutation-checked) |
| The alert threshold is the baseline mean minus k standard deviations | `test_the_alert_threshold_sits_below_the_baseline_mean_by_k_sigma` (mutation-checked) |
| A window between the mean and the threshold is not an alert | `test_a_window_between_the_mean_and_the_threshold_is_not_an_alert` (mutation-checked) |
| The gate refuses a record missing any one link, not just the first | `test_the_gate_refuses_a_model_missing_any_one_lineage_link` (mutation-checked: require all but the last link and the test fails) |
| Editing any one link breaks the record's own hash | `test_editing_any_one_lineage_link_breaks_its_own_hash` |
| The gate's link set still covers all five recorded links | `test_the_lineage_link_set_still_covers_all_five_recorded_fields` (mutation-checked) |
| The audit hash covers who acted, what they did and where it sits | `test_editing_any_audited_field_breaks_the_chain` (mutation-checked) |
| Rollback reverts a version the gate would now refuse | `test_rollback_reverts_a_version_that_the_gate_would_now_refuse` (mutation-checked) |
| The severity knob is strictly monotone across the whole range | `test_the_severity_knob_is_strictly_monotone_across_the_whole_range` (mutation-checked) |
| Poll phases are spread across the interval, not merely unequal | `test_poll_phases_are_spread_across_the_interval_not_merely_unequal` (mutation-checked) |
| That spread holds at every fleet size M1 publishes | `test_poll_phases_are_spread_at_every_fleet_size_m1_publishes` (mutation-checked) |
| The dataset manifest covers the feature values, not only the labels | `test_the_dataset_manifest_covers_the_feature_values_not_only_the_labels` (mutation-checked) |
| Each per-class recall is reported against its own class | `test_each_per_class_recall_is_reported_against_its_own_class` (mutation-checked) |
| Convergence is false while any single robot still lags | `test_convergence_is_false_while_any_single_robot_still_lags` (mutation-checked) |
| Abstention fires at ordinary thresholds, not only above one | `test_abstention_fires_at_ordinary_thresholds_and_not_only_above_one` (mutation-checked) |
| An ungated direct write still leaves an audit entry | `test_an_ungated_direct_write_still_leaves_an_audit_entry` (mutation-checked) |
| M5's incomplete-lineage row is refused by the completeness gate | `test_the_m5_incomplete_lineage_row_is_refused_by_the_completeness_gate` (mutation-checked) |
| The monitor default the experiments take needs two windows | `test_the_default_monitor_needs_two_consecutive_windows` (mutation-checked) |
| A refused promotion leaves the desired version untouched | `test_a_refused_promotion_leaves_the_desired_version_untouched` (mutation-checked) |

## Claims the measurement layer makes about itself

The two tables above are mostly the library the experiments call; this one is
the measurement layer itself, and the two are different surfaces, because the
library can be correct while the code that measures it publishes a constant.
THE SPLIT IS BY SUBJECT AND NOT BY FILE. Eighteen rows in the first table name
a test in `tests/test_experiments.py`, which is where the measurement layer's
tests live. The table each row sits in says what the CLAIM is about, not which
file proves it. Every row of M5 is computed by the code rather than written as
a literal, which is what the M5 rows' tests hold.

`tests/test_experiments.py` holds the published rows themselves.

| Claim | Test |
| --- | --- |
| The baseline is fitted only on windows the whole fleet filled | `test_the_baseline_uses_only_windows_the_whole_fleet_contributed_to` (mutation-checked) |
| The telemetry separates what a fleet knows from what it cannot | `test_the_telemetry_separates_what_a_fleet_knows_from_what_it_cannot` (mutation-checked) |
| The monitor watches the deployable field and not the oracle | `test_the_monitor_watches_the_deployable_field_and_not_the_oracle` (mutation-checked) |
| The oracle sweep asks for the oracle field | `test_m2_the_oracle_sweep_asks_for_the_oracle_field` (mutation-checked) |
| A monitor handed the oracle field watches it | `test_the_oracle_monitor_reads_the_oracle_field_when_asked` (mutation-checked: read the deployable field instead and the test fails) |
| The unregistered-rollback row says what the registry does | `test_m5_the_unregistered_rollback_row_says_what_the_registry_does` (mutation-checked) |
| A baseline that never forms is reported, not fitted around | `test_the_baseline_gives_up_rather_than_fitting_on_a_short_run` (mutation-checked) |
| The three window parts account for the whole window | `test_m1_the_window_parts_account_for_the_whole_window` (mutation-checked) |
| The headline ratio is detect over converge | `test_m1_the_ratio_is_detect_over_converge_and_not_the_other_way_up` (mutation-checked) |
| The bad-model frames span the whole window, both ends | `test_m1_the_frames_on_the_bad_model_span_the_whole_window` (mutation-checked) |
| The frame count is taken after the telemetry window closed | `test_m1_the_frame_count_is_taken_after_the_window_closed` (mutation-checked) |
| The severity grid covers both knobs and disagrees with itself | `test_m1_the_severity_grid_covers_both_knobs_and_disagrees_with_itself` (mutation-checked) |
| The sweep reads dominance from the pair it measured | `test_m1_the_sweep_reads_dominance_from_the_pair_it_measured` (mutation-checked) |
| The published M1 result carries the sweep beside the headline | `test_m1_full_assembles_the_headline_and_the_sweep_in_one_result` (mutation-checked) |
| A fleet that never fills a window publishes nothing | `test_m1_reports_nothing_when_the_baseline_never_forms` (mutation-checked) |
| A run whose monitor never fires publishes nothing, not a slow one | `test_m1_reports_nothing_rather_than_a_window_when_no_alert_fires` (mutation-checked) |
| Each rate is taken over the subset it is a rate of | `test_m2_each_rate_is_taken_over_the_subset_it_is_a_rate_of` (mutation-checked) |
| An empty subset reports zero rather than dividing by it | `test_m2_an_empty_subset_reports_zero_rather_than_dividing_by_it` (mutation-checked) |
| The null deploy re-registers the same weights | `test_m2_the_null_deploy_is_the_same_model_under_a_new_version` (mutation-checked) |
| The null deploy ships those weights, and not only their metrics | `test_m2_the_null_deploy_ships_the_baseline_weights_not_just_its_metrics` (mutation-checked) |
| The reseeds use seeds the published run did not | `test_m2_the_reseeds_are_seeds_the_published_run_did_not_use` (mutation-checked) |
| The monotone flag can see a column that is not monotone | `test_m2_the_monotone_flag_can_see_a_column_that_is_not_monotone` (mutation-checked) |
| A trial that never alerts returns nothing, not a latency | `test_m2_a_trial_that_never_alerts_returns_none_and_not_a_latency` (mutation-checked) |
| The tamper denominator is the set the sweep walked | `test_m3_the_denominator_is_the_set_the_sweep_actually_walked` (mutation-checked) |
| The combined-attacker row reads the self check rather than stating it | `test_m3_the_combined_attacker_row_reads_the_self_check` (mutation-checked) |
| The manifest row compares manifests rather than the corruption knob | `test_m4_the_mismatch_row_reads_the_manifest` (mutation-checked) |
| The direct-write row reads the audit log rather than stating it | `test_m5_the_direct_write_row_reads_the_audit_log` (mutation-checked) |
| Serializing separates weights that differ below the rounding | `test_serialize_distinguishes_weights_that_differ_below_the_rounding` (mutation-checked) |
| Serializing is stable for a value two arithmetic paths reach | `test_serialize_is_stable_for_a_value_reached_two_ways` (mutation-checked) |
| A run that never converges reports nothing, not the search bound | `test_m1_reports_nothing_rather_than_a_window_when_the_fleet_never_converges` (mutation-checked) |
| The recall-to-accuracy ratio holds at every seed it is tried at | `test_the_recall_to_accuracy_ratio_holds_at_every_seed_it_is_tried_at` (mutation-checked) |
| Every published experiment block is that command's own output | `test_each_sample_run_experiment_block_is_that_command_s_own_output` (mutation-checked) |
| Every content field of a lineage record is inside its hash | `test_every_content_field_of_a_record_is_inside_its_hash` (mutation-checked) |
| A command written as a block sequence is not invisible | `test_a_command_written_as_a_block_sequence_is_not_invisible` (mutation-checked) |
| The lineage code hash covers every file that decides the weights | `test_the_code_hash_covers_every_file_that_decides_the_weights` (mutation-checked) |
| Every infrastructure invariant is shown to fail before it is believed | `test_every_infrastructure_invariant_is_shown_to_fail` (mutation-checked) |
| The hardening check accepts a hardened container whichever key it lists first, and still refuses one with no securityContext | `test_a_hardened_container_is_accepted_whichever_key_it_lists_first` (mutation-checked) |
| The hardening and command checks read neither a ConfigMap's or Secret's data, a label, an annotation nor an image volume as a workload field, and still refuse a capability added back | `test_data_labels_and_image_volumes_are_not_read_as_workload_fields` (mutation-checked) |
| Both manifest checkers refuse a mapping key that is not a scalar as a manifest they cannot read | `test_a_mapping_key_that_is_not_a_scalar_is_refused_by_both_checkers` (mutation-checked) |
| The manifest reader applies each item of a list as an object of its own, and refuses an item with no kind | `test_a_list_item_with_no_kind_is_refused` (mutation-checked) |
| The manifest reader refuses two objects sharing kind, namespace and name, which kubectl would apply last-wins | `test_two_objects_of_one_kind_and_name_are_refused` (mutation-checked) |
| Both manifest checkers refuse a merge key by name | `test_a_merge_key_is_refused_by_both_checkers` (mutation-checked) |
| The resume check still refuses a bad grant in a re-pinned rbac.yaml | `test_the_resume_check_reads_a_repinned_rbac_file` (mutation-checked) |
| An edit to the pinned rbac.yaml is reported as unpinned, not as a false claim | `test_an_edit_to_the_pinned_rbac_file_is_reported_as_unpinned` (mutation-checked) |
| An edit to the pinned networkpolicy.yaml is reported as unpinned, not as a false claim | `test_an_edit_to_the_pinned_networkpolicy_file_is_reported_as_unpinned` (mutation-checked) |
| An object of a kind the checks have not judged is reported as unreadable, not as a false namespace or MLflow claim | `test_an_unlisted_kind_is_reported_as_unreadable` (mutation-checked) |
| An apiVersion that is not a string is refused as a manifest the reader cannot read | `test_an_api_version_that_is_not_a_string_is_refused` (mutation-checked) |
| The kinds k8s/ may hold are exactly the nine named, every one but the Namespace namespaced | `test_the_permitted_kinds_are_exactly_the_nine_named` (mutation-checked) |
| The Workflow's spec and each of its templates carry exactly the fields named | `test_the_workflow_carries_exactly_the_fields_named` (mutation-checked) |
| A Service type ClusterIP, a port's name and protocol TCP, sessionAffinity None, internalTrafficPolicy Cluster, a targetPort left out or equal to the port, a label on the MLflow Deployment itself, dnsPolicy ClusterFirst, a Workflow deadline or a promote retry -- none of which changes which pods reach MLflow or whether promote waits for approval -- leaves the MLflow and approval checks holding | `test_kubernetes_defaults_written_out_keep_the_mlflow_and_approval_claims` (mutation-checked) |
| A Pod's own labels count toward the MLflow server and the MLflow clients once Pod is a permitted kind | `test_a_pods_own_labels_count_where_a_pod_is_permitted` (mutation-checked) |
| The command check fails on a missing module named only in `args:` after a bare interpreter | `test_the_command_check_fails_on_a_missing_module_named_in_args` (mutation-checked) |
| The MLflow client label on a Deployment's own metadata reaches no pod and leaves the MLflow check holding; on its pod template it fails the check | `test_the_mlflow_client_label_counts_only_where_it_reaches_a_pod` (mutation-checked) |
| The command check resolves only a dotted name of identifiers, as `python -m` imports it | `test_a_module_name_python_cannot_import_resolves_to_nothing` (mutation-checked) |
| The command check reports a manifest whose command or args holds a number, a null or a YAML boolean as one it cannot read | `test_the_command_check_cannot_read_an_argument_that_is_not_a_string` (mutation-checked) |
| A Workflow template whose name is not a string is refused as one the approval check cannot read | `test_a_template_name_that_is_not_a_string_is_refused` (mutation-checked) |
| The command check reads `-m` only where Python reads it, and reports a `-c` before it | `test_a_module_is_read_only_where_python_reads_it` (mutation-checked) |
| An Argo object beside the Workflow is reported as unreadable, not as a false claim about the Workflow | `test_an_unrelated_argo_object_is_reported_as_unreadable` (mutation-checked) |
| The volume sources a workload may use are exactly emptyDir, configMap, downwardAPI and image | `test_the_permitted_volume_sources_are_exactly_the_four_named` (mutation-checked) |
| A run of one test file is a narrowed run and a run of tests/ or the root is the whole suite | `test_a_run_of_one_file_is_narrowed_and_a_run_of_the_suite_is_not` (mutation-checked) |
| The command check refuses a manifest that carries podSpecPatch or templateDefaults | `test_a_pod_rewrite_is_refused_by_the_command_check` (mutation-checked) |
| All three attackers are swept over all eight fields | `test_m3_every_attacker_is_swept_over_every_link` (mutation-checked) |
| Each attacker defeats more of the record than the one before | `test_m3_each_attacker_defeats_more_than_the_one_before` (mutation-checked) |
| A thorough attacker gets an edited training config past the record | `test_m3_a_thorough_attacker_gets_the_training_config_past_the_record` (mutation-checked) |
| The one edit it cannot hide is an edit to the redundant hash | `test_m3_the_one_edit_a_thorough_attacker_cannot_hide_is_a_pointless_one` (mutation-checked) |
| The two survivors are the redundant config pair | `test_m3_the_survivors_of_a_recomputed_hash_are_the_redundant_pair` (mutation-checked) |
| The three unmeasured reasons are distinct sentences | `test_the_three_reasons_are_distinct_sentences` (mutation-checked) |
| The dirty-tree refusal sends its argv to real git and git accepts it | `test_the_dirty_tree_argv_is_one_git_actually_accepts` (mutation-checked) |
| The sweep leaves the file back and the sentinel gone | `test_the_sweep_leaves_the_file_back_and_the_sentinel_gone` (mutation-checked) |
| The published null-deploy flag is true on the shipped run | `test_m2_the_published_null_deploy_flag_is_true_on_the_shipped_run` (mutation-checked) |
| The newest audit entry can be edited and only an anchor catches it | `test_the_newest_audit_entry_can_be_edited_and_only_an_anchor_catches_it` (mutation-checked) |
| The sweep installs its recovery before it patches anything | `test_the_sweep_installs_its_recovery_before_it_patches_anything` (mutation-checked) |
| The sweep clears the sentinel only after the file is back | `test_the_sweep_clears_the_sentinel_only_after_the_file_is_back` (mutation-checked) |
| A killed sweep is undone by the signal handler it installs | `test_a_killed_sweep_is_undone_by_the_signal_handler_it_installs` (mutation-checked) |
| A killed sweep names its patch and the next run undoes it | `test_a_killed_sweep_names_its_patch_and_the_next_run_undoes_it` (mutation-checked) |
| The dirty-tree refusal builds the argv it says it builds | `test_the_dirty_tree_refusal_runs_a_git_command_git_will_accept` (mutation-checked) |
| The oracle and deployable columns are drawn at the same fleet seeds | `test_m2_the_two_columns_are_run_at_the_same_fleet_seeds` (mutation-checked) |
| The reseeds watch the same light regression the table publishes | `test_m2_the_reseeds_watch_the_same_regression_the_light_table_publishes` (mutation-checked) |
| The blank-cell sweep measures its seeds rather than replaying an answer | `test_the_blank_cell_sweep_answers_to_its_seeds_and_is_not_a_frozen_copy` (mutation-checked) |
| The sweep installs its recovery before the mutant reaches disk | `test_the_sweep_installs_its_recovery_before_the_mutant_reaches_disk` (mutation-checked) |
| Tampering with an object field leaves it an object | `test_m3_tampering_with_an_object_field_keeps_it_an_object` (mutation-checked) |
| A link that did not move is never reported as drift | `test_m3_a_link_that_did_not_move_is_never_reported_as_drift` (mutation-checked) |
| An attacker holding the record and the world is not caught | `test_m3_an_attacker_holding_the_record_and_the_world_is_not_caught` (mutation-checked) |
| Drift is blind exactly where the link was not retained | `test_m3_drift_is_blind_exactly_where_the_link_was_not_retained` (mutation-checked) |
| The retained row is not the recipe row under another name | `test_m4_the_retained_row_is_not_the_recipe_row_under_another_name` (mutation-checked) |
| Each rebuild column answers for its own rows and no other | `test_m4_each_summary_field_answers_for_its_own_rows` (mutation-checked) |
| The mismatch column asks only the rows that had a mismatch | `test_m4_the_mismatch_column_asks_only_the_rows_that_had_a_mismatch` (mutation-checked) |
| The rebuild summary is an `all` and not an `any` | `test_m4_the_summary_is_an_all_and_not_an_any` (mutation-checked) |
| The recall delta is the rebuild minus the original | `test_m4_the_recall_delta_is_the_rebuild_minus_the_original` (mutation-checked) |
| Every M5 column is measured and four of five vary | `test_m5_every_published_column_is_measured_and_four_of_five_vary` |
| The gate is counted over the paths that reach the fleet | `test_m5_the_summary_counts_only_the_paths_that_reach_the_fleet` (mutation-checked) |
| Reaching the fleet is answered by running a fleet | `test_m5_reaching_the_fleet_is_answered_by_running_the_fleet` (mutation-checked) |
| A path that never consults the gate is not gated | `test_m5_a_path_that_never_consults_the_gate_is_not_gated` (mutation-checked) |
| The gate column asks whether the gate ran and whether it held | `test_m5_the_gate_column_asks_whether_the_gate_ran_and_whether_it_held` (mutation-checked) |
| The gate watch does not outlive the step it watched | `test_m5_the_gate_watch_puts_the_registry_back` (mutation-checked) |
| Rollback accepts a version the registry never saw | `test_m5_rollback_accepts_a_version_the_registry_never_saw` (mutation-checked) |
| A refused promotion leaves no record of the attempt | `test_m5_a_refused_promotion_leaves_no_record_of_the_attempt` (mutation-checked) |
| The manifests name only modules that exist or are declared | `test_the_manifests_name_only_modules_that_exist_or_are_declared` (mutation-checked) |
| A write that skipped the log is reported as unaudited | `test_m5_a_write_that_skipped_the_log_is_reported_as_unaudited` (mutation-checked) |
| Tamper evidence needs an entry after the deleted one | `test_m5_tamper_evidence_needs_an_entry_after_the_deleted_one` (mutation-checked) |
| Tamper evidence is read from `verify()`, not from the log's length | `test_m5_tamper_evidence_is_read_from_verify_and_not_from_the_length` (mutation-checked) |
| Truncating a log is undetected at every length | `test_m5_truncating_a_log_is_undetected_at_every_length` (mutation-checked) |
| The two deletion columns ask different questions | `test_m5_the_two_deletion_columns_ask_different_questions` (mutation-checked) |
| Measuring truncation leaves the log as it found it | `test_m5_measuring_truncation_leaves_the_log_as_it_found_it` (mutation-checked) |
| Measuring tamper evidence leaves the log as it found it | `test_m5_measuring_tamper_evidence_leaves_the_log_as_it_found_it` (mutation-checked) |
| The incomplete record is refused by the completeness gate | `test_m5_the_incomplete_record_is_refused_by_the_completeness_gate` (mutation-checked) |
| The unregistered-version flag agrees with its own rows | `test_m5_an_unregistered_version_reaching_the_fleet_is_read_from_the_rows` (mutation-checked) |
| No module behind a published figure can reach the network | `test_no_shipped_module_can_open_a_network_connection` (mutation-checked) |
| No module behind a published figure reads the environment | `test_no_shipped_module_reads_an_environment_credential` (mutation-checked) |
| The published B101 count is the assert count of the tree | `test_the_published_bandit_figures_are_the_shape_of_the_tree` (mutation-checked) |
| The GitHub description agrees with the M5 rows | `test_the_github_description_agrees_with_results` (mutation-checked) |
| The rebuild check notices a result that moved | `test_the_rebuild_check_notices_a_result_that_moved` (mutation-checked) |
| The rebuild check accepts results that did not move | `test_the_rebuild_check_passes_when_nothing_moved` (mutation-checked) |
| The rebuild check leaves no scratch tree behind | `test_the_rebuild_check_leaves_no_scratch_tree_behind` (mutation-checked) |
| Nothing in the repository reads the environment | `test_nothing_in_the_repository_reads_the_environment` (mutation-checked) |
| No module uses a hash the measurements do not | `test_no_module_uses_a_hash_the_measurements_do_not` (mutation-checked) |
| No file outside the repository is read during a run | `test_no_file_outside_the_repository_is_read_during_a_run` (mutation-checked) |
| The deriver checks every figure the README says it does | `test_the_deriver_checks_every_figure_the_readme_says_it_does` (mutation-checked) |
| The wrong-value pass notices an anchor that cannot fail | `test_the_deriver_reports_an_anchor_that_cannot_fail` (mutation-checked) |
| And the deriver exits when one cannot | `test_the_deriver_exits_non_zero_when_an_anchor_cannot_fail` (mutation-checked) |
| The consistency pass notices a summary its rows deny | `test_the_deriver_reports_a_summary_its_own_rows_do_not_support` (mutation-checked) |
| And the deriver exits when they disagree | `test_the_deriver_exits_non_zero_when_results_disagree_with_their_rows` (mutation-checked) |
| The consistency pass skips an unmeasured M1 sweep row rather than comparing it | `test_the_deriver_skips_an_unmeasured_fleet_size_row` (mutation-checked) |
| And the deriver runs clean on this tree | `test_the_deriver_reports_no_problem_against_the_shipped_tree` (mutation-checked: make a grid cell always read yes and the test fails) |
| The manifest command check runs clean on this tree | `test_the_k8s_command_check_reports_no_problem_against_the_shipped_tree` (mutation-checked: let every command resolve to code that is not there and the test fails) |
| Command resolution answers the tree and not a constant, in both directions | `test_resolves_answers_the_tree_rather_than_a_constant` (mutation-checked: type it False, which today agrees with the tree by accident, and the test fails) |
| SAMPLE_RUN's M2 block is what M2 prints for the published results | `test_the_sample_run_m2_block_is_what_m2_prints_for_the_published_results` (mutation-checked: round the catch rate to two places and the test fails) |
| And M2's command still calls the function that prints it, which neither capture gate executes | `test_the_m2_command_still_prints_the_block_it_publishes` (mutation-checked: stop calling report() and the test fails) |
| SAMPLE_RUN's gitleaks block scanned this repository's own history | `test_the_gitleaks_block_reports_this_repositorys_own_commit_count` |
| SECURITY.md states the capture time in US Central time, derived from the stamp | `test_security_md_states_the_capture_time_in_central_time` |
| The capability scan catches the forms that defeated its ancestors | `test_the_capability_scan_catches_the_forms_that_defeated_its_ancestors` (mutation-checked) |
| The tree needs the standard library; the suite needs `pytest` and PyYAML, and the two manifest checkers PyYAML | `test_the_tree_depends_on_the_standard_library_pytest_and_pyyaml` (mutation-checked) |
| The confidence row averages over objects, not frames | `test_the_mean_confidence_row_averages_over_objects_and_not_over_frames` (mutation-checked) |
| An abstention is still an object the fleet looked at | `test_an_abstention_is_still_an_object_the_fleet_looked_at` (mutation-checked) |
| The sweep refuses a dirty tracked test file | `test_the_sweep_refuses_a_dirty_tracked_test_file_and_not_a_dirty_readme` (mutation-checked) |
| A re-appending writer defeats the chain, and the README says so | `test_a_writer_who_re_appends_defeats_the_chain_and_the_readme_says_so` (mutation-checked) |
| An approval does not survive re-registration of the version | `test_an_approval_does_not_survive_re_registration_of_the_version` (mutation-checked) |
| The sample run is a capture of this tree | `test_the_sample_run_capture_is_of_this_tree` (mutation-checked) |
| M6 stages the rollout: a robot outside the canary keeps the incumbent while the registry points at the candidate | `test_m6_only_the_canary_runs_the_candidate` (mutation-checked: let a robot take the registry pointer regardless of the target it was handed and the test fails) |
| M6's cost is the whole fleet's frames and not the watched subset's | `test_m6_counts_the_whole_fleets_frames_and_not_the_canarys` (mutation-checked: move the frame accounting below the watch filter and the test fails) |
| M6 fits the full-fleet monitor while the fleet is still healthy, before the canary soak | `test_m6_fits_the_fleet_monitor_before_the_canary_soak_degrades_it` (mutation-checked: fit it after the fleet has been narrowed to the canary and the test fails) |
| M6's grid measures the sizes, severities and seeds it is handed rather than replaying a frozen answer | `test_m6_the_grid_answers_to_the_sizes_and_seeds_it_is_handed` (mutation-checked: ignore the seeds argument and run the published ones and the test fails) |
| A trial M6 could not measure is excluded from the denominator rather than counted as a miss | `test_m6_an_unmeasured_trial_is_excluded_from_the_denominator` (mutation-checked: count every attempt as measured and the test fails) |
| Whether catch rate rises with canary size is computed from the rows, and it comes out false | `test_m6_the_monotonic_verdict_is_computed_and_can_come_out_false` (mutation-checked: assert the verdict instead of reading the column and the test fails) |
| M6's two cost medians are taken over different pools, split on whether every seed in the cell was caught | `test_m6_the_two_medians_split_on_whether_the_canary_always_caught_it` (mutation-checked: take both over the caught pool and the test fails) |
| M6's published result carries a summary computed from the grid beside it | `test_m6_full_assembles_the_grid_and_its_summary` (mutation-checked: publish the rows without summarizing them and the test fails) |
| results/m6_canary.json is one of the files the runner rebuilds and checks | `test_m6_is_one_of_the_files_run_all_writes` (mutation-checked: drop the M6 entry from the runner's list and the test fails) |
| The poll sweep measures the intervals it is handed rather than replaying the published ones | `test_the_poll_sweep_answers_to_the_intervals_it_is_handed` (mutation-checked: ignore the argument and walk the published tuple and the test fails) |
| The poll sweep's frames-per-robot-interval column is computed from its own row | `test_the_poll_sweeps_last_column_is_computed_from_its_own_row` (mutation-checked: divide by the headline interval instead of the row's and the test fails) |
| Every fleet-size sweep row publishes what it cost, not only how long it took | `test_the_fleet_size_sweep_publishes_what_each_row_cost` (mutation-checked: drop the per-row cost column and the test fails) |
| A drift of zero takes the original episode code path and not an equivalent one | `test_drift_zero_is_the_original_code_path_and_not_an_equivalent_one` (mutation-checked: remove the zero-drift branch so every frame recomputes the mix and the test fails) |
| The drifted class mix is still a distribution at every drift | `test_the_drifted_mix_is_still_a_distribution` (mutation-checked: stop rescaling the other classes by what is left and the test fails) |
| The drift sweep runs the direction in which this monitor can false-alarm | `test_the_drift_sweep_runs_the_direction_that_can_false_alarm` (mutation-checked: sweep only non-negative drifts and the test fails) |
| The published drift column separates the two directions rather than reading zero throughout | `test_the_published_drift_column_still_separates_the_two_directions` (mutation-checked: move the published negative drift row to a positive one and the test fails) |
| The sensitivity sweep measures the thresholds it is handed | `test_the_sensitivity_sweep_answers_to_the_thresholds_it_is_handed` (mutation-checked: overwrite the argument with the published thresholds and the test fails) |
| A dominating threshold beats the published one on BOTH columns, not one | `test_a_dominating_threshold_is_one_that_wins_on_both_columns` (mutation-checked: drop the false-alarm half of the comparison and the test fails) |
| The reseed and oracle rows record the fraction and the stride they watched | `test_the_reseed_and_oracle_rows_record_what_they_watched` (mutation-checked: stop recording the stride and the test fails) |
| The README's three claim subtotals are the rows CLAIMS.md actually has | `test_the_readmes_claim_counts_are_the_rows_claims_md_has` (mutation-checked: move one row's worth off the first subtotal and the test fails) |
| Every result file the runner writes is a case of the rebuild check | `test_every_result_file_is_a_case_of_the_rebuild_check` (mutation-checked: drop a result from the runner's list and the test fails) |
| Two rebuild checks running at once do not share a scratch directory, so neither can delete the other's evidence | `test_two_rebuild_checks_do_not_share_a_scratch_directory` (mutation-checked: put the scratch tree back at a fixed path and the test fails) |
| The threshold the README names as dominating the published one is the one the results file records | `test_the_published_dominating_threshold_is_the_one_the_readme_names` (mutation-checked: publish a different dominating threshold and the test fails) |
| The CI test job's timeout is at least twice what the README says its steps cost | `test_the_ci_test_job_timeout_covers_the_work_the_readme_says_it_runs` (mutation-checked: put the timeout back to 20 minutes and the test fails) |
| M6 and M1's no-canary costs are compared under the same decide step, seed by seed | `test_m6_compares_with_no_staging_under_m1s_protocol_seed_by_seed` (mutation-checked: publish a canary-of-one cost below no staging on a second seed and the test fails) |
| M6 states how many trials its cost medians leave out | `test_m6_reports_how_many_trials_its_cost_medians_leave_out` (mutation-checked: stop counting them and the test fails) |
| The manifest checker reports a command that names no module | `test_a_command_that_names_no_module_is_reported` (mutation-checked: stop reporting it and the test fails) |
| M1 prints an unmeasured sweep row, fleet-size or poll-interval, by its reason | `test_m1_prints_an_unmeasured_fleet_size_row_by_its_reason` (mutation-checked: format the missing figures and the test fails) |
| The largest ratio the deriver reports reads every sweep M1 publishes | `test_the_largest_ratio_the_deriver_reports_reads_every_m1_sweep` (mutation-checked: drop the poll-interval sweep and the test fails) |
| No experiment re-types the training, test or corruption seed | `test_the_experiments_take_the_training_and_corruption_seeds_from_common` (mutation-checked: retype the training seed in M3 and the test fails) |
| The claims check fails a claim that is neither promised nor held, and reads a re-cased promise as a promise | `test_the_claims_check_fails_a_claim_that_is_neither_stated_nor_held` (mutation-checked: let that claim pass and the test fails) |
| M6 publishes no cost for a fleet that never finished reverting | `test_m6_publishes_no_cost_for_a_fleet_that_never_finished_reverting` (mutation-checked: drop either rollback's convergence guard and the test fails) |
| A drifted mix short of 1.0 only by rounding gives every draw a class | `test_a_draw_past_a_mix_short_only_by_rounding_falls_in_the_last_class` (mutation-checked: raise on the rounding shortfall again and the test fails) |
| M6 counts a trial whose rollback never converged as judged, and leaves only its cost out | `test_m6_counts_a_trial_whose_rollback_never_converged_as_judged` (mutation-checked: drop that reason from the judged set and the test fails) |
| A falsifier that only crashes its predicate is reported, not counted | `test_a_falsifier_that_only_crashes_its_predicate_proves_nothing` (mutation-checked: count every crash as a failure and the test fails) |

These runs are deliberately small. A test that reproduces a published figure is
a slow copy of `scripts/run_all.py`. What these pin is that the code computes
each row instead of asserting it.
