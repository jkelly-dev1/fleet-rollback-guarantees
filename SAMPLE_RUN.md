# SAMPLE_RUN

Captured 2026-10-20 on Linux, CPython 3.13.16. Every command was run exactly as
it appears in README.md, and every block below is that command's own output
with terminal color codes stripped, except the one condensed block named in
the next paragraph.

THIS DATE IS THE DATE OF THE MOST RECENT RE-CAPTURE, AND IT MOVES. Several
blocks here are held to the tree by tests (the bandit totals, the sweep's
entry list, the pytest count), so an edit anywhere in the repository can turn
one of them red and force it to be taken again. When that happens the whole
file is re-captured and this line moves with it. A single date that stayed
still while those blocks moved would be false about every block it covers. IT
IS TIED TO AN ARTIFACT rather than typed: the date equals the `generated_at`
in `security/bandit_reading.json`, which is bandit's own stamp for the run
whose numbers appear below, and
`tests/test_experiments.py::test_the_sample_run_header_dates_the_capture_it_describes`
requires the two to agree.

ONE BLOCK IS CONDENSED AND IT SAYS SO IN PLACE: bandit reports every finding
with a source snippet, so the capture keeps its totals and its per-test counts
and drops the snippets. The totals are read out of that run. Nothing here is
retyped and no number here was entered by hand, so this paragraph carries no
count of its own.

THE CAPTURE IS TAKEN FROM A CLEAN CHECKOUT, because the mutation suite
refuses to start on a dirty tree: it cannot tell its own patch from an
uncommitted edit, and a run that could would be worth nothing.

ONE NUMBER IN THE GITLEAKS BLOCK IS A PROPERTY OF THE HISTORY AND NOT OF THE
WORKING TREE, and saying so is cheaper than letting a reader reconcile it.
Gitleaks reports how many commits it scanned, and this capture was taken
against this repository's own history, so the number it shows is this
repository's commit count on the day of the capture. A clone will report the
same; a checkout committed once for the purpose would report one, and A
PARAGRAPH EXPLAINING THIS NUMBER IS WORTH NOTHING IF IT NAMES THE WRONG
HISTORY, because a reader reconciling the two is exactly who it is for. So the
prose is GATED against the block's own count: the two cannot disagree without
a test going red.

Neither is compared with git: a capture is a dated fact, and the sweep's
single-commit copy could not pass such a check. The line is kept as the
command printed it rather than edited, because a capture with a hand-adjusted
number in it is not a capture. Everything else in this file is a property of
the tree and not of the history.

The terraform capture at the bottom is `validate` and not `apply`. No cluster
has ever existed. There is no cost figure in this repository because
nothing has been billed.

## The suite

```
$ PYTHONPATH=. python3 -m pytest tests/ -q
........................................................................ [ 25%]
........................................................................ [ 50%]
........................................................................ [ 75%]
........................................................................ [100%]
288 passed in 355.50s (0:05:55)
```

## The mutation suite

```
$ python3 scripts/mutation_suite.py
400 mutations, each with its own named test

  the lineage gate stops requiring the last link       caught
  a scene episode ignores the seed it was handed       caught
  the dataset manifest stops covering the labels       caught
  the oracle monitor reads the deployable field instead caught
  the heredoc guard accepts a bool as an index again   caught
  the bandit capture accepts a moving tag as a digest  caught
  the exactly-once rule becomes at-least-once          caught
  bit-identical stops meaning twelve decimal places    caught
  the multiplier lookup returns None instead of refusing caught
  two figures may guard the same words again           caught
  the weight init stops depending on the configured seed caught
  training becomes irreproducible between two identical runs caught
  a scene episode stops replaying from its seed        caught
  a cell nothing watched is published as `alerted: False` caught
  the fleet-size sweep drops a configuration it could not measure caught
  the blank-cell seed block stops being measured at three seeds caught
  a failed bandit run comes back as a traceback again  caught
  a shipped module reads a credential the scan cannot spell caught
  the deriver's consistency pass stops cross-deriving  caught
  the deriver stops exiting when results disagree with their rows caught
  the deriver's wrong-value self-test stops testing anchors caught
  the deriver stops exiting on an anchor that cannot fail caught
  a figure quietly leaves the deriver's enumeration    caught
  the GitHub description drifts from the M5 rows       caught
  the rebuild check calls identical files different    caught
  the rebuild check leaves its scratch tree behind     caught
  a checker reads an AWS credential from the environment caught
  a shipped module uses a hash bandit calls weak       caught
  a run reads a file outside the repository            caught
  the rebuild check compares a file with itself        caught
  the reproduction command itself opens a socket       caught
  a shipped module builds a socket out of a string     caught
  a random call appears that the published B311 count does not know about caught
  an assert moves out of the test suite and into the trainer caught
  the lineage code hash stops covering the generator   caught
  the inline-policy check stops requiring the names to agree caught
  the code hash stops covering the seeds that pick the data caught
  predict reports a constant instead of its confidence caught
  the m2 command stops calling report                  caught
  an approval that cannot be bound is recorded anyway  caught
  the published head stops being compared              caught
  the seccomp check reads presence instead of value    caught
  the M3 combined-attacker row states its result       caught
  the M4 mismatch row reports the fraction, not the manifest caught
  the M5 direct-write row states that it was audited   caught
  serialize rounds away a difference M4 must see       caught
  person recall stops being a per-class rate           caught
  the lineage hash is scoped to the gate's list after all caught
  the sample-run M1 block stops matching what m1 prints caught
  the convergence wait stops reporting a timeout as no result caught
  serialize stops rounding, so equal weights hash differently caught
  the audit hash stops covering the sequence number    caught
  M2 records the baseline model rather than the one deployed caught
  a k8s command block with a leading comment hides a ghost module caught
  poll phases collapse to one frame apart              caught
  the monitor default drops to one window              caught
  promote moves the pointer before consulting the gate caught
  person and pallet recall are swapped                 caught
  corruption stops being targeted at people            caught
  the abstain threshold stops being consulted          caught
  the gate stops requiring an approval record          caught
  the gate stops requiring a complete lineage record   caught
  the audit chain stops checking the previous hash     caught
  the lineage self check stops recomputing the hash    caught
  the monitor alerts on a single dip                   caught
  every robot polls on the same frame                  caught
  frames booked to the desired version, not the running one caught
  the alert threshold sits above the mean instead of below caught
  the lineage link set shrinks to one link             caught
  the audit hash stops covering actor and action       caught
  rollback starts consulting the gate                  caught
  the severity knob is clamped past the sampled points caught
  poll phases collapse at the fleet sizes M1 sweeps    caught
  poll phases collapse to two groups                   caught
  the manifest stops covering the feature values       caught
  per-class recalls are reported against the wrong classes caught
  convergence ignores the last robot                   caught
  abstention only fires above a confidence of one      caught
  an ungated direct write stops being audited          caught
  the baseline is fitted through the partial windows   caught
  the baseline fits on whatever it managed to collect  caught
  the window total is measured from the rollback       caught
  the headline ratio is converge over detect           caught
  the frames on the bad model include the baseline     caught
  the sweep asserts dominance instead of reading it    caught
  the published M1 result drops the fleet-size sweep   caught
  M1 publishes a result when the baseline never formed caught
  the published rate divides by the ground truth       caught
  the monitor reaches for the labels                   caught
  the oracle comparison quietly watches the deployable field caught
  rollback starts refusing an unregistered version     caught
  the catch rate is taken over every row               caught
  the false alarm rate is taken over the real regressions caught
  an empty subset divides by its own size              caught
  the reseeds reuse the published fleet seeds          caught
  the reseeds are spaced closer than one span          caught
  the monotone flag stops looking at the last fleet size caught
  the null deploy quietly ships a corrupted model      caught
  a trial with no alert reports the watch limit as a latency caught
  the tamper sweep shrinks back to the gate's link list caught
  the sweep drops the strongest attacker               caught
  the thorough attacker forgets the redundant hash     caught
  every attacker recomputes the record hash            caught
  tampering with an object field changes its type too  caught
  drift reports a check it had nothing to run against  caught
  drift answers from retention without comparing       caught
  the drift sweep checks only the link that moved      caught
  the retained row regenerates the rows from the seed  caught
  the rebuild summary asks any instead of all          caught
  the recall delta is the original minus the rebuild   caught
  reaching the fleet is answered without running one   caught
  the audited column reads the setup's entry again     caught
  a manifest entrypoint drops off the declared list    caught
  the audited column answers without reading the log   caught
  tamper evidence is typed rather than measured        caught
  measuring tamper evidence leaves the entry deleted   caught
  the incomplete record keeps its stale hash           caught
  reaching the fleet is read from the pointer          caught
  tamper evidence is answered from the log's length    caught
  the gate column stops asking whether the gate ran    caught
  the gate column stops asking what the pointer holds  caught
  the gate watch outlives the step it watched          caught
  the retained-rebuild column is a literal             caught
  the recipe-rebuild column is a literal               caught
  both sweeps come off the same fleet seed             caught
  M1 publishes the search limit as a detection         caught
  the bad-model count stops at the rollback command    caught
  the gate is counted over every path, not the reaching ones caught
  the unregistered-version flag disagrees with its own rows caught
  the truncation column is typed rather than measured  caught
  the length table deletes the oldest entry as its tail caught
  the interior column deletes the newest entry instead caught
  measuring truncation leaves the entry deleted        caught
  the combined attacker leaves the world alone         caught
  drift is only ever detected under full retention     caught
  the mismatch column answers for the clean row too    caught
  the frame count is taken before the window closes    caught
  the severity grid collapses to one severity          caught
  the confidence row averages over frames instead of objects caught
  an abstention stops counting as an object that was looked at caught
  the capability allowlist quietly readmits socket     caught
  the ignore-file predicate walks the disk the harness cannot edit caught
  a third-party import lands on the reproduction path  caught
  the capability scan keys on the spelling of a receiver again caught
  an aliased path constructor stops being resolved     caught
  the capability scan skips dunder attributes again    caught
  the capability scan stops refusing attribute-by-string caught
  the policy extractor skips an actions expression it cannot read caught
  the m2 report rounds the catch rate to two places    caught
  a grid cell always reads yes                         caught
  every manifest command resolves to code that is not there caught
  no module resolves, which today looks like the truth caught
  the seccomp check stops asking about this container  caught
  the overpermissive-role default is read by presence again caught
  the public-endpoint default is read by presence again caught
  an output description may claim a write the policy withholds caught
  the sweep accepts a dirty tracked test file again    caught
  audit sequence numbers stop being contiguous         caught
  the abstain sentinel collides with the person class  caught
  the abstention counter stops counting                caught
  the abstain rate is reported as a count not a fraction caught
  the heredoc resume guard accepts a non-advancing index caught
  the brace counter stops routing through the resume guard caught
  the trivy reduction counts passing checks as findings caught
  the scan capture accepts a moving tag as a pinned image caught
  the gitleaks capture constructs a date its tool never wrote caught
  the gitleaks reduction reports zero whatever it was given caught
  the trivy reading grows a finding above LOW          caught
  the audit digest covers a fixed list instead of every field caught
  the sample-run header dates a different day than its blocks caught
  the scan capture accepts a report with no timestamp  caught
  abstaining reports a constant confidence             caught
  per-class recall counts only answered rows           caught
  the sweep capture loses an itemized line             caught
  the sample-run bandit breakdown stops matching the run caught
  the sample-run bandit total stops matching its own breakdown caught
  the block finder stops skipping heredoc bodies       caught
  the comment blanker stops skipping heredoc bodies    caught
  the nested inline policy route stops being read      caught
  a gate script reads the environment through a tuple unpack caught
  an approval stops naming the artifact it approved    caught
  an approval stops naming the weights it approved     caught
  a repeated hardening key is accepted                 caught
  the trainer policy stops being read statement by statement caught
  the sample run's bandit total drifts from SECURITY.md caught
  the in-block managed policy route stops being read   caught
  the IAM attachment reader depends on layout again    caught
  the output block finder depends on layout again      caught
  the variable reader trusts a commented-out decoy again caught
  a gate script reads the environment through an assigned alias caught
  the sweep reads a quoted porcelain path literally again caught
  a gate script reads the environment through an aliased getattr caught
  a gate script reads the environment through getattr  caught
  an unregistered version is admitted by the gate      caught
  promote records the move without making it           caught
  a rollback stops saying it bypassed the gate         caught
  an empty lineage link counts as present              caught
  the audit payload drops out of the hashed body       caught
  the anchor stops being compared to the head          caught
  people stop being the minority class                 caught
  the person class becomes trivially separable         caught
  a telemetry window is emitted off the boundary       caught
  frames stop being attributed to the version that processed them caught
  one robot is enough for the fleet to count as converged caught
  the monitor fits on any number of baseline windows   caught
  a recovering window stops resetting the alert run    caught
  the alert threshold becomes the mean itself          caught
  the sweep patches before it records its recovery     caught
  the signal handler is read instead of installed      caught
  the sentinel is cleared before the file is back      caught
  a killed sweep dies without re-raising what killed it caught
  the signal handler stops putting the file back       caught
  a repair it cannot verify is applied anyway          caught
  a failed git status in a real repository reads as clean caught
  the recomputing attacker hides the same edits as the thorough one caught
  the bandit capture drops the stamp it publishes      caught
  SECURITY.md's invariant count drifts from the checker's caught
  the oracle column is drawn at different fleet seeds  caught
  the no-alert reason stops naming the window it waited caught
  the bypassing rollback row claims the gate ran       caught
  the unregistered rollback row claims the version is registered caught
  the thorough attacker starts hiding the config hash too caught
  the dirty-tree check puts a global option after the subcommand caught
  the sentinel is never cleared at all                 caught
  the published null-deploy flag stops being true      caught
  the published loc stops being the size of the tree   caught
  the reseeds watch a different regression from the light table caught
  the reseeds start re-running the published run's own trials caught
  the blank-cell sweep returns a frozen answer instead of measuring caught
  the sweep installs its recovery after the mutant is already on disk caught
  a robot ignores the target it was handed and takes the registry pointer caught
  the frame count follows the watched subset instead of the whole fleet caught
  M6 narrows the fleet before the full-fleet baseline is taken caught
  M6 grid ignores the seeds it was handed              caught
  M6 counts an unmeasurable trial in the denominator   caught
  the canary-size verdict is asserted instead of computed caught
  both M6 cost medians are taken over the same pool    caught
  M6 publishes a grid with no summary computed from it caught
  the runner stops writing the M6 result               caught
  the poll sweep ignores the intervals it is handed    caught
  the poll sweep's ratio column stops reading its own row caught
  the fleet-size sweep stops publishing what each row cost caught
  drift zero stops taking the original code path       caught
  the drifted mix stops being a distribution           caught
  the drift sweep is pointed away from the falsifiable direction caught
  the published drift column stops separating the two directions caught
  the sensitivity sweep ignores the thresholds it is handed caught
  domination stops requiring both columns              caught
  the reseed rows stop recording the stride they walked caught
  the README's claim subtotals stop being the rows CLAIMS.md has caught
  a result file stops being a case of the rebuild check caught
  the rebuild check shares one scratch directory between runs caught
  the published dominating threshold stops being the one the README names caught
  the CI test job times out before the work it runs can finish caught
  M6 rolls back on the fleet alert tick with no decide step caught
  M6 stops counting the trials its medians leave out   caught
  the manifest checker stops reporting a command that names no module caught
  M1 formats an unmeasured sweep row as if it had figures caught
  the largest ratio stops reading the poll-interval sweep caught
  M3 retypes the training seed                         caught
  the published canary-of-one cost drops below no staging on a second seed caught
  the claims check passes a claim that is neither promised nor done caught
  the claims check reads a re-cased promise as gone    caught
  the attachment exception matches a role whose label only begins like an allowed one caught
  the hardening check reads only `true` as true        caught
  the multiplied-block check requires only the listed blocks to be present caught
  the resume check accepts a RoleBinding to a ClusterRole caught
  the resume check accepts any group on the approver binding caught
  the resume check stops counting create as a workflow write caught
  the executor check stops requiring the executor binding caught
  the executor check stops requiring a token Secret    caught
  the CNI check accepts any NetworkPolicy setting      caught
  M1 formats an unmeasured poll row as if it had figures caught
  M6 publishes a cost for a canary rollback that never converged caught
  M6 publishes a cost for a full-fleet rollback that never converged caught
  M6 fits the full-fleet monitor after the canary stage caught
  M4 keeps its own copy of the corruption seed         caught
  M4 retypes the test seed                             caught
  a drifted mix's rounding shortfall raises again      caught
  the scan capture reads JSON of any shape             caught
  the bandit capture reads JSON of any shape           caught
  the manifest checker exempts every bare interpreter  caught
  the principal check reads only a Principal that starts a line caught
  the principal check accepts any key beside Service   caught
  the attachment exception matches the node label in any module caught
  the executor check stops reading the Secret's namespace caught
  the multiplied-block check stops reading the zones   caught
  the multiplied-block check reads only the meta-argument's first line caught
  a lookup that misses its opener raises again         caught
  the harness counts an incidental crash as a predicate failing caught
  the rotation check accepts a key without rotation    caught
  the capability scan lets a module come out of an own package caught
  the capability scan budgets every .parent chain from __file__ caught
  the manifest checker stops reading .yml              caught
  the scan capture accepts a trivy run that read nothing caught
  the scan capture accepts a gitleaks finding with no rule caught
  the bandit capture accepts a run that could not read its files caught
  M6 leaves a never-converged trial out of the judged count caught
  the audit log raises on an entry missing a chain field caught
  evaluate divides by an empty set                     caught
  an unfitted monitor fails without saying why         caught
  a manifest that does not parse escapes the checker's refusal caught
  the manifest checker reads a key written twice       caught
  the manifest checker raises on a manifest it cannot parse caught
  the manifest checker stops reading a container's command list caught
  a container with no securityContext passes the hardening check caught
  the hardening check stops refusing a capability added back caught
  the manifest reader stops expanding a list into its items caught
  the manifest reader accepts an object with no kind   caught
  the namespace check reads only the namespace manifest caught
  the approval check lets another step run beside approve caught
  the approval check ignores when and continueOn       caught
  the approval check accepts any field in the Workflow spec caught
  the approval check lets a template carry fields beyond its own caught
  approve may carry memoize                            caught
  the workflow reader counts only Workflows among Argo objects caught
  the hardening check reads a manifest that carries a pod rewrite caught
  the hardening check calls a container only a mapping with an image caught
  the hardening check reads labels and ConfigMap data as configuration caught
  the infrastructure loader lets a non-scalar key through caught
  the command check lets a non-scalar key through      caught
  the command check reads a manifest that carries a pod rewrite caught
  the command check reads a ConfigMap's data as a container caught
  the gitleaks capture accepts a JSON object as its report caught
  the trivy capture accepts a scan that is not a config scan caught
  the deriver compares an unmeasured M1 sweep row      caught
  the approval check lets approve loop over an empty list caught
  the opaque rule reads only a top-level ConfigMap     caught
  the command check's opaque rule reads only a top-level ConfigMap caught
  the infrastructure loader reads a merge key          caught
  the command check reads a merge key                  caught
  the reader accepts two objects of one kind and name  caught
  the duplicate rule ignores the namespace             caught
  the namespace rule is dropped from the namespace check caught
  the MLflow check reads one NetworkPolicy file only   caught
  the MLflow check lets MLflow leave the namespace     caught
  the replica check reads only k8s/fleet.yaml for the fleet caught
  the RBAC check accepts a grant outside rbac.yaml     caught
  the account check accepts a parameter as an account  caught
  the executor check reads only the Workflow-level token caught
  the executor check accepts a Workflow with its token on caught
  the executor check accepts a second minted token     caught
  the hardening check accepts any volume source        caught
  the hardening check accepts volumeClaimTemplates     caught
  the narrowed-run check treats a path inside tests/ as the whole suite caught
  the approval check lets a step be added before register caught
  the Workflow reader returns nothing for an unrelated Argo object caught
  the RBAC pin reports an edit as a false claim        caught
  the NetworkPolicy pin reports an edit as a false claim caught
  the reader accepts an apiVersion that is not a string caught
  a cluster-scoped kind is permitted                   caught
  the account rule counts any object as declaring an account caught
  the hardening check lets a container read envFrom    caught
  the hardening check lets env read a Secret           caught
  the MLflow check lets another pod carry app: mlflow  caught
  the MLflow check accepts any Service                 caught
  the MLflow check lets a pod set hostAliases          caught
  the command check forgets a Secret's binaryData      caught
  the command check reads -m at any position           caught
  the namespace rule judges a kind it has not listed   caught
  the account rule reads a ConfigMap's data            caught
  a projected volume is permitted                      caught
  an ephemeral or NFS volume is permitted              caught
  the opaque rule forgets the Secret                   caught
  the opaque rule forgets stringData and binaryData    caught
  the opaque rule forgets annotations                  caught
  the command check forgets a Secret's stringData      caught
  the narrowed-run check forgets --ignore              caught
  the narrowed-run check forgets --lf and --sw         caught
  the narrowed-run check forgets -m and --deselect     caught
  the command check stops at a flag option before -m   caught
  the command check forgets that -X takes a value      caught
  the command check strips an interpreter from args    caught
  the command check reads a command without its args   caught
  the command check reads args alone as a command      caught
  the approval check reads a template name of any type caught
  the MLflow check counts an object's own labels as a server caught
  the MLflow check keeps a Service type of ClusterIP   caught
  the MLflow check drops any port protocol             caught
  the MLflow check lets a pod set dnsConfig            caught
  the MLflow check lets a pod use the node's resolver  caught
  the hardening check lets a token be turned on        caught
  the hardening check lets a pod spec omit the token setting caught
  the command check splits an argument on its commas   caught
  the command check reads past any long option         caught
  the command check takes any value for a long option  caught
  the command check runs main() on commands without their args caught
  the MLflow check skips an object's own labels by identity caught
  the MLflow check skips a Pod's own labels            caught
  an MLflow falsifier is aimed at the whole port block caught
  the command check resolves a name python cannot import caught
  the command check reads a non-string argument as its text caught
  the MLflow check needs a targetPort written out      caught
  the MLflow check ignores a written targetPort        caught
  the MLflow check keeps a sessionAffinity of None     caught
  the MLflow check keeps an internalTrafficPolicy of Cluster caught
  the MLflow check drops a Service type of any value   caught
  the MLflow check counts an object's own client label caught
  the MLflow check skips a Pod's own client label      caught
  an MLflow selector falsifier is aimed at the line above the selector caught

400 of 400 caught
```

## M1, the rollback window

```
$ python3 -m experiments.m1_rollback
wrote results/m1_rollback.json
detect 75, decide 50, converge 106 frames (clock)
fleet frames on the bad model: 960
detect / converge = 0.71
   2 robots  detect 125  converge 109  ratio 1.15  frames  360  detect dominates
   4 robots  detect  75  converge  85  ratio 0.88  frames  480  
   8 robots  detect  75  converge 106  ratio 0.71  frames  960  
  16 robots  detect  75  converge 115  ratio 0.65  frames 1920  
poll interval sweep, 8 robots:
  poll  30  detect  50  converge  28  frames  810  frames/(N x poll) 3.375
  poll  60  detect  75  converge  59  frames 1020  frames/(N x poll) 2.125
  poll 120  detect  75  converge 106  frames  960  frames/(N x poll) 1.0
  poll 240  detect 175  converge 229  frames 1920  frames/(N x poll) 1.0
  poll 480  detect 125  converge 479  frames 2400  frames/(N x poll) 0.625
```

## M2, what the monitor catches and what it misses

This block is the command's own output, like every other block here, and it is
CHECKED a step further away than the rest. Recomputing M2 takes 187 seconds
against about ten for each of the others, so the test that guards this block
renders `experiments.m2_monitoring.report()` from the published results file
rather than re-running the experiment. That `results/m2_monitoring.json` is
what the code computes is proved by `scripts/run_all.py --check`, which
rebuilds every results file and compares it byte for byte, as CI does when it
rewrites the results and then runs `git status --porcelain`. So this block is
held by two gates where the others are held by one, and by a third test that
pins the command's `__main__` to calling `report` at all, because neither of
the first two executes the command.

```
$ python3 -m experiments.m2_monitoring
wrote results/m2_monitoring.json
false alarm rate 0.000   catch rate 0.785
frac   d_recall robots   rate    median  kind
0.00   -0.000  2        0.00    None    False alarm
0.00   -0.000  4        0.00    None    False alarm
0.00   -0.000  8        0.00    None    False alarm
0.00   -0.000  16       0.00    None    False alarm
0.05   -0.027  2        0.08    600     CATCH
0.05   -0.027  4        0.08    375     CATCH
0.05   -0.027  8        0.33    325     CATCH
0.05   -0.027  16       0.58    200     CATCH
0.10   -0.054  2        0.17    387     CATCH
0.10   -0.054  4        0.17    387     CATCH
0.10   -0.054  8        0.83    212     CATCH
0.10   -0.054  16       1.00    175     CATCH
0.20   -0.152  2        0.58    175     CATCH
0.20   -0.152  4        1.00    150     CATCH
0.20   -0.152  8        1.00    100     CATCH
0.20   -0.152  16       1.00    100     CATCH
0.30   -0.298  2        1.00    125     CATCH
0.30   -0.298  4        1.00    100     CATCH
0.30   -0.298  8        1.00    75      CATCH
0.30   -0.298  16       1.00    75      CATCH
0.40   -0.493  2        1.00    112     CATCH
0.40   -0.493  4        1.00    87      CATCH
0.40   -0.493  8        1.00    75      CATCH
0.40   -0.493  16       1.00    75      CATCH
0.50   -0.664  2        1.00    100     CATCH
0.50   -0.664  4        1.00    75      CATCH
0.50   -0.664  8        1.00    75      CATCH
0.50   -0.664  16       1.00    75      CATCH
```

## M3, breaking the lineage one link at a time

```
$ python3 -m experiments.m3_lineage
wrote results/m3_lineage.json
tamper_caught_when_sha_not_recomputed      8 of 8
tamper_caught_when_sha_recomputed          2 of 8
tamper_caught_when_every_hash_recomputed   1 of 8
drift_caught_full_retention                3 of 3
drift_caught_without_dataset_retention     2 of 3
record_and_world_attacker_caught           0 of 4
drift_false_alarms                         0 of 12
```

## M4, rebuilding a model from its record

```
$ python3 -m experiments.m4_reproducibility
wrote results/m4_reproducibility.json
bit_identical_with_dataset_retained        True
bit_identical_from_recipe                  True
bit_identical_from_manifest_only           False
manifest_mismatch_always_detected          True
manifest_mismatch_rows                     1
frac 0.00  manifest-only rebuild person_recall +0.000 vs original
frac 0.40  manifest-only rebuild person_recall +0.493 vs original
```

## M5, the paths that reach a robot

```
$ python3 -m experiments.m5_governance
wrote results/m5_governance.json
path                               fleet   gate   audit  tamper-evident
promote, approved                  True    True   True   True
promote, not approved              False   True   False  False
promote, lineage incomplete        False   True   False  True
rollback, deliberate bypass        True    False  True   True
rollback to an unregistered version True    False  True   True
direct write to pointer            True    False  True   False
direct write, log not written      True    False  False  False
delete an audit entry              False   False  False  True
paths_enumerated                       8
paths_that_reach_the_fleet             5
of_those_gate_enforced                 1
of_those_audit_recorded                4
of_those_tamper_evident                3
of_those_truncation_evident            0
of_those_ungated_carrying_an_unregistered_version 3
unregistered_version_can_reach_fleet   True
interior_deletion_detected             3 of 3
tail_deletion_detected                 0 of 4
```

## M6, what a staged rollout buys

```
$ python3 -m experiments.m6_canary
wrote results/m6_canary.json
22 of 36 trials caught in the canary phase, over 12 cells
canary  frac    caught    frames by seed
1       0.10    0 of 3    [3360, 5400, 4560]
2       0.10    1 of 3    [600, 5640, 4800]
4       0.10    1 of 3    [1320, 6360, 5520]
8       0.10    0 of 3    [5520, 7560, 6720]
1       0.20    0 of 3    [2640, 3000, 2640]
2       0.20    2 of 3    [360, 3240, 600]
4       0.20    3 of 3    [840, 840, 720]
8       0.20    3 of 3    [1560, 1440, 1800]
1       0.40    3 of 3    [120, 120, 120]
2       0.40    3 of 3    [240, 360, 360]
4       0.40    3 of 3    [600, 600, 600]
8       0.40    3 of 3    [840, 1200, 1200]
```

## Re-deriving every figure in the README

```
$ python3 scripts/check_readme_numbers.py
results/ agrees with its own rows
checked 125 figures against README.md, each one first shown to fail on a wrong value
  (README.md and CLAIMS.md are both read; a figure is published wherever it is published)
every derived figure is anchored in the README exactly once
```

## Terraform format and validate

```
$ ./scripts/tf_check.sh
== fmt ==
== init (no backend) ==
== validate ==
Success! The configuration is valid.
```

## Static security scanning

```
$ ./scripts/security_scan.sh
== trivy: terraform and kubernetes misconfiguration ==

Report Summary

┌───────────────────────────────────┬────────────┬───────────────────┐
│              Target               │    Type    │ Misconfigurations │
├───────────────────────────────────┼────────────┼───────────────────┤
│ k8s/fleet.yaml                    │ kubernetes │         0         │
├───────────────────────────────────┼────────────┼───────────────────┤
│ k8s/mlflow.yaml                   │ kubernetes │         0         │
├───────────────────────────────────┼────────────┼───────────────────┤
│ k8s/namespace.yaml                │ kubernetes │         0         │
├───────────────────────────────────┼────────────┼───────────────────┤
│ k8s/networkpolicy.yaml            │ kubernetes │         0         │
├───────────────────────────────────┼────────────┼───────────────────┤
│ k8s/pipeline-workflow.yaml        │ kubernetes │         0         │
├───────────────────────────────────┼────────────┼───────────────────┤
│ k8s/rbac.yaml                     │ kubernetes │         0         │
├───────────────────────────────────┼────────────┼───────────────────┤
│ k8s/serviceaccounts.yaml          │ kubernetes │         0         │
├───────────────────────────────────┼────────────┼───────────────────┤
│ terraform                         │ terraform  │         0         │
├───────────────────────────────────┼────────────┼───────────────────┤
│ terraform/modules/network/main.tf │ terraform  │         1         │
├───────────────────────────────────┼────────────┼───────────────────┤
│ terraform/modules/storage/main.tf │ terraform  │         1         │
└───────────────────────────────────┴────────────┴───────────────────┘
Legend:
- '-': Not scanned
- '0': Clean (no security findings detected)


terraform/modules/network/main.tf (terraform)
=============================================
Tests: 1 (SUCCESSES: 0, FAILURES: 1)
Failures: 1 (UNKNOWN: 0, LOW: 1, MEDIUM: 0, HIGH: 0, CRITICAL: 0)

AWS-0017 (LOW): Log group is not encrypted.
════════════════════════════════════════
CloudWatch log groups are encrypted by default, however, to get the full benefit of controlling key rotation and other KMS aspects a KMS CMK should be used.


See https://avd.aquasec.com/misconfig/aws-0017
────────────────────────────────────────
 terraform/modules/network/main.tf:100-103
   via terraform/main.tf:11-15 (module.network)
────────────────────────────────────────
 100 ┌ resource "aws_cloudwatch_log_group" "flow" {
 101 │   name              = "/aws/vpc/${var.name}"
 102 │   retention_in_days = 7
 103 └ }
────────────────────────────────────────



terraform/modules/storage/main.tf (terraform)
=============================================
Tests: 1 (SUCCESSES: 0, FAILURES: 1)
Failures: 1 (UNKNOWN: 0, LOW: 1, MEDIUM: 0, HIGH: 0, CRITICAL: 0)

AWS-0089 (LOW): Bucket has logging disabled
════════════════════════════════════════
Ensures S3 bucket logging is enabled for S3 buckets

See https://avd.aquasec.com/misconfig/aws-0089
────────────────────────────────────────
 terraform/modules/storage/main.tf:24-27
   via terraform/main.tf:17-21 (module.storage)
────────────────────────────────────────
  24 ┌ resource "aws_s3_bucket" "artifacts" {
  25 │   bucket        = "${var.name}-artifacts-${data.aws_caller_identity.current.account_id}"
  26 │   force_destroy = true
  27 └ }
────────────────────────────────────────


== gitleaks: secrets in the tree and in history ==
11:04PM INF 1 commits scanned.
11:04PM INF scanned ~1375652 bytes (1.38 MB) in 974ms
11:04PM INF no leaks found
== bandit: python ==
17513 lines of code scanned.
Total issues by severity: low 840, medium 0, high 0.
By test: B101 x828, B311 x3, B404 x1, B603 x6, B607 x2.
Each finding is listed in full by the command above and the categories are
explained in SECURITY.md. Only the per-finding source snippets are omitted here.
```

