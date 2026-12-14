# SAMPLE_RUN

Captured 2026-12-13 on Linux, CPython 3.13.16. Every command below was run exactly as
it appears in README.md (M2 to M7 in the form README.md gives for M1), and every block below is that command's own output
with terminal color codes stripped, except the one condensed block named in
the next paragraph.

THIS DATE IS THE DATE OF THE MOST RECENT RE-CAPTURE, AND IT MOVES. Several
blocks here are held to the tree by tests (the bandit totals, the sweep's
entry list, the pytest count), so an edit anywhere in the repository can turn
one of them red and force it to be taken again. When that happens the whole
file is re-captured and this line moves with it. A single date that stayed
still while those blocks moved would be false about every block it covers. IT
IS TIED TO AN ARTIFACT rather than typed: the date is a calendar date of the
`generated_at` in `security/bandit_reading.json`, bandit's own stamp for the
run whose numbers appear below, read in UTC or in US Central time (the two
differ for a run late in the Central evening), and
`tests/test_experiments.py::test_the_sample_run_header_dates_the_capture_it_describes`
requires it to be one of those two.

ONE BLOCK IS CONDENSED AND IT SAYS SO IN PLACE: bandit reports every finding
with a source snippet, so in place of that listing the capture shows three
summary lines counted from `security/bandit_reading.json`, the reading
`scripts/capture_bandit.py` reduces from bandit's JSON report of the same tree
with the same image (its text report has no per-test tally). Nothing here is
retyped and no number here was entered by hand, so this paragraph carries no
count of its own.

THE MUTATION-SUITE BLOCK IS TAKEN FROM A CLEAN COPY OF THIS TREE, committed
once, because the suite refuses to start on a dirty tree: it cannot tell its
own patch from an uncommitted edit, and a run that could would be worth
nothing. The other blocks are taken in the working checkout.

THE FIRST GITLEAKS PASS READS THE HISTORY AND NOT THE WORKING TREE: its commit
count, its byte count and its verdict describe the commits, and the second
pass reads the working tree. Saying so is cheaper than letting a reader
reconcile it.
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
number in it is not a capture. Every other block is a property of the
working tree and not of the history.

The terraform capture at the bottom is `validate` and not `apply`. No cluster
has ever existed. There is no cost figure in this repository because
nothing has been billed.

## The suite

```
$ PYTHONPATH=. python3 -m pytest tests/ -q
........................................................................ [ 17%]
........................................................................ [ 34%]
........................................................................ [ 51%]
........................................................................ [ 68%]
........................................................................ [ 86%]
..........................................................               [100%]
418 passed in 630.28s (0:10:30)
```

## The mutation suite

```
$ python3 scripts/mutation_suite.py
1396 mutations, each with its own named test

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
  the M7 check reads no replica's start                caught
  the M7 check reads no promote through the replicated registry caught
  the M7 check reads no rollback through the replicated registry caught
  the M7 check reads no write around it after the acknowledgement caught
  the M7 check reads no resend still pending           caught
  the M7 census records no store of the pointer        caught
  the M7 census takes any run as read at the replicas  caught
  the rollback check lets an attribute of the registry be dropped caught
  the rollback check leaves the log's earlier entries unread caught
  the rollback check takes any appended entry as the stated one caught
  the rollback check reads the appended entry without its payload caught
  the capability scan lets the root alone through as a path caught
  the capability scan lets a builtin be taken out of __builtins__ by name caught
  the SAMPLE_RUN block check takes any first line as the command caught
  the capability scan refuses only a path computed by a call caught
  the capability scan reads no starred or keyword path argument caught
  the capability scan lets the name __builtins__ through caught
  the deriver anchors a figure in either document      caught
  the deriver never runs the home check                caught
  the function check reads the classes of no file      caught
  the refusal check takes another log in the registry's place caught
  the rollback check reads the appended entry without its actor caught
  the function check reads no code                     caught
  the function check reads no globals                  caught
  the function check lets a file be dropped from its list caught
  the claims check reads a promise inside an HTML comment caught
  the rebuild check reads only the JSON in results/    caught
  the capability scan reads no keyword path argument   caught
  the run-time watch reads no read_text                caught
  the run-time watch never runs common.write           caught
  the capability scan lets a home-relative path through caught
  the capability scan lets a climbing path through     caught
  the claims check reads past an unclosed HTML comment caught
  the function check reads no class its file defines   caught
  the function check reads no name added beside the file's own caught
  the function check takes any value under an imported name caught
  the function check takes any value under an imported module's name caught
  the import pins read no key set                      caught
  the import pins compare no digest                    caught
  the import closure leaves out packages               caught
  the function check skips every dunder                caught
  the function check reads no class's qualified name   caught
  the function check holds no name to the object it held at import caught
  the function check lets a name it did not bind hold a function, class or module caught
  the function check misses a name gone since import   caught
  the git test's skip check allows a skip mark         caught
  the git test's skip check allows a module-level mark caught
  the git test's skip check takes any guard            caught
  the git test's skip check allows an else beside the guard caught
  the git test's skip check allows a second skip       caught
  the sweep's parse check reads .yaml but not .yml     caught
  the sweep reads only YAML files as they stand        caught
  the sweep passes a file whose parser cannot run      caught
  the rebuild check prints another line than README shows caught
  the type comparison reads the type's name only       caught
  the type comparison holds the lineage module only    caught
  the function check does not compare what had loaded when the record was taken caught
  the function check allows more loaded files than the nine and their imports caught
  M3's combined attacker names the real dataset again  caught
  M4's retained rebuild trains from a fixed config, not the record's caught
  M4's manifest rebuild trains from a fixed config, not the record's caught
  M4's recipe rebuild trains from a fixed config, not the record's caught
  M4 measures the original's recall instead of quoting the record caught
  the deriver prints another line than README shows    caught
  M4's retained rebuild reads only the record's epoch count caught
  M5's fleet has one robot                             caught
  the function check allows a startup hook in the tree caught
  the startup-hook scan misses .pth files              caught
  the startup-hook scan misses another conftest.py     caught
  the startup-hook scan reads the top folder only      caught
  M5 answers reaching the fleet from any robot, not every robot caught
  the startup-hook scan takes any top-level entry      caught
  the startup-hook scan takes any entry of tests/      caught
  the load record ignores a module's spec origin       caught
  the function check accepts bytecode cached beside its source caught
  the import-time record reads bytecode beside the sources caught
  the cache check finds no module                      caught
  M5 answers reaching the fleet from its last robot    caught
  the M7 latency check takes a value the comprehension binds caught
  the M7 latency check takes any value                 caught
  the README pin compares no digest                    caught
  the README pin compares section names only           caught
  the README digest masks no derived figure            caught
  the README digest reads one section only             caught
  the SECURITY.md digest masks every digit             caught
  the cache check counts the virtual environment       caught
  the state reader trusts what an object's class says its attribute dictionary is caught
  the scan capture accepts a report with one config result among others caught
  the bandit capture takes any results key as a list   caught
  the bandit capture reads only a missing file as unreadable caught
  the file-kind check reads no content                 caught
  the file-kind check follows a symlink                caught
  the file-kind check takes any top-level file         caught
  the file-kind check takes a document below the top level caught
  the file-kind check takes a .json anywhere           caught
  the file-kind check takes anything in __pycache__    caught
  the state reader reads a class of another metaclass  caught
  the command check reads -c as a flag that takes no argument caught
  the state reader reads an instance of a class of another metaclass caught
  the refusal check compares module state and the tree across all refusals only caught
  the resume check allows a ClusterRole in k8s         caught
  the resume check does not count update as a Workflow write caught
  the resume check does not count the * resource as Workflows caught
  the harness does not report a predicate blind to a file appearing caught
  the harness does not report a predicate blind to an edit caught
  the harness does not report a falsifier whose text is gone caught
  the harness does not report a falsifier whose text occurs twice caught
  the harness does not report an invariant with no falsifier caught
  the harness does not report a creation falsifier whose file exists caught
  the infra checker exits 0 when only the harness reports caught
  a condition block may hold an argument the check does not read caught
  a condition's values need not be literals            caught
  a condition block may hold a nested block            caught
  an output's sensitive flag may be any expression     caught
  an output may hold two values                        caught
  the block reader counts a brace inside a comment     caught
  a brace after a backslash in a string is left unmasked caught
  the workflow check keeps the last of two templates with one name caught
  a # after a semicolon is not read as a comment       caught
  a # after & or | is not read as a comment            caught
  a # after a parenthesis is not read as a comment     caught
  a # after < or > is not read as a comment            caught
  a # after a tab is not read as a comment             caught
  a # after an escaped blank is read as a comment      caught
  a # after a backslash is read as a comment           caught
  the terraform check does not compare the docker invocation caught
  the state reader reads a float by its repr           caught
  the state reader reads a complex number by its repr  caught
  the refusal check compares the tree across all refusals only caught
  the state reader does not read a function's name     caught
  the state reader does not read a function's module   caught
  the state reader does not read a class's name        caught
  a # after a continuation is never read as a comment  caught
  a continued line is read without the text it continues caught
  the ) that closes a substitution ends the word       caught
  a process substitution is not read as a substitution caught
  a heredoc is read line by line as code               caught
  a quote that spans lines is read line by line        caught
  an escaped blank before a continuation ends a word   caught
  any held text before a continuation ends a word      caught
  the command check reads a non-string element in args as text caught
  a refused rebuild keeps its scratch tree             caught
  the rebuild check does not report a result the tree does not ship caught
  two rebuild processes may share a scratch directory  caught
  the deriver does not refuse an unmeasured latency row caught
  the deriver does not refuse an unmeasured partition or loss row caught
  the deriver names one sweep whatever row it refuses  caught
  the bandit reading publishes no line count           caught
  the bandit reading names another tool                caught
  the trivy reading names the last target a rule fails in caught
  the state reader reads a descriptor by its repr      caught
  the tree snapshot records a folder by its path only (refusal check) caught
  the tree snapshot records a folder by its path only  caught
  the shell reader reads an ANSI-C quote as a plain one caught
  the shell reader takes a comment inside a substitution caught
  the shell reader takes a comment inside backticks    caught
  the shell reader does not count a parameter expansion caught
  the shell reader does not count a paren inside a substitution caught
  the shell reader never closes a substitution         caught
  the gate admits any version once one is approved     caught
  the init seed is read modulo two                     caught
  poll phases take two values                          caught
  frames are counted on the registry's pointer         caught
  convergence reads the last robot only                caught
  the baseline fit reads only its first minimum of windows caught
  the baseline fit reads person_rate whatever field is set caught
  the baseline minimum is fixed at eight               caught
  the severity knob reseeds per fraction               caught
  the state reader reads a float's top bytes only      caught
  the state reader reads any attribute dictionary type caught
  the state reader reads an instance's dictionary of any type caught
  the state reader reads a function's dictionary of any type caught
  the state reader reads a static method's dictionary of any type caught
  the function check does not compare a module's type  caught
  the import-time record leaves out the classes' own names caught
  the import-time record keeps functions only          caught
  the import closure skips a folder with no __init__.py caught
  the sweep starts with a named test that does not collect caught
  the sweep starts with a target found nowhere         caught
  the mutant parse check reads no Python               caught
  the mutant parse check reads no JSON                 caught
  the sweep starts on a missing file                   caught
  the sweep passes a file that does not parse as it stands caught
  the import closure ignores relative imports          caught
  the import closure keeps a fixed list of top-level packages caught
  the import closure drops the names a from-import imports caught
  the import closure leaves out the nine files themselves caught
  the import closure reads only the nine files' own imports caught
  the bandit capture takes a report with no results list caught
  the bandit capture takes a report with no stamp      caught
  the rebuild check compares only the files' lengths   caught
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
  CI gains a trivy step run by tag                     caught
  the scanner script moves to a trivy CI does not run  caught
  the SHA rule reads uses only where the key is unquoted caught
  a scanner image comment may name no version          caught
  a date counts as a pin version                       caught
  the self-test calls a wrong copy beside the true sentence a weak anchor caught
  any workflow template may carry the MLflow client label caught
  the trainer needs no PartiQL Deny                    caught
  a conditioned PartiQL Deny counts                    caught
  the trainer policy is read without its wiring        caught
  a module output may name any resource                caught
  the trust document is read by its first condition    caught
  the stack may declare a resource outside the inventory caught
  a role may carry an inline_policy block              caught
  the flow-log policy may grant anything               caught
  a release or robot statement may name any resource   caught
  the robot policy is read by its actions alone        caught
  CI runs a second trivy from another registry         caught
  a bare integer counts as a pin version               caught
  the self-test calls only a wrong copy beside the true sentence weak caught
  the figure check passes a README holding the wrong value caught
  the monitor fits the median of its baseline          caught
  the sweep scores a mutant that does not parse        caught
  the sweep accepts a target found twice               caught
  a pod identity association may bind an unannotated account caught
  the pod identity agent may be installed              caught
  the access entry rule reads only quoted labels       caught
  an EKS access entry may map a principal into the approver group caught
  the cluster may turn access entries on               caught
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
  the pin-comment rule accepts a comment with no version in it caught
  the workflow reader finds no uses value              caught
  the resend after a stale acknowledgement waits for a retry tick caught
  M7 counts every stale application as a separate relapse caught
  M2 stops re-running the falling drifts at a dominating threshold caught
  the deriver reads every fleet as catching at 0.30 whatever the rows say caught
  the decide sweep replays the policy constant         caught
  the decide sweep's longest row drifts from the README caught
  the dominating threshold under drift drifts from the README caught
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
  an ordered replica applies a message older than the one it holds caught
  the monitor fits the population deviation of its baseline caught
  an ordered replica re-applies a resend of the change it holds caught
  an ordered replica applies messages in arrival order caught
  the control plane never resends to a region that is behind caught
  a replica stops acknowledging what it receives       caught
  a robot reads the first region's replica wherever it is caught
  a replicated promote writes the pointer around the gate caught
  a link ignores its latency                           caught
  a partition stops dropping a message sent while the link is down caught
  a partition stops dropping a message in flight when it falls due caught
  a partition takes every region down                  caught
  a delay applies to every later message too           caught
  the network ignores the seed it was handed           caught
  an open-ended relapse stops counting its frames      caught
  the M1 comparison stops checking the total           caught
  the M1 comparison stops checking for a relapse       caught
  M7 stops injecting the promote delay                 caught
  M7 stops injecting the partition                     caught
  M7 polls the control plane instead of the region's replica caught
  M7 stops ticking the network                         caught
  run_all stops writing M7                             caught
  run_all main writes every file but the last          caught
  the deriver reads only the first row of each M7 sweep caught
  the deriver skips the first row of each M7 sweep     caught
  a zero-latency message waits a frame                 caught
  an arrival-order replica refuses an older message    caught
  every region gets the slowest link's latency         caught
  the control plane resends to a region only once      caught
  any acknowledgement counts as current                caught
  the control plane stops resending, so heavy loss is never repaired caught
  M7 counts every robot as having run the bad model    caught
  M7 ignores the network seed it was handed            caught
  M7 reports figures for a run that never converged    caught
  a block label may be written bare                    caught
  a provisioner may run inside a resource              caught
  a policy attachment may name any policy              caught
  the key may carry a policy of its own                caught
  the trust namespace may be anything                  caught
  the OIDC provider may name any issuer                caught
  a trainer registry Allow may carry any attribute condition caught
  the pointer Deny may carry a second condition        caught
  a condition missing its test argument is read anyway caught
  an output description is read as part of its wiring  caught
  the tables key may be held through any service       caught
  the hop limit is read by its first token             caught
  the token setting is read by its first token         caught
  a second workflow file may sit beside ci.yml         caught
  a five-digit date with a dot counts as a pin version caught
  a year after a v counts as a pin version             caught
  CI runs an owner-less tagged trivy beside the pinned one caught
  the P6 verdict reads only the smallest fleet         caught
  the oracle catch rate is taken on trust              caught
  the M6 medians are taken on trust                    caught
  the M5 deletion counts are taken on trust            caught
  the dominating thresholds are taken on trust         caught
  a fleet with no baseline counts as a silent trial    caught
  CI runs an untagged trivy beside the pinned one      caught
  the sweep block carries a line after its total       caught
  the provisioner pattern reads a string that holds the word caught
  the locals reader counts a brace inside a heredoc    caught
  the M4 mismatch row count is taken on trust          caught
  the M6 cell count is taken on trust                  caught
  the environment walk accepts the name spelled as a string caught
  the environment walk accepts vars() of the os module caught
  the environment walk accepts the os module's __dict__ caught
  sys.modules is not read as a route to the os module  caught
  the environment walk does not read variable expansion caught
  an errored or timed-out test scores as caught        caught
  an entry's bytecode is not purged after its run      caught
  the sweep leaves the scratch tree an entry made      caught
  the sweep starts after a failed repair               caught
  the sweep starts on a dirty tree                     caught
  the sweep starts on a red suite                      caught
  the sweep starts with a test that fails alone        caught
  a sweep with a miss exits 0                          caught
  gitleaks reads only the history                      caught
  the history pass honors an inline gitleaks:allow     caught
  the tree pass honors an inline gitleaks:allow        caught
  the scan starts beside a file that exempts findings  caught
  the scan misses an exemption file that is a dangling symbolic link caught
  the stack reader skips a directory whose name ends in .terraform caught
  a statement holding the text of a Deny is read as a Deny caught
  an effect inside a nested block is read as the statement's caught
  the lifecycle rule is read by the presence of its parts caught
  a module source through a linked directory is read   caught
  a module directory with no .tf of its own is accepted caught
  the provisioner pattern needs a space before a quoted label caught
  the environment walk lets the os module be handed to a call caught
  the environment walk lets a dunder of the os module through caught
  the environment walk knows only the os module        caught
  the gitleaks capture takes the history report alone  caught
  the gitleaks reading folds both passes into one count caught
  the published gitleaks recipe honors an inline allow on the tree pass caught
  the scan starts beside a file gitleaks exempts by name caught
  the exempt-name check reads the tree and not the history caught
  the scan starts when the exempt-name check could not run caught
  M2 trials per cell is taken on trust                 caught
  the sweep scores a non-1 exit with a failure as caught caught
  the environment walk lets getattr take a computed name caught
  the environment walk lets getattr be passed as a value caught
  the environment walk lets globals, vars and eval be called caught
  the environment walk lets getattr fetch a lookup helper by its literal name caught
  the environment walk lets the module table and reflection helpers through caught
  the environment walk lets builtins.eval through      caught
  the environment walk lets any dunder through         caught
  the environment walk accepts a star import           caught
  the environment walk accepts an import of a name resolver from a module caught
  the environment walk accepts an import of ctypes or pickle caught
  the environment walk accepts format fields from a computed string caught
  the environment walk accepts a class pattern's attribute names caught
  the environment walk lets the os module be bound as a value caught
  the environment walk accepts an accessor in a dotted name caught
  an allowed lookup that matches nothing in the tree is kept caught
  a heredoc in a policy document is read as policy     caught
  a heredoc in a policy document is read as policy (unit) caught
  a module source is resolved from terraform/ and not from its caller caught
  a nested module source is resolved from terraform/ (on disk) caught
  the exempt-name check reads git's quoted listing     caught
  a history git cannot list lets the scan start        caught
  the published tree recipe mounts only scripts/       caught
  the capture recipe masks fewer directories than the script caught
  the control plane resends to a region it holds an acknowledgement from caught
  a replica acknowledges the message's sequence, not its own caught
  a replicated rollback writes the pointer around the registry caught
  a replicated rollback goes through the unsanctioned direct write caught
  the loss draw is skipped on a link that is down      caught
  an M7 run reports itself converged whatever the fleet did caught
  an M7 run with no alert reports a missed convergence caught
  the three-region verdict is read from the one-region run caught
  an inline trivy suppression is not looked for        caught
  a trivy ignore list or config in the tree is not looked for caught
  the public-access block is not read                  caught
  point-in-time recovery and tag immutability are not read caught
  the environment walk knows builtins only by its own name caught
  the environment walk lets the builtins module be bound as a value caught
  the environment walk imports a module it does not list caught
  the environment walk imports from a module it does not list caught
  the environment walk imports a name a listed module does not list caught
  the environment walk reads an attribute a listed module does not list caught
  the environment walk lets a listed module be used as a value caught
  the environment walk takes a standard module out of one of its own caught
  the environment walk lets getattr read any literal name on a listed module caught
  an allowed lookup is taken in any function of its file caught
  an allowed lookup copied within its function is taken caught
  the environment walk does not bind os taken from another module caught
  the environment walk refuses a chained exception     caught
  the environment walk refuses the parent's constructor caught
  a brace in a string before an effect counts as nesting caught
  a brace in a string ends a statement                 caught
  statements are read past the end of their document   caught
  a brace in a string ends a nested block              caught
  the public-access block may be on any bucket         caught
  the published tree recipe masks scripts/ after its loop caught
  the namespace's Pod Security version may be any      caught
  an unmeasured M7 row publishes zero relapses         caught
  the relapse count skips the frames that align the run to a window caught
  the relapse count reads robots and not frames        caught
  an M7 run with no baseline reports a missing alert   caught
  the deriver reads an M7 row with no figures          caught
  run_all rewrites results/ for an argument it does not know caught
  an escaped interpolation in a string is read as one  caught
  an escaped directive in a string is read as one      caught
  a template directive in a string is read as text     caught
  the environment walk lets a standard module be read off one of its own caught
  the environment walk forgets an own package bound by a plain import caught
  the environment walk forgets an own module bound by a from-import caught
  an M7 row's Converge reads the whole window          caught
  an M7 row's robots column reads frames               caught
  an M7 row takes the largest region's relapses        caught
  the M7 loss sweep runs on zero-latency links         caught
  the M7 arrival-order rows run ordered replicas       caught
  an M7 run resends at an interval the inputs do not publish caught
  M7 compares itself with an unmeasured M1             caught
  an M7 run ignores its fleet seed                     caught
  an acknowledgement is never lost                     caught
  a resend does not restart the resend interval        caught
  messages due in one frame arrive in reverse send order caught
  messages are taken from due frames in no order       caught
  the label gate reads claim rows from README.md too   caught
  the label gate keys a test by its name alone         caught
  the root module's toggles are read by their first word caught
  the endpoint's public flag may be any expression of the variable caught
  the endpoint may turn private access off             caught
  the cluster may be handed any key                    caught
  a subnet flag is refused only when it is the bare word true caught
  the control-plane log types may leave out audit and api caught
  the flow log may record rejected traffic only        caught
  a manifest below k8s/ goes unread                    caught
  the label gate exempts a labeled row in README.md    caught
  CI's trivy gate fetches the checks of the day        caught
  the scan script's trivy run fetches the checks of the day caught
  the published trivy recipe fetches the checks of the day caught
  the capture's trivy recipe fetches the checks of the day caught
  a lock entry's recorded constraint goes unread       caught
  a lock entry with no recorded constraint passes      caught
  the string scanner reads the escape $${ as an interpolation caught
  the string scanner does not know a template directive caught
  the comment blanker ends a string at its first inner quote caught
  the block reader ends a string at its first inner quote caught
  the locals reader ends a string at its first inner quote caught
  a resources list followed by an operator is read as the list caught
  an actions list followed by an operator is read as the list caught
  a role's inline policy is read by its prefix         caught
  a role's trust document is read by its prefix        caught
  bucket versioning is read by its prefix              caught
  the bucket's encryption algorithm is read by its prefix caught
  a table replica goes unread                          caught
  the plain-HTTP Deny may carry a second condition     caught
  the image repository may use any key                 caught
  an argument may branch anywhere in the stack         caught
  the walk lets a class body import                    caught
  a module reached off an untracked object goes unread caught
  a module reached off an untracked object is not held to its entry caught
  a method named like a trusted builtin is trusted     caught
  a file may rebind a name the walk trusts             caught
  the walk lets pytest evaluate a condition string     caught
  the walk lets string annotations be evaluated        caught
  the walk lets a code object be rebuilt               caught
  the walk lets pytest plugins be named                caught
  the walk lets monkeypatch import a target by string  caught
  the walk lets .format be taken as a value            caught
  the walk lets a dunder be assigned                   caught
  the walk lets a positional class pattern match       caught
  the walk lets frames and code objects be read        caught
  the walk lets a module handle be read                caught
  the walk misses the fixture's environment writers    caught
  the environment walk skips a .venv or .git at any depth caught
  the environment walk walks the rebuild scratch folders caught
  a published recipe runs trivy from another registry without the flag caught
  a Markdown code block runs the trivy binary without the flag caught
  a CI step runs the trivy binary without the flag     caught
  an interpolation's comment is scanned as code by the string reader caught
  an interpolation's comment is scanned as code by the brace masker caught
  a heredoc tag is cut at a hyphen                     caught
  the plain-HTTP Deny may name any principal           caught
  the artifacts bucket may carry inline settings       caught
  the branching backstop does not see a for-expression caught
  the branching backstop does not see a template directive caught
  the hop rule forgets os                              caught
  the walk lets a frame's caller be read               caught
  the walk lets the plugin manager be read             caught
  the walk trusts a name rebound by an except clause or a match capture caught
  the walk trusts a name rebound by a mapping pattern's rest caught
  the walk trusts a builtin replaced by setattr        caught
  the walk trusts any object named monkeypatch         caught
  the walk trusts a rebound hasattr                    caught
  the walk trusts setattr on any receiver              caught
  the walk lets an xfail condition string through      caught
  the walk lets a condition keyword string through     caught
  the walk lets a dotted setitem target through        caught
  the walk lets a built-up string target through       caught
  the walk excuses a dunder call on any receiver       caught
  the walk misses the fixture's environment deleter    caught
  the walk takes getattr for a module by a literal name caught
  the walk takes getattr for an attribute that takes a string caught
  the walk reads only the last name of a skipif callee caught
  a condition string nested in an expression passes the walk caught
  the walk refuses a comparison against a string in a skipif caught
  a condition passed by ** passes the walk             caught
  pytest's imperative xfail is read as a condition     caught
  a warning filter may name its category by module     caught
  an ini warning filter added by name passes the walk  caught
  a monkeypatch target by keyword passes the walk      caught
  a coding cookie may make another program than the text caught
  the capability scan reads a file without the cookie check caught
  the walk reads a file without the cookie check       caught
  the dependency test reads a file without the cookie check caught
  the import list may name an attribute the tree does not use caught
  the walk skips every top-level dot folder            caught
  the walk lets exec through                           caught
  a namespace dunder joins the dunders the walk lets through caught
  the walk lets the fixture replace a trusted builtin  caught
  the walk lets delattr remove a trusted builtin       caught
  a comment inside an interpolation is copied through as live text caught
  a heredoc body holding code is read as literal       caught
  a heredoc tag that is not ASCII is read as text      caught
  a heredoc tag followed by another character is cut short caught
  a heredoc marker is found by Python's white space    caught
  the default reader cuts a heredoc tag at a hyphen    caught
  the branching backstop reads one line at a time      caught
  a published recipe starts trivy after an environment assignment caught
  a published recipe starts trivy inside a command substitution caught
  a published recipe starts trivy by an absolute path  caught
  a published recipe runs trivy from a variable of another name caught
  a published recipe uses the trivy action             caught
  a region holds another count than the README says    caught
  the walk reads only the attributes of a mark's callee caught
  pytest's imperative xfail is any callee ending in xfail caught
  a mark or fixture method may be taken as a value     caught
  eval_str may be passed by **                         caught
  the walk refuses a comparison with the text eval_str caught
  a fixture may be registered under a trusted name     caught
  a hop module may be read off one of the repository's own modules caught
  a standard module may be read off one of the repository's own modules caught
  an ini warning filter by keyword passes the walk     caught
  the import list counts a relative import as a use    caught
  a UTF-8 file opening with a byte-order mark is refused caught
  a file that is not UTF-8 is refused without its name caught
  a percent before an interpolation is read as an escape caught
  the branching backstop reads lines by another splitter caught
  the trust predicate reads a commented assume_role_policy caught
  the inline-policy loop reads raw text                caught
  the attachment loop reads raw text                   caught
  a published recipe keeps the flag only in a comment  caught
  the scan script starts trivy in backticks            caught
  a published recipe puts a flag before trivy's subcommand caught
  a published recipe holds the scanner image in another name caught
  a tilde-fenced block runs trivy without the flag     caught
  the region rule is copied rather than read           caught
  a published recipe passes a valued flag before trivy's subcommand caught
  the scan script keeps the flag only in a later command caught
  the inline policy loop reads raw text through an or  caught
  the inline policy loop reads the file off the disk   caught
  the inline policy loop reads raw text                caught
  the default reader splits lines as Python does       caught
  the script reader splits lines as Python does        caught
  a heredoc escape consumes one character              caught
  with_args may be taken as a value                    caught
  addinivalue_line may be taken as a value             caught
  the name pytest may be bound to anything             caught
  a hop module may be imported out of an own module    caught
  a function called by a bare name hands its strings on unread caught
  a called lambda's body is not read                   caught
  a str method on a literal is not read                caught
  a bytes literal is not read as a string              caught
  keywords unpacked into inspect.signature pass the walk caught
  the search path built from PATH is not an accessor   caught
  pathlib's reader of HOME is not an accessor          caught
  a trusted name may be rebound as an attribute        caught
  an alias of pytest's fixture is not followed         caught
  pytest.fixture may be taken as a value               caught
  a parametrized monkeypatch passes the walk           caught
  a subscript's key is read as its value               caught
  any attribute off an own module spelled like a standard module is refused caught
  a getattr literal off a listed module is no use of it caught
  a file the cookie reader cannot compare is refused without its name caught
  the trivy reader keeps quotes and backslashes inside the word caught
  the trivy reader joins a continuation with a space   caught
  SECURITY.md's recipe blocks are not held whole       caught
  the trivy reader reads a Markdown file's three-character fences only caught
  a heredoc tag is trimmed as Python trims it          caught
  a pinned script line is a comment after any white space caught
  a terraform-check line is a comment after any white space caught
  a scan-script line is a comment after any white space caught
  an ignore-file line is a comment after leading spaces caught
  a claim row naming no test is let stand              caught
  a standard module past a dotted own import is not refused caught
  a listed module deep off an own module is not refused caught
  a top-level file of a skipped folder's name is skipped caught
  a warning filter built from parts passes             caught
  a fixture or parametrized name built from parts passes caught
  a mark made where it is not applied passes           caught
  a mark held in any name counts as applied            caught
  hasattr with a computed name passes                  caught
  the tree's own hasattr lookup is not listed          caught
  a file too deep to compare is refused without its name caught
  a shell comment line is one after any white space    caught
  a continued shell line is not joined to the next     caught
  a line after a continuation is a comment when it starts with # caught
  a comment's backslash continues the comment          caught
  an even run of backslashes continues a shell line    caught
  the terraform check matches its docker line unjoined caught
  capture_scan.py's docstring is not held whole        caught
  a .bash script is not read for trivy runs            caught
  an extensionless script is not read for trivy runs   caught
  a pipe-less line inside a claim table is let stand   caught
  a claim table ends at its separator                  caught
  the README's suite time is not tied to the recorded run caught
  a file Python cannot parse is let out unnamed        caught
  a parser overflow is let out unnamed                 caught
  parametrize may be taken as a value                  caught
  usefixtures may be taken as a value                  caught
  getattr may fetch parametrize                        caught
  a pytestmark assigned in a function counts as applied caught
  pytestmark may be read back as a name                caught
  pytestmark may be read off a class                   caught
  pytestmark may be imported                           caught
  hasattr may be taken as a value                      caught
  hasattr's name may be any constant                   caught
  the walk's file set is not compared with an independent walk caught
  getattr may fetch usefixtures                        caught
  the deriver counts claim rows split as Python splits lines caught
  the README suite figure may be a quarter off at most caught
  the README suite figure may be a minute off at most  caught
  the README suite figure may be half off              caught
  a trailing comment does not end a shell line         caught
  a hash inside single quotes begins a comment         caught
  a hash inside double quotes begins a comment         caught
  a hash inside a word begins a comment                caught
  the pin check loses the version comment              caught
  errexit is refused only at the start of a line       caught
  shopt can turn errexit off unnoticed                 caught
  the deriver counts a row outside any table           caught
  a claim row outside a table is let stand             caught
  a __dict__ string subscript off a non-module passes  caught
  the scan allows sys.modules                          caught
  a from-import of an attribute the list does not name passes caught
  a parent chain from __file__ has no budget           caught
  the scan's attribute list may name one the path does not use caught
  yaml is not a hop module                             caught
  signature may be taken as a value                    caught
  getattr may fetch pytestmark                         caught
  getattr may fetch fixture                            caught
  getattr may fetch signature                          caught
  a parametrize mark may be made where it is not applied caught
  a usefixtures mark may be made where it is not applied caught
  a filterwarnings mark may be made where it is not applied caught
  pytestmark may be named in a string                  caught
  signature may be imported under another name         caught
  signature may be a bare value                        caught
  a called lambda's defaults are not read              caught
  a str method called off the type is not read         caught
  the walk loop may read fewer files than it compared  caught
  an allowed lookup's count is not a count             caught
  the import counter takes any listed module off another object caught
  the import counter counts every attribute down a chain caught
  getattr for a lookup builtin's name is not refused   caught
  getattr for a dunder's name is not refused           caught
  the bare name __builtins__ is not refused            caught
  a submodule imported by from is not held to its own entry caught
  a listed module handed past a call's first place is taken caught
  setattr on a listed module takes a computed name     caught
  a subscript's container is not read for a condition string caught
  a conditional's branches are not read for a condition string caught
  a walrus value is not read for a condition string    caught
  a boolean operation is not read for a condition string caught
  a list is not read for a condition string            caught
  a tuple is not read for a condition string           caught
  a binary operator is not read for a condition string caught
  a formatted value is not read for a condition string caught
  a f-string is not read for a condition string        caught
  a starred argument is not read for a condition string caught
  monkeypatch inside a tuple of parametrized names is not seen caught
  monkeypatch in a comma-joined parametrize string is not seen caught
  parametrize names handed by ** are not read          caught
  the bare imported fixture name is taken as a value   caught
  pytestmark read off a dotted receiver is not refused caught
  a mark assigned to pytestmark and another name counts as applied caught
  an xfail made off an alias of pytest.mark is exempt  caught
  signature reached through a container is not checked for ** caught
  a dotted own import keeps the depth of the first import caught
  an own module imported under an alias is not tracked by the alias caught
  a trusted name imported without an alias is not a rebinding caught
  __match_args__ is dropped from the lookup attributes caught
  super().__exit__ is allowed again                    caught
  the lookup modules lose ctypes                       caught
  the lookup modules lose gc                           caught
  the lookup modules lose pickle                       caught
  the lookup modules lose _pickle                      caught
  the lookup modules lose marshal                      caught
  the lookup modules lose shelve                       caught
  the lookup modules lose copyreg                      caught
  the lookup modules lose unittest.mock                caught
  the lookup modules lose mock                         caught
  an xfail mark made away from where it applies is not refused caught
  the callee is not read inside a list                 caught
  the callee is not read inside a tuple                caught
  the callee is not read inside a boolean operation    caught
  the callee is not read inside a conditional          caught
  the callee is not read inside a lambda               caught
  the callee is not read inside a walrus               caught
  a function called by a bare name returning no string is read caught
  a monkeypatch-trusting function may be called with anything caught
  a method's monkeypatch slot counts self              caught
  monkeypatch handed by keyword is not accepted        caught
  a monkeypatch-trusting function taken as a value is not refused caught
  an annotated pytestmark is not read as applied       caught
  a standard module listed for import may be read off an own module caught
  a hop name imported out of an own module is not refused by the marks test caught
  a keyword target alone is not read as a string target caught
  a compiled module beside the packages is not listed  caught
  the walk skips a top-level .tox folder               caught
  a module declared unimplemented that now exists passes the command check caught
  a declared module no manifest names passes the command check caught
  the command check's sentence counts resolving names by set difference caught
  a package's __main__.py does not resolve             caught
  the command check's closing counts are swapped       caught
  the interpreter's -b flag is not read past           caught
  the interpreter's -B flag is not read past           caught
  the interpreter's -d flag is not read past           caught
  the interpreter's -E flag is not read past           caught
  the interpreter's -i flag is not read past           caught
  the interpreter's -I flag is not read past           caught
  the interpreter's -O flag is not read past           caught
  the interpreter's -P flag is not read past           caught
  the interpreter's -q flag is not read past           caught
  the interpreter's -R flag is not read past           caught
  the interpreter's -s flag is not read past           caught
  the interpreter's -S flag is not read past           caught
  the interpreter's -u flag is not read past           caught
  the interpreter's -v flag is not read past           caught
  the interpreter's -x flag is not read past           caught
  python is not an interpreter the command check knows caught
  --check-hash-based-pycs always is not read past      caught
  --check-hash-based-pycs never is not read past       caught
  a command written as one string is read character by character caught
  a resource template's manifest is read as nothing    caught
  a resource template's manifestFrom is read as nothing caught
  the poll sweep's ratio is not frames over fleet size times poll caught
  sixteen robots at severity 0.40 publish a different cost caught
  the build cache ignores the config                   caught
  a part-filled window does not restart the monitor's fit caught
  the keys of a dict handed to a bare-name call are not read caught
  a called lambda's arguments are not read             caught
  a mark made in pytestmark's annotation counts as applied caught
  an annotated mark counts as applied under any name   caught
  an annotated pytestmark counts as applied inside a function caught
  a staticmethod's monkeypatch slot counts a self it does not have caught
  a class whose __init__ trusts monkeypatch may be called with anything caught
  a monkeypatch parameter with a default is not refused caught
  a keyword-only monkeypatch default is not seen       caught
  a lambda's monkeypatch parameter is not refused      caught
  a trusted builtin of the condition rule may be rebound caught
  an attribute named like a trusted builtin counts as rebinding it caught
  a trusted builtin rebound on the builtins module is not refused caught
  a cache entry in __pycache__ is listed as a module   caught
  a non-identifier file in __pycache__ is listed as a module caught
  no folder is read as __pycache__                     caught
  the repository itself is not examined for sourceless modules caught
  yaml is not a hop module for the member test         caught
  len is not trusted by the condition rule             caught
  bool is not trusted by the condition rule            caught
  int is not trusted by the condition rule             caught
  float is not trusted by the condition rule           caught
  isinstance is not trusted by the condition rule      caught
  issubclass is not trusted by the condition rule      caught
  callable is not trusted by the condition rule        caught
  hasattr is not trusted by the condition rule         caught
  any is not trusted by the condition rule             caught
  all is not trusted by the condition rule             caught
  hash is not trusted by the condition rule            caught
  id is not trusted by the condition rule              caught
  an anchored check of a resealed tail raises on its missing seq caught
  an audit entry that is not a mapping raises          caught
  a link with nothing there reads as a mismatch        caught
  an empty log's anchor is not GENESIS                 caught
  promote does not record the pointer it moved from    caught
  rollback does not record the pointer it moved from   caught
  register does not record the lineage hash            caught
  approve takes an unknown version                     caught
  approve records a fixed actor                        caught
  a direct write is recorded under a named actor       caught
  a promotion is recorded under another actor          caught
  a lineage record drops its parent                    caught
  an AWS SDK is on the import list                     caught
  an extension module in __pycache__ is read as a cache entry caught
  the compiled-module listing walks the rebuild folders caught
  abs is trusted to return no string                   caught
  round is trusted to return no string                 caught
  sorted is trusted to return no string                caught
  type is trusted to return no string                  caught
  a setattr call on any object rebinds a trusted builtin caught
  a setattr call never rebinds a trusted builtin       caught
  the trusted-builtin rule reads only parameters and attributes caught
  a class's __new__ is not read for a monkeypatch parameter caught
  a positional-only monkeypatch default is let through caught
  a keyword-only monkeypatch lambda parameter is let through caught
  a container takes a seccomp profile from any enclosing mapping caught
  a hostPort is not refused                            caught
  a runAsUser of 0 is not refused                      caught
  training adds an unseeded change below the hash's rounding caught
  an M4 rebuild differs from the original below the hash's rounding caught
  the monitor fits on four windows short of its minimum caught
  the monitor refuses exactly its minimum of windows   caught
  an episode's drift never reaches t = 1.0             caught
  abstention fires at the threshold itself             caught
  a mix short by a real share is given to the last class caught
  the L2 term is applied to the bias                   caught
  the L2 setting is ignored                            caught
  the rollback call spends a frame                     caught
  the record hash is keyed                             caught
  a refused promotion is written to the audit log      caught
  init may rewrite the lock                            caught
  the token Secret names another account               caught
  the bandit digest is labeled another version         caught
  the clean trivy reading names another finding        caught
  md5 joins the measured hashes                        caught
  the scan starts beside a name gitleaks exempts       caught
  a unary operator is not read for a condition string  caught
  a setattr handed builtins as an attribute is not a rebinding caught
  a conditional's test is read for a condition string  caught
  a method's arguments are read whatever its receiver  caught
  a .pyd in __pycache__ is not listed as a module      caught
  a mutation-suite git run is handed a shell           caught
  a mutation-suite git run is handed a joined command string caught
  a promotion refused for edited weights is written to the audit log caught
  a promotion refused for a tampered record is written to the audit log caught
  runAsUser 0 is refused on a container only           caught
  the L2 term pushes weights away from zero            caught
  rollback reads the stored weights                    caught
  rollback keeps a clock of its own                    caught
  a refused promotion is kept on the registry          caught
  the half-quieter null-deploy count is not two thirds caught
  the operand of not is read for a condition string    caught
  a conditional's else branch is not read for a condition string caught
  a set is not read for a condition string             caught
  rollback reads the approved-weights table            caught
  the replicated rollback sends a later clock than it is handed caught
  rollback advances a module-level clock               caught
  the audit log keeps a clock of its own               caught
  the canary clock advances after its rollback         caught
  the regions experiment ticks between its rollback and the wait caught
  config_sha is keyed                                  caught
  sha_of salts a list                                  caught
  a lineage refusal is kept in module state            caught
  a refusal is printed                                 caught
  a refusal is kept on the refusal class               caught
  the replicated promotion publishes before the gate   caught
  CI's init may rewrite the lock                       caught
  the token Secret carries a static token              caught
  a second token Secret is declared in another manifest caught
  the bandit run uses another image                    caught
  the suite run splices in arguments from the command line caught
  the suite run is handed a shell executable           caught
  another script imports subprocess                    caught
  the clean trivy reading puts AWS-0017 in another module caught
  an exempt name pattern is dropped from the scan's refusal caught
  the scan can exit before its refusal                 caught
  a module uses md5                                    caught
  a test imports subprocess                            caught
  a raw scanner report is kept in the trivy reading    caught
  the half-quieter rate disagrees with its counts      caught
  the audit chain hash is keyed                        caught
  the L2 step is doubled                               caught
  the walk passes a symlinked folder by                caught
  the symlink check also reads the skipped top-level folders caught
  the symlink check reads only the top level           caught
  os.system is not a process starter                   caught
  os.posix_spawnp is not a process starter             caught
  the process-start scan misses pexpect                caught
  the process-start scan reads no os function          caught
  a test names os.system                               caught
  a test names os.posix_spawnp                         caught
  the wrapped first-table row count is stale           caught
  an acknowledgement of an older state is kept back    caught
  the independent walk ignores pruning                 caught
  the symlink check skips a skipped name at every depth caught
  a pinned launch is accepted whatever it holds        caught
  the launch scan reads each test file as empty        caught
  the launch scan does not count subprocess reads      caught
  an os starter imported by name is not read           caught
  a pinned launch's hash reads only the function's name caught
  a test launches through the sweep module             caught
  state walk skips dunder names                        caught
  state walk reads no signature defaults               caught
  state walk reads no closures                         caught
  state walk reads no class's dictionary               caught
  state walk reads no object attributes                caught
  state walk reads static and class methods by repr    caught
  rollback predicate ignores what registering keeps    caught
  rollback predicate ignores the log at register       caught
  report scan reads no finding lines                   caught
  report scan exempts reader files whole               caught
  report scan has no table heading                     caught
  record predicate checks no child or resealed record  caught
  init predicate reads only an unquoted init           caught
  bandit run read only at a command start              caught
  bandit run read only as docker run                   caught
  BANDIT bound by another command passes               caught
  image assignment may carry a command                 caught
  HERE line may carry a command                        caught
  secret scan expands only a List                      caught
  suite python not pinned                              caught
  six-runs walk skips rebuild folders                  caught
  hashlib handed on passes                             caught
  hmac import passes                                   caught
  getclosurevars may be read past its nonlocals        caught
  getclosurevars may be a value                        caught
  getclosurevars may be imported under another name    caught
  the state walk reads a module handed to it           caught
  the monitor stops alerting after the firing window   caught
  state walk reads no property                         caught
  state walk reads a class only when it names its own module caught
  state walk reads a closure one deep                  caught
  state walk reads what it cannot read as unchanged    caught
  state walk reads a slotted instance by its dictionary caught
  audit predicate drives no rollback through the registry caught
  record predicate reseals no edited link              caught
  report scan reads no SARIF key                       caught
  report scan skips every .terraform                   caught
  six-runs walk skips every .terraform                 caught
  six-runs walk lets an alias, getattr or a string through caught
  six-runs walk lets a script read another module's subprocess caught
  python_bin pinned with its docstring                 caught
  the launch scan reads only tests/                    caught
  the no-state checks read one registry module fewer   caught
  the refusal check lets the error stream through      caught
  the rollback check leaves the tables in place        caught
  no acknowledgement is lost, so a lossy relapse is repaired caught
  the sweep accepts two entries of one name            caught
  the refusal check reads the log without its entries  caught
  the refusal check reads registry attribute names only caught
  the replicated-registry state reads no replica       caught
  the scope check takes any rollback pin set           caught
  the M7 check takes any M7 pin set                    caught
  the M7 check reads no M7 pin                         caught
  the stand-in records no attribute lookup             caught
  the stand-in records no item read                    caught
  the stand-in records no iteration                    caught
  the stand-in records no comparison                   caught
  the stand-in records no hash                         caught
  the stand-in records no string form                  caught
  the rollback check swaps only the models table       caught
  the rollback check lets a table be replaced          caught
  the rollback check reads no sends                    caught
  the tree snapshot reads no modification time         caught
  the tree snapshot reads only sizes                   caught
  the rollback check reads no last return              caught
  the rollback check lets the pointer stay             caught
  the rollback check takes any registry class          caught
  the refusal check takes any registry class           caught
  the M7 check makes no run                            caught
  the M7 run records no direct write                   caught
  the M7 run ignores where a write came from           caught
  the refusal check reads the replicated registry as a truth value caught
  the refusal check reads no sequence                  caught
  the refusal check reads no last sends                caught
  the refusal check lets the registry be swapped       caught
  the refusal check lets the network be swapped        caught
  the tree snapshot skips a results folder             caught
  the rollback check lets the registry be swapped      caught
  the rollback check reads no last sends               caught
  the rollback check counts the entries and reads no clock caught
  the rollback check reads no action                   caught
  the rollback check reads no return value             caught
  the state walk reads only the first registry module  caught
  the write scan reads only attribute names            caught
  the write scan reads no strings                      caught
  the M7 check does not run the write scan             caught
  an os starter imported by name is not found          caught
  the rollback check ignores a use the code caught     caught
  the rollback check swaps the tables after the replicated registry is built caught
  the rollback check reads no network attribute        caught
  the rollback check lets the network be replaced      caught
  the rollback check lets the registry attribute set change caught
  the rollback check reads no log attribute            caught
  the rollback check reads no module state after the call caught
  the rollback check reads no replicated-registry attribute caught
  the rollback check lets the sequence move twice      caught
  the rollback path is not pinned                      caught
  the refusal check reads no stderr                    caught
  the refusal check reads no stdout                    caught
  the refusal check reads no network attribute         caught
  the state walk reads a stand-in as nothing           caught
  the tree snapshot reads no file content              caught
  the tree snapshot records no folder                  caught
  a direct write is published to the regions           caught
  M7 holds the partition for twice its length          caught
  an M7 row reports no dropped messages                caught
  the dataset manifest hashes only the first feature   caught
  the severity knob clamps at 0.85                     caught
  an acknowledgement crosses its link with no latency  caught
  delivery reads the partition of the destination only caught
  sending reads the partition of the destination only  caught
  a delay applies to every region                      caught
  an arrival-order replica ignores an equal sequence   caught
  the control plane stops resending on the first region's acknowledgement only caught
  every region's resend waits on the first region's clock caught
  a replica's acknowledgement reaches the control plane in the frame it is sent caught
  a quote or case pattern inside a substitution leaves the line read caught
  the nodes may run a pinned launch-template version   caught
  the state reader does not read a function's annotations caught
  the state reader does not read a function's type parameters caught
  get_annotations may evaluate its strings             caught
  get_annotations may take more than one argument      caught
  get_annotations may be held as a value               caught

1396 of 1396 caught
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
CHECKED a step further away than the rest. Recomputing M2 takes 187 seconds,
several times longer than any other experiment, so the test that guards this block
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

## M7, the rollback window across regions

```
$ python3 -m experiments.m7_regions
wrote results/m7_regions.json
reproduces M1: one region True, three regions True
latency_sweep:
  latency 0     converge  106  frames   960  relapse 0
  latency 10    converge  106  frames   960  relapse 0
  latency 40    converge  139  frames  1320  relapse 0
  latency 120   converge  221  frames  1920  relapse 0
  latency 240   converge  336  frames  2880  relapse 0
loss_sweep:
  loss 0.1   converge  106  frames   960  relapse 0
  loss 0.3   converge  139  frames  1320  relapse 0
  loss 0.5   converge  130  frames   840  relapse 0
partition_sweep:
  partition 0     converge  106  frames   960  relapse 0
  partition 250   converge  346  frames  1440  relapse 0
  partition 500   converge  586  frames  1920  relapse 0
  partition 1000  converge 1066  frames  2880  relapse 0
  partition 2000  converge 2137  frames  4920  relapse 0
promote_delay_sweep:
  latency  10 delay  60 ordered True  frames   960  relapse    0  replica relapses 0 for 0 frames
  latency  10 delay  60 ordered False frames   960  relapse    0  replica relapses 0 for 0 frames
  latency  10 delay 120 ordered True  frames   960  relapse    0  replica relapses 0 for 0 frames
  latency  10 delay 120 ordered False frames   960  relapse    0  replica relapses 0 for 0 frames
  latency  10 delay 180 ordered True  frames   960  relapse    0  replica relapses 0 for 0 frames
  latency  10 delay 180 ordered False frames   960  relapse    0  replica relapses 1 for 20 frames
  latency  10 delay 360 ordered True  frames   960  relapse    0  replica relapses 0 for 0 frames
  latency  10 delay 360 ordered False frames   960  relapse    0  replica relapses 1 for 20 frames
  latency  10 delay 600 ordered True  frames   960  relapse    0  replica relapses 0 for 0 frames
  latency  10 delay 600 ordered False frames   960  relapse    0  replica relapses 1 for 20 frames
  latency 120 delay  60 ordered True  frames  1920  relapse    0  replica relapses 0 for 0 frames
  latency 120 delay  60 ordered False frames  1920  relapse    0  replica relapses 0 for 0 frames
  latency 120 delay 120 ordered True  frames  1920  relapse    0  replica relapses 0 for 0 frames
  latency 120 delay 120 ordered False frames  1920  relapse    0  replica relapses 0 for 0 frames
  latency 120 delay 180 ordered True  frames  1920  relapse    0  replica relapses 0 for 0 frames
  latency 120 delay 180 ordered False frames  1920  relapse    0  replica relapses 0 for 0 frames
  latency 120 delay 360 ordered True  frames  1920  relapse    0  replica relapses 0 for 0 frames
  latency 120 delay 360 ordered False frames  1920  relapse    0  replica relapses 1 for 10 frames
  latency 120 delay 600 ordered True  frames  1920  relapse    0  replica relapses 0 for 0 frames
  latency 120 delay 600 ordered False frames  2400  relapse  480  replica relapses 1 for 240 frames
```

## Re-deriving every figure in the README

```
$ python3 scripts/check_readme_numbers.py
results/ agrees with its own rows
checked 197 figures against README.md, each one first shown to fail on a wrong value
  (README.md and CLAIMS.md are both read; each figure is held to the one that publishes it)
every derived figure is anchored exactly once in the document that publishes it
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
 terraform/modules/storage/main.tf:28-31
   via terraform/main.tf:17-21 (module.storage)
────────────────────────────────────────
  28 ┌ resource "aws_s3_bucket" "artifacts" {
  29 │   bucket        = "${var.name}-artifacts-${data.aws_caller_identity.current.account_id}"
  30 │   force_destroy = true
  31 └ }
────────────────────────────────────────


== gitleaks: secrets in the history ==
1:20AM INF 1 commits scanned.
1:20AM INF scanned ~1375653 bytes (1.38 MB) in 1.14s
1:20AM INF no leaks found
== gitleaks: secrets in the working tree ==
1:20AM INF scanned ~3949262 bytes (3.95 MB) in 1.09s
1:20AM INF no leaks found
== bandit: python ==
33726 lines of code scanned.
Total issues by severity: low 1518, medium 0, high 0.
By test: B101 x1505, B311 x4, B404 x1, B603 x6, B607 x2.
These three lines are counted from security/bandit_reading.json, the reading
scripts/capture_bandit.py reduces from bandit's JSON report of this tree with
the same image; the command above lists each finding
in full with its source snippets, which are omitted here, and prints no
per-test tally. The categories are explained in SECURITY.md.
```

