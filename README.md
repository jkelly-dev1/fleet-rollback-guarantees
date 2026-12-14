# fleet-rollback-guarantees

A model registry with a rollback button is not the same as being able to roll
back. This measures the difference on a simulated warehouse robot fleet, and
finds that the cost lives in noticing, deciding, and waiting for the fleet to
come back. PRESSING THE BUTTON COSTS NOTHING HERE, AND THAT IS AN ASSUMPTION
OF THE MODEL RATHER THAN A RESULT OF IT: the registry call advances no clock
and uses nothing the registry holds but the pointer it moves and the log it
appends to (none of its tables, the weights' included), so no measurement in
this repository could have found otherwise. What the check behind that reads,
and what it does not, is in the paragraphs that open with WHAT THE TWO
NO-STATE CHECKS READ below. Say it as a bound on the model and the rest of the
sentence stands on its own.

Which of the three dominates is a property of the configuration and not of the
system: on the headline row reversion is the larger half (detect 75 frames,
converge 106), and in the first fleet-size sweep it is larger in three rows of
four. THE SECOND SWEEP THIS REPOSITORY SHIPS DISAGREES, larger in two of four,
and that disagreement is the point of the sentence rather than an exception to
it.

A personal learning project. The figures the deriver knows (every table cell
and the prose figures it lists) are read from shipped files in `results/` and
re-derived by script, and every row of CLAIMS.md names the test that holds it.
Predictions are kept with their outcomes, and the ones the runs refuted are
still here, still refuted. The scanner counts in the security section are the
exception: they come from tools rather than from `results/`, and only
re-running those tools checks them.

What you need for the seven measurements: `python3`, and nothing else. No cloud
account, no credentials, no network, no corpus to download. The scenes are
generated from a seed, so a clone reproduces the same bytes. The test suite
and the mutation sweep want `pytest` and PyYAML 6.0.2, the two manifest
checkers (`scripts/check_infra_claims.py` and `scripts/check_k8s_commands.py`)
want PyYAML 6.0.2, and the two scanning scripts want Docker; none of them is
needed to reproduce a published figure.

## Verify this in about ten minutes

Two commands, no Docker, no network. The first re-runs all seven experiments and
compares the output byte for byte against the files in `results/`; the second
re-derives most of the figures in this README from those files and requires each
one to appear in the sentence or table cell that carries it, exactly once. THE
FIRST IS ALMOST ALL OF THE TEN MINUTES AND THE SECOND IS INSTANT. Measured
here, on a 2.1 GHz Xeon, they took 589 s and 0.3 s. The experiments run on
one core, so the speed of that core sets the time and the core count does not.

`PYTHONPATH=.` IS PART OF THE COMMAND AND NOT DECORATION: `scripts/` is what
lands on `sys.path` when you run a file inside it, so without the prefix the
first line is `ModuleNotFoundError: No module named 'experiments'`.

```
$ PYTHONPATH=. python3 scripts/run_all.py --check
wrote .results_rebuild-1/m1_rollback.json
wrote .results_rebuild-1/m2_monitoring.json
wrote .results_rebuild-1/m3_lineage.json
wrote .results_rebuild-1/m4_reproducibility.json
wrote .results_rebuild-1/m5_governance.json
wrote .results_rebuild-1/m6_canary.json
wrote .results_rebuild-1/m7_regions.json
results/ rebuilds byte-identically from this code

$ python3 scripts/check_readme_numbers.py
results/ agrees with its own rows
checked 197 figures against README.md, each one first shown to fail on a wrong value
  (README.md and CLAIMS.md are both read; each figure is held to the one that publishes it)
every derived figure is anchored exactly once in the document that publishes it
```

WHAT A PASS HERE DOES AND DOES NOT MEAN. It means THE 197 FIGURES THE DERIVER
KNOWS ABOUT were not typed by hand and have not drifted from the code that
produced them. IT DOES NOT COVER EVERY NUMBER ON THIS PAGE. A figure inside a
table row or a sentence the deriver anchors cannot drift; a figure in a
paragraph beside it, such as "360 rather than 240" or "more than three
times", can drift, and the deriver stays green if it does. The suite holds each
section of this page, its derived figures masked, to a pinned SHA-256, so such
an edit fails a test until the pin is taken again; a pin says the text did not
change, not that it is true. SECURITY.md's sections are pinned the same way, with
only the figures the bandit capture rewrites masked, since the bandit tests hold those.

Nor does a pass mean the experiments measure what the prose says they measure.
That is what the claims tables and the mutation suite are for, and they cost
longer than ten minutes. The scanner counts in SECURITY.md are outside both:
they come from tools, not from `results/`.

`python3 -m pytest tests/ -q` is the next step up and takes about ten minutes.
The full mutation sweep, which breaks the code deliberately and requires a
named test to go red for each of 1396 edits, needs a clean checkout and about
two hours at this entry count; it is described under "Running it".

## The one-sentence result

Of the eight paths this simulator implements, 5 reach a robot and 4 of those
bypass the approval gate. Three of the four can put a model on the fleet that
the registry never saw. That eight is a floor and not a census: it counts the
doors this code has, not the doors a platform has. THE EIGHT ARE SCENARIOS
RATHER THAN EIGHT MECHANISMS. The registry has four methods that move the
deployment pointer, and the rows exercise them under different conditions, two
of them being the same rollback call with different arguments.

A second result, from M1: the fleet processed 960 frames on a model whose
person detection had collapsed. The window that produced them was 75 frames to
detect, 50 to decide and 106 to converge.

## The question

On a fleet running a perception model, from the moment a bad model is
promoted to the moment the last robot has stopped running it, how long is the
window, how much work goes through it, and what can the lineage record
afterward prove about what happened?

THE WINDOW IS COUNTED FROM THE PROMOTE AND NOT FROM THE MOMENT THE REGRESSION
BECAME VISIBLE, which is a different and shorter window. The first telemetry
window that can contain a bad-model frame closes after the promote, so a
reader who takes the start point to be "when it became detectable" is reading
a larger figure than the one they have in mind. HOW MUCH LARGER IS NOT
MEASURED HERE: a telemetry window is 25 frames,
so the arithmetic the tree permits gives 50 against the published 75, but
nothing in `results/` carries that alternative start point and no test holds
it.

Seven measurements answer it, and each maps to one of the practices that get
listed as a bullet and rarely as a number.

## The workload, and its honest limit

Each robot replays a deterministic warehouse episode and reports what it saw:
people, pallets and forklifts. The regression is planted in the training
labels, aimed at the person class specifically, because that is the class where
being wrong matters.

There is no robot here. No ROS 2 node, no sensor, no control loop, no hardware.
What this models is the platform layer above a fleet, which is a different
thing and is the thing being measured. The detector is a multiclass logistic
regression in the standard library, and small for a reason: a convolutional
model would add an hour per iteration and move none of the seven numbers.

## M1. The rollback window

The window has three parts, and only two of them are engineering.

| Part | Frames | What sets it |
| --- | --- | --- |
| Detect | 75 | regression size, fleet size, monitor sensitivity |
| Decide | 50 | policy, held fixed here |
| Converge | 106 | poll interval and its phase spread |
| Total | 231 | |

DETECT IS COUNTED FROM THE PROMOTE, not from the first bad frame and not from
the first telemetry window that carries one. Both of those fall after the
promote, so 75 is the larger of the available readings and is the one a
platform can act on: nothing knows when a regression became visible until the
monitor says so.

The fleet processed 960 frames on the bad model. That number, rather than the
elapsed frames, is what the window cost: seconds are a property of the test
rig, and frames are a property of the deployment.

960 IS A STEP FUNCTION AND NOT A SMOOTH COST. Each robot ran the bad model for
exactly one poll interval, so the figure is fleet size times poll interval at
this configuration. It is not insensitive to the decide constant: measured at
the headline configuration, moving decide by twenty frames either way moves
it --

    decide  30  ->   840 frames        decide  50  ->   960 frames
    decide  70  ->  1080 frames

-- so the step is not set by the poll interval alone. The sweep below supports
the poll interval's part; the decide sweep is `decide_sweep` in
`results/m1_rollback.json`, and no other published figure rests on it.

The planted regression dropped person recall by 49.3 points and overall
accuracy by 5.9 points. AN ACCURACY ALERT IS NOT MEASURED HERE AND THIS IS NOT
A CLAIM THAT ONE WOULD NOT HAVE FIRED. The monitor watches the rate at which
people are reported per object looked at, because that is the field the fleet
telemetry carries; no experiment runs a monitor on accuracy, so nothing in
`results/` says when such an alert would fire. What the two figures show is
the RATIO: recall moved about eight times further than accuracy here, and
several times further at every dataset seed tried. That ratio makes a headline
accuracy number a poor instrument for this failure. At 5.9 points a
three-sigma accuracy monitor might well have fired, and this document does not
claim otherwise.

Those four numbers are one fleet size. Detection and convergence answer to
different things, so the sweep ships beside the headline rather than under it.
Same regression at the same severity, one knob moved:

| Robots | Detect | Converge | Ratio | Frames |
| --- | --- | --- | --- | --- |
| 2 | 125 | 109 | 1.15 | 360 |
| 4 | 75 | 85 | 0.88 | 480 |
| 8 | 75 | 106 | 0.71 | 960 |
| 16 | 75 | 115 | 0.65 | 1920 |

Convergence is set by the last robot to poll, and IN THIS TABLE it grows with
the fleet from four robots up. It does not grow from two to four, and that is
not noise: the rollback command lands at whatever point in the poll cycle the
alert put it, and a command issued just after a robot polled waits nearly a
whole interval for that robot. Convergence answers to the phase of the command
as well as to the size of the fleet. Detection is flat across three of the
four rows here and slower on the smallest fleet, which fills a telemetry
window from fewer robots.

NEITHER OF THOSE TWO SHAPES SURVIVES THE SECOND SEED, AND THE SECOND SEED IS
PUBLISHED A FEW ROWS DOWN. There convergence FALLS from four robots to eight
before rising again, and detection is not flat at all; it never rises from one
row to the next and falls overall, so the smallest fleet is the slowest and
the largest the fastest. Read both paragraphs as descriptions of their own
table. The mechanism (phase and last-poller) is what the two tables share; the
ORDERING is not, and a sentence that gives a mechanism is not thereby entitled
to the ordering one draw of it produced. The ratio crosses one between two
robots and four, and which side of it a reader lands on is a property of the
row and not of the system.

THE CROSSING POINT IS A PROPERTY OF THE FLEET SEED AS WELL AS OF THE FLEET
SIZE, and the sweep is run twice for that reason. The same four sizes on a
second seed:

| Robots | Detect | Converge | Ratio | Frames |
| --- | --- | --- | --- | --- |
| 2 | 125 | 109 | 1.15 | 360 |
| 4 | 125 | 109 | 1.15 | 720 |
| 8 | 75 | 106 | 0.71 | 960 |
| 16 | 50 | 112 | 0.45 | 1440 |

Four robots changes sides. The direction reverses somewhere between a small
fleet and a large one on both seeds, and exactly where is not a figure this
repository has earned. A reader who needs the crossing point needs more seeds
than two.

THE FRAMES COLUMN IS WHAT THE ROW COST, and the headline publishes that
column. Detect and converge say how long the window was; frames say how much
work the fleet did inside it. Read down that column and the step function
above is visible: 480, 960 and 1920 are four, eight and sixteen robots each
running the bad model for exactly one poll interval, and the two robot row is
360 rather than 240 because detect and decide together overrun one interval at
that size.

## The poll interval, the knob the headline answers to

The Converge row above answers to the poll interval. Same regression, same
severity, eight robots, one knob:

| Poll | Detect | Converge | Frames | Frames / (N x poll) |
| --- | --- | --- | --- | --- |
| 30 | 50 | 28 | 810 | 3.375 |
| 60 | 75 | 59 | 1020 | 2.125 |
| 120 | 75 | 106 | 960 | 1.000 |
| 240 | 175 | 229 | 1920 | 1.000 |
| 480 | 125 | 479 | 2400 | 0.625 |

THE LAST COLUMN IS THE MODEL, AND IT HOLDS AT TWO OF THESE FIVE INTERVALS, on
this table's one fleet seed. On the two other fleet seeds this repository uses
it holds at one interval and at none; what holds on all of them is that the
slowest poll costs less than the model predicts. A ratio of 1.000 is every
robot running the bad model for exactly one interval, which is what "fleet
size times poll interval" means. Above 1.000 the fleet paid more than that,
because detect and decide together no longer fit inside one interval; at 30
frames they overrun it by more than three times.

BELOW 1.000 IS THE ROW WORTH THE SWEEP. At 480 the cost is 0.625 of the
model's prediction, because robots that had not polled since before the
rollback never picked the bad model up at all. A SLOW POLL IS AN ACCIDENTAL
STAGED ROLLOUT: it reaches fewer robots before the recall lands, and the ones
it misses cost nothing. That is the same mechanism a canary is built to
provide, arriving here as a side effect of a latency setting.

AND THE DIRECTION REVERSES ACROSS THIS KNOB TOO, further than it does across
fleet size: the ratio runs from 1.79 at a 30-frame poll to 0.26 at 480. The
detect-versus-converge question does not have an answer that is a property of
the system, and this is the cleanest statement of that in the repository: one
knob, one column, both directions.

## M2. What the monitor catches, and what it costs

Catch rate and false alarm rate go in adjacent columns. A monitor that fires on
every deploy detects everything and is switched off within a week, so its catch
rate alone is not a result. The false alarm rate is measured on a deploy that
changes nothing: the same weights re-registered under a new version.

THE BASELINE IS FITTED ONLY ON WINDOWS THE WHOLE FLEET CONTRIBUTED TO. Robots
pick a model up at their own poll phase, so the windows just after a rollout
hold part of the fleet and are wider than the steady state. Fitting through
them inflates the standard deviation, and since the threshold is the mean
minus k standard deviations, a wider baseline is a looser alert. The baseline
has to describe the fleet the monitor will actually watch.

A FLEET CAN ACTUALLY PRODUCE THIS STATISTIC, which is people reported per
object looked at. It is not recall. Recall needs the true number of people in
every production frame, and a fleet that had those labels would not need a
monitor. The simulator knows the truth and the monitor is not allowed to read
it.

THE ALERT RULE HAS A SECOND HALF. A window below mean minus k sigma is NOT an
alert on its own: the monitor the experiments use requires TWO CONSECUTIVE
windows below the threshold before it fires, so a single dip is absorbed. That
is why the false-alarm column can be a count of zero rather than a small
number, and it is also why every detection latency here carries at least one
window of hysteresis that a reader computing one from the threshold alone
would not predict. The requirement is not a free choice made for this
document: `scripts/check_readme_numbers.py` re-derives the rates below from
`results/`, and a monitor that fired on the first dip would move them.

Overall catch rate 78.5 percent, overall false alarm rate 0.0 percent.

THAT FALSE ALARM RATE IS ZERO ALERTS IN 48 TRIALS, which is a count and not a
rate. The same 48 trials were re-run on three other fleet seeds and returned
no alert at all on 2 of 3 of them, and one alert on the remaining one. Read the figure
as evidence the monitor is not firing constantly, not as a rate known to a
tenth of a percent.

WHAT THE LABELS WOULD HAVE BEEN WORTH, measured instead of guessed. The same
trials, at the same seeds, watched with recall instead:

| Statistic | Available on a fleet | Catch rate | False alarms in 48 |
| --- | --- | --- | --- |
| people reported per object | yes | 78.5 | 0 |
| recall, from ground truth | no | 80.6 | 1 |

The oracle catches 2.1 points more. It also raised a false alarm where the
deployable statistic raised none, but that is one event against zero in 48
trials and the reseeds put one on the deployable side too, so the false-alarm
column separates these two statistics by nothing that 48 trials can resolve.
THE CATCH-RATE GAP IS NOT BETTER RESOLVED. Read cell by cell rather than as a
total, the oracle wins four cells and LOSES three; the whole gap is a handful
of alerts spread over twenty-four cells. Reseed the lightest row alone and its
count moves further between seeds than the gap moves between the two
statistics. So the honest reading is that labels are worth something and this
grid cannot say how much, the same verdict the false-alarm column gets and no
stronger one.

THE ORACLE ROW COUNTS HITS AND NOT PREDICTIONS, which is what makes it
recall. A person prediction on a pallet is a prediction and is not a person
found, so dividing every PERSON prediction by the people who were really
there gives (TP + FP) / P. That quantity is not recall and is not bounded by
one, and a monitor watching it would read a model that over-predicts people
as a model that is finding them. The numerator here is predictions that were
right, so the column is the recall the table says it is.

WHAT THIS COMPARISON IS FOR, given that. A monitoring result nobody can
reproduce on a fleet is not a monitoring result, so the deployable column is
published beside the oracle one.
Those 2.1 points of catch rate are what the labels were worth here, on this
workload, under this monitor. It is not a general price for supervision.

The aggregate hides the finding, which is that detectability depends on fleet
size and not only on how bad the model is. At a light regression, person recall
down 5.4 points, alerts out of twelve trials:

| Robots | Alerts |
| --- | --- |
| 2 | 2 |
| 4 | 2 |
| 8 | 10 |
| 16 | 12 |

SIZE HERE IS THE CORRUPTED-LABEL FRACTION AND NOT THE RECALL DROP, and the two
do not scale together: doubling the fraction nearly triples the recall drop,
to 15.2 points, and tripling the fraction costs 29.8. At a regression three
times that size every fleet size catches it in all 12 trials at this grid's
fleet seeds, and that size is three tenths of the labels rather than one
tenth. At twice that size the two-robot fleet still only manages 7. READ IN
POINTS OF RECALL INSTEAD, "three times" would be a cell this grid does not
have, and the nearest one it does have is caught by two robots in 7 of 12
rather than in all 12. A MISS HERE IS NO ALERT WITHIN THE WATCH, twenty-four
windows after the deploy, and not an alert that never comes: run on past the
watch, as M1 does, some of those trials alert later. Within the watch the small
fleet is missing a real one in 10 of 12 trials, because a handful of robots do
not average out to a stable baseline.

THESE ARE TWELVE TRIALS PER CELL, so the ordering is the result and the
individual counts are point estimates from a small sample. The climb with
fleet size is monotone on 3 of 3 reseeds and the figures under it move a long
way:

| Fleet seed | 2 | 4 | 8 | 16 |
| --- | --- | --- | --- | --- |
| 50000 | 0 | 5 | 6 | 12 |
| 62000 | 2 | 3 | 7 | 11 |
| 74000 | 0 | 0 | 7 | 10 |

Alerts out of twelve, at the same light regression. Two robots reads 0 to 2
depending on the seed, and the ordering never breaks. The ordering is the
result and the cell is not.

### What the threshold is worth, which is more than the labels

Every M2 figure above is measured at one monitor setting, `k_sigma = 3.0`, and
the sentence "under this monitor" carries all of it. A catch rate is as much a
property of the threshold as of the statistic, so the threshold is swept here
the way the fleet seed is swept. The sweep covers the null column and the
light column, every fleet size, twelve trials each, at four values of k.

| k | Null deploys that alerted | Light regressions caught |
| --- | --- | --- |
| 2.0 | 3 | 41 |
| 2.5 | 0 | 36 |
| 3.0 | 0 | 26 |
| 4.0 | 0 | 15 |

k = 2.5 STRICTLY DOMINATES THE PUBLISHED 3.0 ON THIS GRID: the same zero false
alarms in 48 null deploys, and 36 of 48 light regressions caught against 26.
`results/m2_monitoring.json` records which thresholds dominate the published
one in a field of its own, so this paragraph goes red rather than stale if
that stops being true.

"FREE" IS TRUE OF THE STATIONARY NULL COLUMN AND THE NEXT SUBSECTION IS THE
ARGUMENT THAT THAT COLUMN IS THE FRAGILE ONE. The zero false alarms both
thresholds show are measured on a fleet whose person rate holds still.
Measured at a drifting one, 2.5 is worse in both directions: 38 of 48 null
deploys alert at a -0.50 drift against 32 at k = 3.0, and 20 against 14 at
-0.25. THAT IS WHY 3.0 IS STILL WHAT THIS REPOSITORY PUBLISHES: the domination
is real on the grid it was measured on, and the grid holds one thing a
warehouse does not.

WHAT THIS COSTS THE COMPARISON ABOVE. The oracle column is measured at 3.0 and
the deployable column is measured at 3.0, and the gap between them is 2.1
points of catch rate. Moving one knob on the deployable statistic is worth ten
of 48 at the light regression, so the two columns being compared are not on
the same frontier, and "what the labels were worth" is really "what the labels
were worth AT THIS THRESHOLD". The sentence stands; its scope is narrower than
it reads.

READ THE COLUMNS TOGETHER AND NOT SEPARATELY. Catch rate rises monotonically
as k falls, so the catch column alone recommends the loosest monitor on the
list. The null column is what makes that a trade: at k = 2.0 the monitor
catches 41 of 48 and starts firing on deploys that changed nothing, which is
the failure the whole experiment exists to price.

AND THE LIGHT REGRESSION IS WHERE THIS MATTERS, and so the sweep is measured
there. At three tenths of the labels every fleet size catches the regression
in all twelve trials at 3.0, and no threshold can improve on all twelve. The
knob buys nothing on the easy cases and ten of 48 on the hard ones.

### The false-alarm column is a property of a fleet that holds still

Zero alerts in 48 null deploys is the figure that makes the catch rate mean
anything, and it is measured on a fleet that replays a fixed episode drawn
from a fixed class mix. A monitor fitted on twelve windows of that sees the
same distribution forever. A real warehouse's person rate moves with the
shift, the aisle and the hour.

The same null deploy (the same weights re-registered under a new version, so
every alert is still spurious by construction) on a fleet whose person rate
drifts across the episode:

| Person-rate drift | Null deploys that alerted |
| --- | --- |
| -0.50 | 32 |
| -0.25 | 14 |
| +0.00 | 0 |
| +0.25 | 0 |
| +0.50 | 0 |

ON A FLEET WHOSE EPISODE QUIETENS BY HALF, THE MONITOR FIRES ON TWO THIRDS OF
DEPLOYS THAT CHANGED NOTHING. At a quarter it fires on 14 of 48. The published zero is
not wrong; it is measured under the most favourable assumption this simulator
can make, and the column that makes the catch rate mean anything is the column
that assumption protects.

THE UPWARD ROWS ARE ZERO FOR A REASON, AND IT IS NOT ROBUSTNESS. The monitor
alerts when the person rate falls BELOW mean minus k sigma, so a fleet whose
person rate rises moves away from the alert condition and cannot false-alarm
however far it goes. A sweep over upward drift alone therefore reads zero at
every magnitude, and zero read that way is not evidence that the baseline is
sound; it is evidence that the sweep was pointed away from the only direction
in which this monitor can be wrong. THE NEGATIVE ROWS ARE THE MEASUREMENT; the
non-negative ones are the control that shows the column is not stuck at zero.

WHAT THIS IS NOT. The drift here is synthetic and linear across each robot's
replay episode. A trial can end before a robot reaches the end of its
episode, and a robot that plays past the end starts the episode again, so the
share of the drift a robot reaches can fall short of the full drift. No claim is made
that a warehouse drifts by half a shift or at all. What the column shows is
SENSITIVITY: how much of the published zero is the monitor and how much is the
simulator holding still. A reader deciding whether to trust a three-sigma
person-rate monitor on a real fleet needs that number.

## M3. Whether the lineage record can detect its own rot

Two different questions, and a record that answers one is often assumed to
answer both.

Three attackers, each a strictly stronger version of the one before, and the
row where detection stops is the result.

| The attacker | Edits a field and | Tampering caught |
| --- | --- | --- |
| careless | leaves every hash alone | 8 of 8 |
| recomputes | recomputes the record hash | 2 of 8 |
| thorough | recomputes every hash the record carries | 1 of 8 |

A record detects an attacker who forgets a step. Against one who does not, it
is not evidence.

THE DENOMINATOR IS THE FIRST RESULT. Five links are what the gate requires,
and it is easy to read that five as the record's attack surface. Eight content
fields are what the record carries, so a hash scoped to the gate's list WOULD
leave three of them with nothing to disagree when they are edited. This hash
is not scoped that way. It covers all eight, so editing `config`, `metrics` or
`parent` without recomputing it is caught, and the three are named here
because scoping it to the gate's list is the mistake the design avoids. Two of
those three are what M4 reads when it rebuilds a model from the record.

THE TWO EDITS THE MIDDLE ATTACKER IS STILL CAUGHT ON are `config` and `config_sha`. The
record stores a value and, separately, a hash of that value, so comparing the
pair is a second check that does not depend on the first. A single hash over
everything is defeated by recomputing it once; the pair has to be defeated
twice.

ONE LINE OF THE ATTACKER'S CODE IS ALL THAT REDUNDANCY BUYS. Both hashes are
unkeyed SHA-256 over values the editor already holds. The thorough attacker
recomputes the second one and walks an edited training config past the
record, and past the gate when the edit is made before approval: an approval
binds the record's hash, so `admit` refuses a record edited after it. The only
edit left standing is an edit to `config_sha`
itself, which changes nothing an attacker wants changed. An experiment that
stopped at the middle attacker would have published 2 of 8 and left the reader
to assume the third column was worse rather than empty. Nothing inside a
record the editor can rewrite fixes this; a key the editor does not hold is a
different design, and this repository has not built one.

Drift in the world the record describes is a separate matter. With the dataset,
the code and the artifact all retained, 3 of 3 breaks are caught. With the
dataset dropped, which is the common retention policy because datasets are the
expensive thing to keep, 2 of 3. The link that goes blind is the dataset.

THE TWO HALVES ARE INDEPENDENT ONLY AGAINST AN ATTACKER WHO HOLDS ONE SIDE.
Somebody able to rewrite a stored record can usually also write the artifact
store the record points at. Rewriting both together, so the record names the
dataset that is now there, is caught 0 of 4 times: the record hashes to what
it says, the config matches its own hash, and all three retained links agree
with the world. Neither check is wrong. The record faithfully describes what
is present, and what is present was chosen by the attacker. Drift detection
reads as a second line of defense and is the same line seen from the other
end, which is the part of P2 this repository did not predict.

EVERY LINK IS CHECKED ON EVERY RUN, not only the one that moved, and the links
that did not move are reported as drift 0 of 12 times. Without those rows the drift
column need never compare anything: a check answering "this link was retained"
produces the identical table to one answering "this link was retained and
disagrees".

## M4. Rebuilding a model from its record

The trainer is pure standard library, single threaded and seeded, so
determinism is available and the question is entirely about what the record
carries.

THE RETAINED ROW TRAINS ON THE ROWS THE ORIGINAL TRAINED ON, handed back by
the builder rather than regenerated from the seed. Regenerating them would
make this the recipe row under a second name, and the two would agree for a
reason that has nothing to do with retention.

| Record contains | Rebuild is bit-identical |
| --- | --- |
| dataset retained alongside | yes |
| a recipe, seeds and transformations | yes |
| a manifest hash only | only when the record omits nothing |

THE FIRST TWO ROWS ARE RECORD SHAPES THIS REPOSITORY'S RECORD DOES NOT HAVE.
`registry.lineage.make` carries a dataset manifest, a code hash, a config and
its hash, a container digest, an artifact hash, metrics and a parent: there is
no recipe field and no retained dataset. The recipe row therefore trains from
the module's own seed constants and the retained row from the rows the builder
handed back, because those are what a record of that shape WOULD have
supplied. Only the third row is a rebuild from what this system actually
stores, and so it is the only one whose answer is conditional.

WHAT "BIT-IDENTICAL" IS MEASURED ON, because the word claims more than any
mechanism can. The comparison is `trainer.model.artifact_sha`, which hashes
the weights SERIALIZED WITH EACH VALUE ROUNDED TO 12 DECIMAL PLACES. Two
models whose weights round to the same values hash equal and are reported
bit-identical, so a difference below the twelfth place can go unseen. Rounding
is not a tolerance, though: two values far closer than that but on either side
of a rounding boundary hash differently. A different summation order over the
same batch is enough to produce a pair of either kind, because it changes the
last bits without changing the arithmetic. At the shipped seeds the raw floats are equal too, so nothing
published here rests on the rounding; but the check cannot see below it, and a
sentence claiming otherwise would be describing a stronger instrument than
this one.

A manifest proves which data was used and cannot regenerate it. On the clean
run the manifest-only rebuild was bit-identical, because there was nothing the
record had left out; the row above fails on the run where there was. The
rebuild from a manifest-only record of the corrupted model produced a model
whose person recall was 0.493 HIGHER than the model that had actually been
live, because the record never said a corruption step happened. The manifest
mismatch is detected, so the platform knows the rebuild is wrong. It still
cannot produce the right one.

## M5. The paths that reach a robot

Eight implemented, 5 reach the fleet, and of those 1 goes through the gate.

WHAT THIS COUNT IS AND IS NOT. These are the paths the simulator has, which is a
floor on the paths a platform has. A deployment controller, a robot that caches
a model across a restart and a second registry that keeps approvals of its own
are all doors this code does not model. (M7's regional replicas start from the
one registry's pointer and are sent it when a promote or a rollback goes through
the replicated registry, and are measured there. A write that goes around it
afterwards reaches them only by a resend still pending, and M7 makes no such
write: the check behind that holds the source of `experiments/m7_regions.py`,
`experiments/m1_rollback.py`, `experiments/common.py` and `fleet/robot.py` to
pinned SHA-256s and counts the registry writes, the other stores of the
registry's pointer and the reads at the replicas one M7 run makes.) An artifact
store whose bytes can be replaced under an unchanged version string IS modeled,
because `register` rebinds `models[version]` and nothing stops it: an approval
recorded against the version string alone would then admit weights no approver
saw. `approve` records the lineage record's hash and a hash of the stored
weights, and `admit` refuses a version where either has moved since, so on the
promote path that door is closed rather than absent. `rollback` checks nothing
(below), so an approved version re-registered with other weights still reaches
the fleet by rolling back to it.

Read the ratio as "of the doors modeled here". The finding that survives a
complete enumeration is not the count; it is that an application-level gate is
bypassable whenever another principal can write the deployment state, and none
of the unmodeled doors named above passes through this gate, so adding them
can only make the ratio worse.

| Path | Reaches fleet | Gated | Audited | Deletion caught | Truncation caught | Log entries |
| --- | --- | --- | --- | --- | --- | --- |
| promote, approved | yes | yes | yes | yes | no | 3 |
| promote, not approved | no | yes | no | no | no | 1 |
| promote, lineage incomplete | no | yes | no | yes | no | 2 |
| rollback, deliberate bypass | yes | no | yes | yes | no | 7 |
| rollback to an unregistered version | yes | no | yes | yes | no | 4 |
| direct write to pointer | yes | no | yes | no | no | 1 |
| direct write, log not written | yes | no | no | no | no | 0 |
| delete an audit entry | no | no | no | yes | no | |

WHAT "REACHES THE FLEET" MEANS IN THIS COLUMN: the deployment pointer moves
and every robot adopts the version string it names. THERE IS NO ARTIFACT FETCH
IN THIS SIMULATOR: a robot does not pull bytes from the registry, and the
experiment's loader supplies weights for whatever name arrives. So the three
ungated rows demonstrate that a name the registry never registered propagates
to every robot; they do not demonstrate that particular bytes did. On a
platform where the name selects the bytes those are one door, and the half
this code models is the half an application-level gate is supposed to hold.

A REFUSED PROMOTION IS NOT RECORDED IN THE REGISTRY, ITS LOG OR THE TREE, which
is what the `no` entries on the two promote rows of the Audited column mean.
`promote` consults the gate before it appends, so an attempt the gate turns
away writes nothing the check behind this sentence reads: the registry logs
what succeeded and is silent about what was stopped. What those two rows
carry is the `register` that set each attempt up, and on the second row the
`approve` that preceded the refusal as well. Reading either as evidence the
attempt was audited is exactly the misreading this column exists to prevent,
and the second row is the sharper case: the approval is in the log and the refusal that followed it is
not.

WHAT THE TWO NO-STATE CHECKS READ. The check behind the rollback sentence at
the top holds the source of `registry/store.py`, `registry/audit.py`,
`registry/replicated.py` and `fleet/network.py` to pinned SHA-256s, so any
code edit to one of them fails it until the pins are taken again. Before the
replicated registry is built it swaps each table the registry holds for a
stand-in that holds nothing and records each attribute lookup, item use,
length, iteration, comparison, hash or string form made on it, and the call
fails the check if any was made, even one the code caught. It checks that the
call adds, drops and replaces no attribute of the registry but the pointer.

Both it and the check behind the refusal compare, before and after the call,
the attributes of the audit log, of the replicated registry and of its
network, read by value at every depth, and the module and class state of
`registry/store.py`, `registry/audit.py`, `registry/lineage.py`,
`registry/replicated.py` and `fleet/network.py`, on a registry and a log of
the classes those files define; the log's entries and the replicated
registry's send counters are checked to move exactly as stated. The refusal's
check also compares every attribute of the registry by value, each folder in
the tree and its modification time, each file's size, SHA-256 and modification
time, and what was written to `sys.stdout` and `sys.stderr`. A value neither
check can read by value, such as a generator, a slotted object or a bound
method, fails the check and does not pass it.

Every function and method that those five files and the four files the M7
check pins define at their top level or in their top-level classes is checked
to be a plain function carrying the code compiled from its own file and its
module's globals; each function, class and module held under a name those
files or their top-level classes bind is checked to be the object that name
held when tests/conftest.py first imported them, when no test module and no
other module of this repository was loaded (code that runs before that record,
pytest and tests/conftest.py's own bytecode among it, is outside what the
record can see); and no function, class or module is held under any other name
of theirs or added beside them; and each of their modules is checked to be of
the type it had then. So a function or class replaced, added or removed at run
time by code anywhere, and still in place when the check runs, fails that
check; one put back before the check runs is not seen. Its defaults and the
functions nested inside it are not compared. Every module of this repository
that those nine files import, directly or through another, is held to a pinned
SHA-256 of its source, so a code edit to one of them fails that check until
the pins are taken again. They do not read stack frames, objects reachable
only through the garbage collector, the state of any other module, the code or
docstring of a function they hold, `terraform/.terraform` or anything named
`.venv`, `.git`, `__pycache__`, `.pytest_cache` or `.results_rebuild*`, output
written past `sys.stdout` and `sys.stderr`, or another process, so state kept
in one of those would pass both checks.

Nothing here argues the gate should let a refusal through. An audit trail that
records only successes cannot answer "who tried", and "who tried" is the
question an incident asks first.

BOTH DELETION COLUMNS ARE MEASURED BY DELETING AN ENTRY AND READING
`verify()`, AND THEY ARE DIFFERENT QUESTIONS. A chain is walked forward and
each entry is checked against the one before it, so a deletion is caught by
the entry that FOLLOWED it. The first column deletes an entry that has a
successor and three rows say no, every one of them a log too short to have
one. The second column deletes the NEWEST entry, and every row says no.

THE SECOND COLUMN IS THE RESULT, AND IT IS UNIFORM FOR A REASON. The newest
entry has nothing behind it to disagree, so cutting a log short is invisible
at any length:

| Log entries | Deleting an entry that has a successor | Deleting the newest |
| --- | --- | --- |
| 1 | no successor exists | not caught |
| 2 | caught | not caught |
| 3 | caught | not caught |
| 8 | caught | not caught |

Interior deletions are caught 3 of 3 times and truncations 0 of 4. THOSE ROWS
MODEL AN ATTACKER WHO DELETES AND DOES NOT RE-APPEND, and they measure nothing
else. A hash chain proves that the entries it still holds form an unbroken
chain. It does not prove they are the entries it was given: the hashes are
unkeyed SHA-256 over values any writer holds, so a writer who rebuilds the log
entry by entry can drop an interior record, or add one that was never written,
and `verify` returns clean with the sequence numbers contiguous. It says
nothing about how many it was given. An incident responder who wants the last
hour gone does not edit the log, and does not need to.

CLOSING THAT NEEDS SOMETHING OUTSIDE THE LOG, which is the honest shape of the
finding and is not built here. A periodically published head hash, a
write-once store, or a signed heartbeat that records the length would each
turn truncation into a visible gap. All three work by putting a copy of the
chain's tip somewhere the writer cannot reach, and the log in this repository
has no such place.

The direct write to the pointer is the case that matters, because it reaches
the fleet. Its single audit entry is the only record of the write, and it can
be deleted either way: as an interior entry there is no successor to notice,
and as the newest entry there never would be.

ONE OF THESE IS THE DESIGN AND THE ROW BELOW IT IS NOT. Rollback skips the
approval gate by intent: requiring approval to return to an already approved
version is how an outage gets extended by a meeting, and the audit entry
records that the gate was skipped and why. But `rollback` checks nothing at
all, so the same call accepts a version the registry has never seen. There is
no trade in that, only the absence of one, and it makes rollback the third
ungated path carrying an unknown model rather than the safe one. A registry
that wanted the trade and not the hole would require the rollback target to
have been admitted at some point, which is a check this code does not have and
a real one should.

The direct writes are the other kind. A direct write to the pointer is roughly
what `kubectl set image` does to a workload, and no gate inside this registry
can stop either. A control outside it can stop one: the permission system, an
admission policy, a signed-artifact check. None of those is modeled here. The
analogy is not exact: `kubectl` goes through the Kubernetes API and is subject
to its RBAC, its admission controllers and its own audit log, none of which
this simulator has.

WHAT THIS REPOSITORY HAS ACTUALLY ESTABLISHED ABOUT THAT IS SMALLER THAN THE
SENTENCE WANTS TO BE. The trainer role in `terraform/modules/identity` is
written to withhold the desired-version attribute, using a
`dynamodb:Attributes` condition on its write action. That policy has never
been applied to an account, so what is checked is that it parses and conforms
to the provider schema. Whether AWS enforces that condition the way the policy
intends is a question only an apply can answer, and this repository has not
asked it. The M5 table above measures the application-level gate. The IAM half
is a claim with a design behind it and no measurement.

The last row repays sitting with. Deleting an audit entry from the middle of a
chain is caught, at the entry that FOLLOWED the deleted one, because a
deletion leaves no trace of itself. It is caught only in the one case where
the deleter does not rebuild the chain behind it. Deleting the newest entry is
not caught at all, at any length, and that is the deletion somebody has a
motive to perform.

## M6. What a staged rollout buys, and at what size

M1 says the cost of a bad deploy is roughly fleet size times poll interval. The
obvious way to pay less is to give the candidate to a few robots first and
watch those. P6 says the opposite thing about the same robots: a monitor
fitted on a handful of them has a wider baseline and a looser threshold, so it
misses what a big fleet catches. The canary small enough to be cheap is the
fleet too small to see, and M6 measures where that trade lands for this
workload.

Sixteen robots, poll every 120 frames, `k = 3.0`. A canary of 1, 2, 4 or 8
takes the candidate; the rest stay on the incumbent. A monitor fitted on the
healthy canary watches it alone for twelve windows. If it alerts, the deploy
is rolled back and the regression never leaves the canary. If the soak ends
without an alert, the candidate goes to everybody and a second monitor, fitted
on the healthy full fleet before any of this, watches for twenty-four windows
more.

Three seeds per cell, the same three M1's blank-cell sweep uses. Every alert,
in either phase, is followed by M1's 50-frame decide step before the rollback,
so a cost here and a no-canary cost from M1 are taken under the same protocol.
A robot's episode repeats, so in M6's full-fleet watch and in M1's watch alike, a
watch that runs long enough re-reads frames its baseline was fitted on.

| Severity | 1 robot | 2 | 4 | 8 |
| --- | --- | --- | --- | --- |
| 0.10 | 0 of 3 | 1 of 3 | 1 of 3 | 0 of 3 |
| 0.20 | 0 of 3 | 2 of 3 | 3 of 3 | 3 of 3 |
| 0.40 | 3 of 3 | 3 of 3 | 3 of 3 | 3 of 3 |

That is caught in the canary phase in 22 of 36 trials. The severity axis does
what M2 and M1 both predict: at 0.40 every canary size catches it every time,
and the 0.10 row above is nearly empty: at that severity most trials walk
straight past the soak and into the fleet. The row is the figure; no count of
it is repeated here, because a number in prose beside a table it is derived
from is a second copy that can go stale on its own.

THE SIZE AXIS DOES NOT MOVE MONOTONICALLY AND THE RESULT REPORTS THAT RATHER
THAN SMOOTHING IT. Summed down the columns the catches are 3, 6, 7 and 6 of 9,
so the largest canary is not the best one here. Three seeds a cell is not a
distribution and the honest reading is that the size axis is inside the noise
at this grid, not that 4 beats 8. The value `catch_rises_with_canary_size` in
`results/m6_canary.json` is what the code computed from those four numbers,
and it is `false`.

The cost side is the half that changes what the experiment is for. Median
frames the whole fleet ran on the bad model, per cell:

| Severity | 1 robot | 2 | 4 | 8 |
| --- | --- | --- | --- | --- |
| 0.10 | 4560 | 4800 | 5520 | 6720 |
| 0.20 | 2640 | 600 | 840 | 1560 |
| 0.40 | 120 | 360 | 600 | 1200 |

A STAGED ROLLOUT CAN COST MORE THAN NO STAGING AT ALL, AND THE TOP ROW IS THAT
CASE, measured against the no-canary cost at the same severity. M1's
fleet-size sweep puts sixteen robots at 1920 frames with no canary at all AT
SEVERITY 0.40, and the canary of one gets that same regression for 120. The
top row of this grid is severity 0.10, and the no-canary cost AT 0.10 is
roughly two-thirds higher than 1920, measured on the same three seeds this
grid uses. On medians the row exceeds it. THE MECHANISM IS NOT THAT A CANARY
ALWAYS ADDS ITS SOAK TO THE FULL-FLEET DETECTION: the canary of one is cheaper
than no staging on one of the three seeds. What the row shows is that a soak
too short to catch a light regression can add delay whose only product is more
frames on the bad model, ON THE MEDIAN and not on every draw.

Across the grid that separation is what the two medians say: where the canary
caught it in every seed the fleet ran a median of 660 frames on the bad model,
and where it escaped at least once, the median is 3960 frames. The ratio is
not a property of canaries. It is the same severity dependence M2 reports,
arriving through a different door: a rollout stage is worth what the monitor
watching it can see, and against the regression the monitor cannot see, the
stage is pure latency.

LIMITS OF THIS RESULT. The registry in this repository has ONE pointer, so a
real staged rollout is not something it can express; the canary is imposed by
the experiment handing each robot its own target and the registry never knows
two versions are live. M5 is the experiment about how few pointers that is.
The soak length is fixed at twelve windows and never tuned, and a longer soak
is the obvious knob to try on the 0.10 row, and it is not measured here. And
every figure above is three seeds at one workload.

## M7. The rollback window across regions

M1 has one registry, and every robot reads the pointer in the frame it moves.
A fleet in more than one place does not work that way. Each region reads its
own copy of the pointer, and the copy reaches it over a network that is slow,
loses messages and is sometimes cut. M7 runs M1's scenario on that fleet: the
eight robots split over three regions, robot `i` in region `i mod 3`, so the
last region holds two of them. The control plane keeps the one registry and
its gate, and sends each change to every region with a sequence number. A
region acknowledges the sequence it holds, and the control plane resends
every 30 frames to any region whose acknowledgement is behind.

THE NETWORK IS A SIMULATION, ON THE FLEET'S OWN FRAME CLOCK, AND IT IS SEEDED,
so every row below replays exactly. These are simulated regions on one host.
Nothing here is a measurement of a real network; the figures are properties of
this model of one.

Before any fault is added, the replicated fleet has to be M1's fleet. With no
latency and no faults it reproduces M1's window and frame count exactly, in
one region: yes, and in three regions: yes.
Every row after that adds one fault.

Latency, the same one-way figure on every link:

| One-way latency | Converge | Frames |
| --- | --- | --- |
| 0 | 106 | 960 |
| 10 | 106 | 960 |
| 40 | 139 | 1320 |
| 120 | 221 | 1920 |
| 240 | 336 | 2880 |

The fleet pays for latency in frames on the bad model, and the table is the
figure.

A partition: the last region is cut off at the moment of the rollback, for the
number of frames shown, with 10-frame links:

| Partition | Converge | Frames |
| --- | --- | --- |
| 0 | 106 | 960 |
| 250 | 346 | 1440 |
| 500 | 586 | 1920 |
| 1000 | 1066 | 2880 |
| 2000 | 2137 | 4920 |

THE PARTITIONED REGION RUNS THE BAD MODEL FOR THE WHOLE PARTITION, AND NOTHING
THE CONTROL PLANE DOES CAN SHORTEN IT. Its robots keep the version they hold,
because the only thing that could change it is a message that cannot reach
them, so every converge figure is at least the partition's length. A region
that falls back on its own when it loses the control plane would cut this. The
registry here has no such rule, and that is the obvious next measurement.

Loss: every message, in either direction, dropped with the probability shown,
on links of 10 frames each way:

| Loss | Detect | Converge | Robots that ran it | Frames |
| --- | --- | --- | --- | --- |
| 0.1 | 75 | 106 | 8 | 960 |
| 0.3 | 125 | 139 | 8 | 1320 |
| 0.5 | 125 | 130 | 5 | 840 |

Every loss is repaired by the resend, and every row converges. THE HEAVIEST
LOSS RAN FEWER FRAMES ON THE BAD MODEL THAN THE LIGHTER ROWS, AND THAT IS NOT
RESILIENCE. The promote was lost on its way to a whole region too, so at that
row only 5 of the eight robots ran the bad model at all, and detection came as
late as in any row. It is the same accidental staged rollout M1's
poll-interval sweep finds.

Ordering is the case a sequence number exists for. The promote sent to the
last region is held in the network for the delay shown, so a resend delivers
it first and the original arrives late, possibly after the rollback. An
ordered replica applies a message only when its sequence is higher than the
one it holds. An arrival-order replica applies whatever arrives last.

The ordered replica relapsed in 0 of the
10 runs it was given. The arrival-order replica:

| Link latency | Promote delay | Relapses | Frames the replica held it | Robot frames after converging | Frames |
| --- | --- | --- | --- | --- | --- |
| 10 | 60 | 0 | 0 | 0 | 960 |
| 10 | 120 | 0 | 0 | 0 | 960 |
| 10 | 180 | 1 | 20 | 0 | 960 |
| 10 | 360 | 1 | 20 | 0 | 960 |
| 10 | 600 | 1 | 20 | 0 | 960 |
| 120 | 60 | 0 | 0 | 0 | 1920 |
| 120 | 120 | 0 | 0 | 0 | 1920 |
| 120 | 180 | 0 | 0 | 0 | 1920 |
| 120 | 360 | 1 | 10 | 0 | 1920 |
| 120 | 600 | 1 | 240 | 480 | 2400 |

A STALE MESSAGE UNDID THE ROLLBACK, and the sequence number is what stops it.
Without one, on a link that loses nothing, the acknowledgement still carries
the state the region holds, so the control plane sees the region is behind and
resends, and the relapse lasts at most about two link latencies in the table's
rows (in general, two link latencies plus the control plane's resend interval)
rather than for good. ON A LINK THAT LOSES MESSAGES IT CAN BE FOR GOOD: the
acknowledgement of the stale apply can be the message lost, and the control
plane, which last heard the region acknowledge the current state, never
resends.

Every row of the table above runs on a lossless link. Whether a robot pays for
it depends on whether one polls inside that window. In the three short-link
rows that relapsed, none did. On the long ones, with the longest delay, the
fleet ran 480 frames on the bad model after it had already converged.

LIMITS OF THIS RESULT. Eight robots, three regions, one network seed and one
fleet seed. The regions differ only in which robots they hold, and every link
has the same latency. The gate runs at the control plane only, so a region
handed a pointer has nothing of its own to check it against. Robots poll on
M1's interval and nothing is pushed to them. And the network is a model: real
links queue, lose messages in bursts and are slower one way than the other,
and none of that is here.

## Predictions, and how they did

Each prediction is kept beside what the runs found. The commit history cannot
show that the predictions were written first: they arrive in the same commit
as the results.

| # | Prediction | Outcome |
| --- | --- | --- |
| P1 | Detection dominates reversion by more than an order of magnitude | REFUTED |
| P2 | The lineage hole is at the data layer and nothing notices | Half right |
| P3 | A path bypasses the gate and only IAM stops it | Half right |
| P4 | Bit-identical rebuild fails | REFUTED |
| P5 | Cloud cost is the binding constraint | UNRESOLVED |
| P6 | Small fleets detect unreliably | CONFIRMED |

P1 did not hold at the measured configuration. Detect was 75 frames and
converge was 106, a ratio of 0.71, so convergence took longer than detection.
The reason is that detection scales with how bad the model is while
convergence is set by the poll interval, the fleet size and where the rollback
command lands against the robots' polls, and a severe regression is found
quickly.

THE DIRECTION IS A PROPERTY OF THE CONFIGURATION AND NOT OF THE SYSTEM, which
is the more useful finding and the one that costs P1 its verdict. Holding the
regression at 0.40 and moving only the fleet size, two robots gives detect
125 against converge 109 and the ratio inverts to 1.15.

Both knobs at once, reading yes where detection took longer than reversion and
none where the monitor never fired at all:

| Severity | 2 | 4 | 8 | 16 |
| --- | --- | --- | --- | --- |
| 0.10 | none | none | yes | yes |
| 0.20 | yes | yes | yes | no |
| 0.40 | yes | no | no | no |

Detection dominates in 6 of the 12 cells, reversion in 4, and in 2 there was
nothing to compare because no alert ever fired. The two blank cells are the
honest half of this grid: at the lightest regression, ON THIS DRAW, a fleet of
two or four robots did not detect the regression AT ALL. The alert loop ran to
its 20000-frame bound with nothing fired, which is not "not yet" but never,
since each robot's episode repeats long before that, so there is no window to
divide. A ratio cannot be quoted for a rollback that never started, and a grid
that silently dropped those cells would report a cleaner picture than it has.

THIS GRID IS ONE FLEET SEED AND THE BLANK CELLS ARE A PROPERTY OF THE DRAW,
NOT OF THE FLEET SIZE. The table beside it that varies fleet size is run at
more than one seed, because one seed cannot tell whether a crossing is a
property of the size or of the draw; this one is not, and the same question
applies to it. Re-running it at other fleet seeds moves the blank cells:
measured across fleet seeds 900, 4321 and 62000 at the lightest regression and
shipped as `severity_blank_cells_across_seeds`, the two-robot and four-robot
cells stay blank on the first two seeds and both alert on seed 62000, so the
blanks are the draw and not the size. What survives every seed tried is that
the grid holds BOTH directions, detection dominating in some cells and
reversion in others, with reversion the larger at the heaviest regression on
the larger fleets. The cell-by-cell counts are this draw's.

The direction is set by the two knobs together and by neither alone, so a
sentence that fixes one of them is a sentence about one row of this grid.

P1 FAILS IN EVERY CONFIGURATION THIS REPOSITORY MEASURED. The prediction says
detection dominates BY MORE THAN AN ORDER OF MAGNITUDE. The largest ratio
anywhere in this repository's evidence, across the fleet-size sweeps, the twelve
severity cells and the poll-interval sweep, is 9.85. Nothing in the shipped grid reaches ten, including
the rows where detection does take longer.

AND THAT VERDICT IS A PROPERTY OF THE SEED SET, WHICH IS NOT THE SAME AS A
PROPERTY OF THE SYSTEM: the prediction fails where it WAS tested, which is not
wherever it COULD be. The distinction is not pedantic: re-run the tightest
cell (the lightest fleet at 0.20, the one that produced 9.85) at fleet seed
4321, which this repository already uses for its own fleet-size sweep, and the
ratio EXCEEDS TEN. The deriver computes this verdict as "refuted unless some
configuration exceeds tenfold" over the SHIPPED grid, so at that seed the same
code would print CONFIRMED. Two seeds is not a sample, and the document says
as much about the crossing point a few paragraphs above; the same caution
belongs on the verdict. THE MEASUREMENT IS NOT PUBLISHED AS A FIGURE HERE,
because no results file carries it and a number in this prose with nothing
under it is the shape the rest of this document avoids.

TWO OF THOSE TWELVE CELLS NEVER PRODUCED A RATIO and are not evidence either
way: at the lightest regression, two and four robots did not detect it within the
20000-frame bound, so there is no window to divide. The claim is therefore
about the ten cells that alerted, not about every configuration a fleet could
have.

TWO THRESHOLDS ARE EASY TO CONFUSE HERE AND THEY DECIDE DIFFERENT VERDICTS.
Crossing one is dominance. The prediction asks for tenfold. A checker given
the weaker criterion certifies the weaker sentence instead of catching it, so
a checker that agrees with the prose is not evidence when one hand wrote
both.

What the sweep does show, and what P1 has no claim on, is that the DIRECTION
reverses with configuration. That is the finding. It is not P1's finding, and it
does not rescue a refuted prediction.

P3 IS HALF MEASURED AND THE OTHER HALF IS A DESIGN. Four paths bypass the
application gate and three of them carry a version the registry never saw, so
the bypass is not in doubt. "Only IAM stops it" is a different claim and this
repository has not tested it: nothing has been applied to an account, and the
list of things that could stop a pointer write on a real cluster includes
Kubernetes RBAC, an admission policy, a signed-artifact check and a separate
release service, none of which is modeled here. The verdict is the bypass
confirmed and the stopping control unresolved.

P2 was half right. The data link is where the hole is, and something does
notice: the manifest mismatch is detected on the one corrupted run this
measures, and "every time" would be a claim about a population, and the
population is 1. What the platform cannot do is close the hole, which is a
weaker failure than predicted and a real one.

P4 does not hold here because it assumed a nondeterminism that a pure standard
library trainer does not have. The failure moved instead of disappearing: what
breaks reproducibility here is an incomplete record, not a wobbly trainer.

P5, on cloud cost, is unresolved. Nothing has been applied to a real account.

P6 IS THE ONE VERDICT OLDER THAN THE EXPERIMENT WRITTEN TO TEST IT. It was
recorded against M2, where it holds cleanly: two robots catch 0 to 2 of 12 at
the light regression on every seed, and the climb with fleet size is monotone
in all three. M6 then built a canary out of exactly that fact and did NOT
reproduce it as a clean size effect. Summed down the size columns the per-size
column is flat within noise, `catch_rises_with_canary_size` is false, and M6's
own section says so. The figures are in that section and are not repeated
here, because a number the deriver anchors may appear exactly once. The
verdict stands on M2 and is not re-earned by M6; a reader who takes CONFIRMED
as covering both is reading more than was measured.

## What has been run, and what has not

The offline tier is complete and every number above comes from it.
`PYTHONPATH=. python3 scripts/run_all.py` reproduces all of `results/` in about ten minutes,
and `--check` rebuilds it into a scratch directory and requires every byte to
match instead of overwriting. THE PLAIN RUN IS NOT A CHECK: it makes whatever
the code now computes the new truth, so a moved constant leaves the run green
and the figures above stale. The deriver cannot see that either, because it
compares this file against the `results/` on disk that the rebuild has just
agreed with. `--check` is the command that asks whether the shipped numbers
still follow from the code.

ONE FIELD IN `results/` IS ZERO BY CONSTRUCTION AND NOT BY MEASUREMENT, and
saying so is cheaper than letting a reader take it for a result.
`abstain_rate` is 0.0 in `m1_rollback.json`, the one results file that carries
it, and always will be: no experiment passes a threshold, so `abstain_below`
defaults to 0.0, and a max-softmax over three classes cannot be below zero.
The model abstains on nothing because it was never asked to. That also means
no results file can move to show a bug in the abstain path, so the path is
held by the suite instead:
`tests/test_trainer.py::test_evaluate_aggregates_abstentions_and_never_scores_one_as_correct`
drives it at three thresholds and four mutation entries break it. The figure
is kept rather than dropped because a reader comparing runs should be able to
see that it did not change, and a field that silently disappeared would be
worse.

The infrastructure has never been applied. `terraform/` is formatted and passes
`terraform validate` against the providers `terraform/versions.tf` pins, which checks syntax, schema
conformance and internal references, and which does not talk to AWS. It has not
been applied, no cluster has existed, and there is no cost figure. Reproduce
the validation with `scripts/tf_check.sh`, which needs Docker AND A NETWORK:
it runs `terraform init`, which downloads the two pinned providers, and with
`-lockfile=readonly` it needs `terraform/.terraform.lock.hcl` to be present.
The manifests in `k8s/` have not been applied to a cluster either.

M7's regions are a simulation on one host and not a deployment. No second
machine, no real network and no cluster took part in it, and its figures say
nothing about how a real one behaves.

Saying a stack works because it validates would be the kind of claim this
repository exists to argue against.

The definitions are scanned even though they are not deployed.
`scripts/security_scan.sh` runs trivy, gitleaks and bandit over the tree and
needs Docker and a network, because it pulls the three pinned scanner images
by digest. CI runs trivy at CRITICAL, HIGH and MEDIUM, and `SECURITY.md` lists
the two low findings accepted rather than fixed and why. A static scan of a definition is
not a penetration test of a deployment, and there is no deployment here to
test.

## Running it

```
PYTHONPATH=. python3 scripts/run_all.py         # rewrites results/, about ten minutes
PYTHONPATH=. python3 scripts/run_all.py --check # rebuild and require every byte
python3 -m experiments.m1_rollback      # one measurement at a time
PYTHONPATH=. python3 -m pytest tests/ -q   # the suite
python3 scripts/mutation_suite.py       # break the code, watch tests go red
python3 scripts/check_readme_numbers.py # re-derive figures from results/
python3 scripts/check_k8s_commands.py   # the manifests against this tree, needs PyYAML
./scripts/tf_check.sh                   # terraform fmt and validate, needs Docker
./scripts/security_scan.sh              # trivy, gitleaks, bandit, needs Docker
```

## Claims backed by tests

[CLAIMS.md](CLAIMS.md) carries 372 claims, each naming the test that holds it:
97 backed by tests directly, 19 that needed a state in which they had content,
and 256 the measurement layer makes about itself. They live there because they
are a reference to look something up in, not a long table to read past on the way
to the results. A row is a claim and the test that holds it:

    | <the claim, in words> | `tests/<file>.py::<test>` |

and a row whose test also has a sweep entry carries a parenthetical naming
the edit that must turn it red.

THE EXAMPLE ABOVE IS INDENTED AND ITS MARKER IS DESCRIBED RATHER THAN WRITTEN.
`scripts/mutation_suite.py` reads claim rows from CLAIMS.md alone, and any
use of the marker outside one, here included, as a claim with nothing behind
it, so a worked example here would be counted as a stray label, and the sweep
would refuse to start.

`python3 scripts/mutation_suite.py` patches real code and requires the named
test to go red. It refuses to start if the tree is dirty, if a target string
is not in its file exactly once, if a Python, YAML or JSON file or its mutant
would not parse, or if a named test has stopped collecting, because a sweep with holes in it reads
exactly like a sweep without them. It also purges
`__pycache__` after every restore: a one-character mutation leaves the file the
same size and the restore lands in the same second, so Python's source mtime
and size check both pass and it will import the mutated bytecode against
restored source.

`python3 scripts/check_readme_numbers.py` re-derives 197 of the figures above
from `results/` and requires each to appear in the sentence or table cell that
carries it, exactly once. The count is published here so that a figure
dropping off the deriver's list fails the check instead of shrinking a count.
A bare substring search does not work, because a digit occurs all over a
document and a check for it passes whatever the evidence says. Before it
compares anything it puts a wrong value through every anchor and requires all
of them to stop matching, so a check that could not have failed is reported as
a hole rather than counted as a pass.

## Related repositories

One of several small projects that each measure a single claim and publish the
result. Two are worth reading directly against this one.

[llm-eval-gate](https://github.com/jkelly-dev1/llm-eval-gate) is the gate
itself: it decides whether a candidate is allowed through, and it measures the
judges instead of trusting them. This repository starts one step later,
asking what happens when something gets through anyway, which is the case a
gate cannot help with.

[vlm-extraction-integrity](https://github.com/jkelly-dev1/vlm-extraction-integrity)
is where the two-column discipline in M2 comes from. It scores validation rungs
for catch rate and false-rejection rate together, on the argument that a check
which rejects everything has a perfect catch rate and stops the line. A monitor
has the same shape, and M2 reports it the same way.

## License

MIT. See `LICENSE`.
