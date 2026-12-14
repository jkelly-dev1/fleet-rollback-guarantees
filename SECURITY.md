# Security

## What is in this repository

Source, tests, generated results and infrastructure definitions. Nothing else.

The data is generated from a seed. There is no corpus, no images, no recorded
sensor data and no third-party dataset. Nothing here describes a real
warehouse, a real robot or a real person. A test holds the tree to those kinds
of file, by name, place and text encoding; it does not read what a source file
means, so a table of recorded data written out as source would pass it.

## Credentials

There are none, and none are needed. The offline tier runs with no cloud
account, no API key and no network. Nothing in this repository reads a
credential, and no code path can spend money.

That sentence is backed by two checks with different scopes and different
strengths, and this paragraph is exact about which is which.
`scripts/capability_scan.py` refuses the credential-bearing capabilities (the
environment, the network, the subprocess) across the modules on the
reproduction path. It resolves a name to the binding it reaches rather than to
the way it is spelled, in the forms its tests show: an alias, a reflected
lookup through `sys.modules` and an attribute reached by string all fail it.
It is a scan of the source, and what it claims is what its tests show: it
refuses each evasion its test lists (the test is named on its own row of
[CLAIMS.md](CLAIMS.md)), and passes the clean module the test shows. A
spelling no test shows is outside the claim, whether or not the scan happens
to refuse it; Python can build a path or a name in more ways than a scan of
its source can follow.

Among the paths it reads are a string constant that starts with `/` or `~` or
climbs with `..`, and a path constructor handed anything but a constant, a
name or an attribute; a path held in a variable or joined on with `/` from a
computed value is not followed. Each file `common.build()` and
`common.write()` read through `Path.read_bytes` or `Path.read_text` is watched
at run time and must be inside the repository. The environment check is wider
than the path and weaker:
`test_nothing_in_the_repository_reads_the_environment` walks every `.py` in
the tree outside the top-level `.venv`, `.git` and `.results_rebuild*`
folders, because a checker a reader is told to run is not on the reproduction
path. It is a lint over each file's syntax, not a proof, and the next
paragraph says where it stops. Both read a file as its UTF-8 text and refuse
one whose coding cookie makes Python read another program from its bytes.

What is NOT mechanically refused is a credential read from a FILE or through
another PROCESS by something off the reproduction path: `~/.aws/credentials`
opened by a checker, the environment read back as the file
`/proc/self/environ`, or a checker running `printenv`. Nor is every read in
the process. The walk is a deny list, and what it claims is what its lists
and its tests show:

- it holds a list of the accessors that read the environment, a list of the
  computed lookups the tree makes itself (by file, function and expression,
  with the number of times each occurs), and a list of every module the tree
  imports from outside its own packages with the attributes it may read on
  each;
- it refuses the spellings of a read that its tests show, and passes the
  legitimate lines they show. Each of those tests is named on its own row of
  [CLAIMS.md](CLAIMS.md), and each row says what its test shows.

A spelling no test shows is outside the claim, whether or not the walk
happens to refuse it. Python's reflection is open-ended, and the walk does
not try to close it. On the reproduction path the guarantee is
`capability_scan.py`'s, and the published figures are held by
`scripts/run_all.py --check`, which rebuilds `results/` and compares it byte
for byte with the shipped files. The walk does not follow a path or a command
line either, nor a library function that consults a setting of its own, such
as `tempfile` reading `TMPDIR`. The tree uses each of these for its own work
(among them `tempfile.mkdtemp`, `zoneinfo`, `astimezone` and `shutil.which` in
the tests, `git`, `docker` and child `pytest` runs in the tests, the scan
script and the mutation suite), none of those uses is written to read a
credential, and no check here would stop one that did. So "nothing in this
repository reads a credential" is true of this tree; it is enforced on the
reproduction path, and off it the walk refuses the spellings its tests show.

The Terraform under `terraform/` describes AWS resources and would need
credentials to apply. It has never been applied. `scripts/tf_check.sh` runs
format, init and validate, and nothing else. `init` is given `-backend=false`
and `-lockfile=readonly`, so it configures no remote state and rewrites no
lock; none of the three authenticates.

WHAT "NEVER APPLIED" CAN AND CANNOT BE SHOWN FROM A REPOSITORY. An apply
against somebody's account leaves nothing here that a reader could find, so
the sentence above is in the end a statement by its author. The one trace an
apply does leave locally is state, and that much is mechanical: no Terraform
state file exists anywhere in this tree, and the invariant checker fails if
one appears. `.gitignore` also excludes the pattern, which stops a state file
being committed but says nothing about whether one was ever made, because an
ignored file is still on disk. The check is on the disk, not on the index.

One manifest asks a cluster to mint a credential. `k8s/serviceaccounts.yaml`
declares a long-lived token Secret for the trainer service account, because
Argo's executor reads its token from one when the Workflow turns pod tokens
off. Anyone allowed to read Secrets in the `fleetrb` namespace could act as
trainer with it.

## The deliberately over-permissive IAM role

`terraform/modules/identity` can create a role with broad write access to the
registry and audit tables. It is the ungated path M5 models in the simulator,
and it is off by default behind `create_overpermissive_role`. A stack
that leaves it enabled is misconfigured. Naming it here beats leaving it to be
discovered.

## Static scanning, and what it found

`scripts/security_scan.sh` runs trivy, gitleaks and bandit against the working
tree. It needs Docker and no credentials. Captured results are in
`SAMPLE_RUN.md`.

The infrastructure is held against the misconfigurations a scanner reports
for this kind of stack. The EKS API server's public endpoint is off unless
`public_access_cidrs` is set to something a person chose. Kubernetes secrets
are envelope-encrypted with the stack's key, the S3 bucket and the DynamoDB
tables use a customer managed key, and subnets do not auto-assign public IPs.
Every workload container runs as non-root with a read-only root filesystem
and a RuntimeDefault seccomp profile. No container is privileged or adds a
Linux capability, and no pod shares the node's network, PID or IPC namespace
or mounts a host path.

### What a scanner keeps fixed, and what it cannot

What the scanner covers decides what it keeps fixed. The table is trivy, at
CRITICAL and HIGH, over four single changes to this tree, each made alone.

| Change | Caught by trivy |
| --- | --- |
| the EKS endpoint reopened to `0.0.0.0/0` | yes |
| a pod given back a writable root filesystem | yes |
| the trainer role gains write access to `approved_by` | no |
| `create_overpermissive_role` defaulted to true | no |

The table is a reading, taken 2026-11-13 with the checks built into the pinned
image, each change made alone on a copy of the tree: the open endpoint raises
AWS-0040 and AWS-0041 at CRITICAL, the writable root filesystem raises KSV-0014
at HIGH, and the other two raise nothing at CRITICAL or HIGH. No report of
those four runs is kept in this repository and no test re-runs them, so the
table and these identifiers are an account of that run, not a reading a
reader can check here.

The two it catches are misconfigurations in general. The two it misses are
configurations that are only wrong because this repository says they are. One
is a role gaining a permission the comment above it says it cannot have, and
the other is a deliberately overpermissive role switched on by default. No
general scanner can know either, and neither is a defect in the scanner.

`scripts/check_infra_claims.py` covers that second class. Each invariant it
holds names the sentence that promises it, and it fails in both directions:
configuration that stops matching its sentence, and a sentence that
disappears while the configuration stays, which would leave a check enforcing
something the repository no longer claims. It reads definitions and needs no
credentials, because nothing here has been applied.

`scripts/check_infra_claims.py` holds 62 invariants. THE COUNT IS PUBLISHED
HERE BECAUSE A DELETED INVARIANT IS OTHERWISE SILENT: the checker reports how
many claims it ran, and a run that checks one fewer looks exactly like a run
that checks them all. Removing one now makes this sentence false.

EVERY INVARIANT SHIPS WITH THE EDITS THAT MUST BREAK IT, and the checker
applies them to an in-memory copy before it reports anything. A predicate
that still holds after its own falsifier fails the run, and so does an
invariant that declares no falsifier. A predicate that reads presence or an exact
literal instead of meaning passes edits that a reader would call a
regression: a condition operator flipped from deny to allow still lists the
right attributes, and a seccomp profile set to `Unconfined` is still a
seccomp profile.

No override file replaces a definition and no variable file is auto-loaded, so
the configuration each check reads is the configuration terraform loads.
No argument in the stack branches or compares except the lines the checker
lists, so an argument a check reads as text is not a condition whose other
branch terraform could take.

The two scripts that run containers, `scripts/tf_check.sh` and
`scripts/security_scan.sh`, are pinned whole by content, so anything that
makes either run something else changes the bytes this claim holds. A word-match refusing `source`, `.`
and `eval` sits beside that hash because it names the defect when it fires,
and because quote and backslash removal happen after the shell has decided
where a word begins, so a pattern over the text cannot see every spelling the
shell will. Neither script brings in code from anywhere it does not show, so
the commands named in it are the commands that run. A shell definition is
replaced by a later one, so a sourced file could leave every pinned line
present as text while something else executed; an invariant refuses `source`,
`.` and `eval` in both scripts instead of assuming that the text found is the
text run.

Terraform is read as text and the manifests as YAML by the checks in
`scripts/`, so this stack declares nothing in a second syntax those checks
would not read. Terraform loads `.tf.json` from the same directory as `.tf`,
and `kubectl` reads `.json` beside `.yaml`; both are legal and neither is
parsed here, so an invariant requires that there is none and does not guess at
one.

The scanner is not one of the gates. It needs Docker, which a clone is not
asked for, and a reader without Docker cannot run it. CI runs its trivy half at CRITICAL,
HIGH and MEDIUM as a second line of defense. The clean tree has no MEDIUM
findings, so the floor is free here, and it catches the unconfined profile
above and suspended bucket versioning (AWS-0090, named in the trivy step's
comment in `ci.yml`). The floor is not LOW because the clean tree trips there
on the two findings accepted below.

### Findings accepted rather than fixed

Both are low, and both are recorded here so that a clean-looking scan does not
imply an empty one.

AWS-0017, CloudWatch log groups not encrypted with a customer managed key. The
only log group this stack DECLARES is VPC flow logs. An applied cluster would
create a second one that Terraform does not own: `enabled_cluster_log_types`
on the EKS cluster writes control-plane logs to a group the service creates,
with no retention and no key set here, and it can outlive a destroy. Nothing
has been applied, so that is a reading of the definitions rather than an
observation. Encrypting it requires a key policy granting the logs service,
which couples the network module to the key and buys little for a stack that
exists for an afternoon.

AWS-0089, no S3 access logging. Access logging needs a second bucket, which
then wants its own logging. The artifacts bucket is versioned and encrypted
with a customer managed key, and the audit trail this repository actually
measures is the hash-chained in-memory log in `registry/audit.py`; no code
here writes the DynamoDB audit table.

### Bandit

Bandit 1.9.4, the image digest pinned in `scripts/security_scan.sh`. A count of
findings is a function of the tree and of the tool, so it expires on the next
edit to either and both are named here.

Bandit reports 1518 findings, all low, none medium and none high. 1505 are B101,
the use of `assert` in the test suite, which is how pytest works. The other 13
are not asserts. Four are B311, `random` not being suitable for cryptography.
That is correct and not applicable: `random` is used here for seeded,
reproducible simulation, and reproducibility is the property the tests assert.
Six are B603 with one B404, `subprocess` with a fixed argument list and no
shell, and ALL SIX ARE IN THE MUTATION SUITE: four launches of pytest, which
is how it applies a mutant, plus the `git rev-parse` and `git status` it uses
to refuse a dirty tree.

THE TEST SUITE LAUNCHES PROCESSES BANDIT DOES NOT COUNT, FROM TWO TESTS:
`test_the_dirty_tree_argv_is_one_git_actually_accepts` runs `git init` for a
throwaway repository and then hands the sweep's own `git status` command line
to git, both through the mutation module's `subprocess` handle, to prove git
accepts it; its own code skips it only where git is not installed.
`test_the_security_scan_reads_the_tree_and_lets_nothing_exempt_a_finding`
runs `/bin/bash` on copies of the scan script through the same handle, with a
`docker` that only fails, to prove the script refuses to start beside a file
that would exempt a gitleaks finding, or while a path in the tree or the
history has a name gitleaks' default config exempts; for the history case it
also runs `git` to build a throwaway repository.
Asking git about the checkout cannot pass in the one-commit copy this
repository's own sweep recipe creates, so the document gates compare prose
against captured blocks instead. Two are B607, starting a process by a
partial path, and they are those two git commands: resolving `git` on PATH is
the intended behavior on any machine that has it.

Running bandit needs Docker, so it is not one of the gates and the figures
above are a captured reading rather than a gated one. THE READING IS
`security/bandit_reading.json`, which is written from the tool's own JSON by
`scripts/capture_bandit.py` and is not arithmetic done afterward. Its
`generated_at` field is bandit's own stamp for the run and is copied verbatim;
the itemized tallies are counted from the tool's own findings; and the image
is read out of `scripts/security_scan.sh` rather than typed, so the reading
cannot name a digest the scanner does not run. Re-capture it with

```
BANDIT=$(grep -oP '^BANDIT="\K[^"]+' scripts/security_scan.sh)
docker run --rm -v "$PWD:/src:ro" "$BANDIT" -r /src -x /src/.venv,/src/.git -f json \
  > /tmp/bandit.json
python3 scripts/capture_bandit.py /tmp/bandit.json
```

THIS READING IS FROM THE PINNED IMAGE, STAMPED 2026-12-14 BY BANDIT, and the
stamp is copied from the tool's own `generated_at` rather than typed. THAT
STAMP IS UTC, so it CAN name a later day than the one the run happened on
locally: any capture taken after 19:00 Central (18:00 in standard time) is
stamped tomorrow.
2026-12-14T02:22:18Z is 20:22 Central on 2026-12-13. The local time is derived
from the stamp, and gated.

WHAT THE GATE DOES AND WHAT IT CANNOT DO, stated together because the second
half is the part a reader needs and is the part a confident paragraph drops.
`tests/test_experiments.py::test_the_published_bandit_reading_is_a_run_of_the_pinned_image`
requires the date here to equal the reading's `generated_at`, the itemized
figures to equal the reading's own tallies, and the reading's image to be the
digest `scripts/security_scan.sh` runs. That is a CONSISTENCY CHECK BETWEEN
TWO FILES IN THIS REPOSITORY, and consistency is all it can be: nothing
distinguishes a `security/bandit_reading.json` written by
`scripts/capture_bandit.py` from one written by hand, so two coordinated edits
satisfy it with no bandit run behind them. WHAT IS TIED TO SOMETHING OUTSIDE
THAT PAIR is the arithmetic, and that half matters most: the counter below
re-derives ALL FIVE per-rule figures from the tree itself, so the numbers
cannot drift from the code whatever the reading says. The DATE, the IMAGE and
the all-LOW SEVERITY are not re-derivable without Docker and are published as
a reading a person must regenerate, and they are named here as such rather
than dressed as a check.

`tests/test_experiments.py::test_the_published_bandit_figures_are_the_shape_of_the_tree`
counts the `assert` statements in the repository, and requires the B101 figure
to equal that count, the itemized figures to sum to the total, and every one
of those statements to sit under `tests/`. One `assert` added to shipped code
moves the count and turns that test red, which is how this paragraph would
otherwise go stale while every gate stayed green. The rest of the tool's
output is not reproduced by anything here, and is named as a reading rather
than as a check.

WHAT THOSE COUNTS CANNOT SEE IS A RULE THAT HAS NEVER FIRED. They re-derive
the five rules this tree currently raises; a construct raising a sixth is
invisible to them by construction. The severity half of the sentence above is
what matters, and two constructs this tree would otherwise use are held
separately: no module uses a hash outside the measured set, which bandit rates
HIGH, and the ECR repository scans on push, whose absence trivy rates HIGH.
They are examples, not the list. A construct of a kind nobody has thought of
is still only caught by running the tool, and that is why the figures are a
reading.

### Trivy and gitleaks

Trivy and gitleaks have what bandit has: a captured artifact rather than
prose. `scripts/capture_scan.py` writes `security/trivy_reading.json`
and `security/gitleaks_reading.json` from each tool's own JSON report, with the
image read out of `scripts/security_scan.sh` rather than typed. Re-capture with

```
TRIVY=$(grep -oP '^TRIVY="\K[^"]+' scripts/security_scan.sh)
docker run --rm -v "$PWD:/src:ro" -v /tmp/out:/out "$TRIVY" \
  config /src --quiet --skip-check-update --format json --output /out/trivy.json
python3 scripts/capture_scan.py trivy /tmp/out/trivy.json

GITLEAKS=$(grep -oP '^GITLEAKS="\K[^"]+' scripts/security_scan.sh)
docker run --rm -v "$PWD:/src:ro" -v /tmp/out:/out "$GITLEAKS" \
  detect --source=/src --no-banner --redact --ignore-gitleaks-allow \
  --report-format json --report-path /out/gitleaks_history.json
MASKS=(); for d in .venv .git terraform/.terraform; do
  [ -d "$d" ] && MASKS+=(--tmpfs "/src/$d:ro"); done
docker run --rm -v "$PWD:/src:ro" "${MASKS[@]}" -v /tmp/out:/out "$GITLEAKS" \
  detect --no-git --source=/src --no-banner --redact --ignore-gitleaks-allow \
  --report-format json --report-path /out/gitleaks_tree.json
python3 scripts/capture_scan.py gitleaks /tmp/out/gitleaks_history.json \
  /tmp/out/gitleaks_tree.json
```

These are the two gitleaks passes `scripts/security_scan.sh` runs, the history
and the working tree, and the reading keeps their counts apart under `passes`.
Run the script first: it refuses to scan while any file in the tree or the
history has a name gitleaks' default config exempts, and the recipe does not
repeat that check.

Trivy reports 2 misconfigurations on the clean tree, both LOW, and none at
MEDIUM, HIGH or CRITICAL. They are AWS-0017 in `terraform/modules/network`
and AWS-0089 in `terraform/modules/storage`, the two accepted above. THIS
READING IS FROM THE PINNED IMAGE, STAMPED 2026-11-14 BY TRIVY, copied from the
report's own `CreatedAt`. Gitleaks reports no leaks.

THE TWO TOOLS ARE NOT EQUALLY CHECKABLE AND THE DIFFERENCE IS PUBLISHED RATHER
THAN SMOOTHED AWAY. Trivy stamps its report, so its reading carries a date
that `scripts/capture_scan.py` copies and never constructs. GITLEAKS STAMPS
NOTHING: its report is a bare list of findings, and a clean tree makes that
the empty list, with no date, no version and no record that anything ran. So
the gitleaks reading publishes `generated_at: null` together with the reason,
the capture script refuses to invent one, and NO DATE IS CLAIMED FOR GITLEAKS
ANYWHERE IN THIS DOCUMENT. An empty report is also indistinguishable from a
scan that never started, and so `scripts/security_scan.sh` lets only bandit's
exit code 1 through and tolerates nothing else.

WHAT THE GATE DOES AND WHAT IT CANNOT DO, on the same terms as bandit's.
`tests/test_experiments.py::test_the_published_trivy_reading_is_a_run_of_the_pinned_image`
and `::test_the_published_gitleaks_reading_publishes_no_date_it_cannot_check`
require the figures here to equal the readings' own tallies, the readings'
images to be the digests `scripts/security_scan.sh` runs, and the gitleaks
reading to carry no date. THAT IS A CONSISTENCY CHECK BETWEEN TWO FILES IN
THIS REPOSITORY and consistency is all it can be, exactly as for bandit:
nothing distinguishes a reading written by the capture script from one written
by hand. AND UNLIKE BANDIT, NO HALF OF IT IS RE-DERIVED FROM THE TREE.
Bandit's per-rule counts are countable in the standard library, so the
arithmetic there is tied to the code; a trivy misconfiguration is a judgment
of the tool's own policy bundle and a gitleaks finding is a judgment of its
rule set, and neither is reproducible without running the image. EVERY FIGURE
IN THIS SECTION IS A READING A PERSON MUST REGENERATE, and none of them is a
check.

That is weaker than the bandit paragraph above it, and this document says
which is which. A reader who assumes otherwise has been misled by the document
and not by the scanner.

## Pinning, and what it is for

Every GitHub Action in `.github/workflows/` is pinned to a commit SHA and
every scanner image in `scripts/` to an image digest, each with its version in
a comment beside it. A tag is a pointer its owner can move, so `@v7` names
whatever that repository decides it names on the day CI runs, and the workflow
runs with a token.

The scanners are pinned for a second reason. The counts above are published as
figures a reader is invited to reproduce, and a floating tag makes a published
count a function of the day the scan ran rather than of the tree. Trivy also
fetches a checks bundle by a moving tag when it runs, unless told not to. The
runs this tree publishes (the two in `scripts/security_scan.sh`, CI's gate,
and the capture recipes in this file and in `scripts/capture_scan.py`) each
pass `--skip-check-update` and apply the checks built into the pinned image.
The test that holds this reads every line naming trivy in the files
`_trivy_texts` lists: shell scripts (.sh, .bash, .zsh, .ksh, or a "#!" first
line), YAML, Markdown, Makefiles, Dockerfiles, .toml, .cfg and .ini files, and
its scripts' docstrings. A run in Python code, in any other kind of file, or
one that never names trivy, is outside it.

THE TERRAFORM PROVIDERS ARE PINNED THE SAME WAY AND BY A DIFFERENT MECHANISM.
`terraform/versions.tf` constrains every provider the configuration uses and
`terraform/.terraform.lock.hcl` records the exact version and hashes resolved
for each, and so the lock file is committed rather than ignored. A provider
that is USED but NOT DECLARED is the gap that matters: terraform resolves it
anyway, so its version is decided by whatever the registry offers on the day,
and the lock records it with no constraint beside it. Every provider
referenced by a resource or data block in `terraform/` is declared in
`required_providers`, and the lock pins exactly the declared set.
`terraform/versions.tf` holds the stack to terraform 1.5.0 or newer.
`scripts/tf_check.sh` runs `init` with `-lockfile=readonly`, so a lock that
disagrees with the configuration is reported instead of being silently
rewritten by the command that was meant to check it.

`scripts/security_scan.sh` tolerates bandit's exit code 1, which is what it
returns when it has findings, and nothing else. A blanket `|| true` would also
swallow an image that failed to pull, and a scanner that never started reads
exactly like a scanner that found nothing.

CI RUNS THE TRIVY HALF AS A GATE. The two changes the table above shows trivy
catching, the reopened endpoint and the writable root filesystem,
were fixed once and nothing kept them fixed: `terraform fmt` and `terraform
validate` both pass on a stack that opens the cluster to the internet again,
because that is a correctly written resource. Any critical, high or
medium misconfiguration fails the `terraform` job. Both low findings accepted
above stay accepted, so the floor sits above them. No file trivy scans tells it to skip a check:
`scripts/check_infra_claims.py` refuses a `trivy:ignore` or `tfsec:ignore`
comment in any file of a kind trivy reads, and an ignore list or trivy config
anywhere in the tree, as `scripts/security_scan.sh` refuses gitleaks' ignore
files. For a reader who runs the seven commands and not trivy, it also holds
the storage controls whose absence trivy rates above LOW: the artifacts bucket blocks public access all four ways, both tables keep
point-in-time recovery, and the image repository's tags are immutable and
scanned on push.

## Reporting

Open an issue. This is a personal learning project with no production
deployment and no users to notify.
