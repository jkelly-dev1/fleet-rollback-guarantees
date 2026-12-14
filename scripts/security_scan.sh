#!/usr/bin/env bash
# Static security scanning for the infrastructure, the manifests and the code.
#
# Needs Docker and, the first time, a network to pull the pinned images. No
# AWS account, no credentials, no cluster.
# Every tool runs against the working tree; gitleaks also reads the history.
#
# What this covers and what it does not. These are STATIC scans of definitions.
# They cannot tell you what a running cluster does, because no cluster has ever
# been applied from this repository. A clean run here is not a penetration test
# and is not evidence about a deployment.
#
# Each scanner is pinned to an image digest, with its version in the comment
# beside it. The counts in SECURITY.md are published as figures a reader is
# invited to reproduce, and a floating tag makes a published count a function
# of the day the scan ran rather than of the tree. The comment is what a reader
# needs; the digest is what the runtime resolves. Raising one is a deliberate
# edit, and the counts are read back out of the tool afterward.
#
# The bandit image publishes no version tags at all, only `latest`, so the
# digest is the only pin available for it and the version below came from
# `bandit --version` inside that image.
set -euo pipefail

# The tree is mounted read-only. All three scanners only read: trivy walks the
# definitions, gitleaks walks the tree and its history, bandit parses the
# Python. None of them has any business writing here, and a container running
# as root against a writable bind mount is how a documented command leaves
# root-owned files in the caller's checkout. `:ro` makes "it only reads" a
# property of the invocation rather than a property of the subcommand nobody
# re-checks.
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TRIVY="aquasec/trivy@sha256:62b1e65e8869bc4b4c6aa4fa2b21595256c7c2f6018a9d9ad61caf87187c1969"        # trivy 0.74.0
GITLEAKS="zricethezav/gitleaks@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f"  # gitleaks v8.30.1
BANDIT="ghcr.io/pycqa/bandit/bandit@sha256:14e5efa97734fa21d7cbb4aaf2e2fae92a20d668ed389c7a74d4c6885fd02265"  # bandit 1.9.4

# Gitleaks reads a .gitleaksignore and a .gitleaks.toml at the root it scans
# whatever its flags say, and either can exempt a finding, so the scan refuses
# to start beside one, a symbolic link by that name included. Both passes
# below carry --ignore-gitleaks-allow, so an inline gitleaks:allow exempts
# nothing.

# shellcheck disable=SC2166 # bash's test reads -o between two unary tests
for f in .gitleaksignore .gitleaks.toml; do
  if [ -e "$HERE/$f" -o -L "$HERE/$f" ]; then
    echo "REFUSING TO SCAN: $f would exempt gitleaks findings" >&2
    exit 1
  fi
done

# Gitleaks' default config, which both passes use, also exempts a file by its
# NAME, whatever the file holds. These are the path patterns of that config in
# the v8.30.1 binary pinned above: its global allowlist, then the paths its
# rules exempt for themselves. The scan refuses to start while any path in the
# working tree or in the history matches one, so no file here is skipped for
# its name. The masked directories below are not this repository's text.
EXEMPT_PATHS=(
  'gitleaks\.toml'
  '(?i)\.(?:bmp|gif|jpe?g|png|svg|tiff?)$'
  '(?i)\.(?:eot|[ot]tf|woff2?)$'
  '(?i)\.(?:docx?|xlsx?|pdf|bin|socket|vsidx|v2|suo|wsuo|.dll|pdb|exe|gltf)$'
  'go\.(?:mod|sum|work(?:\.sum)?)$'
  '(?:^|/)vendor/modules\.txt$'
  '(?:^|/)vendor/(?:github\.com|golang\.org/x|google\.golang\.org|gopkg\.in|istio\.io|k8s\.io|sigs\.k8s\.io)(?:/.*)?$'
  '(?:^|/)gradlew(?:\.bat)?$'
  '(?:^|/)gradle\.lockfile$'
  '(?:^|/)mvnw(?:\.cmd)?$'
  '(?:^|/)\.mvn/wrapper/MavenWrapperDownloader\.java$'
  '(?:^|/)node_modules(?:/.*)?$'
  '(?:^|/)(?:deno\.lock|npm-shrinkwrap\.json|package-lock\.json|pnpm-lock\.yaml|yarn\.lock)$'
  '(?:^|/)bower_components(?:/.*)?$'
  '(?:^|/)(?:angular|bootstrap|jquery(?:-?ui)?|plotly|swagger-?ui)[a-zA-Z0-9.-]*(?:\.min)?\.js(?:\.map)?$'
  '(?:^|/)javascript\.json$'
  '(?:^|/)(?:Pipfile|poetry)\.lock$'
  '(?i)(?:^|/)(?:v?env|virtualenv)/lib(?:64)?(?:/.*)?$'
  '(?i)(?:^|/)(?:lib(?:64)?/python[23](?:\.\d{1,2})+|python/[23](?:\.\d{1,2})+/lib(?:64)?)(?:/.*)?$'
  '(?i)(?:^|/)[a-z0-9_.]+-[0-9.]+\.dist-info(?:/.+)?$'
  '(?:^|/)vendor/(?:bundle|ruby)(?:/.*?)?$'
  '\.gem$'
  'verification-metadata\.xml'
  'Database.refactorlog'
  '(?:^|/)\.git$'
  '(?:^|/)@octokit/auth-token/README\.md$'
  '\.bb$'
  '\.bbappend$'
  '\.bbclass$'
  '\.inc$'
)
pattern=""
for p in "${EXEMPT_PATHS[@]}"; do pattern="${pattern:+$pattern|}(?:$p)"; done
# Every path in the working tree and in the tree of every commit, one
# NUL-terminated record each, so no name is quoted or split. Each producer
# runs on its own, so a failure stops the script under set -e.
names="$(mktemp)"
trap 'rm -f "$names"' EXIT
find "$HERE" \( -path "$HERE/.venv" -o -path "$HERE/.git" \
  -o -path "$HERE/terraform/.terraform" \) -prune -o -printf '/src/%P\0' > "$names"
if [ -e "$HERE/.git" ]; then
  commits="$(git -C "$HERE" rev-list --all)"
  for c in $commits; do
    git -C "$HERE" ls-tree -r -z --name-only "$c" | sed -z 's|^|/src/|' >> "$names"
  done
fi
# grep exits 0 on a match, 1 on none and 2 when it could not run; only 1
# lets the scan start.
if exempt="$(grep -zP -- "$pattern" "$names" | tr '\0' '\n')"; then
  echo "REFUSING TO SCAN: gitleaks' default config exempts these by name:" >&2
  printf '%s\n' "$exempt" | sed 's/^/  /' >&2
  exit 1
else
  rc=$?
  if [ "$rc" -ne 1 ]; then
    echo "REFUSING TO SCAN: the exempt-name check could not run (grep exit $rc)" >&2
    exit 1
  fi
fi

# Trivy exits 0 on findings unless told otherwise. The first run reports at
# every severity, so the accepted LOW findings stay visible; the second is
# CI's floor and fails the script where CI would. Both apply the checks built
# into the pinned image, not a bundle fetched on the day.
echo "== trivy: terraform and kubernetes misconfiguration =="
docker run --rm -v "$HERE:/src:ro" "$TRIVY" config /src --quiet --skip-check-update
docker run --rm -v "$HERE:/src:ro" "$TRIVY" config /src --quiet --skip-check-update \
  --exit-code 1 --severity CRITICAL,HIGH,MEDIUM >/dev/null

# Gitleaks runs twice. The history pass reads commits and nothing else, so a
# file not yet committed is not in it; the tree pass reads the checkout as a
# directory. The virtualenv, the git store and terraform's provider cache are
# masked by empty mounts where they exist: they are not this repository's text.
echo "== gitleaks: secrets in the history =="
docker run --rm -v "$HERE:/src:ro" "$GITLEAKS" \
  detect --source=/src --no-banner --redact --ignore-gitleaks-allow
MASKS=()
for d in .venv .git terraform/.terraform; do
  if [ -d "$HERE/$d" ]; then MASKS+=(--tmpfs "/src/$d:ro"); fi
done
echo "== gitleaks: secrets in the working tree =="
docker run --rm -v "$HERE:/src:ro" "${MASKS[@]}" "$GITLEAKS" \
  detect --no-git --source=/src --no-banner --redact --ignore-gitleaks-allow

# Bandit exits 1 when it has findings, and this repository expects findings:
# every `assert` in the suite is one. Only that exit code is tolerated. A
# tolerant `|| true` would also swallow an image that failed to pull, and a
# scanner that never started reads exactly like a scanner that found nothing.
echo "== bandit: python =="
docker run --rm -v "$HERE:/src:ro" "$BANDIT" \
  -r /src -x /src/.venv,/src/.git -q || [ $? -eq 1 ]
