#!/usr/bin/env bash
# Static security scanning for the infrastructure, the manifests and the code.
#
# Needs Docker and, the first time, a network to pull the pinned images. No
# AWS account, no credentials, no cluster.
# Every tool runs against the working tree.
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
# re-checks, and `selfcheck.py`'s `container-writes` stage holds it.
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TRIVY="aquasec/trivy@sha256:62b1e65e8869bc4b4c6aa4fa2b21595256c7c2f6018a9d9ad61caf87187c1969"        # trivy 0.74.0
GITLEAKS="zricethezav/gitleaks@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f"  # gitleaks v8.30.1
BANDIT="ghcr.io/pycqa/bandit/bandit@sha256:14e5efa97734fa21d7cbb4aaf2e2fae92a20d668ed389c7a74d4c6885fd02265"  # bandit 1.9.4

# Trivy exits 0 on findings unless told otherwise. The first run reports at
# every severity, so the accepted LOW findings stay visible; the second is
# CI's floor and fails the script where CI would.
echo "== trivy: terraform and kubernetes misconfiguration =="
docker run --rm -v "$HERE:/src:ro" "$TRIVY" config /src --quiet
docker run --rm -v "$HERE:/src:ro" "$TRIVY" config /src --quiet \
  --exit-code 1 --severity CRITICAL,HIGH,MEDIUM >/dev/null

echo "== gitleaks: secrets in the tree and in history =="
docker run --rm -v "$HERE:/src:ro" "$GITLEAKS" \
  detect --source=/src --no-banner --redact

# Bandit exits 1 when it has findings, and this repository expects findings:
# every `assert` in the suite is one. Only that exit code is tolerated. A
# tolerant `|| true` would also swallow an image that failed to pull, and a
# scanner that never started reads exactly like a scanner that found nothing.
echo "== bandit: python =="
docker run --rm -v "$HERE:/src:ro" "$BANDIT" \
  -r /src -x /src/.venv,/src/.git -q || [ $? -eq 1 ]
