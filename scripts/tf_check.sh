#!/usr/bin/env bash
# Format and validate the Terraform without an AWS account and without money.
#
# What this proves and what it does not. `validate` checks syntax, provider
# schema conformance and internal references. It does not talk to AWS, so it
# cannot tell you that the stack applies, that a quota allows it, or what it
# costs.
# Nothing in this repository has been applied to a real account.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE="hashicorp/terraform@sha256:18f9986038bbaf02cf49db9c09261c778161c51dcc7fb7e355ae8938459428cd"  # terraform 1.9.8

# --user: the container writes into your working tree. `init` can create
# `.terraform.lock.hcl`, and a container running as root would leave it owned
# by root. Running as the invoking user keeps the artifacts theirs. The
# provider cache goes in a scratch directory, not in your tree. `init` writes
# `.terraform/`, provider binaries and a module manifest, into whatever
# directory it runs in. It is a host directory and not a path inside the
# container, because `init` and `validate` are SEPARATE `docker run`
# invocations: a container-local TF_DATA_DIR is discarded with the first
# container and `validate` would then report "This module is not yet
# installed".
TFDATA="$(mktemp -d)"
cleanup() { rm -rf "$TFDATA"; }
trap cleanup EXIT
run() {
  docker run --rm --user "$(id -u):$(id -g)" \
    -e TF_DATA_DIR=/tfdata \
    -v "$TFDATA:/tfdata" \
    -v "$HERE/terraform:/tf" -w /tf "$IMAGE" "$@"
}

echo "== fmt =="
run fmt -recursive -check -diff
echo "== init (no backend) =="
# -lockfile=readonly: treat the lock as evidence, not as a draft. Without it
# `init` REWRITES .terraform.lock.hcl to match whatever the constraints now
# resolve to, so a stale or tampered lock would be silently repaired and this
# script would report success. With it, a lock that disagrees with the
# configuration is an error.
run init -backend=false -input=false -lockfile=readonly >/dev/null
echo "== validate =="
run validate
