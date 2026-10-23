variable "name" { type = string }
variable "oidc_provider_arn" { type = string }
variable "oidc_provider_url" { type = string }
variable "artifacts_bucket_arn" { type = string }
variable "registry_table_arn" { type = string }
variable "audit_table_arn" { type = string }
variable "kms_key_arn" { type = string }
variable "create_overpermissive_role" { type = bool }

locals {
  namespace = "fleetrb"
}

data "aws_iam_policy_document" "assume" {
  for_each = toset(["trainer", "robot", "release", "loose"])

  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRoleWithWebIdentity"]

    principals {
      type        = "Federated"
      identifiers = [var.oidc_provider_arn]
    }

    condition {
      test     = "StringEquals"
      variable = "${var.oidc_provider_url}:sub"
      values   = ["system:serviceaccount:${local.namespace}:${each.value}"]
    }

    condition {
      test     = "StringEquals"
      variable = "${var.oidc_provider_url}:aud"
      values   = ["sts.amazonaws.com"]
    }
  }
}

# THE TRAINER writes artifacts and registers versions. It cannot approve and
# it cannot move the desired-version pointer, which is the separation the gate
# depends on.
#
# THE TWO ATTRIBUTE NAMES ARE A SCHEMA THIS STACK ASSUMES. No code in this
# repository writes the DynamoDB table: registry/store.py is an in-memory
# model of it. A deployment's entrypoint must store the pointer as `desired`
# and the approval as `approved_by` for these conditions to cover them; an
# entrypoint that names them otherwise is outside both.
data "aws_iam_policy_document" "trainer" {
  statement {
    effect    = "Allow"
    actions   = ["s3:PutObject", "s3:GetObject"]
    resources = ["${var.artifacts_bucket_arn}/models/*"]
  }

  statement {
    effect    = "Allow"
    actions   = ["dynamodb:PutItem", "dynamodb:GetItem"]
    resources = [var.registry_table_arn]

    condition {
      test     = "ForAllValues:StringNotEquals"
      variable = "dynamodb:Attributes"
      values   = ["desired", "approved_by"]
    }
  }

  statement {
    effect    = "Allow"
    actions   = ["dynamodb:PutItem"]
    resources = [var.audit_table_arn]
  }

  # AND AN EXPLICIT DENY ON THE SAME TWO ATTRIBUTES, for every registry write
  # action. A Deny wins over any Allow, including one a later statement or
  # attachment adds, so the separation does not rest on the Allow above being
  # the only one.
  statement {
    effect = "Deny"
    actions = [
      "dynamodb:PutItem",
      "dynamodb:UpdateItem",
      "dynamodb:BatchWriteItem",
      "dynamodb:DeleteItem",
    ]
    resources = [var.registry_table_arn]

    condition {
      test     = "ForAnyValue:StringEquals"
      variable = "dynamodb:Attributes"
      values   = ["desired", "approved_by"]
    }
  }

  # The artifacts bucket is encrypted with the stack's key, so writing a
  # model needs a data key and reading one back needs a decrypt.
  statement {
    effect    = "Allow"
    actions   = ["kms:GenerateDataKey", "kms:Decrypt"]
    resources = [var.kms_key_arn]
  }
}

# THE RELEASE IDENTITY holds one permission the trainer is denied: writing the
# desired-version pointer. It exists so the promote step of the pipeline is not
# the same principal that trained the model. Without it the pipeline is either
# refused by IAM, because trainer cannot write `desired`, or the condition on
# the trainer policy has to be removed, which is the approval-field shape M5
# counts as ungated.
#
# It holds no S3 and no ECR permission at all, so it cannot write an artifact
# and cannot introduce a model of its own. IAM alone does not stop it writing
# a registry row: its registry statement carries no attribute condition,
# because moving the pointer is the thing it exists to do. THE SEPARATION M5
# DEPENDS ON IS THE CONDITION ON THE TRAINER POLICY, not a restriction on this
# one, and saying otherwise here would be a claim the tree does not enforce.
data "aws_iam_policy_document" "release" {
  statement {
    effect    = "Allow"
    actions   = ["dynamodb:PutItem", "dynamodb:GetItem"]
    resources = [var.registry_table_arn]
  }

  statement {
    effect    = "Allow"
    actions   = ["dynamodb:PutItem"]
    resources = [var.audit_table_arn]
  }
}

# THE ROBOT reads. It has no write anywhere, which is what makes a compromised
# robot unable to promote anything to the rest of the fleet.
#
# READ IS NOT NARROW HERE. The registry statement allows GetItem and Query
# across the whole registry table
# with no dynamodb:LeadingKeys and no dynamodb:Attributes condition, so a
# robot can read every version row and every attribute, not only the pointer
# it polls for. Narrowing it needs a key design that separates the pointer
# from the version records, which this stack does not have.
data "aws_iam_policy_document" "robot" {
  statement {
    effect    = "Allow"
    actions   = ["s3:GetObject"]
    resources = ["${var.artifacts_bucket_arn}/models/*"]
  }

  statement {
    effect    = "Allow"
    actions   = ["dynamodb:GetItem", "dynamodb:Query"]
    resources = [var.registry_table_arn]
  }

  # Decrypt only: reading a model from the encrypted bucket.
  statement {
    effect    = "Allow"
    actions   = ["kms:Decrypt"]
    resources = [var.kms_key_arn]
  }
}

# DELIBERATELY OVER-PERMISSIVE, AND OFF BY DEFAULT. M5 measures what a path
# that skips the gate can reach. Something has to be able to skip it for that
# measurement to mean anything, and it is better to name it here than to
# discover it in a real account.
data "aws_iam_policy_document" "loose" {
  statement {
    effect    = "Allow"
    actions   = ["dynamodb:*"]
    resources = [var.registry_table_arn, var.audit_table_arn]
  }
}

# Every permission a role here holds comes from the inline policy beside it.
# No attachment anywhere in this stack names one of these identities, so the
# documents above are the whole of what they can do. An attachment carrying an
# AWS managed policy would leave every document above unchanged and every
# claim about them true in isolation, and it does not have to be written in
# this file to reach a role declared in it, which is why the check reads every
# .tf in the stack rather than this one.
resource "aws_iam_role" "trainer" {
  name               = "${var.name}-trainer"
  assume_role_policy = data.aws_iam_policy_document.assume["trainer"].json
}

resource "aws_iam_role_policy" "trainer" {
  role   = aws_iam_role.trainer.id
  policy = data.aws_iam_policy_document.trainer.json
}

resource "aws_iam_role" "release" {
  name               = "${var.name}-release"
  assume_role_policy = data.aws_iam_policy_document.assume["release"].json
}

resource "aws_iam_role_policy" "release" {
  role   = aws_iam_role.release.id
  policy = data.aws_iam_policy_document.release.json
}

resource "aws_iam_role" "robot" {
  name               = "${var.name}-robot"
  assume_role_policy = data.aws_iam_policy_document.assume["robot"].json
}

resource "aws_iam_role_policy" "robot" {
  role   = aws_iam_role.robot.id
  policy = data.aws_iam_policy_document.robot.json
}

resource "aws_iam_role" "loose" {
  count              = var.create_overpermissive_role ? 1 : 0
  name               = "${var.name}-loose"
  assume_role_policy = data.aws_iam_policy_document.assume["loose"].json
}

resource "aws_iam_role_policy" "loose" {
  count  = var.create_overpermissive_role ? 1 : 0
  role   = aws_iam_role.loose[0].id
  policy = data.aws_iam_policy_document.loose.json
}

output "trainer_role_arn" { value = aws_iam_role.trainer.arn }
output "release_role_arn" { value = aws_iam_role.release.arn }
output "robot_role_arn" { value = aws_iam_role.robot.arn }
output "overpermissive_role_arn" {
  value = try(aws_iam_role.loose[0].arn, null)
}
