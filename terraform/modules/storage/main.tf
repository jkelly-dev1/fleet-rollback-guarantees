variable "name" { type = string }
variable "artifact_retention_days" { type = number }

# One customer managed key for the artifacts bucket, both DynamoDB tables, the
# ECR repository and the EKS secrets. It rotates on this stack's schedule. Its
# default key policy gives the key to the account, which delegates its use to
# IAM: of the roles this stack declares, the ones that can decrypt a model are
# exactly the trainer and the robot, in modules/identity. The release identity
# holds the key only through DynamoDB. Outside the stack, any principal the
# account's own IAM policies allow, an administrator or whoever applies it,
# can use the key as well.
resource "aws_kms_key" "this" {
  description             = "fleet-rollback-guarantees artifacts and secrets"
  enable_key_rotation     = true
  deletion_window_in_days = 7
}

resource "aws_kms_alias" "this" {
  name          = "alias/${var.name}"
  target_key_id = aws_kms_key.this.key_id
}

data "aws_caller_identity" "current" {}

# THE ACCOUNT ID IS PART OF THE NAME. Bucket names are global, so a name built
# from the prefix alone can be created first by another account, and a
# deployment would then write models into a bucket it does not own.
resource "aws_s3_bucket" "artifacts" {
  bucket        = "${var.name}-artifacts-${data.aws_caller_identity.current.account_id}"
  force_destroy = true
}

# THE BUCKET'S ONLY POLICY REFUSES PLAIN HTTP. Every statement in it is a
# Deny, so it grants nothing to anyone; of the roles this stack declares,
# what may read or write the bucket is still decided by the identity policies
# in modules/identity.
data "aws_iam_policy_document" "artifacts_tls_only" {
  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.artifacts.arn, "${aws_s3_bucket.artifacts.arn}/*"]

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "artifacts" {
  bucket     = aws_s3_bucket.artifacts.id
  policy     = data.aws_iam_policy_document.artifacts_tls_only.json
  depends_on = [aws_s3_bucket_public_access_block.artifacts]
}

# VERSIONING IS WHAT MAKES A ROLLBACK POSSIBLE AT ALL. Without it, promoting
# over an object destroys the thing you would revert to.
resource "aws_s3_bucket_versioning" "artifacts" {
  bucket = aws_s3_bucket.artifacts.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_public_access_block" "artifacts" {
  bucket                  = aws_s3_bucket.artifacts.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "artifacts" {
  bucket = aws_s3_bucket.artifacts.id

  rule {
    apply_server_side_encryption_by_default {
      kms_master_key_id = aws_kms_key.this.arn
      sse_algorithm     = "aws:kms"
    }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "artifacts" {
  bucket     = aws_s3_bucket.artifacts.id
  depends_on = [aws_s3_bucket_versioning.artifacts]

  rule {
    id     = "expire-noncurrent"
    status = "Enabled"

    filter {}

    noncurrent_version_expiration {
      noncurrent_days = var.artifact_retention_days
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 3
    }
  }
}

resource "aws_ecr_repository" "images" {
  name                 = "${var.name}-images"
  image_tag_mutability = "IMMUTABLE"
  force_delete         = true

  # SCANNING ON PUSH IS ON AND IS CHECKED. Turning it off raises a HIGH
  # finding in trivy, which CI gates but a person running the seven
  # commands does not, so check_infra_claims.py holds this line, as it holds
  # the tag immutability above, the public-access block and point-in-time
  # recovery.
  image_scanning_configuration {
    scan_on_push = true
  }

  encryption_configuration {
    encryption_type = "KMS"
    kms_key         = aws_kms_key.this.arn
  }
}

# The model registry. PAY PER REQUEST because the stack is up for an hour.
resource "aws_dynamodb_table" "registry" {
  name         = "${var.name}-registry"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "version"

  attribute {
    name = "version"
    type = "S"
  }

  point_in_time_recovery {
    enabled = true
  }

  server_side_encryption {
    enabled     = true
    kms_key_arn = aws_kms_key.this.arn
  }
}

# The audit log. Range key is the sequence number, which makes an entry
# ADDRESSABLE by sequence and does not make the table append-only: PutItem
# replaces an item at an existing key unless the caller supplies a condition
# expression, and neither this schema nor the IAM policy requires one. The
# chain in registry/audit.py is what detects a rewritten entry, and M5
# measures what it detects and what it does not.
resource "aws_dynamodb_table" "audit" {
  name         = "${var.name}-audit"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "stream"
  range_key    = "seq"

  attribute {
    name = "stream"
    type = "S"
  }

  attribute {
    name = "seq"
    type = "N"
  }

  point_in_time_recovery {
    enabled = true
  }

  server_side_encryption {
    enabled     = true
    kms_key_arn = aws_kms_key.this.arn
  }
}

output "artifacts_bucket" { value = aws_s3_bucket.artifacts.id }
output "artifacts_bucket_arn" { value = aws_s3_bucket.artifacts.arn }
output "ecr_repository_url" { value = aws_ecr_repository.images.repository_url }
output "registry_table" { value = aws_dynamodb_table.registry.name }
output "registry_table_arn" { value = aws_dynamodb_table.registry.arn }
output "audit_table" { value = aws_dynamodb_table.audit.name }
output "audit_table_arn" { value = aws_dynamodb_table.audit.arn }
output "kms_key_arn" { value = aws_kms_key.this.arn }
